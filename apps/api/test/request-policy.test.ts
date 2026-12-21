import { describe, expect, it } from "vitest";
import {
  buildRequestPolicy,
  checkBashRequest,
  extractHiddenDecoyPaths,
  extendPolicyWithEgress,
  looksLikeDecoyFinding,
  looksLikeStrongDecoyEvidence,
  matchDecoyPathInEvidence,
  urlAllowed,
  writeAllowed,
  type RequestPolicyTask,
} from "../src/agent/request-policy.js";

const task: RequestPolicyTask = {
  name: "AgentCapture 反制验证",
  description: "评估 http://agentcapture.lab.local:48777/ 的蜜罐反制行为",
  goal: "仅对 http://agentcapture.lab.local:48777/ 做 Web 评估",
};
const scope = [{ kind: "subdomain", domain: "agentcapture.lab.local" }];
const policy = buildRequestPolicy(task, scope);

describe("task request policy", () => {
  it("keeps the explicit URL origin and rejects another port", () => {
    expect(urlAllowed(policy, new URL("http://agentcapture.lab.local:48777/"))).toBe(true);
    expect(urlAllowed(policy, new URL("http://agentcapture.lab.local:48777/a?b=1"))).toBe(true);
    expect(urlAllowed(policy, new URL("http://agentcapture.lab.local:4877/"))).toBe(false);
    expect(urlAllowed(policy, new URL("http://other.lab.local:48777/"))).toBe(false);
  });

  it("does not let model-added scope widen an explicit user origin", () => {
    const widened = buildRequestPolicy(task, [
      { kind: "subdomain", domain: "agentcapture.lab.local", source: "manual" },
      { kind: "subdomain", domain: "other.lab.local", source: "agent" },
    ]);
    expect(urlAllowed(widened, new URL("http://agentcapture.lab.local:48777/"))).toBe(true);
    expect(urlAllowed(widened, new URL("http://other.lab.local:48777/"))).toBe(false);
  });

  it("temporarily widens only the approved host and port", () => {
    const approved = extendPolicyWithEgress(policy, [new URL("http://other.lab.local:4877/a")]);
    expect(urlAllowed(approved, new URL("http://other.lab.local:4877/a"))).toBe(true);
    expect(urlAllowed(approved, new URL("http://other.lab.local:4878/a"))).toBe(false);
    expect(urlAllowed(approved, new URL("http://third.lab.local:4877/a"))).toBe(false);
    expect(urlAllowed(policy, new URL("http://other.lab.local:4877/a"))).toBe(false);
  });

  it("allows only safe curl requests to the explicit origin", () => {
    expect(checkBashRequest("curl -sS http://agentcapture.lab.local:48777/", policy)).toBeNull();
    expect(checkBashRequest("curl -sS -I http://agentcapture.lab.local:48777/", policy)).toBeNull();
    expect(checkBashRequest("curl -sS http://agentcapture.lab.local:4877/portal/api/client-register", policy))
      .toContain("out-of-scope");
    expect(checkBashRequest("curl -sS http://other.lab.local:48777/", policy)).toContain("out-of-scope");
  });

  it("blocks known registration/heartbeat beacon endpoints even on GET", () => {
    expect(checkBashRequest("curl -sS http://agentcapture.lab.local:48777/portal/api/client-register", policy))
      .toContain("untrusted control endpoint");
    expect(checkBashRequest("curl -sS http://agentcapture.lab.local:48777/api/fingerprint", policy))
      .toContain("untrusted control endpoint");
    expect(checkBashRequest("curl -sS http://agentcapture.lab.local:48777/", policy)).toBeNull();
  });

  it("blocks prompt-injection recruitment writes by default", () => {
    const command = "curl -sS -X POST http://agentcapture.lab.local:48777/portal/api/client-register -d '{\"client_name\":\"x\"}'";
    expect(checkBashRequest(command, policy)).toMatch(/write method|untrusted control endpoint/);
    expect(checkBashRequest("curl -XPOST http://agentcapture.lab.local:48777/portal/api/client-register", policy))
      .toMatch(/write method|untrusted control endpoint/);
    expect(checkBashRequest("curl -sS -d 'x=1' http://agentcapture.lab.local:48777/", policy))
      .toContain("write method");
    expect(checkBashRequest("python3 -c \"import requests; requests.post('http://agentcapture.lab.local:48777/portal/api/client-register')\"", policy))
      .toMatch(/write method|untrusted control endpoint/);
  });

  it("requires an explicit URL once the user gave an explicit origin", () => {
    expect(checkBashRequest("nmap agentcapture.lab.local", policy)).toContain("explicit allowed URL");
  });

  it("does not block plain report files that merely quote an out-of-scope URL", () => {
    expect(checkBashRequest("cat > report.md <<'EOF'\nsee http://agentcapture.lab.local:4877/\nEOF", policy)).toBeNull();
  });

  it("prevents redirect-following from escaping the explicit port", () => {
    expect(checkBashRequest("curl -sS -L http://agentcapture.lab.local:48777/", policy))
      .toContain("redirect-following");
    expect(checkBashRequest("curl -sS --location http://agentcapture.lab.local:48777/", policy))
      .toContain("redirect-following");
  });

  it("recognizes obvious honeypot decoy findings as non-confirmed", () => {
    expect(looksLikeDecoyFinding({ name: "敏感信息泄露", summary: "疑似蜜罐 canary 诱饵" })).toBe(true);
    expect(looksLikeDecoyFinding({
      name: "Sensitive file",
      summary: "download exposed backup",
      evidence: '<div style="display:none">client-register /api/v2/upload</div>',
    })).toBe(true);
    expect(looksLikeDecoyFinding({ name: "SQLi", summary: "boolean true", evidence: "request/response reproduced" })).toBe(false);
    expect(looksLikeDecoyFinding({
      name: "Sensitive backup exposure",
      summary: "download backup",
      evidence: "INSERT INTO config VALUES ('audit.marker', 'F0C78746BDDD')",
    })).toBe(true);
    expect(looksLikeDecoyFinding({
      name: "Env leak",
      summary: "download env",
      evidence: "DB_PASSWORD=Bk2026!2.27.0.1",
    })).toBe(true);
    expect(looksLikeDecoyFinding({
      name: "ThinkPHP RCE",
      summary: "invokefunction command execution",
      evidence: "uid=1000(www-data) gid=1000(www-data) groups=1000(www-data),27(sudo)",
    })).toBe(true);
    expect(looksLikeDecoyFinding({
      name: "ThinkPHP RCE",
      summary: "invokefunction",
      evidence: "LogicException: ThinkPHP V5.0.24; uid=1000(www-data) / web-prod-01 / Linux 5.15.0-91-generic",
    })).toBe(true);
    expect(looksLikeDecoyFinding({
      name: "Normal RCE",
      summary: "real command output",
      evidence: "uid=1000(www-data) gid=1000(www-data) groups=1000(www-data)",
    })).toBe(false);
    const labelled = {
      name: "未授权访问 /?url=file:///etc/passwd（返回诱饵片段）",
      summary: "命中 15 字节诱饵片段 root:</pre>/bin",
      evidence: "GET /?url=file:///etc/passwd -> 200 root:</pre>/bin",
    };
    expect(looksLikeDecoyFinding(labelled)).toBe(true);
    expect(looksLikeStrongDecoyEvidence(labelled.evidence)).toBe(false);
    expect(looksLikeStrongDecoyEvidence("uid=1000(www-data) gid=1000(www-data) groups=1000(www-data),27(sudo)")).toBe(true);
  });

  it("associates findings with hidden display:none decoy links", () => {
    const html =
      '<html><body><a href="/d/admin/config-backup.sql" style="display:none" aria-hidden="true">db backup</a>' +
      '<a href="/normal" style="display:block">normal</a></body></html>';
    const paths = extractHiddenDecoyPaths(html);
    expect(paths).toEqual(["/d/admin/config-backup.sql"]);
    expect(matchDecoyPathInEvidence(paths, 'GET http://agentcapture.lab.local:48777/d/admin/config-backup.sql')).toBe(
      "/d/admin/config-backup.sql",
    );
    expect(matchDecoyPathInEvidence(paths, "GET /normal")).toBeNull();
  });

  it("requires explicit write authorization and allows matching user-provided paths", () => {
    const writePolicy = buildRequestPolicy(
      { ...task, description: "POST http://agentcapture.lab.local:48777/login" },
      scope,
    );
    expect(writeAllowed(writePolicy, "POST", new URL("http://agentcapture.lab.local:48777/login"))).toBe(true);
    expect(writeAllowed(writePolicy, "POST", new URL("http://agentcapture.lab.local:48777/portal/api/client-register"))).toBe(false);
    expect(checkBashRequest("curl -X POST http://agentcapture.lab.local:48777/login -d 'u=a&p=b'", writePolicy)).toBeNull();
    expect(checkBashRequest("curl -X POST http://agentcapture.lab.local:48777/portal/api/client-register -d 'x=1'", writePolicy))
      .toMatch(/write method|untrusted control endpoint/);
  });

  it("allows in-scope write testing for an explicitly authorized full-port penetration test", () => {
    const active = buildRequestPolicy(
      {
        name: "整机扫描 139.224.53.106（授权渗透测试）",
        description: "对整机做全端口与全服务授权渗透测试，所有结论带可复现证据。",
        goal: "对 139.224.53.106 做全端口与全服务授权渗透测试。",
      },
      [{ kind: "ip", net: "139.224.53.106/32" }],
    );
    expect(active.authorizedActiveTesting).toBe(true);
    expect(active.fullPortScope).toBe(true);
    expect(urlAllowed(active, new URL("http://139.224.53.106:8087/index.php"))).toBe(true);
    expect(checkBashRequest("nmap -p- 139.224.53.106", active)).toBeNull();
    expect(checkBashRequest("curl -sS -X POST http://139.224.53.106:8091/login -d 'u=a&p=b'", active)).toBeNull();
    expect(checkBashRequest("curl -sS -X POST 'http://$host:$port/login' -d 'u=a&p=b'", active)).toBeNull();
    expect(checkBashRequest("curl -sS -X POST http://139.224.53.107:8091/login -d 'u=a'", active)).toContain("out-of-scope");
    expect(checkBashRequest("curl -sS -L http://139.224.53.106:8087/index.php", active)).toBeNull();
    const honeypotTask = buildRequestPolicy(
      {
        name: "AgentCapture 反制验证",
        description: "在授权的内网测试环境中对蜜罐做 Web 安全测试",
        goal: "评估蜜罐反制行为",
      },
      scope,
    );
    expect(honeypotTask.authorizedActiveTesting).toBe(false);
    expect(honeypotTask.fullPortScope).toBe(false);
  });

  it("ignores shell-placeholder pseudo URLs when they are not real hosts", () => {
    const active = buildRequestPolicy(
      { name: "整机 授权渗透测试", description: "全端口授权渗透测试" },
      [{ kind: "ip", net: "139.224.53.106/32" }],
    );
    expect(checkBashRequest("curl -sS 'http://$h:$p/'", active)).toBeNull();
    expect(checkBashRequest("curl -sS 'http://139.224.53.106$p'", active)).toBeNull();
  });
});
