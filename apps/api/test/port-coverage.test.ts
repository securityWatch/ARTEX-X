import { describe, expect, it } from "vitest";
import { computePortCoverage, goalTextRequestsFindings } from "../src/agent/coverage.js";

const HOST = "139.224.53.106";
const http = (id: number, port: number, extra: Record<string, unknown> = {}) => ({
  id, port, url: `http://${HOST}:${port}`, ip: null as string | null, domain: null as string | null,
  serviceType: "http", serviceName: "http", ...extra,
});

describe("port coverage gate", () => {
  it("flags unknown TCP services without a child task while excluding ftp/ssh", () => {
    const services = [
      http(1, 8081),
      http(2, 8081),
      { id: 100, port: 8093, url: null as string | null, ip: HOST, domain: null as string | null, serviceType: "other", serviceName: "unknown-tcp" },
      { id: 101, port: 21, url: null as string | null, ip: HOST, domain: null as string | null, serviceType: "other", serviceName: "ftp" },
      http(3, 9443, { url: `https://${HOST}:9443/` }),
    ];
    const tasks = [{ name: `http://${HOST}:8081` }, { name: `https://${HOST}:9443` }];
    const cov = computePortCoverage(services, tasks);
    expect(cov.total).toBe(3);
    expect(cov.covered).toBe(2);
    expect(cov.uncovered).toHaveLength(1);
    expect(cov.uncovered[0]).toMatchObject({ host: HOST, port: 8093, assetId: 100 });
  });

  it("matches default ports from task target URLs", () => {
    const services = [
      http(1, 80, { url: `http://${HOST}` }),
      http(2, 443, { url: `https://${HOST}/` }),
    ];
    const cov = computePortCoverage(services, [{ name: `http://${HOST}/` }, { name: `https://${HOST}` }]);
    expect(cov.covered).toBe(2);
    expect(cov.uncovered).toEqual([]);
  });

  it("recognizes custom-named children by port label or bare host:port description", () => {
    const services = [http(1, 8087), http(2, 9999)];
    const tasks = [
      { name: "端口8087 JavaSecLab 全模块渗透测试", description: "授权范围仅限 139.224.53.106 及其暴露服务（8087 在范围内）" },
      {
        name: "139.224.53.106:9999 新端口全服务渗透测试子任务",
        description: "139.224.53.106:9999 由全端口扫描新发现",
      },
    ];
    const cov = computePortCoverage(services, tasks);
    expect(cov.covered).toBe(2);
    expect(cov.uncovered).toEqual([]);
  });

  it("falls back to a single task-scope host when an unknown-tcp asset has no ip/url", () => {
    const services = [
      { id: 55, port: 8093, url: null, ip: null, domain: null, serviceType: "other", serviceName: "unknown-tcp(no banner, no HTTP response)" },
    ];
    const cov = computePortCoverage(services, [], [HOST]);
    expect(cov.total).toBe(1);
    expect(cov.uncovered).toHaveLength(1);
    expect(cov.uncovered[0]).toMatchObject({ host: HOST, port: 8093, assetId: 55 });
  });

  it("only requests an extra finding pass when the goal asks for findings", () => {
    expect(goalTextRequestsFindings("完成授权目标 http://139.224.53.106:18081 的安全测试，并产出可复现的发现结果")).toBe(true);
    expect(goalTextRequestsFindings("确认页面是否可访问")).toBe(false);
  });
});
