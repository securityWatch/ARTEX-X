import { afterEach, describe, expect, it } from "vitest";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import net from "node:net";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as forge from "node-forge";
import { MitmProxy } from "../src/subsystems/traffic/mitm.js";
import { TrafficManager } from "../src/subsystems/traffic/manager.js";
import { Traffic } from "../src/subsystems/traffic/store.js";

// M8m2: live MITM capture proxy. Exercises the three pieces the feature adds —
// (1) plain-HTTP forward proxying + Traffic.record, (2) HTTPS CONNECT termination
// with a per-host leaf cert signed by the generated CA (client trusts the CA,
// upstream cert is not verified), (3) the TrafficManager toggle that owns the
// proxy and hands worker shells their HTTP(S)_PROXY + CA-trust env.

const tmps: string[] = [];
const stores: Traffic[] = [];
const cleanups: Array<() => void | Promise<void>> = [];

function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), "artex-x-mitm-"));
  tmps.push(d);
  return d;
}

function openStore(dir: string): Traffic {
  const t = Traffic.open(dir);
  stores.push(t);
  return t;
}

function listen(server: http.Server | https.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const addr = server.address();
      resolve(typeof addr === "object" && addr ? addr.port : 0);
    });
  });
}

function openProxy(proxy: MitmProxy): void {
  cleanups.push(() => proxy.stop());
}

function proxyPort(proxy: MitmProxy): number {
  return Number(new URL(proxy.addr()).port);
}

async function waitFor(cond: () => boolean, ms = 2000): Promise<void> {
  const start = Date.now();
  while (!cond()) {
    if (Date.now() - start > ms) throw new Error("waitFor timeout");
    await new Promise((r) => setTimeout(r, 20));
  }
}

// A throwaway self-signed cert for the HTTPS upstream (never verified: the proxy
// connects with rejectUnauthorized:false, mirroring an authorized pentest).
function selfSigned(host: string): { key: string; cert: string } {
  const keys = forge.pki.rsa.generateKeyPair(1024);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = "01";
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 1);
  const attrs = [{ name: "commonName", value: host }];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  const altNames = net.isIP(host) ? [{ type: 7, ip: host }] : [{ type: 2, value: host }];
  cert.setExtensions([
    { name: "basicConstraints", cA: true },
    { name: "keyUsage", digitalSignature: true, keyEncipherment: true, keyCertSign: true },
    { name: "subjectAltName", altNames },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return { key: forge.pki.privateKeyToPem(keys.privateKey), cert: forge.pki.certificateToPem(cert) };
}

function connectTunnel(port: number, target: string): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method: "CONNECT", path: target });
    req.on("connect", (res, socket, head) => {
      if (res.statusCode !== 200) {
        reject(new Error(`CONNECT failed ${res.statusCode}`));
        return;
      }
      if (head && head.length > 0) socket.unshift(head);
      resolve(socket);
    });
    req.on("error", reject);
    req.end();
  });
}

function parseRaw(buf: Buffer): { status: number; body: string } {
  const s = buf.toString("utf8");
  const idx = s.indexOf("\r\n\r\n");
  const head = idx >= 0 ? s.slice(0, idx) : s;
  const body = idx >= 0 ? s.slice(idx + 4) : "";
  const status = Number(head.split("\r\n")[0]?.split(" ")[1] ?? 0);
  return { status, body };
}

// Full HTTPS-through-proxy round trip: CONNECT tunnel → TLS handshake against the
// proxy's leaf cert (verified against the proxy CA) → raw HTTP/1.1 request.
async function httpsViaProxy(
  port: number,
  host: string,
  target: number,
  path: string,
  ca: string,
): Promise<{ status: number; body: string }> {
  const socket = await connectTunnel(port, `${host}:${target}`);
  const tlsSocket = await new Promise<tls.TLSSocket>((resolve, reject) => {
    const s = tls.connect({ socket, host, ca, servername: net.isIP(host) ? undefined : host }, () => resolve(s));
    s.on("error", reject);
  });
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    let done = false;
    const finish = (): void => {
      if (done) return;
      done = true;
      try {
        resolve(parseRaw(buf));
      } catch (err) {
        reject(err as Error);
      }
    };
    tlsSocket.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
    });
    tlsSocket.on("end", finish);
    tlsSocket.on("close", finish);
    tlsSocket.on("error", reject);
    tlsSocket.write(`GET ${path} HTTP/1.1\r\nHost: ${host}:${target}\r\nConnection: close\r\n\r\n`);
  });
}

afterEach(async () => {
  for (const fn of cleanups.splice(0)) await fn();
  for (const s of stores.splice(0)) s.close();
  for (const d of tmps.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("MitmProxy plain HTTP", () => {
  it("forwards an absolute-URI proxy request and records the exchange", async () => {
    const dir = tmp();
    const store = openStore(dir);
    const upstream = http.createServer((req, res) => {
      const body = `echo:${req.method}:${req.url}`;
      res.writeHead(200, { "content-type": "text/plain", "content-length": String(Buffer.byteLength(body)) });
      res.end(body);
    });
    const upPort = await listen(upstream);
    cleanups.push(() => new Promise<void>((r) => upstream.close(() => r())));

    const proxy = new MitmProxy({
      port: 0,
      caDir: join(dir, "ca"),
      record: (i) => store.record(i),
      keyBits: 1024,
      log: () => {},
    });
    openProxy(proxy);
    await proxy.start();

    const body = await new Promise<string>((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port: proxyPort(proxy), method: "GET", path: `http://127.0.0.1:${upPort}/hello` },
        (res) => {
          let b = "";
          res.on("data", (d: Buffer) => (b += d.toString("utf8")));
          res.on("end", () => resolve(b));
        },
      );
      req.on("error", reject);
      req.end();
    });

    expect(body).toBe("echo:GET:/hello");
    await waitFor(() => store.count() >= 1);
    const rows = store.page({}, 0, 10).rows;
    expect(rows).toHaveLength(1);
    expect(rows[0]!.url).toBe(`http://127.0.0.1:${upPort}/hello`);
    expect(rows[0]!.method).toBe("GET");
    expect(rows[0]!.status).toBe(200);
    expect(store.get(rows[0]!.id).resp).toContain("echo:GET:/hello");
  });
});

describe("MitmProxy HTTPS MITM", () => {
  it("terminates CONNECT, serves a leaf cert for the host, and records the decrypted exchange", async () => {
    const dir = tmp();
    const store = openStore(dir);
    const host = "127.0.0.1";
    const upstream = https.createServer(selfSigned(host), (req, res) => {
      const body = `secure:${req.method}:${req.url}`;
      res.writeHead(200, { "content-type": "text/plain", "content-length": String(Buffer.byteLength(body)) });
      res.end(body);
    });
    const upPort = await listen(upstream);
    cleanups.push(() => new Promise<void>((r) => upstream.close(() => r())));

    const proxy = new MitmProxy({
      port: 0,
      caDir: join(dir, "ca"),
      record: (i) => store.record(i),
      keyBits: 2048, // the client verifies our leaf; 2048 clears the default security level
      log: () => {},
    });
    openProxy(proxy);
    await proxy.start();

    const ca = readFileSync(proxy.caCertPath(), "utf8");
    const resp = await httpsViaProxy(proxyPort(proxy), host, upPort, "/secret", ca);
    expect(resp.status).toBe(200);
    expect(resp.body).toBe("secure:GET:/secret");

    await waitFor(() => store.count() >= 1);
    const row = store.page({}, 0, 10).rows[0]!;
    expect(row.url).toBe(`https://${host}:${upPort}/secret`);
    expect(row.status).toBe(200);
    expect(store.get(row.id).resp).toContain("secure:GET:/secret");
  });
});

describe("TrafficManager lifecycle", () => {
  it("starts on an OS-assigned port and exposes the worker proxy + CA env", async () => {
    const dir = tmp();
    const store = openStore(dir);
    const mgr = new TrafficManager({
      dataDir: dir,
      port: 0,
      getStore: () => store,
      keyBits: 1024,
      log: () => {},
    });
    cleanups.push(() => mgr.stop());

    expect(mgr.isRunning()).toBe(false);
    expect(mgr.workerEnv()).toEqual({});

    await mgr.start();
    expect(mgr.isRunning()).toBe(true);
    const addr = mgr.proxyAddr();
    expect(addr).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);

    const env = mgr.workerEnv();
    expect(env.HTTP_PROXY).toBe(addr);
    expect(env.HTTPS_PROXY).toBe(addr);
    expect(env.ALL_PROXY).toBe(addr);
    expect(env.NODE_USE_ENV_PROXY).toBe("1");
    expect(env.SSL_CERT_FILE).toBe(mgr.caCertPath());
    expect(env.CURL_CA_BUNDLE).toBe(mgr.caCertPath());
    expect(env.NODE_EXTRA_CA_CERTS).toBe(mgr.caCertPath());
    expect(() => readFileSync(mgr.caCertPath())).not.toThrow();

    await mgr.stop();
    expect(mgr.isRunning()).toBe(false);
    expect(mgr.proxyAddr()).toBe("");
    expect(mgr.workerEnv()).toEqual({});
  });

  it("does not start when no traffic store is available", async () => {
    const dir = tmp();
    const mgr = new TrafficManager({ dataDir: dir, port: 0, getStore: () => null, keyBits: 1024, log: () => {} });
    await mgr.start();
    expect(mgr.isRunning()).toBe(false);
    expect(mgr.proxyAddr()).toBe("");
  });
});
