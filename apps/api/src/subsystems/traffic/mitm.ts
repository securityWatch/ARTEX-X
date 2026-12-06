import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import net from "node:net";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
// node-forge ships CommonJS; under real Node ESM `import * as` only exposes
// `.default` (cjs-module-lexer cannot see its named exports), so use the default
// import to get module.exports directly. (`import * as` passes under vitest's
// esbuild interop but throws "reading 'rsa' of undefined" at runtime.)
import forge from "node-forge";
import type { RecordInput } from "./store.js";

// Embedded MITM capture proxy (replacement for the reference's go-mitmproxy in
// traffic/traffic.go). It intercepts a worker's HTTP/HTTPS egress — routed through
// it by the HTTP_PROXY/HTTPS_PROXY/ALL_PROXY env injected into the Bash tool — and
// feeds every completed exchange into Traffic.record(). Plain HTTP arrives with an
// absolute-URI request line; HTTPS arrives as CONNECT, which we terminate with a
// per-host leaf cert signed by a locally generated CA (the env also makes the
// common toolchains trust it via SSL_CERT_FILE/CURL_CA_BUNDLE/…), then parse the
// decrypted request stream as ordinary HTTP.
//
// Bodies are forwarded streaming (never fully held); only the first CAP bytes of
// each side are buffered for the record, which keeps multi-GB downloads bounded
// while still capturing the interesting (request/response) payload of probes.

const CAP = 8 * 1024 * 1024;

// Hop-by-hop headers we must not forward verbatim across a proxy hop.
const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
]);

interface Target {
  scheme: "http" | "https";
  host: string;
  port: number;
  path: string;
  /** Host[:port] header value to send upstream / render into the recorded URL. */
  hostHeader: string;
}

export interface MitmOptions {
  /** Loopback port to listen on (the proxy address handed to worker shells). 0 = OS-assigned. */
  port: number;
  /** Directory for the persisted CA (ca.pem + ca.key), under <dataDir>/traffic/_ca. */
  caDir: string;
  /** Sink for a completed exchange (Traffic.record). Best-effort, sync. */
  record: (input: RecordInput) => string;
  /** RSA key size for the CA + leaf certs (default 2048; tests may lower it). */
  keyBits?: number;
  /** Optional logger for start/stop/errors. */
  log?: (msg: string) => void;
}

interface LeafCert {
  key: string;
  cert: string;
  context: tls.SecureContext;
}

export class MitmProxy {
  private server: http.Server | null = null;
  private readonly inner: http.Server;
  private caPem = "";
  private caCert: forge.pki.Certificate | null = null;
  private caKey: forge.pki.rsa.PrivateKey | null = null;
  private leafKeys: forge.pki.rsa.KeyPair | null = null;
  private leafKeyPem = "";
  private readonly leafCache = new Map<string, LeafCert>();
  private readonly sockets = new Set<net.Socket>();
  private running = false;
  private boundPort = 0;

  constructor(private readonly opts: MitmOptions) {
    // A never-listening HTTP server that parses decrypted request streams from
    // individual CONNECT tunnels (fed via inner.emit("connection", tlsSocket)).
    this.inner = http.createServer();
    this.inner.on("request", (req, res) => this.onRequest(req, res, true));
    this.inner.on("clientError", (_err, socket) => safeDestroy(socket));
  }

  /** Listens on 127.0.0.1:<port> after ensuring the CA exists. */
  async start(): Promise<void> {
    if (this.running) return;
    this.ensureCA();
    const server = http.createServer();
    server.on("request", (req, res) => this.onRequest(req, res, false));
    server.on("connect", (req, clientSocket, head) => this.onConnect(req, clientSocket as net.Socket, head));
    server.on("clientError", (_err, socket) => safeDestroy(socket));
    server.on("connection", (s) => {
      this.sockets.add(s);
      s.on("close", () => this.sockets.delete(s));
    });
    await new Promise<void>((res, rej) => {
      const onErr = (e: Error): void => rej(e);
      server.once("error", onErr);
      server.listen(this.opts.port, "127.0.0.1", () => {
        server.off("error", onErr);
        const addr = server.address();
        if (addr && typeof addr === "object") this.boundPort = addr.port;
        res();
      });
    });
    this.server = server;
    this.running = true;
    this.opts.log?.(`[traffic] MITM 录制代理已启动 127.0.0.1:${this.boundPort}`);
  }

  /** Stops listening and tears down any open tunnels. */
  async stop(): Promise<void> {
    this.running = false;
    for (const s of this.sockets) safeDestroy(s);
    this.sockets.clear();
    const server = this.server;
    this.server = null;
    if (server) {
      await new Promise<void>((res) => server.close(() => res()));
    }
  }

  isRunning(): boolean {
    return this.running;
  }

  /** "http://127.0.0.1:<port>" — the value handed to shells as HTTP(S)_PROXY. */
  addr(): string {
    return `http://127.0.0.1:${this.boundPort || this.opts.port}`;
  }

  /** Absolute path to the CA cert agents must trust (SSL_CERT_FILE/…). */
  caCertPath(): string {
    return resolve(this.opts.caDir, "ca.pem");
  }

  // --- request routing ------------------------------------------------------

  private onRequest(clientReq: http.IncomingMessage, clientRes: http.ServerResponse, decrypted: boolean): void {
    try {
      if (decrypted) {
        const sock = clientReq.socket as unknown as { __mitmHost?: string; __mitmPort?: number };
        const host = sock.__mitmHost ?? "";
        const port = sock.__mitmPort ?? 443;
        if (host === "") {
          fail(clientRes, 502, "no tunnel target");
          return;
        }
        const path = clientReq.url || "/";
        this.forward(clientReq, clientRes, {
          scheme: "https",
          host,
          port,
          path,
          hostHeader: hostHeader(host, port),
        });
        return;
      }
      // Plain HTTP proxy: the request line carries an absolute URI.
      const raw = clientReq.url ?? "";
      let url: URL;
      try {
        url = new URL(raw);
      } catch {
        fail(clientRes, 400, "absolute URI required for proxy requests");
        return;
      }
      if (url.protocol !== "http:") {
        fail(clientRes, 400, `unsupported scheme ${url.protocol}`);
        return;
      }
      const port = url.port ? Number(url.port) : 80;
      this.forward(clientReq, clientRes, {
        scheme: "http",
        host: url.hostname,
        port,
        path: url.pathname + url.search,
        hostHeader: hostHeader(url.hostname, port),
      });
    } catch (err) {
      fail(clientRes, 502, (err as Error).message);
    }
  }

  private forward(clientReq: http.IncomingMessage, clientRes: http.ServerResponse, t: Target): void {
    const reqChunks: Buffer[] = [];
    let reqLen = 0;
    clientReq.on("data", (c: Buffer) => {
      if (reqLen < CAP) {
        reqChunks.push(c);
        reqLen += c.length;
      }
    });

    const lib = t.scheme === "https" ? https : http;
    const opts: https.RequestOptions = {
      method: clientReq.method,
      host: t.host,
      port: t.port,
      path: t.path,
      headers: filterHeaders(clientReq.headers, t.hostHeader),
    };
    if (t.scheme === "https") {
      opts.rejectUnauthorized = false; // inspect any target cert (authorized pentest)
      opts.servername = net.isIP(t.host) ? undefined : t.host;
    }

    const recordFailure = (msg: string): void => {
      this.record(t, clientReq, 0, "", Buffer.concat(reqChunks), null, msg);
    };

    const upstream = lib.request(opts, (upRes) => {
      const status = upRes.statusCode ?? 0;
      const contentType = String(upRes.headers["content-type"] ?? "");
      const respChunks: Buffer[] = [];
      let respLen = 0;
      upRes.on("data", (c: Buffer) => {
        if (respLen < CAP) {
          respChunks.push(c);
          respLen += c.length;
        }
      });
      upRes.on("end", () => {
        this.record(t, clientReq, status, contentType, Buffer.concat(reqChunks), Buffer.concat(respChunks), "");
      });
      upRes.on("error", () => safeDestroy(clientRes.socket));
      clientRes.writeHead(status || 502, filterHeaders(upRes.headers, ""));
      upRes.pipe(clientRes);
    });

    upstream.on("error", (err) => {
      recordFailure((err as Error).message);
      fail(clientRes, 502, `upstream: ${(err as Error).message}`);
    });

    clientReq.on("error", () => safeDestroy(upstream));
    clientReq.pipe(upstream);
  }

  private record(
    t: Target,
    clientReq: http.IncomingMessage,
    status: number,
    contentType: string,
    reqBody: Buffer,
    respBody: Buffer | null,
    error: string,
  ): void {
    const url = `${t.scheme}://${t.hostHeader}${t.path}`;
    const reqHead = headText(`${clientReq.method ?? "GET"} ${t.path} HTTP/1.1`, clientReq.headers);
    const respHead = status ? headText(`HTTP ${status}`, { "content-type": contentType }) : "";
    try {
      this.opts.record({
        host: t.hostHeader,
        method: clientReq.method ?? "GET",
        url,
        status,
        contentType,
        reqHead,
        reqBody: reqBody.length > 0 ? reqBody : undefined,
        respHead,
        respBody: respBody && respBody.length > 0 ? respBody : undefined,
        // stash the upstream error in the response head for FTS visibility
        ...(error ? { respHead: `${respHead}\n\n[proxy error] ${error}` } : {}),
      });
    } catch (err) {
      this.opts.log?.(`[traffic] 记录失败: ${(err as Error).message}`);
    }
  }

  // --- CONNECT (HTTPS) ------------------------------------------------------

  private onConnect(req: http.IncomingMessage, clientSocket: net.Socket, head: Buffer): void {
    const [host, port] = splitHostPort(req.url ?? "");
    if (!host) {
      safeDestroy(clientSocket);
      return;
    }
    let ctx: tls.SecureContext;
    try {
      ctx = this.leafContext(host);
    } catch (err) {
      this.opts.log?.(`[traffic] 为 ${host} 签发证书失败: ${(err as Error).message}`);
      safeDestroy(clientSocket);
      return;
    }
    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head && head.length > 0) clientSocket.unshift(head);
    const tlsSocket = new tls.TLSSocket(clientSocket, {
      isServer: true,
      secureContext: ctx,
    });
    (tlsSocket as unknown as { __mitmHost?: string; __mitmPort?: number }).__mitmHost = host;
    (tlsSocket as unknown as { __mitmHost?: string; __mitmPort?: number }).__mitmPort = port;
    tlsSocket.on("error", () => safeDestroy(clientSocket));
    this.inner.emit("connection", tlsSocket);
  }

  // --- certificate authority ------------------------------------------------

  private ensureCA(): void {
    mkdirSync(this.opts.caDir, { recursive: true });
    const certPath = resolve(this.opts.caDir, "ca.pem");
    const keyPath = resolve(this.opts.caDir, "ca.key");
    if (existsSync(certPath) && existsSync(keyPath)) {
      try {
        this.caPem = readFileSync(certPath, "utf8");
        this.caCert = forge.pki.certificateFromPem(this.caPem);
        this.caKey = forge.pki.privateKeyFromPem(readFileSync(keyPath, "utf8")) as forge.pki.rsa.PrivateKey;
      } catch (err) {
        this.opts.log?.(`[traffic] CA 读取失败，重新生成: ${(err as Error).message}`);
        this.caCert = null;
        this.caKey = null;
      }
    }
    if (!this.caCert || !this.caKey) {
      const keys = forge.pki.rsa.generateKeyPair(this.opts.keyBits ?? 2048);
      const cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = randomHex();
      cert.validity.notBefore = new Date();
      cert.validity.notAfter = new Date();
      cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 10);
      const attrs = [
        { name: "commonName", value: "artex-x MITM CA" },
        { name: "organizationName", value: "artex-x" },
      ];
      cert.setSubject(attrs);
      cert.setIssuer(attrs);
      cert.setExtensions([
        { name: "basicConstraints", cA: true },
        { name: "keyUsage", keyCertSign: true, digitalSignature: true, cRLSign: true },
        { name: "subjectKeyIdentifier" },
      ]);
      cert.sign(keys.privateKey, forge.md.sha256.create());
      this.caPem = forge.pki.certificateToPem(cert);
      this.caCert = cert;
      this.caKey = keys.privateKey;
      writeFileSync(certPath, this.caPem, { mode: 0o644 });
      writeFileSync(keyPath, forge.pki.privateKeyToPem(keys.privateKey), { mode: 0o600 });
      this.opts.log?.(`[traffic] 生成新的 MITM CA: ${certPath}`);
    }
    // One shared leaf keypair signed into per-host certs (avoids an RSA keygen per
    // connection while keeping a distinct cert/SAN per host).
    this.leafKeys = forge.pki.rsa.generateKeyPair(this.opts.keyBits ?? 2048);
    this.leafKeyPem = forge.pki.privateKeyToPem(this.leafKeys.privateKey);
  }

  private leafContext(host: string): tls.SecureContext {
    const cached = this.leafCache.get(host);
    if (cached) return cached.context;
    if (!this.caCert || !this.caKey || !this.leafKeys) throw new Error("CA not initialised");
    const cert = forge.pki.createCertificate();
    cert.publicKey = this.leafKeys.publicKey;
    cert.serialNumber = randomHex();
    cert.validity.notBefore = new Date();
    cert.validity.notAfter = new Date();
    cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 2);
    cert.setSubject([{ name: "commonName", value: host }]);
    cert.setIssuer(this.caCert.subject.attributes);
    const altNames = net.isIP(host) ? [{ type: 7, ip: host }] : [{ type: 2, value: host }];
    cert.setExtensions([
      { name: "basicConstraints", cA: false },
      { name: "keyUsage", digitalSignature: true, keyEncipherment: true },
      { name: "extKeyUsage", serverAuth: true },
      { name: "subjectAltName", altNames },
    ]);
    cert.sign(this.caKey, forge.md.sha256.create());
    const certPem = forge.pki.certificateToPem(cert);
    const context = tls.createSecureContext({ key: this.leafKeyPem, cert: certPem });
    const entry: LeafCert = { key: this.leafKeyPem, cert: certPem, context };
    this.leafCache.set(host, entry);
    return context;
  }
}

// --- helpers ----------------------------------------------------------------

function splitHostPort(raw: string): [string, number] {
  const s = raw.trim();
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end >= 0) {
      const host = s.slice(1, end);
      const rest = s.slice(end + 1).replace(/^:/, "");
      return [host, rest ? Number(rest) : 443];
    }
  }
  const idx = s.lastIndexOf(":");
  if (idx < 0) return [s, 443];
  const host = s.slice(0, idx);
  const port = Number(s.slice(idx + 1));
  return [host, Number.isFinite(port) && port > 0 ? port : 443];
}

function hostHeader(host: string, port: number): string {
  const isDefault = (port === 80 && !host.includes(":443")) || port === 443;
  return isDefault ? host : `${host}:${port}`;
}

function filterHeaders(
  headers: http.IncomingHttpHeaders,
  hostOverride: string,
): http.OutgoingHttpHeaders {
  const out: http.OutgoingHttpHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    const key = k.toLowerCase();
    if (v === undefined || HOP_BY_HOP.has(key)) continue;
    out[key] = v;
  }
  if (hostOverride !== "") out.host = hostOverride;
  return out;
}

function headText(startLine: string, headers: http.IncomingHttpHeaders): string {
  const lines = [startLine];
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    if (Array.isArray(v)) for (const vv of v) lines.push(`${k}: ${vv}`);
    else lines.push(`${k}: ${v}`);
  }
  return lines.join("\n");
}

function fail(res: http.ServerResponse, code: number, msg: string): void {
  try {
    if (!res.headersSent) res.writeHead(code, { "content-type": "text/plain; charset=utf-8" });
    res.end(msg);
  } catch {
    safeDestroy(res.socket);
  }
}

function safeDestroy(socket: { destroy?: () => void } | null | undefined): void {
  try {
    socket?.destroy?.();
  } catch {
    /* already gone */
  }
}

function randomHex(): string {
  return randomBytes(16).toString("hex");
}
