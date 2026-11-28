import { join } from "node:path";
import type { Traffic } from "./store.js";
import { MitmProxy } from "./mitm.js";

// Owns the live MITM capture proxy and its lifecycle, gated by the persisted
// traffic_capture toggle (mirrors server/manager.go TrafficEnabled/
// SetTrafficEnabled + traffic.Traffic.Start). When on, agents' Bash children are
// pointed at the proxy and trust its CA (workerEnv); when off, no proxy/traffic
// is injected and nothing is recorded.

export interface TrafficManagerDeps {
  /** Application data dir; the CA lives under <dataDir>/traffic/_ca. */
  dataDir: string;
  /** Loopback port the proxy listens on (the address handed to worker shells). */
  port: number;
  /** Lazily resolves the shared Traffic store the proxy records into. */
  getStore: () => Traffic | null;
  /** RSA key size for the CA + leaf certs (default 2048; tests may lower it). */
  keyBits?: number;
  log?: (msg: string) => void;
}

export class TrafficManager {
  private proxy: MitmProxy | null = null;
  private running = false;

  constructor(private readonly d: TrafficManagerDeps) {}

  isRunning(): boolean {
    return this.running;
  }

  /** Applies the traffic_capture toggle: starts/stops the recording proxy. */
  async setEnabled(on: boolean): Promise<void> {
    if (on) await this.start();
    else await this.stop();
  }

  async start(): Promise<void> {
    if (this.running) return;
    const store = this.d.getStore();
    if (!store) {
      this.d.log?.("[traffic] 存储不可用，录制代理未启动");
      return;
    }
    const proxy = new MitmProxy({
      port: this.d.port,
      caDir: join(this.d.dataDir, "traffic", "_ca"),
      record: (input) => store.record(input),
      keyBits: this.d.keyBits,
      log: this.d.log,
    });
    try {
      await proxy.start();
      this.proxy = proxy;
      this.running = true;
    } catch (err) {
      this.d.log?.(`[traffic] 录制代理启动失败: ${(err as Error).message}`);
      void proxy.stop();
    }
  }

  async stop(): Promise<void> {
    const proxy = this.proxy;
    this.proxy = null;
    this.running = false;
    if (proxy) await proxy.stop();
  }

  /** "http://127.0.0.1:<port>" while running, else "". */
  proxyAddr(): string {
    return this.running && this.proxy ? this.proxy.addr() : "";
  }

  /** Absolute CA cert path while running, else "". */
  caCertPath(): string {
    return this.running && this.proxy ? this.proxy.caCertPath() : "";
  }

  /**
   * Env for the Bash tool subprocess that routes child-command HTTP through the
   * recording proxy and makes the common toolchains trust its CA (mirrors the
   * reference agent.proxyEnv). Returns {} (direct egress, unchanged env) when the
   * proxy is not running.
   */
  workerEnv(): Record<string, string> {
    const addr = this.proxyAddr();
    if (addr === "") return {};
    const env: Record<string, string> = {
      HTTP_PROXY: addr,
      HTTPS_PROXY: addr,
      http_proxy: addr,
      https_proxy: addr,
      ALL_PROXY: addr, // socks-aware tools read only ALL_PROXY
      all_proxy: addr,
      NODE_USE_ENV_PROXY: "1", // Node 24+: honor HTTP(S)_PROXY in fetch/http
    };
    const ca = this.caCertPath();
    if (ca !== "") {
      env.SSL_CERT_FILE = ca;
      env.CURL_CA_BUNDLE = ca;
      env.REQUESTS_CA_BUNDLE = ca; // python requests ignores SSL_CERT_FILE
      env.GIT_SSL_CAINFO = ca;
      env.NODE_EXTRA_CA_CERTS = ca;
    }
    return env;
  }
}
