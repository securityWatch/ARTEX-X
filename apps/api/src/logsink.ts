import { Writable } from "node:stream";
import type { Db } from "./db/pool.js";
import { insertLog, recentLogs } from "./db/logs.js";

// In-memory ring buffer + subscriber fan-out for backend log lines, mirroring
// server/logsink.go. The pino logger tees every line into sinkStream so the
// /api/logs endpoints and SSE stream can replay/push them to the UI.

export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; 0/undefined for pre-persistence entries
  ts: string;
  level: string; // info | warn | error
  tag: string; // leading [tag], if any
  text: string;
}

/** Maps pin`o` numeric levels to the UI's info/warn/error buckets. */
export function pinoLevelToLevel(n: number): string {
  if (n >= 50) return "error";
  if (n >= 40) return "warn";
  return "info";
}

function parseTag(text: string): string {
  if (text.startsWith("[")) {
    const i = text.indexOf("]");
    if (i > 1) return text.slice(1, i);
  }
  return "";
}

export class LogSink {
  private ring: LogLine[] = [];
  private readonly cap = 3000;
  private seq = 0;
  private readonly subs = new Set<(l: LogLine) => void>();
  private db: Db | null = null;
  private dbQueue: Array<{ seq: number; line: LogLine }> = [];
  private draining = false;

  /** Adds a structured log line. */
  push(level: string, tag: string, text: string, ts = new Date().toISOString()): LogLine {
    return this.add({ seq: 0, ts, level, tag, text });
  }

  /** Adds from a parsed pino record (level numeric, msg text). */
  addPino(rec: { level?: number; time?: number; msg?: unknown; tag?: unknown }): void {
    const text = typeof rec.msg === "string" ? rec.msg : "";
    if (!text.trim()) return;
    const level = pinoLevelToLevel(typeof rec.level === "number" ? rec.level : 30);
    const tag = typeof rec.tag === "string" ? rec.tag : parseTag(text);
    const ts = new Date(typeof rec.time === "number" ? rec.time : Date.now()).toISOString();
    this.add({ seq: 0, ts, level, tag, text });
  }

  private add(l: LogLine): LogLine {
    l.seq = ++this.seq;
    this.ring.push(l);
    if (this.ring.length > this.cap) this.ring = this.ring.slice(this.ring.length - this.cap);
    if (this.db) this.dbQueue.push({ seq: l.seq, line: l });
    this.scheduleDb();
    for (const cb of this.subs) {
      try {
        cb(l);
      } catch {
        /* a broken subscriber must not break the sink */
      }
    }
    return l;
  }

  /** Returns ring lines with seq > since (capped to limit) and the latest seq. */
  recent(since: number, limit: number): { lines: LogLine[]; cursor: number } {
    let cap = limit;
    if (cap <= 0 || cap > this.cap) cap = this.cap;
    const cursor = this.seq;
    let lines = this.ring.filter((l) => l.seq > since);
    if (lines.length > cap) lines = lines.slice(lines.length - cap);
    return { lines, cursor };
  }

  /** Subscribes to new lines; returns an unsubscribe function. */
  subscribe(cb: (l: LogLine) => void): () => void {
    this.subs.add(cb);
    return () => this.subs.delete(cb);
  }

  /** Restores recent DB history into the ring and enables async persistence. */
  async attachDb(pool: Db): Promise<void> {
    if (this.db) return;
    this.db = pool;
    try {
      const logs = await recentLogs(pool, 100);
      if (logs.length) {
        const restored: LogLine[] = logs.map((r) => ({
          seq: ++this.seq,
          db_id: r.id,
          ts: r.createdAt.toISOString(),
          level: r.level,
          tag: r.tag,
          text: r.text,
        }));
        this.ring = [...restored, ...this.ring];
        if (this.ring.length > this.cap) this.ring = this.ring.slice(this.ring.length - this.cap);
      }
    } catch (err) {
      process.stderr.write(`[logsink] restore history: ${String(err)}\n`);
    }
  }

  private scheduleDb(): void {
    if (!this.db || this.draining || this.dbQueue.length === 0) return;
    this.draining = true;
    void this.drain();
  }

  private async drain(): Promise<void> {
    const db = this.db;
    try {
      while (db && this.dbQueue.length) {
        const item = this.dbQueue.shift();
        if (!item) break;
        try {
          const id = await insertLog(db, item.line.level, item.line.tag, item.line.text);
          for (const l of this.ring) {
            if (l.seq === item.seq) {
              l.db_id = id;
              break;
            }
          }
        } catch (err) {
          process.stderr.write(`[logsink] db write: ${String(err)}\n`);
        }
      }
    } finally {
      this.draining = false;
      if (this.dbQueue.length) this.scheduleDb();
    }
  }
}

export const logSink = new LogSink();

/**
 * A pino destination that tees each JSON log line into the sink (still leaving
 * the caller's own stderr stream intact). Use with pino.multistream.
 */
export const sinkStream = new Writable({
  write(chunk, _enc, done) {
    try {
      const rec = JSON.parse(chunk.toString());
      logSink.addPino(rec);
    } catch {
      /* non-JSON line: ignore */
    }
    done();
  },
});
