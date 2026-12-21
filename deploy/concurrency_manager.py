#!/usr/bin/env python3
# artex-x external batch-concurrency governor.
#
# This artex-x build has no in-app queue loop, so we pace tasks externally:
#   - tasks parked with status='queued' (frontend shows 排队中) wait in the queue;
#   - each run we keep exactly LIMIT tasks in status='running';
#   - when a running task finishes (engine sets status done/failed/timeout and the
#     slot frees), we promote the oldest queued task: start its engine, then clear
#     the queued flag. Net effect: automatic 候补 up to LIMIT.
#
# Scope: only task ids in [MANAGED_MIN, MANAGED_MAX] are ever touched, so this
# never interferes with other tenants' tasks on the same instance.
#
# Config via environment (all optional):
#   BASE          API base url                      (default http://127.0.0.1:1001)
#   JWT_KEY_PATH  path to the JWT signing key        (default <deploy>/keys/jwt.key)
#   DEPLOY_ENV    .env file to read DB password from (default <deploy>/.env)
#   PGPASSWORD    DB password (overrides .env lookup)
#   MANAGED_MIN   lowest managed task id             (default 41)
#   MANAGED_MAX   highest managed task id            (default 74)
#   LIMIT         max concurrently-running tasks     (default 10)
#
# Install (see concurrency_manager.cron) so it runs every minute under flock.
import json, hmac, hashlib, base64, time, os, subprocess, urllib.request, urllib.error

DEPLOY_DIR = os.environ.get("DEPLOY_DIR", "/opt/deploy/artex-x/deploy")
BASE = os.environ.get("BASE", "http://127.0.0.1:1001")
KEY_PATH = os.environ.get("JWT_KEY_PATH", os.path.join(DEPLOY_DIR, "keys", "jwt.key"))
ENV_PATH = os.environ.get("DEPLOY_ENV", os.path.join(DEPLOY_DIR, ".env"))
LIMIT = int(os.environ.get("LIMIT", "10"))
MANAGED_MIN = int(os.environ.get("MANAGED_MIN", "41"))
MANAGED_MAX = int(os.environ.get("MANAGED_MAX", "74"))


def db_password():
    """Prefer PGPASSWORD from the environment; otherwise read it from the deploy
    .env the same way install.sh does (grep the key, never `source` the file)."""
    pw = os.environ.get("PGPASSWORD")
    if pw:
        return pw
    try:
        with open(ENV_PATH) as f:
            for line in f:
                line = line.strip()
                if line.startswith("POSTGRES_PASSWORD="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    except Exception:
        pass
    return ""


PGPW = db_password()


def token():
    key = open(KEY_PATH).read().strip().encode()
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")
    h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    now = int(time.time())
    p = b64(json.dumps({"sub": "artex-x", "iat": now, "exp": now + 7 * 86400}, separators=(",", ":")).encode())
    sig = b64(hmac.new(key, h + b"." + p, hashlib.sha256).digest())
    return (h + b"." + p + b"." + sig).decode()


TOKEN = token()


def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
        headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def psql(sql):
    try:
        r = subprocess.run(["docker", "exec", "-e", "PGPASSWORD=" + PGPW, "deploy-postgres-1",
                            "psql", "-U", "artexx", "-d", "artexx", "-t", "-A", "-c", sql],
                           capture_output=True, text=True, timeout=25)
        return r.returncode, (r.stdout or r.stderr).strip()
    except Exception as e:
        return 1, str(e)


def main():
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    if not PGPW:
        print(f"[{ts}] ERROR no DB password (set PGPASSWORD or POSTGRES_PASSWORD in {ENV_PATH})", flush=True)
        return
    st, d = api("GET", "/api/tasks?limit=400")
    if st != 200 or not isinstance(d, dict):
        print(f"[{ts}] ERROR list tasks st={st} {d}", flush=True)
        return
    managed = {int(t["id"]): t for t in d.get("tasks", [])
               if str(t.get("id", "")).isdigit() and MANAGED_MIN <= int(t["id"]) <= MANAGED_MAX}
    running = sorted(i for i, t in managed.items() if t["status"] == "running")
    queued = sorted(i for i, t in managed.items() if t["status"] == "queued")
    need = LIMIT - len(running)
    if need <= 0 or not queued:
        print(f"[{ts}] running={len(running)} queued={len(queued)} -> no action (need={need})", flush=True)
        return
    targets = queued[:need]
    done = []
    for tid in targets:
        s, r = api("POST", f"/api/tasks/{tid}/start", {})
        if s == 200:
            # Match by id only: the engine's markRunning flips status to 'running'
            # before we get here, so `WHERE status='queued'` would match 0 rows and
            # leave a stale queued flag behind.
            psql(f"UPDATE tasks SET status='running', queued=false, queued_at=NULL, paused=false "
                 f"WHERE id={tid} AND deleted_at IS NULL;")
            done.append(tid)
        else:
            print(f"[{ts}]   start {tid} failed st={s} {r}", flush=True)
    print(f"[{ts}] running={len(running)} queued={len(queued)} -> promoted {done} "
          f"(now up to {len(running) + len(done)})", flush=True)


if __name__ == "__main__":
    main()
