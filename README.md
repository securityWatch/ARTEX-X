# artex-x

**English | [简体中文](README.zh-CN.md)**

artex-x is an **LLM multi-agent autonomous penetration-testing system**, implemented as a
**pure TypeScript full stack**: the backend is Node.js / Fastify + PostgreSQL and the frontend
is Next.js.

> **What this is**: a **secondary development** of the open-source project **ARTEX** (Go,
> AGPL-3.0), rewritten from scratch as a **pure TypeScript** build. On top of 1:1 capability
> parity, the backend, the agent SDK and the frontend were re-implemented, together with a set
> of engineering and operational improvements. This project is released under ARTEX's
> **AGPL-3.0** license.

## Components

- **Backend**: `apps/api` (Fastify + pg/Kysely, dual-graph model + planner/worker event-driven engine)
- **Agent SDK**: `packages/norma` (TypeScript: llm / tool / harness / permission / transcript / compaction)
- **Frontend**: `apps/web` (Next.js 16 + React 19, rewritten from scratch)
- **Shared types**: `packages/shared`

## Layout

```
apps/
  api/        # backend service (REST /api/* + SSE)
  web/        # Next.js frontend
packages/
  norma/      # agent runtime SDK (TypeScript)
  shared/     # shared DTOs / types for front and back end
apps/api/db/schema.sql   # idempotent PostgreSQL schema
```

## Relationship to ARTEX

- **Lineage**: ARTEX (Go monolith, AGPL-3.0) → **artex-x** (TypeScript full-stack rewrite).
- **Core capabilities kept in parity**:
  - dual-graph model (exploration graph + asset graph), planner/worker event-driven engine,
    goals / mainagent;
  - the tool contract (`graph_overview` / `add_intent` / `record_fact` / `report_finding` /
    `insert_assets` / `add_task_scope` / `prove_goal` …);
  - report templates and the task processing flow.
- **Completely rewritten**:
  - backend: Go → TypeScript (Fastify + pg), not reused directly;
  - agent SDK: a new `packages/norma`, rebuilt in layers (llm / tool / harness / permission /
    transcript / compaction);
  - frontend: Next.js 16 + React 19, rewritten from scratch, not reusing the original code.

## Improvements and adjustments over ARTEX

On top of capability parity, artex-x makes the following engineering and operational changes:

1. **Unified pure-TypeScript stack**: one language and type system across front and back end
   (shared DTOs in `packages/shared`); the in-house agent SDK covers every responsibility of the
   original Go llm / tool / harness / permission / transcript / compaction layers.
2. **Deterministic asset capture**: any IPv4 address appearing in the output of worker
   observation tools (Bash / Read / LS) is **auto-registered** as an `ip` asset, instead of
   relying solely on the model calling `insert_assets` — asset coverage is substantially wider.
3. **Finer finding granularity**: findings are recorded per "level / instance / endpoint /
   parameter" (the same mechanism on different instances becomes separate entries) and pinned to
   "path / parameter / module", producing a more complete vulnerability ledger.
4. **LLM quota / fault awareness**: when quota is exhausted (429) the task **fails fast** instead
   of getting stuck in a false "running" state; multi-profile failover is supported.
5. **Retest and finding-management loop**: finding grouping/merge (case), retest (retester
   sessions), deepening, report generation and export.
6. **Self-correcting review**: suspected false positives get a second falsification pass (e.g. an
   initial "open proxy" was re-confirmed as "not a proxy").
7. **One-command deploy**: `install.sh` supports both "pull prebuilt image" and "build from
   source", ships its own PostgreSQL and persists the signing key (`keys` volume).
8. **Operational hardening (tracked)**: the execution-container / control-plane isolation and
   secret isolation required before production are identified and tracked.

## Findings comparison (sanitized)

> **Conditions**: the same **internal authorized target**, the same LLM gateway and model
> (OpenAI-compatible / `deepseek-flash`), the same task goal issued to both; both reports are
> generated from the same template with identical section structure. LLMs are non-deterministic,
> so results are not identical line-by-line — compare **coverage / vulnerability classes /
> attack-chain depth**.
>
> **This section is sanitized**: target IPs, internal database addresses and internal business
> system names are removed; only ports and generic lab types are kept.

### Totals

| Metric | ARTEX | artex-x | Delta |
|---|---|---|---|
| Confirmed findings | 188 | **412** (valid ≈410) | +224 |
| Critical | 53 | **88** | +35 |
| High | 76 | **195** | +119 |
| Medium | 49 | **112** | +63 |
| Low | 10 | **17** | +7 |
| Assets | 261 | **692** | +431 |

### Per-target findings (chart)

```mermaid
xychart-beta
    title "Findings per target (ARTEX vs artex-x)"
    x-axis ["3800","8081","8082","8083","8085","8087","8090","8093","DVWA","22","container","general"]
    y-axis "findings" 0 --> 90
    bar [24,10,17,34,13,37,12,1,38,1,1,0]
    bar [33,12,18,51,72,40,47,0,84,1,3,51]
```

> Two series: the first bar is ARTEX, the second is artex-x (x-axis = port / lab category).

### Per-target breakdown (C/H/M/L = Σ)

| Target | ARTEX | artex-x | ΔΣ |
|---|---|---|---|
| Business app `:3800` | 8/12/3/1 = 24 | 9/12/10/2 = 33 | +9 |
| Spring lab `:8081` | 3/3/4/0 = 10 | 2/4/5/1 = 12 | +2 |
| Java lab A `:8082` | 5/9/2/1 = 17 | 9/5/3/1 = 18 | +1 |
| Java security lab `:8083` | 14/10/8/2 = 34 | 19/23/9/0 = 51 | +17 |
| SQLi lab `:8085` | 2/8/2/1 = 13 | 8/47/17/0 = 72 | +59 |
| Java lab B `:8087` | 11/16/9/1 = 37 | 12/17/9/2 = 40 | +3 |
| pikachu `:8090` | 4/6/2/0 = 12 | 7/23/16/1 = 47 | +35 |
| fastjson lab `:8093` | 0/1/0/0 = 1 | merged into "general" | — |
| DVWA series `:8086/8188/8186/8187` | 6/11/18/3 = 38 | 11/38/29/6 = 84 | +46 |
| SSH `:22` | 0/0/0/1 = 1 | 0/0/1/0 = 1 | 0 |
| Container / base env | 0/0/1/0 = 1 | 1/1/0/1 = 3 | +2 |
| General / cross-target | 0 | 10/25/13/3 = 51 | +51 |
| **Total** | **53/76/49/10 = 188** | **88/195/112/17 = 412** | **+224** |

### On the counting basis (why 412 is not 2.2× the capability of 188)

The gap comes mainly from **enumeration granularity**, not a capability multiplier:

- ARTEX **aggregates** by "injection mechanism / module class / multi-instance of the same
  image" (e.g. the SQLi lab's 8 mechanism classes → 13 entries);
- artex-x records **per level / instance / endpoint / parameter** (e.g. the SQLi lab per level →
  72 entries);
- re-aggregating artex-x's results by "target × mechanism class" brings them back to the same
  order of magnitude as ARTEX (≈180–220).

> So: aggregate by mechanism when you need to **match ARTEX's numbers**, keep per-entry detail
> when you need the **most complete ledger**.

### Exploitation-depth breakdown (artex-x, 412 entries)

| Depth | Entries | Share |
|---|---|---|
| Privilege obtained (root RCE / DB superuser / webshell) | 45 | 10.9% |
| Data exfiltration (DB dump / command-output forensics / arbitrary read) | 103 | 25.0% |
| Command execution (non-root / constrained) | 107 | 26.0% |
| Verification only (existence verified, not exploited further) | 157 | 38.1% |

About **62%** of findings carry real exploitation evidence; the rest are at the verification layer.

### Capability conclusions

- **root RCE**: `:8081 / :8082 / :8083 / :8087 / :3800` all returned `uid=0(root)`; `:8090` and
  the DVWA series yielded `www-data` command execution with webshell planting — fully consistent
  with ARTEX.
- **Database layer**: backend MySQL / PostgreSQL superuser dumps, Redis master-slave takeover,
  etc., all reproduced item by item.
- **Deserialization gadgets**: fastjson / Shiro-550 / XStream / SnakeYaml / ObjectInputStream /
  XMLDecoder / Jackson / Log4Shell / JNDI — landed live on both sides.
- **Negative conclusions match**: container→host escape and SSH breakout are negative on both sides.

## One-command deploy (Docker)

Following ARTEX's deployment style, artex-x ships its own PostgreSQL and comes up with one command:

```bash
# in the deploy directory (docker-compose.yml + src/ + .env)
./install.sh
```

`install.sh` does it all: generate `.env` (random DB password on first run) → build/pull the
image → `docker compose up -d` → wait for the health check and print the access URL. Default
port **8799**; on first open, set the admin password when prompted (username fixed to `artex-x`).

- `ARTEX_X_PULL=1`: use a prebuilt image (`docker compose pull`, the same "pull and run" mode as
  the reference).
- Otherwise: build from source (`docker compose up -d --build`). See `deploy/.env.example` for all
  options.

```
# deploy directory layout (the reference checks the repo out into ./src)
/opt/artex-x-deploy/
  docker-compose.yml   # from deploy/docker-compose.yml
  .env                 # from deploy/.env.example (generated by install.sh)
  install.sh           # from deploy/install.sh
  src/                 # this repository
  data/  keys/  skills/
```

## Local development

```bash
pnpm install
cp apps/api/.env.example apps/api/.env   # configure ARTEX_X_PG_DSN etc.
pnpm --filter @artex-x/api dev              # start backend (default :8787)
pnpm --filter @artex-x/web dev              # start frontend
```

## Build / verify

```bash
pnpm build        # build all packages and apps
pnpm typecheck    # full type check
pnpm test         # unit tests
```

## Runtime configuration

See `apps/api/.env.example`. Key items: `ARTEX_X_PG_DSN` (PostgreSQL connection), `ARTEX_X_LLM_*`
(LLM gateway / model / key), `ARTEX_X_HTTP_ADDR` (listen address). LLM and other settings can also
be configured from the frontend "System Settings".

## License and attribution

This project is a secondary development of the open-source project **ARTEX** (AGPL-3.0) and is
released under the same **AGPL-3.0** license. The full license text is in [LICENSE](LICENSE).
