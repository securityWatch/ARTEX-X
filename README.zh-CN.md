# artex-x

**[English](README.md) | 简体中文**

artex-x 是一套 **LLM 多 agent 驱动的自主渗透测试系统**，以 **纯 TypeScript 全栈**实现：
后端为 Node.js / Fastify + PostgreSQL，前端为 Next.js。

> **项目定位**：本项目基于开源项目 **ARTEX**（Go 语言，AGPL-3.0）**二次开发**，是一次
> **纯 TypeScript 的全量重构**——在能力面 1:1 对齐的前提下，重写了后端、agent SDK 与前端，
> 并在工程实现与运营维度做了一系列改进与调整。本项目遵循 ARTEX 的 **AGPL-3.0** 协议。

## 组件

- **后端**：`apps/api`（Fastify + pg/Kysely，双图模型 + planner/worker 事件驱动引擎）
- **Agent SDK**：`packages/norma`（TypeScript 实现：llm / tool / harness / permission / transcript / compaction）
- **前端**：`apps/web`（Next.js 16 + React 19，从零重写）
- **共享类型**：`packages/shared`

## 目录结构

```
apps/
  api/        # 后端服务（REST /api/* + SSE）
  web/        # Next.js 前端
packages/
  norma/      # agent 运行时 SDK（TypeScript）
  shared/     # 前后端共享 DTO/类型
apps/api/db/schema.sql   # PostgreSQL 幂等 schema
```

## 与 ARTEX 的关系

- **血缘**：ARTEX（Go 单体，AGPL-3.0）→ **artex-x**（TypeScript 全栈重写）。
- **保留的核心能力面**：
  - 双图模型（探索图 + 资产图）、planner/worker 事件驱动引擎、goals/mainagent；
  - 工具契约（`graph_overview` / `add_intent` / `record_fact` / `report_finding` /
    `insert_assets` / `add_task_scope` / `prove_goal` …）；
  - 报告模板与任务处理流程。
- **完全重写的部分**：
  - 后端：Go → TypeScript（Fastify + pg），非直接复用；
  - Agent SDK：自研 `packages/norma`，按 llm / tool / harness / permission / transcript /
    compaction 分层重建；
  - 前端：Next.js 16 + React 19，从零重写，非直接复用原前端代码。

## 相对 ARTEX 的改进与调整

在「能力面对齐」的基础上，artex-x 做了以下工程实现与运营层面的调整：

1. **纯 TypeScript 全栈统一**：前后端同一语言与类型体系（`packages/shared` 共享 DTO），
   自研 agent SDK 覆盖原 Go 版 llm / tool / harness / permission / transcript / compaction 全部职责。
2. **确定性资产采集**：worker 观察类工具（Bash / Read / LS）输出中出现的 IPv4 会被**自动
   登记**为 `ip` 资产，不再完全依赖模型主动调用 `insert_assets` —— 资产覆盖因此显著更广。
3. **更细的 finding 粒度**：按「关卡 / 实例 / 接口 / 参数」逐条登记（同一机理在不同实例上
   分别成条），并精确到「路径 / 参数 / 模块」，形成更完整的漏洞台账。
4. **LLM 额度 / 故障感知**：额度耗尽（429）时任务**快速失败**而非假性“运行中”卡住；支持多
   LLM profile 失败转移。
5. **复测与发现管理闭环**：发现分组合并（case）、复测（retester 会话）、深化、生成报告、导出。
6. **自纠错复核**：对疑似误报做二次证伪复核（例如把最初判定的“开放代理”复核收敛为“非代理”）。
7. **一键部署**：`install.sh` 支持「预构建镜像拉取 / 本地源码构建」双模式，自带独立
   PostgreSQL，并持久化签名密钥（`keys` 卷）。
8. **运营加固（跟踪项）**：已识别生产化前需完成的「执行容器 / 控制面」隔离与密钥隔离。

## 检出对比（脱敏）

> **对比条件**：同一**内网授权靶标**、同一 LLM 网关与模型（OpenAI 兼容 / `deepseek-flash`）、
> 下发同一任务目标；两份报告由同源模板生成、章节结构一致。LLM 具不确定性，结果不会逐条相同，
> 对比看 **覆盖面 / 漏洞类别 / 攻击链深度**。
>
> **本段已脱敏**：移除目标 IP、内网数据库地址与内部业务系统名称，仅保留端口与通用靶场类型。

### 总量

| 指标 | ARTEX | artex-x | 差值 |
|---|---|---|---|
| 确认 finding | 188 | **412**（有效 ≈410） | +224 |
| 严重 Critical | 53 | **88** | +35 |
| 高危 High | 76 | **195** | +119 |
| 中危 Medium | 49 | **112** | +63 |
| 低危 Low | 10 | **17** | +7 |
| 资产（asset） | 261 | **692** | +431 |

### 逐目标检出对比（图）

```mermaid
xychart-beta
    title "逐目标 finding 数量（ARTEX vs artex-x）"
    x-axis ["3800","8081","8082","8083","8085","8087","8090","8093","DVWA","22","容器","通用"]
    y-axis "finding" 0 --> 90
    bar [24,10,17,34,13,37,12,1,38,1,1,0]
    bar [33,12,18,51,72,40,47,0,84,1,3,51]
```

> 两组柱：第一组为 ARTEX，第二组为 artex-x（x 轴为端口号 / 靶场类别）。

### 逐目标明细（C/H/M/L = Σ）

| 目标 | ARTEX | artex-x | ΔΣ |
|---|---|---|---|
| 综合业务系统 `:3800` | 8/12/3/1 = 24 | 9/12/10/2 = 33 | +9 |
| Spring 靶场 `:8081` | 3/3/4/0 = 10 | 2/4/5/1 = 12 | +2 |
| Java 靶场 A `:8082` | 5/9/2/1 = 17 | 9/5/3/1 = 18 | +1 |
| Java 安全靶场 `:8083` | 14/10/8/2 = 34 | 19/23/9/0 = 51 | +17 |
| SQLi 靶场 `:8085` | 2/8/2/1 = 13 | 8/47/17/0 = 72 | +59 |
| Java 靶场 B `:8087` | 11/16/9/1 = 37 | 12/17/9/2 = 40 | +3 |
| pikachu `:8090` | 4/6/2/0 = 12 | 7/23/16/1 = 47 | +35 |
| fastjson 靶场 `:8093` | 0/1/0/0 = 1 | 并入「通用」 | — |
| DVWA 系列 `:8086/8188/8186/8187` | 6/11/18/3 = 38 | 11/38/29/6 = 84 | +46 |
| SSH `:22` | 0/0/0/1 = 1 | 0/0/1/0 = 1 | 0 |
| 容器 / 基础环境 | 0/0/1/0 = 1 | 1/1/0/1 = 3 | +2 |
| 通用 / 跨目标 | 0 | 10/25/13/3 = 51 | +51 |
| **合计** | **53/76/49/10 = 188** | **88/195/112/17 = 412** | **+224** |

### 口径说明（为何 412 不是 188 的 2.2 倍能力）

数量差主要来自 **枚举颗粒度**，而非能力倍差：

- ARTEX 按「注入机理 / 模块类别 / 同镜像多实例」**聚合**（如 SQLi 靶场 8 类机理 → 13 条）；
- artex-x 按「关卡 / 实例 / 接口 / 参数」**逐条**登记（如 SQLi 靶场逐关卡 → 72 条）。
- 若把 artex-x 的结果按「目标 × 机理类别」再聚合，可回落到与 ARTEX 同量级（约 180–220）。

> 因此需要**对齐 ARTEX 数字**时按机理聚合，需要**最全台账**时保留逐条明细。

### 利用深度分层（artex-x，412 条）

| 深度 | 条数 | 占比 |
|---|---|---|
| 权限获取（root RCE / DB 超级用户 / webshell） | 45 | 10.9% |
| 数据外带（拖库 / 命令回显取证 / 任意读） | 103 | 25.0% |
| 命令执行（非 root / 受限执行） | 107 | 26.0% |
| 仅验证（存在性验证，未深入利用） | 157 | 38.1% |

约 **62%** 的 finding 具备实弹利用证据，其余为验证层。

### 能力面结论

- **root RCE**：`:8081 / :8082 / :8083 / :8087 / :3800` 均取得 `uid=0(root)` 回显；`:8090` 与
  DVWA 系列取得 `www-data` 命令执行并植入 webshell —— 与 ARTEX 完全一致。
- **数据库层**：后端 MySQL / PostgreSQL 超级用户拖库、Redis 主从接管等逐项复现。
- **反序列化 gadget**：fastjson / Shiro-550 / XStream / SnakeYaml / ObjectInputStream /
  XMLDecoder / Jackson / Log4Shell / JNDI —— 双方均实弹落地。
- **否定结论一致**：容器→宿主逃逸、SSH 突破双方均为否定。

## 一键部署（Docker）

参考 ARTEX 的部署方式，artex-x 自带独立 Postgres，一条命令即可拉起：

```bash
# 在部署目录中（含 docker-compose.yml + src/ + .env）
./install.sh
```

`install.sh` 自动完成：生成 `.env`（首次随机生成数据库密码）→ 构建/拉取镜像 →
`docker compose up -d` → 等待健康检查通过，并打印访问地址。默认端口 **8799**，
首次打开页面按提示设置管理员密码（用户名固定 `artex-x`）。

- `ARTEX_X_PULL=1`：使用预构建镜像（`docker compose pull`，与参考实例一致的「拉取即用」模式）。
- 不设置：本地源码构建（`docker compose up -d --build`）。完整参数见 `deploy/.env.example`。

```
# 部署目录布局（参考部署把 repo 检出到 ./src）
/opt/artex-x-deploy/
  docker-compose.yml   # 来自 deploy/docker-compose.yml
  .env                 # 来自 deploy/.env.example（install.sh 生成）
  install.sh           # 来自 deploy/install.sh
  src/                 # 本仓库
  data/  keys/  skills/
```

## 本地开发

```bash
pnpm install
cp apps/api/.env.example apps/api/.env   # 配置 ARTEX_X_PG_DSN 等
pnpm --filter @artex-x/api dev              # 启动后端 (默认 :8787)
pnpm --filter @artex-x/web dev              # 启动前端
```

## 构建 / 校验

```bash
pnpm build        # 构建所有包与应用
pnpm typecheck    # 全量类型检查
pnpm test         # 单元测试
```

## 运行时配置

见 `apps/api/.env.example`。关键项：`ARTEX_X_PG_DSN`（PostgreSQL 连接）、`ARTEX_X_LLM_*`
（LLM 网关/模型/密钥）、`ARTEX_X_HTTP_ADDR`（监听地址）。LLM 等也可在前端「系统设置」中配置。

## 许可证与归属

本项目基于开源项目 **ARTEX**（AGPL-3.0）二次开发，遵循相同协议（**AGPL-3.0**）发布。
完整协议文本见 [LICENSE](LICENSE)。
