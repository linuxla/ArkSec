<div align="center">

<img src="logo.png" width="250" height="250">

# ArkSec

AI 自主渗透测试与代码安全审计平台（Go 后端 + Next.js 前端）

**双引擎**：自主渗透测试（多 Agent · 双图驱动）＋ 代码安全审计（纯本地静态分析）

核心能力：**getshell后渗透**、**Fofa资产批量打**、**高危操作卡点收紧**、**IoT类资产协议支持**、**源码级审计与权限判定**

🌐 界面语言：**简体中文** · **English** · **한국어**

**能挖到漏洞的Agent，才是好Agent** 

开箱即用，任何使用、部署问题、直接提issue

接受**任何**程度的批评与评论

因为，**今天**如果我没更新，**下周**它就被淘汰了。

**使用方法**：①Agent打开目录一键部署(首推)

②下载后双击目录下install.bat即可傻瓜式一键部署安装

</div>

---

## 以下为原项目README，包含核心功能架构介绍，再次致敬伟大项目ARTEX

<div align="center">

# ARTEX

AI 自主渗透测试系统（Go 后端 + Next.js 前端）

</div>

---

## 截图预览

| 仪表盘（总览 / Token 消耗 / 活动流） | 任务列表 |
| :---: | :---: |
| ![仪表盘](screenshots/dashboard.png) | ![任务](screenshots/tasks.png) |

| 任务 · 执行过程（会话 / 工具调用） | 探索链路 |
| :---: | :---: |
| ![执行过程](screenshots/sessions.png) | ![探索链路](screenshots/graph.png) |

| 发现 | 资产 |
| :---: | :---: |
| ![发现](screenshots/findings.png) | ![资产](screenshots/assets.png) |

| 资产覆盖图（力导向布局 · 已测高亮 · 节点折叠展开） |
| :---: |
| ![资产覆盖图](screenshots/assets_test.png) |

| 流量录制 | 人在环路对话 |
| :---: | :---: |
| ![流量](screenshots/traffic.png) | ![对话](screenshots/chat.png) |

| Agent 管理 | LLM 配置 |
| :---: | :---: |
| ![Agent](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| 拦截审批 | 后端日志 |
| :---: | :---: |
| ![拦截](screenshots/intercept.png) | ![日志](screenshots/logs.png) |

| 代码审计（分析项目） | 分析项目 · 威胁建模 |
| :---: | :---: |
| ![代码审计](screenshots/fenxixiangmu.png) | ![威胁建模](screenshots/fenxixiangmu1.png) |

| 分析项目 · 组件清单 |
| :---: |
| ![组件清单](screenshots/fenxixiangmu2.png) |

| 漏洞管理 | 漏洞管理 · 漏洞证据 |
| :---: | :---: |
| ![漏洞管理](screenshots/bug.png) | ![漏洞证据](screenshots/bug1.png) |


---

## 审批记录详情

全局「审批记录」、任务内「拦截审批」及对话中的审批卡片均支持展开查看详情。展示结构参考
[AegisHook 的审批详情组件](https://github.com/RuoJi6/AegisHook/blob/main/web/src/components/CallDetail.vue)，沿用 ARTEX 的组件和主题：


## 资产同步（ScopeSentry）

支持从 [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) 直接同步资产数据，免去重复收集：

- 在「**资产同步**」页填 ScopeSentry 的地址与 API Key，接入数据源；
- 按**项目**或**任务**维度选择要同步的目标与资产类型（域名 / 子域 / IP / 端口 / 站点 / 端点…）；
- 一键导入并按公司资产范围归并，直接进入 ARTEX 的资产图供 agent 探索使用。

---

## 环境准备（Linux x86_64）

### 安装基础依赖

```bash
# PostgreSQL 16
sudo apt install postgresql@16
# Go
sudo apt install golang
# Node.js + npm
sudo apt install nodejs npm -y
```

### 配置 Go 模块代理（国内加速）

```bash
go env -w GOPROXY=https://goproxy.cn,direct
```

### 初始化数据库

```bash
sudo -u postgres psql -c "CREATE ROLE artex LOGIN PASSWORD '输入密码';"
sudo -u postgres psql -c "CREATE DATABASE artex OWNER artex;"
```

### 安装前端依赖

```bash
export NODE_OPTIONS="--max-old-space-size=4096"
cd ~/ArkSec/web
npm install-scripts approve sharp
npm ci
```

### 准备前端嵌入目录

确保嵌入目录存在，并把前端产物拷进去：

```bash
mkdir -p server/webui/dist
cp -r web/out/* server/webui/dist/
```

---

## 安装

> 依赖数据库 **PostgreSQL**；探索需配置 **LLM**（`ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`，也可在 UI 里配）。

### 方式一：一键安装脚本（推荐）

```bash
git clone https://github.com/linuxla/ArkSec.git
cd ArkSec
./install.sh
```

脚本会引导你填写数据库连接（PostgreSQL）→ 生成 `config.json` → 用 `go` 编译内嵌前端的单二进制 → 启动。

> **审计引擎已内置**：仓库 `bin/` 随附 gitleaks / osv-scanner / opengrep 三个 Linux 引擎二进制（版本与脚本内置默认值一致），安装时优先本地复用并做冒烟校验，损坏或缺失才走在线下载。弱网环境可设 `ARTEX_GH_MIRROR=https://gh-proxy.com/`（或同类镜像前缀）走代理下载；手动更新引擎时下载对应版本二进制覆盖 `bin/` 下同名文件即可。

装好后打开 **http://localhost:8787**（首次进入 `/setup` 设置管理员密码）。

远程 MCP 可在系统设置中选择 `http`（Streamable HTTP）或 `sse`（旧版 SSE）。
旧版 SSE 服务通常使用 `GET /sse` 建立事件流，再通过服务返回的
`/message?sessionId=...` 接收 JSON-RPC 请求；配置时将 URL 填为 `/sse`，请求头按
`Authorization=Bearer <token>` 填写。

### 方式二：下载预编译二进制（Releases）

到 [Releases](https://github.com/linuxla/ArkSec/releases) 下载对应平台的 zip，解压后得到 `artex` + `start.sh`（Windows 为 `start.bat`）+ `skills/` + `config.example.json`：

```bash
cp config.example.json config.json   # 填好 database 连接
./start.sh                           # → http://localhost:8787
```

> 请用 `start.sh` / `start.bat` 启动，而不是直接跑 `./artex`。它是个守护脚本：程序退出后按退出码决定是否重新拉起，**页面上的[一键更新](#方式一页面一键更新推荐)靠它完成换装**。直接运行 `./artex` 时更新完就不会被拉起了。
> 后台常驻：`nohup ./start.sh >artex.log 2>&1 &`。

### 方式三：从源码编译单二进制

```bash
# 1) 前端静态导出
cd web && npm ci && npm run build:static && cd ..
# 2) 拷进内嵌目录
cp -r web/out server/webui/dist
# 3) 编译（-tags embedui 才内嵌前端）
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

### 方式四：构建跨平台 Release 压缩包

`build.sh` 会先构建并嵌入前端，再使用 Go linker 去除调试信息，并将发布文件压缩为 zip。Release 模式默认生成 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64 的 zip 包：

```bash
./build.sh --release
# 产物：dist/artex-0.3.3-*.zip
```

UPX 自解压二进制可能与部分 Linux 内核、虚拟化环境或安全策略不兼容，因此默认不启用。可用 `ARTEX_TARGETS` 自定义目标；确认目标运行环境兼容时，可显式传入 `--upx` 进一步缩小二进制：

```bash
ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

---

## 更新升级

> 升级只换程序、不动数据：`./data`（jwt.key / SQLite 等）、`./skills` 与你的 PostgreSQL 都会保留。**数据库迁移无需手动执行**——`artex` 每次启动会幂等重跑 `schema.sql`（含 `ADD COLUMN` / `CREATE INDEX IF NOT EXISTS`），即“重启即迁移”。升级前仍建议先备份 `./data` 与数据库。

### 本仓库的私有 Release 更新源

页面一键更新固定从 [linuxla/ArkSec Releases](https://github.com/linuxla/ArkSec/releases) 检查和下载版本。克隆或通过 Git 更新源码也使用 `linuxla/ArkSec`；原项目的 Go module 路径保持不变。

若仓库为私有，请为运行 ARTEX 的后端进程设置 `ARTEX_UPDATE_GITHUB_TOKEN`，令牌只需本仓库的 **Contents: read** 权限。令牌由后端用于查询 Release 和下载附件，不发送给浏览器，也不要提交到 Git。公开仓库则无需令牌。

```bash
# 先在当前 shell 或服务环境中安全设置 ARTEX_UPDATE_GITHUB_TOKEN
./start.sh
```

如需配置更新令牌（仅私有仓库），把 `ARTEX_UPDATE_GITHUB_TOKEN` 导出到运行 artex 的进程环境即可。

需要先在本仓库发布非 draft、非 prerelease 的正式 Release，并附上 `artex-<版本>-<os>-<arch>.zip` 和 `SHA256SUMS`，页面才能提供可安装更新。仓库里只有源码时还不能在线升级。现有 Release 工作流会在推送 `v*` tag 时为当前仓库生成这些附件。

#### 发布者：启用升级签名（可选但推荐）

默认升级链 = GitHub HTTPS + `SHA256SUMS` 同源校验；启用 ed25519 签名后可拦截「仓库写权限被盗 → 替换二进制与校验和」的场景：

1. 本地执行一次 `go run ./cmd/sumsign keygen`，得到 `ARTEX_ED25519_SEED`（私钥 seed）与 `ARTEX_UPDATE_PUBKEY`（公钥）；
2. 两个值分别配到 GitHub 仓库 Secrets；工作流会用 seed 签名 `SHA256SUMS` 产出 `SHA256SUMS.ed25519`，`build.sh` 会把公钥编译进二进制；
3. 部署侧把 `ARTEX_UPDATE_REQUIRE_SIGNATURE=1` 写进运行环境，升级时强制验签，缺失/不匹配的签名一律拒绝。私钥永不入库、不下发。

> 每个版本的漏洞修复记录（ID、名称、严重性、修复时间）与优化内容统一登记在 [CHANGELOG.md](CHANGELOG.md)；推 `v*` tag 时发布工作流会自动把对应段落写入 GitHub Releases 正文。

### 方式一：页面一键更新（推荐）

在 **系统配置** 页（侧边栏「系统配置」→ `/system/settings`）的**版本与更新**卡片里，可以直接检查并安装新版本，无需登录服务器。

点「更新」后：下载当前平台的发布包 → 比对 Release 的 `SHA256SUMS` → 用 `-h` 冒烟测试新二进制 → 暂存为 `artex.new` → 程序退出，由 `start.sh` / `start.bat` 重新拉起并完成换装。页面会自动等到新版本上线后刷新。

- **失败不会留下坏程序**：校验或冒烟不通过就丢弃暂存件、继续跑当前版本；换装后的新版若连续 3 次启动失败，会自动回滚到 `artex.old`（失败的那个留作 `artex.failed` 供排查）。
- **随时可回退**：上一版本保留为 `artex.old`，卡片上有「回滚到上一版本」。注意数据库结构不会回退。
- **更新会中断正在运行的任务**——更新即重启，请在空闲时进行。
- **开发构建不给更新**：版本号是 `dev` 或 `git describe` 带后缀时禁用，避免正式版覆盖掉本地调试的二进制。
- 访问 GitHub 需要代理时，在同一页面配置**全局代理**即可，更新链路会走它。更新只从 GitHub 域名下载并强制 HTTPS。

### 方式二：一键更新脚本

```bash
cd ArkSec
./update.sh
```

脚本先可选 `git pull` 拉取最新代码，再重建前端静态产物 → 重新编译 `./artex`（完成后重启进程生效）。

### 方式三：预编译二进制（Releases）

到 [Releases](https://github.com/linuxla/ArkSec/releases) 下载新版本 zip，停掉旧进程后覆盖 `artex` 与 `skills/`（保留你的 `config.json` 与 `data/`），重启即可：

```bash
cp -r <解压目录>/skills ./ && cp <解压目录>/artex ./
./start.sh
```

### 方式四：从源码编译

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# 重启 ./start.sh
```

---

## 配置

**数据库**（`config.json`，或用环境变量 `ARTEX_PG_DSN` 覆盖）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**：`export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），也可在 UI 的「LLM 配置」页填写。
可选：`ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_PROXY`。

**并发**：每个任务的 work agent 数在「系统设置」里配置（默认 3）。

**常用参数**：`./start.sh -addr :8787 -proxy :8788`（`-addr` 前端+API，`-proxy` 流量录制代理）。启动脚本会把参数原样透传给 `artex`。

### 反向代理部署（HTTPS / 只开放 443）

前端和 API/SSE 都由同一个后端端口（默认 `:8787`）提供，实时活动流默认走**同源**地址，因此**无需配置 `NEXT_PUBLIC_SSE_BASE`**，公网只开放 443、把 8787 留在内网即可。

SSE 是长连接 + 持续推送，反代**必须关闭缓冲**，否则浏览器能连上却收不到事件（表现为活动流一直转圈）。Nginx 示例：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE 关键项：关缓冲、长超时、HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> 仅当 SSE 需要走与页面不同的来源（如独立子域）时，才在**构建期**设置 `NEXT_PUBLIC_SSE_BASE`（该变量在 `next build` 时固化进静态包，容器运行时再设无效）。

---



## 开发

### 手动漏洞复测

任务详情的「复测」页签可分页选择本任务的漏洞、查看历次结论和证据，并手动发起复测。启动后保留当前页签，显示转圈图标和「复测中」；确认修复后同步更新漏洞状态。

在漏洞列表每行操作区点击「复测」，或在漏洞详情的「漏洞复测」区域点击「发起复测」，填写可选的修复版本、测试条件或限制，系统会创建独立的复测 Agent 会话，启动后保留当前页面。列表的平铺、按任务分组和资产视图均支持该入口；复测运行时显示转圈图标和「复测中」，需要查看时点击进入对应会话，结束后恢复「复测」。复测无需重新启动原扫描任务，结论分为「仍可复现」「已修复」「无法确认」，每次的结论、证据和会话链接保存在漏洞详情中。

新版后端首次启动会预置可编辑的「漏洞复测」（`retester`）Agent，可在 Agent 管理中配置提示词、LLM、运行预算和工具。默认使用其绑定的 LLM，未绑定则使用全局激活配置。复测会话成功完成且结论为「已修复」时，系统自动将漏洞处置状态改为「已修复」；执行中、失败、停止或其他结论保留原状态。原始证据和报告始终保留。也可在状态下拉菜单中手动选择「已修复」。同一漏洞正在复测时复用已有会话，停止、失败或服务重启后可重新发起。

本版历史记录通过漏洞详情和会话查看，暂未纳入漏洞报告导出或任务归档包，也未自动关联流量包。演示模式只生成明确标注的模拟记录，不请求真实目标。

### 本地运行与测试

```bash
./dev.sh    # 后端(:8787) + 流量代理(:8788) + 前端 next dev(:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/artex`（不带 `-tags embedui` 则不内嵌前端）
- 前端：`cd web && npm run dev`（`/api` 反代到后端，带热更新）
- 测试：`go test ./...`
- Mock 预览（无后端）：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## 架构设计

ArkSec 是一套 **LLM 多 agent 驱动的安全平台**，包含**渗透测试**与**代码审计**双引擎：Go 单体后端（内嵌 Next.js 前端）+ PostgreSQL，agent 能力由 [`norma`](https://github.com/Autumn-27/norma) SDK 提供（`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`）。两个引擎共用同一套底座（前端 / server / 双图 / 审批门 / 漏洞管理池），但自主性机制各不相同：渗透靠**双图架构 + planner 共享 todolist** 稳定推进攻击链，代码审计靠**独立审计 agent + 纯本地工具面**在不触网的前提下走透每一条调用链。

```mermaid
flowchart LR
  subgraph ARK["ArkSec 平台底座"]
    direction TB
    BASE["前端 · REST/SSE · 双图资产库 · 审批门 · 漏洞管理池"]
  end
  subgraph PT["渗透测试引擎（在线目标）"]
    direction TB
    PT1["goals → planner → worker ×N"]
    PT2["真实工具执行 · MITM 全程留痕"]
  end
  subgraph CA["代码审计引擎（源码包）"]
    direction TB
    CA1["独立审计 agent（solo）"]
    CA2["纯本地文件工具 · 零出网"]
  end
  PT1 --> PT2 --> BASE
  CA1 --> CA2 --> BASE
  BASE -->|finding 统一登记| POOL[("漏洞管理池<br/>渗透 + 审计双来源")]
```

### 总体分层

```mermaid
flowchart TB
  subgraph FE["前端 Next.js（go:embed 内嵌单二进制）"]
    UI["仪表盘 · 任务 · 资产 · 覆盖图 · 流量 · 工作空间 · 系统配置"]
  end
  subgraph SRV["server（Go net/http）"]
    API["REST /api/*　JWT 鉴权　SSE"]
    ENG["engine 调度循环"]
    MGR["Manager　任务/引擎/store 生命周期"]
  end
  subgraph AG["agent（norma SDK）"]
    GO["goals　目标分解 + 提取范围"]
    PL["planner　规划者（唯一意图生成者）"]
    WK["worker　执行者 ×N"]
    MA["mainagent　人在环路"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["资产图　assets / companies / task_scope"]
    EGRAPH["探索图　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["支撑子系统"]
    PROXY["流量记录代理　MITM + CA 留痕"]
    GUARD["guard / intercept　工具审批门"]
    ENR["enrich　DNS / HTTP 异步补全"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP 全程留痕"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| 层 | 职责 |
| --- | --- |
| **前端** | Next.js 静态导出，`go:embed` 内嵌进单二进制；可视化任务/资产/探索链路/覆盖图，人在环路对话 |
| **server** | `net/http` 路由 + JWT 鉴权 + SSE；`Manager` 托管任务、引擎、DB store 的生命周期 |
| **engine** | 每任务一个 `plannerLoop` + N 个 worker goroutine；意图领取、超时/暂停/drain |
| **agent** | goals / planner / worker / mainagent，`ToolSet` 把双图暴露成 LLM 工具 |
| **db** | 双图的 Postgres 落地（pgx）；schema 随 `go:embed` 每次启动幂等建表 |
| **支撑** | 记录型 MITM 代理、审批门、异步补全、MCP/技能/记忆/报告 |

### 渗透测试引擎：架构与逻辑

渗透引擎是原有的多 Agent 自主渗透体系：**goals 目标拆解 → planner 规划 → worker ×N 执行**，人在环路由 mainagent 承担。它的自主性建立在**双图架构**与两条机制之上：**worker 间过程级信息交换**与 **planner 多轮共享 todolist 稳定攻击链路**。

#### 双图架构：探索图 + 资产图

系统把「**目标是什么**」和「**测到了什么程度**」拆成两张相互独立、又通过锚点相连的图：

- **资产图（Asset Graph，全局共享）**：跨任务同一份的资产真值库。节点为 `root_domain / subdomain / ip / service / app / endpoint`，归属公司；域名→子域→服务→端点的父子关系与去重 key 全部由程序计算，agent 只提交原始信息。
- **探索图（Exploration Graph，每任务独立）**：一次任务的“思考与推进”过程。节点为 `goal（目标）/ intent（意图）/ fact（事实）/ finding（漏洞）/ hint（提示）`，靠 `spawns / derived_from / yields / proves` 等边连成**血缘链**，回答“哪个方向派生自哪些事实、产出了什么”。
- **两图靠锚点相连**：`exploration_anchors(node_id, asset_id)` 把意图/事实/漏洞锚定到具体资产上——于是既能从“探索方向”看它打的是哪些资产，也能从“某个资产”反查它在本任务被哪些意图测过、得出过哪些事实。这也支撑了**资产测试覆盖度**与**资产覆盖图**（范围内资产 + 已测高亮）。

```mermaid
flowchart LR
  subgraph EG["探索图（每任务独立 · 推进链）"]
    direction TB
    G["goal 目标"]
    I1["intent 意图 A"]
    F1["fact 事实"]
    I2["intent 意图 B"]
    FD["finding 漏洞"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["资产图（全局共享 · 真值库）"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> 分工：**planner** 读探索图态势、判目标、只在有未覆盖的新方向时派**意图**进 frontier；**worker** 领**一条意图**、用真实工具执行、把新资产/事实/漏洞写回两图后即停。资产图是共享事实，探索图是每任务的推进链。

#### 引擎与意图生命周期（一次探索的闭环）

引擎是**事件驱动**的闭环：图一变就唤醒 planner，planner 派意图，worker 领意图执行并写回，写回又触发下一轮——直到目标被证明（`prove_goal`）。

```mermaid
sequenceDiagram
  autonumber
  participant EV as 图变更 debounce
  participant P as planner
  participant FR as frontier 意图队列
  participant W as worker
  participant PX as 记录代理
  participant DB as 双图 + activity

  EV-->>P: 唤醒
  P->>DB: 读态势(graph_overview 预取 + coverage/scope)
  P->>FR: 派 0..N 个意图(带 asset_ids)
  Note over P,FR: 大多数唤醒派 0 个——无新方向即结束
  W->>FR: claimNext 领一条意图
  W->>DB: 取意图 asset_ids 的原始资产作为初始信息
  W->>PX: 真实工具执行(Kali / Bash / HTTP)
  PX-->>W: 响应(全程留痕 + CA 验证)
  W->>DB: 写回 fact / asset / finding + 每步 activity
  DB-->>EV: 图变更
  EV-->>P: 再次唤醒(闭环)
```

#### worker 间的过程级信息交换

一次深入的探索里，很多有价值的观察（某个报错、某段响应、某个隐藏参数）出现在一个 worker 的**执行过程**中，却未必被写成正式 fact。为避免重复劳动、让链路上的 worker 能站在彼此的肩膀上，worker 具备**跨 work 检索过程**的能力：

- `search_all_worker_traces(q)`：在**本任务其他 work 的执行过程**里按关键字检索（自动排除自己这条意图的步骤），命中项带 `intent_id`；
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[…])`：先看有哪些 work 跑过，再取某个 work 具体几步的完整内容做细节交换。

这样即便探索图上还没有对应的 fact，后续 worker 也能复用他人过程中的观察——**信息在 worker 之间以“执行过程”为粒度流动**，而边界不变（每个 worker 仍只做自己领到的那条意图）。

```mermaid
flowchart LR
  WA["worker A（意图 #12）"] -->|"每步 activity"| ACT[("探索图 · activity 过程库")]
  WB["worker B（意图 #34）"] -->|"每步 activity"| ACT
  WC["worker C（意图 #56）"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) 命中 A/B 的步骤（排除自己）"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) 返回完整过程内容"| WC
```

#### planner 多轮共享 todolist → 稳定的攻击链路

真实攻击链往往是**有前后依赖的多步序列**（如：发现注入点 → 拿到凭据 → 横向 → 提权），一次性把这些并行派下去只会乱套。planner 因此持有一份**按任务保留、跨唤醒共享的规划待办（todolist）**：

- planner 是事件驱动的——图一变就被唤醒，但**每次唤醒是全新会话**；共享的 todolist 让它把一条串行利用链**记录一次**、然后在后续多轮里**按依赖逐步派意图**，而不是把整条链在一轮里全部前置展开；
- 每轮只对「前置步骤已完成、其依赖的 fact 已存在」的下一步派意图，并随进展更新清单（把已被 fact 满足的步骤标完成）。

```mermaid
flowchart TB
  subgraph TODO["共享 todolist（按任务保留 · 跨唤醒常驻）"]
    direction LR
    T1["1 注入点　[已完成]"]
    T2["2 取凭据　[进行中]"]
    T3["3 横向　[待前置]"]
    T4["4 提权　[待前置]"]
    T1 -.前置满足.-> T2 -.-> T3 -.-> T4
  end
  R1["第 1 轮唤醒　派意图①"] --> T1
  R2["第 2 轮（①产出 fact）　派意图②"] --> T2
  R3["第 3 轮（②产出 fact）　派意图③"] --> T3
```

于是攻击链在“事件驱动 + 无状态会话”的环境下依然**稳定推进、不重复、不错序**——这是 ArkSec 能自主走完多步利用链的关键。

### 代码审计引擎：架构与逻辑

代码审计引擎走的是另一条路线：**独立审计 agent（solo，`key=codeaudit`）一个人从头审到尾**，同时扮演自己的规划者、执行者与审计者——该铺开时铺多条路线，该深入时走透一条调用链，该复核时怀疑自己的结论。它面向**源码 zip 上传的分析项目**工作，全流程只依赖本地证据。

三条硬约束定义了它的工具面（由 `agent/codeaudit_tools.go` 在装配时强制收敛）：

- **只有本地文件工具**：`Read / Write / Edit / MultiEdit / LS / Glob / Grep`——先 Glob 定位入口，再 Grep 搜危险模式，最后 Read 精读；
- **零出网、零执行**：`bash / shell / http / webfetch / websearch` 及自定义 command/script/http 工具在启动时被黑名单剥离，审计不发起任何请求、不运行任何代码，**一切结论只能由源码证据支撑**；
- **平台登记工具收口产出**：`insert_assets / list_assets` 登记接口资产，`report_finding / list_findings` 登记漏洞，边审边写、只写增量。

```mermaid
flowchart TB
  subgraph IN["审计输入"]
    SRC["分析项目 · 源码 zip<br/>tasks/&lt;id&gt;/source"]
  end
  subgraph SOLO["独立审计 agent（单人全链路 · 三视角自切换）"]
    direction TB
    P["规划视角<br/>摸源码树 · 铺 2-3 条机理不同的路线"]
    E["执行视角<br/>入口/接口清点 → 权限判定 → 追数据流到危险 Sink"]
    A["审计视角<br/>对抗式自检：换入口/换证据证实或证伪"]
    P --> E --> A
    A -. 新路线/封锁路线 .-> P
  end
  subgraph TOOLS["工具面（codeaudit_tools.go 强制收敛）"]
    direction LR
    LOC["本地文件工具<br/>Read · Write · Edit · LS · Glob · Grep"]
    PLAT["平台登记工具<br/>insert_assets · list_assets<br/>report_finding · list_findings"]
    DENY["黑名单剥离<br/>bash · http · webfetch<br/>自定义 command/script/http"]
  end
  subgraph OUT["产出与治理"]
    EP["接口资产<br/>url · method · params · 权限判定 · file/line"]
    FD["漏洞登记<br/>源码证据 + severity + 具体修复建议"]
    RPT["报告撰写 agent（reporter）<br/>report_finding 触发 → Markdown 报告回写"]
    POOL[("统一漏洞管理池<br/>渗透 + 审计双来源标记")]
  end

  SRC --> P
  SOLO --> LOC
  SOLO --> PLAT
  DENY ==>|启动时剥离出网与执行能力| SOLO
  PLAT --> EP
  PLAT --> FD
  FD --> RPT
  EP --> POOL
  FD --> POOL
```

它的审计逻辑是一条**可复核的证据链**：

1. **摸清结构**：读构建与配置文件（`pom.xml`、`package.json`、`application.yml`…）确定技术栈与依赖版本；
2. **入口与接口清点**：Glob 找出全部 Controller/Handler/Router，逐个用 `insert_assets` 登记为 endpoint 资产（url、method、params 位置与类型、源码 file/line）；
3. **权限判定**（平台特色产出）：依据鉴权注解、Spring Security / Shiro / 拦截器、网关白名单判断"这个接口谁能调"——**未见鉴权且不在豁免清单的接口按内部接口处理**，未鉴权的内部/调试/管理接口是最重要的发现；
4. **追数据流到 Sink**：从接口参数沿调用链走到 SQL 拼接、命令执行、反序列化、路径拼接、SSRF 等危险操作，判断中途有无校验/过滤/参数化；
5. **对抗式自检**：每个候选漏洞必须换一个入口或另一条证据做证实/证伪——依赖版本命中 CVE、字符串拼接、自觉缺校验都不算证据；证伪与证实同等有价值；
6. **收尾落账**：确认的漏洞用 `report_finding` 登记（证据必须是可复核的源码位置 + 代码片段），自动触发报告撰写 agent 产出 Markdown 报告；漏洞与渗透测试的发现进入**同一个漏洞管理池**，按来源标记，统一走指派、审核、修复、复测流程。

```mermaid
sequenceDiagram
  autonumber
  participant U as 用户（分析项目）
  participant C as 独立审计 agent
  participant F as 本地文件系统
  participant DB as 资产/漏洞库
  participant R as 报告撰写 agent

  U->>C: 指定源码路径/任务源码包
  C->>F: LS + Glob 入口 · 读构建配置（技术栈）
  loop 逐接口
    C->>F: Read 注解/拦截器/路由配置
    C->>DB: insert_assets（endpoint + 权限判定 + file/line）
  end
  loop 逐条路线（数据流 → Sink）
    C->>F: Grep 危险模式 · Read 调用链精读
    C->>C: 对抗式自检（证实/证伪）
    C->>DB: report_finding（源码证据 · severity · 修复建议）
    DB->>R: 触发报告撰写
    R->>DB: update_finding_report（Markdown 报告）
  end
  C-->>U: 总结：接口清单 + 权限判定 + 确认缺陷 + 已排除方向
  Note over DB: 漏洞进入统一管理池（来源=代码审计）
```

---

## 参考

https://github.com/oritera/Cairn

https://github.com/Autumn-27/ARTEX


## 许可与免责声明

### 开源协议

本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）** 授权，完整条款见仓库根目录的 [LICENSE](LICENSE) 文件。

这意味着任何人都可以自由使用、修改和分发本项目，但**衍生作品必须同样以 AGPL-3.0 开源**；特别地，**若你修改本项目并通过网络（如部署为在线服务）向用户提供，也必须向这些用户公开对应的完整源码**。

> ⚠️ **重要提示**：开源协议本身不限制软件的使用用途。以下的「使用限制」与「免责声明」是作者对使用者的额外约定与郑重声明，请务必遵守。

**ARTEX 仅供个人学习、代码研究与本地技术验证使用，不得用于对任何线上系统或网站发起实际测试。**

### 允许使用范围

- 仅可用于**阅读、学习与研究本项目源码**，以及在**本地隔离环境**中进行技术原理验证；
- 适用于个人学习、学术研究、代码审阅等非攻击性用途。

### 禁止事项

- **严禁使用本工具对任何网站、线上服务或联网系统发起扫描、探测、利用或攻击**（无论是否获得授权、是否为自有资产）；
- 严禁将本工具用于任何实际的渗透测试、攻防对抗或生产环境；
- 严禁将本工具用于非法入侵、数据窃取、勒索、拒绝服务或任何破坏性、犯罪性活动；
- 严禁利用本工具从事违反所在国家/地区法律法规的行为。

### 合规责任

使用者须自行遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的全部法律法规（在中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。**因使用本工具产生的一切法律责任与后果，均由使用者自行承担。**

### 免责声明

本项目按“现状（AS IS）”提供，不附带任何明示或默示的担保。作者及贡献者不对使用本工具（无论使用方式是否得当）所导致的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**
