# 更新日志（Changelog）

所有显著变更记录在此。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 SemVer。
推送 `v*` tag 时，发布工作流会自动把对应版本段落提取为 GitHub Releases 的正文。

## [v0.3.4] - 2026-12-04

本版本完成一轮深度安全审计的整改与发布加固（V-01～V-12，2026-12-03 完成修复，2026-12-04 发布，提交 `52cf519` / `66c3ebc`）。

### 安全修复（漏洞 ID / 名称 / 严重性 / 修复时间）

| ID | 漏洞名称 | 严重性 | 修复时间 | 修复说明 |
|---|---|---|---|---|
| V-01 | 自定义工具脚本可在宿主任意执行 | 中危（设计性风险） | 2026-12-03 | script 类工具默认在 Docker 沙箱容器内执行（与 PoC 沙箱同级隔离）；宿主 Python 直执行降级为显式 opt-in（`ARTEX_CUSTOM_TOOL_HOST_EXEC=1`） |
| V-02 | 管理面 SSRF（LLM 测试/MCP/数据源/自定义 HTTP 工具） | 中危 | 2026-12-03 | 新增分级出网防护（server/outbound.go）：agent 可触发的自定义 HTTP 工具拦截回环+云元数据；LLM/MCP/数据源拦截云元数据；内网 RFC1918 放行；总开关 `ARTEX_OUTBOUND_UNRESTRICTED=1` |
| V-03 | 靶场源码构建期网络不受限 | 中危（设计性风险） | 2026-12-03 | 构建期（RUN 指令）网络可配 `ARTEX_RANGE_BUILD_NETWORK`（none/bridge/host/artex-sandbox），生效策略写入构建日志可审计 |
| V-04 | docker 参数注入面（image/name 以 `-` 开头） | 低危（防御深度） | 2026-12-03 | `range/up` 的 image 与镜像删除接口的 name 拒绝 `-` 前缀 |
| V-05 | 一键更新链未强制签名验签 | 低危（供应链） | 2026-12-03 | 新增 ed25519 签名链：`cmd/sumsign`（keygen/sign）+ build.sh 编译期注入公钥 + Release 工作流签名 `SHA256SUMS.ed25519`；部署侧 `ARTEX_UPDATE_REQUIRE_SIGNATURE=1` 强制验签 |
| V-06 | CSP 允许内联脚本（unsafe-inline） | 低危 | 2026-12-03 | 启动时扫描内嵌前端，生成内联脚本 sha256 白名单收紧 script-src；提取失败自动回退，绝不白屏 |
| V-07 | 抓包流量明文落盘含凭据 | 不修复（产品保留） | — | 按渗透平台定位保留明文抓包；可选 `ARTEX_TRAFFIC_REDACT=1` 脱敏，文件管理器已隐藏流量目录 |
| V-08 | JWT 会话无主动吊销机制 | 低危 | 2026-12-03 | 会话吊销代际写入 JWT gen claim 并持久化；新增 `POST /api/auth/revoke-sessions` 一键吊销全部会话；旧格式 token 向后兼容 |
| V-09 | X-Forwarded-Proto 无条件采信 | 低危 | 2026-12-03 | XFP 仅在与本机直连地址属可信反代时采信（与 clientIP 修复同口径） |
| V-10 | LIKE/ILIKE 通配符未转义 | 低危 | 2026-12-03 | 新增 `escapeLike`，统一覆盖全部 16 处检索点（资产 DSL/审计/命令/探索/漏洞/任务归档） |
| V-11 | /api/health 免鉴权泄露构建版本号 | 低危 | 2026-12-03 | 改为不可逆 build 指纹（sha256 前 16 位）；前端更新等待判据同步改为指纹比对 |
| V-12 | config.json 数据库口令明文且无权限兜底 | 低危 | 2026-12-03 | 启动时检测并自动收紧至 0600（Windows 跳过）；install.sh 原有 chmod 600 保持 |

### 优化与增强

- **审计引擎随仓库内置**：`bin/` 随附 gitleaks 8.30.1 / osv-scanner v2.7.1 / opengrep v1.32.0 三个 Linux 二进制，克隆即用；安装时本地优先 + 冒烟校验，损坏或缺失才在线下载。
- **install.sh 下载链路加固**：`--http1.1` 规避 GitHub 边缘节点 HTTP/2 stream reset（curl 92）、连接超时 + 自动重试、支持 `ARTEX_GH_MIRROR` 镜像前缀（实测推荐 `https://gh-proxy.com/`）。
- 启动姿态日志新增三个开关可见项：出网防护 / 自定义工具宿主执行 / 靶场构建网络策略。
- 新增单测：出网网段校验、会话吊销代际、CSP 内联脚本提取、LIKE 转义、沙箱参数构造。

### 升级说明（行为变化）

- 自定义 script 工具默认沙箱执行：需要出网的工具在定义里加 `"sandbox_network": "intranet"`，需要直读宿主工作区的设 `ARTEX_CUSTOM_TOOL_HOST_EXEC=1`。
- 一键更新签名链默认不强制（行为与旧版一致）；发布者配好 ed25519 密钥（Secrets：`ARTEX_ED25519_SEED` / `ARTEX_UPDATE_PUBKEY`）后建议开启 `ARTEX_UPDATE_REQUIRE_SIGNATURE=1`。
- 更换镜像下载示例：`ARTEX_GH_MIRROR=https://gh-proxy.com/ ./install.sh`。

## [v0.3.3] - 2026-12-03

- ArkSec 首发（源自 ARTEX-God）：双引擎（AI 自主渗透测试 + 代码安全审计）、统一漏洞管理池、资产/探索双图、人在环路审批、一键更新链路。
