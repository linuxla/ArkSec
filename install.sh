#!/usr/bin/env bash
# ArkSec 安装脚本：本地编译运行（需已有 PostgreSQL）
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
# gh_curl：GitHub 下载加固（审计加固配套）。--http1.1 规避 GitHub 边缘节点
# HTTP/2 stream reset（curl 92）；加超时与重试；ARTEX_GH_MIRROR 为镜像前缀
# （实测可用：https://gh-proxy.com/ ，拼在完整 URL 前），弱网环境可自配。
gh_curl(){ curl -fsSL --http1.1 --retry 3 --retry-delay 2 --connect-timeout 15 "$@"; }
# tool_ready：随仓库内置的工具先补可执行位再冒烟校验，损坏/架构不符时移除，
# 让后续分支自然接管（PATH 复用 → 在线下载），避免坏文件被当成"已就绪"。
tool_ready(){ # $1=路径 $2=冒烟参数
  [ -f "$1" ] || return 1
  chmod +x "$1" 2>/dev/null || true
  if "$1" $2 >/dev/null 2>&1; then
    return 0
  fi
  warn "$1 冒烟校验失败（损坏或架构不符），移除后走在线安装"
  rm -f "$1"
  return 1
}
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
# 敏感输入不回显终端（read -s），返回值经 stdout 捕获
ask_secret(){ local p="$1" a; read -rsp "$p: " a; echo >&2; echo "${a:-}"; }

# JSON 字符串转义：先反斜杠后引号（顺序不可反），防止密码含特殊字符破坏 config.json
json_escape(){ local s="$1"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; printf '%s' "$s"; }

echo "=============================="
echo "  ArkSec 安装（本地编译运行）"
echo "=============================="

# ── 数据库连接（需已有 PostgreSQL）─────────────────
# 已有配置时默认保留，避免重跑安装覆盖掉 java.*、skill_dir 等手工配置
REUSE_CONFIG=0
if [ -f config.json ]; then
  warn "检测到已有 config.json"
  if [ "$(ask '覆盖现有 config.json? (y/n)' n)" = y ]; then
    bak="config.json.bak.$(date +%Y%m%d%H%M%S)"
    cp config.json "$bak"
    ok "原配置已备份 → $bak"
  else
    REUSE_CONFIG=1
    ok "保留现有 config.json，跳过数据库配置"
  fi
fi

if [ "$REUSE_CONFIG" = 0 ]; then
DB_HOST="$(ask '数据库地址' 127.0.0.1)"
DB_PORT="$(ask '端口' 5432)"
DB_USER="$(ask '账号' artex)"
DB_PASS="$(ask_secret '密码（留空则随机生成）')"
DB_NAME="$(ask '数据库名' artex)"
DB_SSL="$(ask 'sslmode (disable/prefer/require)' require)"
case "$DB_SSL" in disable|prefer|require) ;; *) die "sslmode 仅支持 disable/prefer/require" ;; esac
# 默认 require：数据库链路走 TLS。同机 Unix/回环连接若未开 TLS 可改 prefer（先试
# TLS、失败回落）或 disable，但这属于显式降级，安装时需要人确认。
if [ "$DB_SSL" = disable ]; then
  warn "sslmode=disable：应用与数据库之间的流量不加密，请确认数据库仅监听回环地址"
fi
case "$DB_HOST" in 127.0.0.1|localhost|::1)
  if [ "$DB_SSL" = require ]; then
    warn "本机连接选 require 需要 PostgreSQL 已启用 TLS；发行版默认配置通常未开，本地部署一般应选 prefer 或 disable"
  fi
  ;;
esac
# root 运行会把 config.json/二进制/数据目录全部归 root 所有，后续普通用户跑 start.sh 将因 0600 权限无法读取
if [ "$(id -u)" = 0 ]; then
  warn "当前以 root 运行：安装产物将归 root 所有。建议改用普通用户执行；如确需 root，之后也请始终以 root 运行 start.sh"
fi
# 空口令会让数据库连接失败，也是弱口令的源头：默认生成 24 位随机口令。
# 先取全量再本地切片，避免 head 提前关管道触发 SIGPIPE
# （set -o pipefail 下管道失败会让脚本静默退出——旧实现 head -c 24 有此问题）。
if [ -z "$DB_PASS" ]; then
if command -v openssl >/dev/null 2>&1; then
  RANDSTR="$(openssl rand -base64 64 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' || true)"
else
  RANDSTR="$(head -c 512 /dev/urandom 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' || true)"
fi
DB_PASS="${RANDSTR:0:24}"
[ "${#DB_PASS}" -eq 24 ] || die "无法生成随机口令，请手动输入数据库密码"
  warn "已生成随机数据库口令：$DB_PASS"
  warn "请同步设置该账号口令：ALTER ROLE \"$DB_USER\" PASSWORD '$DB_PASS';"
fi
case "$DB_PORT" in ''|*[!0-9]*) die "端口必须是数字" ;; esac

# ── 生成 config.json（密码经 JSON 转义；0600 权限防同机其他用户读取）──
cat > config.json <<JSON
{
  "database": {
    "host": "$(json_escape "$DB_HOST")",
    "port": ${DB_PORT},
    "user": "$(json_escape "$DB_USER")",
    "password": "$(json_escape "$DB_PASS")",
    "dbname": "$(json_escape "$DB_NAME")",
    "sslmode": "${DB_SSL}"
  }
}
JSON
chmod 600 config.json
ok "已生成 config.json（权限 600）"
fi

# ── 环境检查 + 编译 ────────────────────────────────
command -v go >/dev/null 2>&1 || die "未检测到 Go，请先安装 Go（>=1.26）：https://go.dev/dl/"
GOVER="$(go env GOVERSION | sed 's/^go//')"   # 形如 1.27.3
GOMIN="1.26"
if [ "$(printf '%s\n' "$GOMIN" "$GOVER" | sort -V | head -n1)" != "$GOMIN" ]; then
  die "Go 版本过低：当前 $GOVER，需要 >= $GOMIN（go.mod 要求）"
fi
ok "Go: go$GOVER"

# osv-scanner：SCA 双引擎的第二数据源。仓库 bin/ 已内置（离线优先），缺失时经
# Go 模块代理安装到 bin/，失败只警告（后端自动降级为仅 OSV API 直连，不阻塞启动）。
OSV_SCANNER_VER="${ARTEX_OSV_SCANNER_VER:-v2.7.1}"
mkdir -p bin
if tool_ready bin/osv-scanner --version; then
  ok "osv-scanner 已就绪（随仓库内置）：bin/osv-scanner"
elif command -v osv-scanner >/dev/null 2>&1; then
  ok "osv-scanner 已就绪（PATH）"
else
  info "安装 osv-scanner ${OSV_SCANNER_VER}（SCA 第二引擎，经 Go 模块代理）…"
  if GOBIN="$(pwd)/bin" go install "github.com/google/osv-scanner/v2/cmd/osv-scanner@${OSV_SCANNER_VER}" >/tmp/artex-osv-install.log 2>&1; then
    chmod +x bin/osv-scanner
    ok "osv-scanner 安装完成：bin/osv-scanner"
  else
    warn "osv-scanner 安装失败（详见 /tmp/artex-osv-install.log）；SCA 将仅用 OSV API 直连"
  fi
fi

# gitleaks：审计主链的硬编码凭据确定性引擎（Gitleaks 接入）。仓库 bin/ 已内置
# （离线优先），缺失时从 GitHub Releases 下载到 bin/（支持 ARTEX_GH_MIRROR 镜像），
# 失败只警告（后端自动跳过硬编码凭据扫描，不阻塞启动）。
GITLEAKS_VER="${ARTEX_GITLEAKS_VER:-8.30.1}"
GL_MIRROR="${ARTEX_GH_MIRROR:-}"
if tool_ready bin/gitleaks version; then
  ok "gitleaks 已就绪（随仓库内置）：bin/gitleaks"
else
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) GL_ASSET="gitleaks_${GITLEAKS_VER}_linux_x64.tar.gz" ;;
    aarch64|arm64) GL_ASSET="gitleaks_${GITLEAKS_VER}_linux_arm64.tar.gz" ;;
    *) GL_ASSET="" ;;
  esac
  if [ -f bin/gitleaks ] && command -v gitleaks >/dev/null 2>&1; then
    ok "gitleaks 已就绪（PATH）"  # 内置文件损坏但 PATH 有替代
  elif [ -x bin/gitleaks ]; then
    ok "gitleaks 已就绪：bin/gitleaks"
  elif [ -n "$GL_ASSET" ]; then
    info "安装 gitleaks ${GITLEAKS_VER}（审计硬编码凭据引擎，GitHub Releases${GL_MIRROR:+，经镜像 ARTEX_GH_MIRROR}）…"
    if gh_curl "${GL_MIRROR}https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VER}/${GL_ASSET}" \
        | tar -xz -C /tmp gitleaks 2>/tmp/artex-gitleaks-install.log && mv /tmp/gitleaks bin/gitleaks; then
      chmod +x bin/gitleaks
      ok "gitleaks 安装完成：bin/gitleaks"
    else
      warn "gitleaks 安装失败（详见 /tmp/artex-gitleaks-install.log）；审计将跳过硬编码凭据扫描"
    fi
  else
    warn "不支持的架构 ${ARCH}：跳过 gitleaks 安装，审计将跳过硬编码凭据扫描"
  fi
fi

# opengrep：审计主链的语义 SAST 确定性引擎（OpenGrep 接入，配内置规则集）。
# manylinux 单文件二进制（内嵌 Python CLI）。仓库 bin/ 已内置（离线优先），缺失时
# 下载到 bin/（支持 ARTEX_GH_MIRROR 镜像），失败只警告。
OPENGREP_VER="${ARTEX_OPENGREP_VER:-v1.32.0}"
OG_MIRROR="${ARTEX_GH_MIRROR:-}"
if tool_ready bin/opengrep --version; then
  ok "opengrep 已就绪（随仓库内置）：bin/opengrep"
else
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) OG_ASSET="opengrep_manylinux_x86" ;;
    aarch64|arm64) OG_ASSET="opengrep_manylinux_aarch64" ;;
    *) OG_ASSET="" ;;
  esac
  if [ -f bin/opengrep ] && command -v opengrep >/dev/null 2>&1; then
    ok "opengrep 已就绪（PATH）"
  elif [ -x bin/opengrep ]; then
    ok "opengrep 已就绪：bin/opengrep"
  elif [ -n "$OG_ASSET" ]; then
    info "安装 opengrep ${OPENGREP_VER}（审计语义 SAST 引擎，GitHub Releases${OG_MIRROR:+，经镜像 ARTEX_GH_MIRROR}）…"
    if gh_curl -o bin/opengrep "${OG_MIRROR}https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VER}/${OG_ASSET}" 2>/tmp/artex-og-install.log; then
      chmod +x bin/opengrep
      ok "opengrep 安装完成：bin/opengrep"
    else
      rm -f bin/opengrep
      warn "opengrep 安装失败（详见 /tmp/artex-og-install.log）；审计将跳过语义 SAST 扫描"
    fi
  else
    warn "不支持的架构 ${ARCH}：跳过 opengrep 安装，审计将跳过语义 SAST 扫描"
  fi
fi

# python3 + python-docx：docx 报告导出的渲染依赖（缺失自动降级 Markdown，不阻塞启动）
if command -v python3 >/dev/null 2>&1; then
  if python3 -c 'import docx' >/dev/null 2>&1; then
    ok "python3 + python-docx 已就绪（Word 报告导出可用）"
  else
    warn "缺少 python-docx：Word(.docx) 报告导出将降级为 Markdown"
    warn "可选安装：pip3 install --break-system-packages python-docx（或 apt install python3-docx）"
  fi
else
  warn "未检测到 python3：Word(.docx) 报告导出将降级为 Markdown"
fi

# 内嵌前端需要 node 出静态产物
# 版本注入：与 build.sh/release 保持一致（git describe；无 tag 时为短 hash），
# 避免装出来的二进制恒为 dev 导致页面一键更新被禁用
BUILD_VERSION="dev"
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  BUILD_VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
fi
BUILD_VERSION="${BUILD_VERSION#v}"

if command -v npm >/dev/null 2>&1; then
  info "构建前端静态产物…"
  ( cd web && npm ci && npm run build:static )
  # server/webui 父目录仓库中不存在，cp 前必须先建（否则 cp: cannot create directory）
  mkdir -p server/webui && rm -rf server/webui/dist && cp -r web/out server/webui/dist
  info "编译内嵌单二进制…"
  CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -buildid= -X main.version=${BUILD_VERSION}" -o artex ./cmd/artex
else
  warn "未检测到 npm：将编译**不内嵌前端**的后端（前端需另跑 npm run dev）"
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${BUILD_VERSION}" -o artex ./cmd/artex
fi
ok "编译完成 → ./artex (version=${BUILD_VERSION})"

# 重复执行保护：旧实例仍占用 8787 时，新实例会绑定失败并被 start.sh 退避重拉
if command -v ss >/dev/null 2>&1 && ss -ltn 2>/dev/null | grep -qE '[:.]8787[[:space:]]'; then
  warn "端口 8787 已被监听（可能已有 artex 实例在运行）。请先停止旧实例（Ctrl-C 或 kill）再继续，否则新实例启动失败后会被 start.sh 反复重拉"
fi

info "启动…（Ctrl-C 退出；经 start.sh 守护拉起，页面一键更新依赖该守护）"
chmod +x start.sh 2>/dev/null || true
exec ./start.sh
