#!/usr/bin/env bash
# ARTEX 更新脚本：本地编译更新（重建二进制）。
# DB 迁移无需手动执行——artex 每次启动都会幂等重跑 schema.sql（含 ADD COLUMN/CREATE
# INDEX IF NOT EXISTS），所以“重启即迁移”。数据（./data、./skills）不受影响。
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

# ── 可选：同步仓库到最新代码 ─────────────────────────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "非 git 工作副本，跳过 git pull"; return; }
  [ "$(ask '拉取最新代码 (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull 未能快进（本地有改动或分支分叉）——请手动处理后重试，本次沿用当前代码"
  fi
}

echo "=============================="
echo "  ARTEX 更新（本地编译）"
echo "=============================="

command -v go >/dev/null 2>&1 || die "未检测到 Go（>=1.26）：https://go.dev/dl/"
[ -f config.json ] || warn "未找到 config.json——若首次部署请改用 ./install.sh"
ok "Go: $(go version)"

sync_repo

# ── 版本注入：与 build.sh/install.sh 保持一致（git describe）──────────
# 避免更新后二进制恒为 dev 导致页面一键更新再次被禁用
BUILD_VERSION="dev"
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  BUILD_VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
fi
BUILD_VERSION="${BUILD_VERSION#v}"

if command -v npm >/dev/null 2>&1; then
  info "重建前端静态产物…"
  ( cd web && npm ci && npm run build:static )
  rm -rf server/webui/dist && cp -r web/out server/webui/dist
  info "重新编译内嵌单二进制…"
  CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -buildid= -X main.version=${BUILD_VERSION}" -o artex ./cmd/artex
else
  warn "未检测到 npm：编译**不内嵌前端**的后端（前端需另跑 npm run dev）"
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${BUILD_VERSION}" -o artex ./cmd/artex
fi
ok "编译完成 → ./artex (version=${BUILD_VERSION})"
warn "请重启正在运行的 artex 进程以生效（重启时会自动迁移 schema）"
