#!/usr/bin/env bash
# ARTEX (ArkSec) Kali/Linux 一键部署脚本
# 用法:
#   ./deploy.sh              # 同步前端 + 构建嵌入 UI 二进制 ./artex
#   ./deploy.sh --build-only # 仅构建前端嵌入产物，不检查运行时依赖
#   ./deploy.sh --with-db    # 额外初始化 PostgreSQL(角色/库/密码, idempotent)
#   ./deploy.sh --service    # 额外生成 systemd 用户服务 ~/.config/systemd/user/artex.service
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN=artex
GO_MIN="1.24"   # 官方构建为 go1.26; 低于此版本直接报错

# ---------- 1) 前端构建: web/ -> server/webui/dist (新版 UI, 根路径重定向到 /dashboard) ----------
dst="$root/server/webui/dist"
if command -v npm >/dev/null 2>&1; then
  cd "$root/web"
  [ -d node_modules ] || npm ci
  npm run build:static
  cd "$root"
elif [ -f "$root/web/out/index.html" ]; then
  echo "[deploy] 警告: 未找到 npm, 直接使用已有 web/out 产物"
else
  echo "[deploy] 错误: 未找到 npm 且 web/out 不存在, 无法生成前端产物"
  exit 1
fi
rm -rf "$dst"
mkdir -p "$dst"
cp -r "$root/web/out/." "$dst/"
echo "[deploy] web/out -> server/webui/dist done"

# ---------- 2) Go 工具链检查 ----------
if ! command -v go >/dev/null 2>&1; then
  echo "[deploy] 错误: 未找到 go。Kali 安装: sudo apt install golang-go"
  echo "        若仓库版本过旧, 从 https://go.dev/dl/ 下载 tarball 解压到 /usr/local 并 export PATH=\$PATH:/usr/local/go/bin"
  exit 1
fi
go_ver_ok=$(go version | grep -oE 'go[0-9]+\.[0-9]+' | head -1 | tr -d 'go' | awk -v min="$GO_MIN" -F. '{ print ($1>min || ($1==min)) }')
if [[ "$go_ver_ok" != "1" ]]; then
  echo "[deploy] 警告: $(go version) 低于推荐版本 go${GO_MIN}+ (官方构建用 go1.26), 构建可能失败"
fi

# ---------- 3) 构建嵌入 UI 二进制 ----------
cd "$root"
go build -tags embedui -trimpath -ldflags "-s -w -buildid=" -o "$BIN" ./cmd/artex
echo "[deploy] build ok -> ./$BIN"

[[ "${1:-}" == "--build-only" ]] && exit 0

# ---------- 4) 运行时依赖检查 (仅提示, 不阻塞) ----------
check_bin() { command -v "$1" >/dev/null 2>&1 || echo "[deploy] 提示: 未找到 $1 — $2"; }
check_bin psql      "PostgreSQL 客户端。服务端: sudo apt install postgresql"
check_bin python3   "报告 docx 渲染需要 python3 + python-docx (pip install python-docx --break-system-packages)"
check_bin chromium  "浏览器 MCP 工具需要 chromium (sudo apt install chromium)"
python3 -c 'import docx' >/dev/null 2>&1 || echo "[deploy] 提示: python-docx 未安装 — docx 报告导出不可用 (pip3 install python-docx --break-system-packages)"

# ---------- 5) 可选: PostgreSQL 初始化 ----------
if [[ "${1:-}" == "--with-db" ]]; then
  command -v psql >/dev/null 2>&1 || { echo "[deploy] 错误: --with-db 需要先安装 postgresql"; exit 1; }
  sudo systemctl enable --now postgresql
  # 账号不存在时用随机口令创建，并把口令写进 config.json（权限 600）。固定
  # artex/artex 会让任何能访问 5432 的人直接接管数据库（审计修复 M-1）。
  DB_PASS="${ARTEX_DB_PASS:-}"
  if ! sudo -u postgres psql -tc "SELECT 1 FROM pg_roles WHERE rolname='artex'" | grep -q 1; then
    [ -n "$DB_PASS" ] || DB_PASS="$( (head -c 64 /dev/urandom 2>/dev/null || openssl rand 64) | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 24 )"
    sudo -u postgres psql -c "CREATE ROLE artex LOGIN PASSWORD '$DB_PASS';"
    echo "[deploy] 已创建数据库账号 artex（随机口令）"
  fi
  sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='artex'" | grep -q 1 \
    || sudo -u postgres createdb -O artex artex
  if [[ ! -f config.json && -n "$DB_PASS" ]]; then
    cat > config.json <<JSON
{
  "database": {
    "host": "127.0.0.1",
    "port": 5432,
    "user": "artex",
    "password": "$DB_PASS",
    "dbname": "artex",
    "sslmode": "prefer"
  }
}
JSON
    chmod 600 config.json
    echo "[deploy] 已写入 config.json（含随机数据库口令，权限 600）"
  elif [[ -f config.json ]]; then
    echo "[deploy] 保留已有 config.json（如刚创建账号，请把上面的口令写入其中）"
  fi
  echo "[deploy] PostgreSQL 就绪 (artex@127.0.0.1:5432/artex)"
fi

# ---------- 6) 可选: systemd 用户服务 ----------
if [[ "${1:-}" == "--service" ]]; then
  unit_dir="$HOME/.config/systemd/user"
  mkdir -p "$unit_dir"
  # 注意 WorkingDirectory 必须是项目根: config.json 按进程 CWD 解析
  cat > "$unit_dir/artex.service" <<EOF
[Unit]
Description=ARTEX backend (port 8787)
After=network.target postgresql.service

[Service]
WorkingDirectory=$root
ExecStart=$root/$BIN
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable --now artex.service
  echo "[deploy] systemd 用户服务已启动: systemctl --user status artex"
fi

echo "[deploy] 完成。启动: cd $root && ./$BIN  (API :8787, 代理 :8788; 需先就绪 config.json 指向的 PostgreSQL)"
