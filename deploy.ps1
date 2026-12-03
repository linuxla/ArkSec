# Deploy web/ build -> server/webui/dist and build the embedded binary.
# Usage: powershell -ExecutionPolicy Bypass -File deploy.ps1 [-BuildOnly]
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$webDir = Join-Path $root "web"
$out = Join-Path $webDir "out"
$dst = Join-Path $root "server\webui\dist"

# 1) Build frontend (root path redirects to /dashboard), then sync into embed dir
if (Get-Command npm -ErrorAction SilentlyContinue) {
  Push-Location $webDir
  try {
    # npm 会向 stderr 输出警告, PS5 下临时关闭 Stop 以免被当作异常
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    if (-not (Test-Path "node_modules")) {
      npm ci
      if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
    }
    $env:NEXT_EXPORT = "1"
    npm run build
    $buildCode = $LASTEXITCODE
    if ($prevEap) { $ErrorActionPreference = $prevEap } else { $ErrorActionPreference = "Continue" }
    if ($buildCode -ne 0) { throw "npm run build failed" }
  } finally { Pop-Location }
} elseif (Test-Path (Join-Path $out "index.html")) {
  Write-Host "[deploy] 警告: 未找到 npm, 直接使用已有 web\out 产物"
} else {
  throw "未找到 npm 且 web\out 不存在, 无法生成前端产物"
}

if (Test-Path $dst) { Remove-Item "$dst\*" -Recurse -Force }
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item "$out\*" $dst -Recurse -Force
Write-Host "[deploy] web/out -> server/webui/dist done"

if ($BuildOnly) { exit 0 }

# 2) Build embedded binary（版本注入与 build.sh/install.sh 保持一致，避免 dev 版一键更新被禁用）
Push-Location $root
try {
  $ver = "dev"
  if (Get-Command git -ErrorAction SilentlyContinue) {
    $ver = (git describe --tags --always --dirty 2>$null)
    if (-not $ver) { $ver = "dev" }
    if ($ver.StartsWith("v")) { $ver = $ver.Substring(1) }
  }
  go build -tags embedui -trimpath -ldflags "-s -w -buildid= -X main.version=$ver" -o artex.exe ./cmd/artex
  if ($LASTEXITCODE -ne 0) { throw "go build failed" }
  Write-Host "[deploy] build ok -> artex.exe (version=$ver)"
} finally { Pop-Location }
