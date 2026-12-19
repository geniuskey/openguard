# Toolchain for the Windows build of herdr 0.9.5, matching the upstream
# release workflow (windows-2022, MSVC, Rust 1.96.1, Zig 0.16.0).
#
# Runs on the disposable CI VM BEFORE sandbox/windows/isolate.ps1 blocks the
# network: it downloads only pinned tools (rustup verifies its own
# downloads; the Zig archive is checked against the SHA-256 published on
# ziglang.org). No project code runs here.
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$tools = if ($env:OG_TOOLS) { $env:OG_TOOLS } else { "C:\og-tools" }
New-Item -ItemType Directory -Force $tools | Out-Null

rustup toolchain install 1.96.1 --profile minimal --target x86_64-pc-windows-msvc
if ($LASTEXITCODE -ne 0) { throw "rustup failed" }

$zigUrl = "https://ziglang.org/download/0.16.0/zig-x86_64-windows-0.16.0.zip"
$zigSha = "68659eb5f1e4eb1437a722f1dd889c5a322c9954607f5edcf337bc3684a75a7e"
$zipPath = Join-Path $tools "zig.zip"
Invoke-WebRequest -UseBasicParsing -Uri $zigUrl -OutFile $zipPath
$got = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLowerInvariant()
if ($got -ne $zigSha) { throw "zig archive sha256 $got, expected $zigSha" }
Expand-Archive -Path $zipPath -DestinationPath $tools -Force
Remove-Item $zipPath
$zigDir = Join-Path $tools "zig-x86_64-windows-0.16.0"
if (-not (Test-Path (Join-Path $zigDir "zig.exe"))) { throw "zig.exe missing after extraction" }

# Record what was installed, including tools preinstalled on the runner image.
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property catalog_productDisplayVersion 2>$null
$lines = @(
  (& rustc +1.96.1 -Vv) -join "`n"
  (& cargo +1.96.1 -V)
  "zig $(& (Join-Path $zigDir 'zig.exe') version)"
  "Visual Studio $vs"
  "runner image $env:ImageOS $env:ImageVersion"
)
Set-Content -Encoding utf8 -Path (Join-Path $tools "toolchain.txt") -Value ($lines -join "`n")
Get-Content (Join-Path $tools "toolchain.txt")
