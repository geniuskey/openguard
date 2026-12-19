# Build stage, Windows (network BLOCKED by Windows Firewall, checked by the
# engine before this script starts). Mirrors the upstream release build:
# cargo build for x86_64-pc-windows-msvc with a static CRT, then the
# Microsoft-signed ConPTY files from the pinned NuGet package next to
# herdr.exe, as upstream's scripts/package_windows_conpty.ps1 does.
#
# Inputs (environment, set by the engine):
#   OG_SRC         read-write copy of the (patched) source
#   OG_CACHE       read-only output of fetch.sh (cargo vendor dir, zig packages)
#   OG_EXTRA       pinned extra inputs (conpty.nupkg)
#   OG_OUT         build outputs
#   OG_TARGET_DIR  cargo target dir
#   OG_WORK        scratch directory, removed afterwards
#   OG_TRIPLE      x86_64-pc-windows-msvc
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
function Need([string]$name) { $v = [Environment]::GetEnvironmentVariable($name); if (-not $v) { throw "$name is not set" }; return $v }
$src = Need "OG_SRC"; $cache = Need "OG_CACHE"; $extra = Need "OG_EXTRA"; $out = Need "OG_OUT"
$targetDir = Need "OG_TARGET_DIR"; $work = Need "OG_WORK"; $triple = Need "OG_TRIPLE"
$null = Need "SOURCE_DATE_EPOCH"
$tools = if ($env:OG_TOOLS) { $env:OG_TOOLS } else { "C:\og-tools" }
$jobs = if ($env:OG_JOBS) { $env:OG_JOBS } else { "4" }

$env:RUSTUP_TOOLCHAIN = "1.96.1"
$env:Path = (Join-Path $tools "zig-x86_64-windows-0.16.0") + ";" + $env:Path
$cargoHome = Join-Path $work "cargo-home"
New-Item -ItemType Directory -Force $cargoHome, (Join-Path $work "zig-cache") | Out-Null
$cargo = (Get-Command cargo).Source
$env:CARGO_HOME = $cargoHome
$env:CARGO_TARGET_DIR = $targetDir
$env:ZIG_GLOBAL_CACHE_DIR = Join-Path $work "zig-cache"
$env:ZIG_LOCAL_CACHE_DIR = Join-Path $work "zig-local"
$env:LIBGHOSTTY_VT_OPTIMIZE = "ReleaseFast"
$env:LIBGHOSTTY_VT_SIMD = "true"
# RUSTFLAGS replaces the rustflags of upstream's .cargo/config.toml, so the
# static CRT it sets for this target is repeated here.
$env:RUSTFLAGS = "-C target-feature=+crt-static --remap-path-prefix=$src=C:/build/herdr --remap-path-prefix=$cargoHome=C:/cargo --remap-path-prefix=$cache\vendor=C:/cargo/vendor"

$vendor = (Join-Path $cache "vendor").Replace("\", "/")
Set-Content -Encoding ascii -Path (Join-Path $cargoHome "config.toml") -Value @"
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "$vendor"

[net]
offline = true
"@
Copy-Item -Recurse -Force (Join-Path $cache "zig\*") $env:ZIG_GLOBAL_CACHE_DIR
Set-Location $src
foreach ($d in @(".zig-cache", "vendor\libghostty-vt\.zig-cache", "vendor\libghostty-vt\zig-out", "vendor\libghostty-vt\zig-pkg")) {
  if (Test-Path $d) { Remove-Item -Recurse -Force $d }
}
Copy-Item -Recurse (Join-Path $cache "zig-pkg") "vendor\libghostty-vt\zig-pkg"

$tc = @()
if (Test-Path (Join-Path $tools "toolchain.txt")) { $tc += Get-Content (Join-Path $tools "toolchain.txt") }
$tc += "target $triple", "SOURCE_DATE_EPOCH=$env:SOURCE_DATE_EPOCH", "RUSTFLAGS=$env:RUSTFLAGS"
Set-Content -Encoding utf8 -Path (Join-Path $out "toolchain.txt") -Value ($tc -join "`n")

& $cargo build --release --locked --offline --target $triple -j $jobs
if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
Copy-Item (Join-Path $targetDir "$triple\release\herdr.exe") (Join-Path $out "herdr.exe")

# --- ConPTY: the signed Microsoft files upstream ships next to herdr.exe ----
# File list and hashes come from upstream's packaging/windows/conpty.json.
$spec = Get-Content -Raw (Join-Path $src "packaging\windows\conpty.json") | ConvertFrom-Json
$nupkg = Join-Path $extra "conpty.nupkg"
$got = (Get-FileHash -Algorithm SHA256 $nupkg).Hash.ToLowerInvariant()
if ($got -ne $spec.package.sha256) { throw "ConPTY package sha256 $got does not match upstream's conpty.json" }
$pkgDir = Join-Path $work "conpty-pkg"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($nupkg, $pkgDir)
$marker = [ordered]@{}
foreach ($f in $spec.bundles.x86_64.files) {
  $from = Join-Path $pkgDir ($f.source.Replace("/", "\"))
  $to = Join-Path $out ($f.destination.Replace("/", "\"))
  New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
  Copy-Item $from $to
  $h = (Get-FileHash -Algorithm SHA256 $to).Hash.ToLowerInvariant()
  if ($h -ne $f.sha256) { throw "$($f.destination): sha256 $h, upstream pins $($f.sha256)" }
  $sig = Get-AuthenticodeSignature $to
  $subject = if ($null -eq $sig.SignerCertificate) { "" } else { $sig.SignerCertificate.Subject }
  if ($sig.Status -ne "Valid" -or $subject -notlike "*Microsoft Corporation*") { throw "invalid Microsoft signature on $($f.destination): $($sig.Status) $subject" }
  $marker[$f.destination] = $h
}
foreach ($n in $spec.notices) {
  $to = Join-Path $out ($n.destination.Replace("/", "\"))
  New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
  Copy-Item (Join-Path $src ($n.source.Replace("/", "\"))) $to
  $h = (Get-FileHash -Algorithm SHA256 $to).Hash.ToLowerInvariant()
  if ($h -ne $n.sha256) { throw "$($n.destination): sha256 $h, upstream pins $($n.sha256)" }
}
# The same marker file upstream writes (sorted keys, two-space indent).
$sorted = [ordered]@{}
foreach ($k in ($marker.Keys | Sort-Object)) { $sorted[$k] = $marker[$k] }
$doc = [ordered]@{ architecture = "x86_64"; files = $sorted; package = $spec.package.id; schema_version = 1; version = $spec.package.version }
$json = ($doc | ConvertTo-Json -Depth 5).Replace("`r`n", "`n")
[System.IO.File]::WriteAllText((Join-Path $out "conpty\herdr-conpty.json"), $json + "`n")

# --- the package upstream releases as herdr-windows-x86_64.zip --------------
# herdr --remote installs a Windows host from this package (HERDR_REMOTE_BINARY
# offline). Upstream's own archiver checks the layout and writes the zip.
$stage = Join-Path $work "package-stage"
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item (Join-Path $out "herdr.exe") $stage
Copy-Item -Recurse (Join-Path $out "conpty") $stage
Copy-Item -Recurse (Join-Path $out "THIRD-PARTY-NOTICES") $stage
& python (Join-Path $src "scripts\package_windows_conpty.py") archive --stage-dir $stage --output (Join-Path $out "herdr-windows-x86_64.zip")
if ($LASTEXITCODE -ne 0) { throw "package_windows_conpty.py archive failed ($LASTEXITCODE)" }

if ($env:OG_RUN_TESTS -eq "1") {
  $ErrorActionPreference = "Continue"
  & $cargo test --release --locked --offline --target $triple -j $jobs -- --test-threads 4 update:: detect::manifest_update remote:: cli::plugin app::tests build_info *> (Join-Path $out "unit-tests.txt")
  Set-Content -Encoding ascii -Path (Join-Path $out "unit-tests.rc") -Value $LASTEXITCODE
}
exit 0
