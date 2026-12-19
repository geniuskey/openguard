# OpenGuard dynamic scenario for herdr 0.9.5 on Windows.
#
# Runs on a disposable Windows VM whose outbound traffic is blocked by
# Windows Firewall (sandbox/windows/isolate.ps1, checked by the engine).
# Same phases as scripts/dynamic.sh. Egress shims (og-observe copies named
# curl.exe, git.exe, ssh.exe, ...) sit next to herdr.exe and first on PATH;
# process creation, connection attempts and DNS lookups come from the
# Windows event logs, exported to windows-events.jsonl at the end.
# The script never stops early: a failing step is recorded and the scenario
# continues.
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$OUT = $env:OG_OUT; $BIN = $env:OG_BIN; $OBS = $env:OG_OBSERVE; $SHIMS = $env:OG_SHIMS; $H = $env:OG_HOME
$IDLE = if ($env:OG_IDLE_SECONDS) { [int]$env:OG_IDLE_SECONDS } else { 45 }
foreach ($d in "steps", "snapshots") { New-Item -ItemType Directory -Force (Join-Path $OUT $d) | Out-Null }
$start = (Get-Date).ToUniversalTime()

# Fresh, empty user directories (no real profile data is visible to herdr).
foreach ($d in "config", "state", "data", "appdata", "localappdata", "work") { New-Item -ItemType Directory -Force (Join-Path $H $d) | Out-Null }
$env:HOME = $H; $env:XDG_CONFIG_HOME = "$H\config"; $env:XDG_STATE_HOME = "$H\state"; $env:XDG_DATA_HOME = "$H\data"
$env:APPDATA = "$H\appdata"; $env:LOCALAPPDATA = "$H\localappdata"
$env:PATH = "$SHIMS;$env:PATH"
$env:OG_OUT = $OUT
# Loopback SSH remotes live here; set before the server starts, because pane
# shells (and the herdr --remote clients started in them) inherit its environment.
# The engine gives a short path (Windows installers on a "remote" hit MAX_PATH otherwise).
if (-not $env:OG_LOOPBACK_ROOT) { $env:OG_LOOPBACK_ROOT = Join-Path $H "og-loopback" }
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber | ConvertTo-Json | Set-Content (Join-Path $OUT "os-release.json")

function Phase([string]$n) { & $OBS phase $n | Out-Null }
function Check([string]$n, [string]$r, [string]$d) { & $OBS check $n $r $d | Out-Null }
# Step NAME @(ARGS): run a herdr CLI command; arguments are passed as an
# array so PowerShell never reinterprets "--option" tokens.
function Step([string]$name, [string[]]$a, [int]$t = 60) { & $OBS step $name -t $t -- $BIN @a | Out-Null; return ($LASTEXITCODE -eq 0) }
function StepOut([string]$name) { Get-Content -Raw (Join-Path $OUT "steps\$name.out") -ErrorAction SilentlyContinue }
function TreePids([int]$root) {
  $all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId
  $set = @{ $root = $true }; $changed = $true
  while ($changed) { $changed = $false; foreach ($p in $all) { if ($set.ContainsKey([int]$p.ParentProcessId) -and -not $set.ContainsKey([int]$p.ProcessId)) { $set[[int]$p.ProcessId] = $true; $changed = $true } } }
  return $set.Keys
}
function Snapshot([string]$tag, [int]$serverPid) {
  $pids = @(TreePids $serverPid)
  $listen = @()
  foreach ($c in Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue) { if ($pids -contains [int]$c.OwningProcess) { $listen += [ordered]@{ proto = "tcp"; address = $c.LocalAddress; port = $c.LocalPort; pid = $c.OwningProcess } } }
  foreach ($c in Get-NetUDPEndpoint -ErrorAction SilentlyContinue) { if ($pids -contains [int]$c.OwningProcess) { $listen += [ordered]@{ proto = "udp"; address = $c.LocalAddress; port = $c.LocalPort; pid = $c.OwningProcess } } }
  $pipes = @([System.IO.Directory]::GetFiles("\\.\pipe\") | Where-Object { $_ -match "herdr" })
  $srv = Get-Process -Id $serverPid -ErrorAction SilentlyContinue
  $info = [ordered]@{ listeners = $listen; pipes = $pipes; processes = @(Get-CimInstance Win32_Process | Where-Object { $pids -contains [int]$_.ProcessId } | ForEach-Object { [ordered]@{ pid = $_.ProcessId; ppid = $_.ParentProcessId; name = $_.Name; command_line = $_.CommandLine } }) }
  if ($srv) { $info.server = [ordered]@{ peak_working_set = $srv.PeakWorkingSet64; working_set = $srv.WorkingSet64; threads = $srv.Threads.Count } }
  $info | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OUT "snapshots\$tag.json")
}

# --- startup ----------------------------------------------------------------
Phase "startup"
$server = Start-Process -FilePath $BIN -ArgumentList "server" -PassThru -WindowStyle Hidden `
  -RedirectStandardOutput (Join-Path $OUT "steps\server.out") -RedirectStandardError (Join-Path $OUT "steps\server.err")
$up = "fail"
for ($i = 0; $i -lt 60; $i++) {
  $s = & $BIN status server --json 2>&1 | Out-String
  if ($LASTEXITCODE -eq 0 -and $s -match '"running"\s*:\s*true') { $up = "pass"; break }
  Start-Sleep -Milliseconds 500
}
Check "server_starts" $up "headless server reachable over its local named pipe"
Start-Sleep -Seconds 5

# --- idle -------------------------------------------------------------------
Phase "idle"
Start-Sleep -Seconds $IDLE
Snapshot "idle" $server.Id

# --- functional -------------------------------------------------------------
Phase "functional"
if (Step "status" @('status', 'server', '--json')) { Check "status_json" "pass" "herdr status server --json" } else { Check "status_json" "fail" "status command failed" }
if (Step "ws_create" @('workspace', 'create', '--cwd', "$H\work", '--label', 'og-functional')) { Check "workspace_create" "pass" "workspace created" } else { Check "workspace_create" "fail" "workspace create failed" }
if ((Step "ws_list" @('workspace', 'list')) -and ((StepOut "ws_list") -match "og-functional")) { Check "workspace_list" "pass" "label visible in list" } else { Check "workspace_list" "fail" "label missing" }
Step "pane_list" @('pane', 'list') | Out-Null
$PANE = (& $OBS find-key (Join-Path $OUT "steps\pane_list.out") pane_id 2>$null | Out-String).Trim()
Set-Content (Join-Path $OUT "steps\pane_id.txt") $PANE
if ($PANE) {
  # The pane shell is pwsh or Windows PowerShell; the marker is computed so
  # the typed command line itself cannot match.
  Step "pane_run" @('pane', 'run', $PANE, "Write-Output ('OG_FUNCTIONAL_' + (6*7))") | Out-Null
  if (Step "pane_wait" @('pane', 'wait-output', $PANE, '--match', 'OG_FUNCTIONAL_42', '--timeout', '60000') 70) { Check "pane_command_output" "pass" "shell in pane ran a command and its output was read back" } else { Check "pane_command_output" "fail" "marker not seen in pane output" }
  Step "pane_read" @('pane', 'read', $PANE, '--lines', '20') | Out-Null
  if (Step "pane_split" @('pane', 'split', $PANE, '--direction', 'right')) { Check "pane_split" "pass" "pane split" } else { Check "pane_split" "fail" "pane split failed" }
  if (Step "tab_create" @('tab', 'create', '--label', 'og-tab')) { Check "tab_create" "pass" "tab created" } else { Check "tab_create" "fail" "tab create failed" }
} else {
  Check "pane_command_output" "fail" "no pane id found in pane list output"
}
if (Step "config_check" @('config', 'check')) { Check "config_check" "pass" "config check" } else { Check "config_check" "fail" "config check failed" }

# --- workload: traffic from a program run inside a pane ---------------------
Phase "workload"
if ($PANE) {
  # The pane shell does not necessarily keep our PATH (in the first CI run
  # it resolved curl.exe to System32), so the probe names the shim by its
  # full path and the pane also reports which curl.exe it would have used.
  $probe = "Write-Output ('OG_CURL=' + (Get-Command curl.exe).Source) ; & '" + (Join-Path $SHIMS 'curl.exe') + "' -s https://workload-probe.openguard.invalid/ ; Write-Output ('OG_WORKLOAD_' + 'DONE')"
  Step "workload_probe" @('pane', 'run', $PANE, $probe) | Out-Null
  Step "workload_wait" @('pane', 'wait-output', $PANE, '--match', 'OG_WORKLOAD_DONE', '--timeout', '90000') 100 | Out-Null
}

# --- explicit network commands ------------------------------------------------
Phase "cmd-update";    Step "cmd_update" @('update') | Out-Null
Phase "cmd-manifests"; Step "cmd_manifests" @('server', 'update-agent-manifests') | Out-Null
Phase "cmd-plugin";    Step "cmd_plugin" @('plugin', 'install', '--yes', 'ogulcancelik/herdr-plugin-examples') | Out-Null
Phase "cmd-version";   Step "cmd_version" @('--version') | Out-Null

# --- SSH remote attach, against loopback Windows remotes -------------------------
# The ssh/scp shims answer hosts named *.og-loopback themselves (og-observe
# loopback.go): the remote command runs on this VM through cmd.exe, as
# Windows OpenSSH runs it, in that host's own profile directory under
# OG_LOOPBACK_ROOT and with a clean environment.
# - remote-download: a host that reports Linux x86_64 (its commands run in
#   Git for Windows' sh). A loopback Windows host cannot be used here: it
#   shares this VM's process list, and herdr's search for running herdr.exe
#   processes of the same user would find the client itself.
# - remote-override: a Windows host, installed from the package given in
#   HERDR_REMOTE_BINARY (the bundle's herdr-windows-x86_64.zip), then attached.
$LOOP = $env:OG_LOOPBACK_ROOT
# herdr's Windows installer adds its bin directory to the user's PATH in the
# registry; the subjects share this VM's user, so put the value back afterwards.
$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$SSH = Join-Path $SHIMS "ssh.exe"
$ZIP = Join-Path (Split-Path $BIN) "herdr-windows-x86_64.zip"
if (-not (Test-Path $ZIP)) {
  # The original's payload is upstream's extracted package: zip it the same way.
  $stage = Join-Path $H "pkg-stage"; New-Item -ItemType Directory -Force $stage | Out-Null
  foreach ($n in "herdr.exe", "conpty", "THIRD-PARTY-NOTICES") { Copy-Item -Recurse (Join-Path (Split-Path $BIN) $n) $stage -ErrorAction SilentlyContinue }
  $ZIP = Join-Path $H "herdr-windows-x86_64.zip"
  Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $ZIP -Force
}
function RemoteHerdr([string]$label) { Join-Path $LOOP "$label\home\.herdr\packages\standalone\current\herdr.exe" }
# RStep NAME LABEL @(ARGS) [T]: run the herdr installed on a loopback host, over ssh, in that host's environment.
function RStep([string]$name, [string]$label, [string[]]$a, [int]$t = 60) {
  $line = '"' + (RemoteHerdr $label) + '" ' + ($a -join ' ')
  & $OBS step $name -t $t -- $SSH "$label.og-loopback" $line | Out-Null; return ($LASTEXITCODE -eq 0)
}
function TabPane([string]$label) {
  Step "tab_$label" @('tab', 'create', '--label', $label) | Out-Null
  return (& $OBS find-key (Join-Path $OUT "steps\tab_$label.out") pane_id 2>$null | Out-String).Trim()
}
# Attach NAME PANE HOST [PACKAGE]: start herdr --remote in PANE and approve the install prompt.
function Attach([string]$name, [string]$pane, [string]$hostName, [string]$package = "") {
  $set = if ($package) { "`$env:HERDR_REMOTE_BINARY = '$package'; " } else { "" }
  $line = "Remove-Item Env:HERDR_ENV -ErrorAction SilentlyContinue; $set& '$BIN' --remote $hostName; Write-Output ('OG_ATTACH_' + 'EXIT=' + `$LASTEXITCODE)"
  Step "${name}_run" @('pane', 'run', $pane, $line) | Out-Null
  if (-not (Step "${name}_prompt" @('pane', 'wait-output', $pane, '--match', 'Y/n', '--timeout', '60000') 70)) { return $false }
  Step "${name}_yes" @('pane', 'run', $pane, 'y') | Out-Null
  return $true
}
# The first-run screen is a client setting; skip it so keys reach the remote shell.
$cfgDir = Join-Path $env:XDG_CONFIG_HOME "herdr"; New-Item -ItemType Directory -Force $cfgDir | Out-Null
[System.IO.File]::AppendAllText((Join-Path $cfgDir "config.toml"), "`nonboarding = false`n", (New-Object System.Text.UTF8Encoding($false)))

Phase "remote-download"
# A Linux host without herdr: upstream downloads the release binary for it.
$DP = TabPane "og-remote-dl"
if ($DP -and (Attach "remote_download" $DP "linux-x86_64.og-loopback")) {
  Step "remote_download_wait" @('pane', 'wait-output', $DP, '--match', 'OG_ATTACH_EXIT', '--timeout', '90000') 100 | Out-Null
}
Step "remote_download_read" @('pane', 'read', $DP, '--lines', '40') | Out-Null

Phase "remote-override"
# The same with HERDR_REMOTE_BINARY = the package: no download is needed.
$OP = TabPane "og-remote"
$installed = $false; $up = $false
if ($OP -and (Attach "remote_override" $OP "win.og-loopback" $ZIP)) {
  # first the install (the package's herdr.exe in place), then the remote server the attach starts
  for ($i = 0; $i -lt 180 -and -not $installed; $i++) { if (Test-Path (RemoteHerdr "win")) { $installed = $true } else { Start-Sleep -Seconds 1 } }
  for ($i = 0; $i -lt 90 -and $installed -and -not $up; $i++) {
    if ((RStep "remote_status" "win" @('status', 'server', '--json') 30) -and ((StepOut "remote_status") -match '"running"\s*:\s*true')) { $up = $true } else { Start-Sleep -Seconds 1 }
  }
}
if ($installed -and $up) {
  Check "remote_install_override" "pass" "with HERDR_REMOTE_BINARY the package was installed on a Windows SSH host (no download) and its server started"
} elseif ($installed) {
  Check "remote_install_override" "fail" "package installed, but the remote server did not start"
} else {
  Check "remote_install_override" "fail" "install from HERDR_REMOTE_BINARY (package) did not complete"
}
if ($up) {
  RStep "remote_ws_create" "win" @('workspace', 'create', '--label', 'og-remote-ws') | Out-Null
  if (Step "remote_view" @('pane', 'wait-output', $OP, '--match', 'og-remote-ws', '--timeout', '60000') 70) {
    Check "remote_session_view" "pass" "workspace created on the remote server is shown by the attached local client"
  } else { Check "remote_session_view" "fail" "remote workspace not shown in the attached client" }
  RStep "remote_pane_list" "win" @('pane', 'list') | Out-Null
  # the first pane listed is the root pane of the first workspace, the one the client shows
  $RPANE = [regex]::Match([string](StepOut "remote_pane_list"), '"pane_id"\s*:\s*"([^"]+)"').Groups[1].Value
  Step "remote_input_run" @('pane', 'run', $OP, "Write-Output ('OG_REMOTE_' + (6*7))") | Out-Null
  if ($RPANE -and (RStep "remote_input" "win" @('pane', 'wait-output', $RPANE, '--match', 'OG_REMOTE_42', '--timeout', '60000') 70)) {
    Check "remote_input" "pass" "command typed into the local client ran in a shell on the remote"
  } else { Check "remote_input" "fail" "command typed into the local client did not reach the remote shell" }
} else {
  Check "remote_session_view" "fail" "not reached: remote server not running"
  Check "remote_input" "fail" "not reached: remote server not running"
}
Step "remote_override_read" @('pane', 'read', $OP, '--lines', '40') | Out-Null
RStep "remote_server_stop" "win" @('server', 'stop') 30 | Out-Null
[Environment]::SetEnvironmentVariable('Path', $UserPath, 'User')

# --- shutdown -----------------------------------------------------------------
Phase "shutdown"
Snapshot "final" $server.Id
Step "server_stop" @('server', 'stop') | Out-Null
if (-not $server.WaitForExit(10000)) { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue }
Set-Content (Join-Path $OUT "steps\server.rc") $server.ExitCode
Phase "done"

# --- files written under the fresh user directories ----------------------------
Get-ChildItem -Recurse -File -Force $H -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $start } |
  ForEach-Object { "f {0} {1}" -f $_.Length, $_.FullName } | Sort-Object | Set-Content (Join-Path $OUT "files-changed.txt")

# --- event logs -----------------------------------------------------------------
Start-Sleep -Seconds 3
$events = New-Object System.Collections.Generic.List[string]
function Export($filter, [string]$log) {
  foreach ($e in Get-WinEvent -FilterHashtable $filter -MaxEvents 500000 -ErrorAction SilentlyContinue) {
    $x = [xml]$e.ToXml(); $data = [ordered]@{}
    foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = $d.'#text' } }
    $events.Add(([ordered]@{ log = $log; id = $e.Id; time = $e.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ"); pid = $e.ProcessId; data = $data } | ConvertTo-Json -Compress -Depth 4))
  }
}
Export @{ LogName = "Security"; Id = 4688, 5156, 5157; StartTime = $start.ToLocalTime() } "Security"
Export @{ LogName = "Microsoft-Windows-DNS-Client/Operational"; Id = 3006; StartTime = $start.ToLocalTime() } "DNS-Client"
[System.IO.File]::WriteAllLines((Join-Path $OUT "windows-events.jsonl"), $events)
exit 0
