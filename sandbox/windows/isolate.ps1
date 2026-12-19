# Prepare a disposable Windows CI VM for OpenGuard's host executor.
#
# Run as administrator AFTER the toolchain is installed and BEFORE any
# untrusted code (build or program under test) runs. Never run this on a
# workstation: it turns off outbound networking for everything except the
# CI runner itself.
#
#   1. Windows Firewall: every profile on, inbound and outbound default
#      Block; every existing outbound Allow rule disabled; Allow rules only
#      for the CI runner's own processes and for DNS from the DNS client
#      service (the runner needs name resolution to report back).
#   2. Auditing: process creation with command lines (4688) and Windows
#      Filtering Platform connections (5156 permitted / 5157 blocked).
#   3. DNS client operational log on (3006: name queries with the caller).
#
# The engine re-checks the firewall state and dials out itself before it
# runs anything (internal/pipeline/hostiso.go).
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
if ($env:OPENGUARD_EPHEMERAL_HOST -ne "1") { throw "refusing: OPENGUARD_EPHEMERAL_HOST=1 is not set (this script is for disposable CI VMs only)" }

# 1. firewall
$runner = @()
# The CI runner, and the cloud VM agent that keeps the VM healthy.
foreach ($name in "Runner.Listener", "Runner.Worker", "Runner.PluginHost", "WindowsAzureGuestAgent", "WaAppAgent") {
  foreach ($p in Get-Process -Name $name -ErrorAction SilentlyContinue) { if ($p.Path) { $runner += $p.Path } }
}
# GitHub's hosted-runner agents: the job daemon (a randomly named copy under %TEMP%,
# e.g. provjobd.exe818280456): when it cannot connect, the runner loses
# contact with GitHub after roughly ten minutes and the job hangs.
# Its path comes with 8.3 short names (C:\Users\RUNNER~1\...), which the
# firewall rejects, so it is expanded first; the rule is best effort.
Add-Type -Namespace OG -Name Native -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint GetLongPathName(string s, System.Text.StringBuilder b, uint n);'
$daemons = @()
foreach ($p in Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like "provjobd*" -or $_.ProcessName -eq "hosted-compute-agent" }) {
  if ($p.Path) { $sb = New-Object System.Text.StringBuilder 1024; if ([OG.Native]::GetLongPathName($p.Path, $sb, 1024) -gt 0) { $daemons += $sb.ToString() } else { $daemons += $p.Path } }
}
$runner = @($runner | Sort-Object -Unique)
$daemons = @($daemons | Sort-Object -Unique)
Write-Host "allowed outbound: $(($runner + $daemons) -join ', ')"
if (-not ($runner | Where-Object { [IO.Path]::GetFileName($_) -like "Runner.*" })) { throw "CI runner processes not found; refusing to cut the network without keeping the runner connected" }
Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True | Disable-NetFirewallRule
foreach ($path in $runner) {
  New-NetFirewallRule -DisplayName "OpenGuard: CI runner $([IO.Path]::GetFileName($path))" -Direction Outbound -Action Allow -Program $path -Profile Any | Out-Null
}
foreach ($path in $daemons) {
  try {
    New-NetFirewallRule -DisplayName "OpenGuard: CI job daemon" -Direction Outbound -Action Allow -Program $path -Profile Any -ErrorAction Stop | Out-Null
  } catch {
    Write-Warning "could not allow the CI job daemon ($path): $($_.Exception.Message); a long job may lose contact with GitHub"
  }
}
$dns = @(Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses } | Sort-Object -Unique)
if ($dns.Count -gt 0) {
  $svchost = Join-Path $env:SystemRoot "System32\svchost.exe"
  New-NetFirewallRule -DisplayName "OpenGuard: DNS client service" -Direction Outbound -Action Allow -Program $svchost -Service Dnscache -Protocol UDP -RemotePort 53 -RemoteAddress $dns -Profile Any | Out-Null
  New-NetFirewallRule -DisplayName "OpenGuard: DNS client service (TCP)" -Direction Outbound -Action Allow -Program $svchost -Service Dnscache -Protocol TCP -RemotePort 53 -RemoteAddress $dns -Profile Any | Out-Null
}
# Microsoft Defender: no cloud lookups and no automatic sample submission
# (OpenGuard never uploads analysed files to an outside service), and no
# real-time scanning of the build and analysis directories. With the
# network blocked, each new executable otherwise waits for a cloud verdict
# that never comes, and a build that creates hundreds of them stalls.
try {
  Set-MpPreference -MAPSReporting Disabled -SubmitSamplesConsent NeverSend -ErrorAction Stop
  foreach ($d in @("$env:GITHUB_WORKSPACE\work", "$env:GITHUB_WORKSPACE\bin", "$((Get-Location).Drive.Root)og", "C:\og-tools")) { Add-MpPreference -ExclusionPath $d -ErrorAction Stop }
  Write-Host "Defender: cloud lookups and sample submission off; work directories excluded from real-time scanning"
} catch {
  Write-Warning "could not change Microsoft Defender settings: $($_.Exception.Message)"
}
Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block

# 2. auditing (subcategory GUIDs, independent of the display language)
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null   # Process Creation
auditpol /set /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null   # Filtering Platform Connection
New-Item -Force -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" | Out-Null
Set-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
wevtutil sl Security /ms:1073741824
# 3. DNS client log
wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true /q:true

# Evidence of the resulting state.
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize | Out-String | Write-Output
Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True | Select-Object DisplayName | Format-Table -AutoSize | Out-String | Write-Output
"Runner programs allowed: $($runner -join ', ')"
"DNS servers allowed for the Dnscache service: $($dns -join ', ')"
