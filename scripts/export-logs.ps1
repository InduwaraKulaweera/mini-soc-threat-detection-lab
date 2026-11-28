# Exports the Security and Sysmon logs. Run as Administrator.
# Tested on the lab machine on 2026-11-28: it exported both logs to timestamped files.
$dir = "C:\SOC-Lab\evidence"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
wevtutil epl Security "$dir\security-$stamp.evtx"
wevtutil epl Microsoft-Windows-Sysmon/Operational "$dir\sysmon-$stamp.evtx"
Get-ChildItem $dir -Filter "*$stamp.evtx"
