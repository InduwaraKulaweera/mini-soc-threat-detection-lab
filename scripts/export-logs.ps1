# Exports the Security and Sysmon logs. Run as Administrator.
# Note: this combined script has not been tested; the individual wevtutil command was used in the lab.
$dir = "C:\SOC-Lab\evidence"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
wevtutil epl Security "$dir\security-$stamp.evtx"
wevtutil epl Microsoft-Windows-Sysmon/Operational "$dir\sysmon-$stamp.evtx"
Get-ChildItem $dir -Filter "*$stamp.evtx"
