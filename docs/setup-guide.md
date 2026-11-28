# Setup guide

Tested on Windows 11 Home, version 26H2 (build 26300.10075). Use an Administrator PowerShell window.

## 1. Create folders

```powershell
New-Item -ItemType Directory -Force -Path C:\SOC-Lab\logs, C:\SOC-Lab\evidence, C:\SOC-Lab\reports, C:\SOC-Lab\tools
```

## 2. Enable and install Sysmon

```powershell
Get-Service sysmon*
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
sysmon -i
```

If a Sysmon service already exists, review that installation before changing it.

## 3. Apply a configuration

This lab used the [SwiftOnSecurity configuration](https://github.com/SwiftOnSecurity/sysmon-config).

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "C:\SOC-Lab\tools\sysmonconfig.xml" -UseBasicParsing
sysmon -c C:\SOC-Lab\tools\sysmonconfig.xml
```

## 4. Enable auditing

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable
auditpol /set /subcategory:"User Account Management" /success:enable
```

## 5. Install Hayabusa

Download the Windows x64 package from the [official releases](https://github.com/Yamato-Security/hayabusa/releases) and extract it to `C:\SOC-Lab\tools\hayabusa`.

## 6. Add the rules and scan

Copy the files in `detections/sigma/` to `C:\SOC-Lab\tools`. Export a log and scan it:

```powershell
wevtutil epl Security C:\SOC-Lab\evidence\security.evtx /ow:true
$h = Get-ChildItem C:\SOC-Lab\tools\hayabusa -Filter 'hayabusa*.exe' -Recurse | Select-Object -First 1
Set-Location $h.DirectoryName
& $h.FullName dfir-timeline -f C:\SOC-Lab\evidence\security.evtx -r C:\SOC-Lab\tools\scheduled-task-creation.yml -o C:\SOC-Lab\reports\task-detection.csv -w -C
```

For the PowerShell rule, export `Microsoft-Windows-Sysmon/Operational` instead of `Security`.
