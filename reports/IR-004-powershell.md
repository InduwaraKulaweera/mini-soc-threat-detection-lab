# IR-004: Encoded PowerShell Command

| Field | Value |
|---|---|
| Date | 2026-11-27 (detection scan: 2026-11-28) |
| Event time | 20:59:33 (UTC+05:30) / 15:29:33 UTC |
| Alert level | Medium |
| Classification | Benign: authorised lab simulation |
| Status | Closed |
| MITRE ATT&CK | T1059.001 (PowerShell), T1027.010 (Command Obfuscation) |
| Host / User | `<HOST>` / `<USER>` |

## 1. Summary

PowerShell was started with the `-EncodedCommand` parameter from another PowerShell process. This was a planned test. The decoded command only prints a line of text.

## 2. Data sources and tools

- Sysmon Operational log, Event ID 1 (process creation)
- Hayabusa 4.5.0 with custom rule `suspicious-powershell.yml`

## 3. Evidence

| Field | Value |
|---|---|
| Image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Parent image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Parameters | `-NoProfile -EncodedCommand <Base64>` |

Base64 value:

```text
VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFMATwBDAEwAYQBiAC0AUABvAHcAZQByAFMAaABlAGwAbAAtAFQAZQBzAHQAJwA=
```

Decoded as UTF-16LE (decoded only, not executed during analysis):

```powershell
Write-Output 'SOCLab-PowerShell-Test'
```

The console output of the test showed `SOCLab-PowerShell-Test`.

## 4. Detection validation

| Item | Result |
|---|---|
| Rule title | SOCLab Encoded PowerShell Command |
| Events scanned | 20,232 |
| Log period | 11-27 12:17:03 to 11-28 12:28:29 (UTC+05:30) |
| Events matched | 1 |
| Matched event time | 11-27 20:59:33.950 |

**Result:** the rule detected the test command.

## 5. Analysis

**Why this activity can be suspicious**

- Encoding hides the command from a quick reading of the command line.
- One PowerShell process starting another with an encoded command deserves review.

**Why it is assessed as benign**

- It was a planned test run by the lab owner.
- The decoded content matches the test and only writes text.

## 6. Response

No containment was required. For an unexplained alert:

1. Decode the command without executing it.
2. Review the parent process, user and integrity level.
3. Check Sysmon for child processes, network connections and file creation from the same process GUID.
4. Preserve logs, then escalate and consider isolating the host if the content is malicious.

## 7. False positives

Management tools, installers and administrator scripts can use encoded commands.

## 8. Limitations

- User, integrity level and process IDs were not captured in the collected output.
- Parameters typed with other dash characters are not matched.
- Encoding done inside a script or with `-Command` is not matched.
- A script argument named `-e` passed through PowerShell may cause a false positive.
- Single host, manual scan, no real-time alerting.
