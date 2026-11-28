# IR-001: Scheduled Task Creation

| Field | Value |
|---|---|
| Date | 2026-11-27 |
| Event time | 13:02:09 (UTC+05:30) / 07:32:09 UTC |
| Severity | Informational |
| Classification | Benign: authorised lab simulation |
| Status | Closed |
| MITRE ATT&CK | T1053.005 (Scheduled Task) |
| Host / User | `<HOST>` / `<USER>` |

## 1. Summary

A scheduled task named `\SOCLab-TestTask` was created from a PowerShell session using `schtasks.exe`. This was a planned test of Windows task-creation logging. The task action was `cmd.exe /c exit`, which makes no intended system change.

## 2. Data sources

- Windows Security log, Event ID 4698 (a scheduled task was created)
- Sysmon Operational log, Event ID 1 (process creation)

## 3. Evidence

### Security Event 4698

| Field | Value |
|---|---|
| Task name | `\SOCLab-TestTask` |
| Account | `<HOST>\<USER>` |
| Command | `cmd.exe` |
| Arguments | `/c exit` |
| Trigger | Once, 2026-11-27 23:59 |
| Run level | LeastPrivilege |
| Logon type | InteractiveToken |
| Hidden | false |
| Client process ID | 7560 |
| Parent process ID | 22092 |

### Sysmon Event 1

| Field | Value |
|---|---|
| Image | `C:\Windows\System32\schtasks.exe` |
| Command line | `schtasks.exe /create /tn SOCLab-TestTask /tr "cmd.exe /c exit" /sc once /st 23:59` |
| Process ID | 7560 |
| Parent image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Parent process ID | 22092 |
| Integrity level | High |
| SHA256 | `020F91505129B8CCB2375D9967503C6F05C1C800F7094A7B7F74D37C9D5C185E` |

## 4. Correlation

| Link | Security 4698 | Sysmon 1 | Match |
|---|---|---|---|
| Time (local, to the second) | 13:02:09 | 13:02:09 | Yes |
| Process ID | Client process 7560 | Process 7560 | Yes |
| Parent process ID | 22092 | 22092 | Yes |
| Logon session | `<LOGON_ID>` | `<LOGON_ID>` | Yes (compared before redaction) |
| Task name | `\SOCLab-TestTask` | `SOCLab-TestTask` | Yes |

**Process chain:** `powershell.exe` (22092) → `schtasks.exe` (7560) → task `\SOCLab-TestTask` registered

## 5. Detection validation

The custom rule `scheduled-task-creation.yml` was run with Hayabusa 4.5.0 against an exported copy of the Security log on 2026-11-27.

| Item | Result |
|---|---|
| Rule title | SOCLab Scheduled Task Created |
| Rule level | low |
| Matching logic | Channel `Security`, Event ID 4698 |
| Events scanned | 32,572 |
| Events matched | 1 |
| Matched event time | 2026-11-27 13:02:09.662 (UTC+05:30) |
| Alert details | `Task: \SOCLab-TestTask - User: <USER>` |

**Result:** the rule detected the test task. The one match corresponds to the activity described above.

**Coverage:** the rule matches any task creation recorded as Event ID 4698. It does not judge whether a task is malicious, and it does not match task updates (Event ID 4702).

## 6. Analysis

**Why this activity can be suspicious**

- Scheduled tasks can be used to keep access to a system or run code later.
- The task was created from PowerShell in a high-integrity session.
- The task was placed in the root of the Task Scheduler Library.

**Why it is assessed as benign**

- It was a planned test run by the lab owner.
- The action only starts `cmd.exe` and exits.
- The task is not hidden and is set to run with least privilege.

## 7. Response

The test task was deleted with `schtasks /delete`, which reported success. Security Event ID 4699 (a scheduled task was deleted) for this task was recorded at 13:04:16 (UTC+05:30), about two minutes after creation and before the 23:59 trigger time. No containment was required.

For an unexplained task in a real environment:

1. Confirm with the user or administrator whether the task was expected.
2. Inspect the command, arguments, trigger and run-as account.
3. Review the parent process and other activity in the same logon session.
4. Preserve the task XML and logs before removing the task.
5. Escalate and consider isolating the host if malicious activity is confirmed.

## 8. False positives

Software installers, updaters, backup tools and administrators create scheduled tasks during normal work. A task-creation alert needs context before it is treated as malicious.

## 9. Limitations

- Single host. Log queries and the Hayabusa scan were run manually, with no real-time alerting.
- Event ID 4698 depends on the Other Object Access Events audit setting, which was set during this lab session. The single match does not show how noisy the rule would be over normal use.
- The Task Scheduler operational log was not reviewed for execution history.
