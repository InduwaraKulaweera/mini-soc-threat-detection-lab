# Test cases

Run only on a machine you own or are authorised to test.

## Windows tests

| ID | Action | Expected evidence |
|---|---|---|
| TC-01 | `schtasks /create /tn "SOCLab-TestTask" /tr "cmd.exe /c exit" /sc once /st 23:59`, then `schtasks /delete /tn "SOCLab-TestTask" /f` | 4698, 4699 |
| TC-02 | `runas /user:soclab-nouser cmd.exe` three times with a made-up password | Three 4625, one correlation alert |
| TC-03 | Create a disabled test account with `New-LocalUser`, then `Remove-LocalUser` | 4720, 4726 |
| TC-04 | Run a text-printing command through `powershell.exe -NoProfile -EncodedCommand` | Sysmon 1 |

For TC-02, use a user name that does not exist so that no real account is locked.

## Synthetic rule tests

Run with Hayabusa 4.3.0 on Linux using hand-written JSON events. These check rule logic, not Windows log collection.

| Rule | Cases that alert | Cases that do not alert |
|---|---|---|
| Scheduled task | 4698 | 4699 |
| Failed logons | Non-existent user, wrong password, other folder, other process, network logon | Chrome, Edge and ChatGPT probe patterns; two failures; failures 10 minutes apart; three different users |
| Local account | 4720 | 4726, 4722 |
| Encoded PowerShell | `-EncodedCommand`, `-enc`, `-e`, `-EC`, `/enc`, renamed binary | `-ExecutionPolicy`, `-ep`, `-Command`, unrelated tool with `-e` |

All 26 cases listed above passed when re-run against the final rule files.
