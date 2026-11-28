# IR-003: Local Account Creation

| Field | Value |
|---|---|
| Date | 2026-11-27 |
| Event time | 20:56:12 (UTC+05:30) / 15:26:12 UTC |
| Alert level | Medium |
| Classification | Benign: authorised lab simulation |
| Status | Closed |
| MITRE ATT&CK | T1136.001 (Create Account: Local Account) |
| Host / User | `<HOST>` / `<USER>` |

## 1. Summary

A local account named `soclab-test` was created in a disabled state and then removed. This was a planned test of account management logging.

## 2. Data sources and tools

- Windows Security log, Event ID 4720 (a user account was created)
- Windows Security log, Event ID 4726 (a user account was deleted)
- Hayabusa 4.5.0 with custom rule `local-account-creation.yml`

## 3. Test activity

```powershell
$pw = Read-Host -AsSecureString "Test password"
New-LocalUser -Name "soclab-test" -Password $pw -Disabled
Remove-LocalUser -Name "soclab-test"
```

## 4. Evidence

| Time | Event ID | Target account | Performed by |
|---|---|---|---|
| 20:56:12 | 4720 | `soclab-test` | `<USER>` |
| 20:56:12 | 4726 | `soclab-test` | `<USER>` |

The output of `New-LocalUser` showed `Enabled: False`.

## 5. Detection validation

| Item | Result |
|---|---|
| Rule title | SOCLab Local Account Created |
| Matching logic | Channel `Security`, Event ID 4720 |
| Events scanned | 32,363 |
| Events matched | 1 |
| Matched event time | 20:56:12.109 |
| Alert details | `NewUser: soclab-test - CreatedBy: <USER>` |

**Result:** the rule detected the test account creation.

A separate synthetic test (Hayabusa 4.3.0, Linux) raised an alert for Event ID 4720 and none for 4726 or 4722.

## 6. Analysis

**Why this activity can be suspicious**

- A new local account can give an attacker a way back into a system.
- Creation followed by quick deletion can indicate temporary use or an attempt to reduce traces.

**Why it is assessed as benign**

- It was a planned test run by the lab owner.
- The account was created disabled and removed within the same second shown in the log query.

## 7. Response

The test account was removed, confirmed by Event ID 4726. No containment was required.

For an unexplained account in a real environment:

1. Confirm whether an administrator authorised the account.
2. Identify who created it and review that logon session.
3. Check group membership changes, especially additions to Administrators (Event ID 4732).
4. Check for successful logons by the new account (Event ID 4624).
5. Preserve logs, then disable the account and escalate if it is unauthorised.

## 8. False positives

Administrators, device setup and some software installers create accounts legitimately.

## 9. Limitations

- The rule detects creation only. It does not show whether the account was enabled, used or given extra privileges.
- Group membership changes and logons by the test account were not examined.
- Process-level evidence from Sysmon was not collected for this test.
- Single host, manual scan, no real-time alerting.
