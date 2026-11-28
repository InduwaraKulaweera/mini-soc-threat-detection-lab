# IR-002: Multiple Failed Logons

| Field | Value |
|---|---|
| Date | 2026-11-27 |
| Host / User | `<HOST>` / `<USER>` |
| Initial alert level | Medium |
| Classification | 27 alerts: false positive. 1 alert: authorised lab simulation |
| Status | Alert investigation closed. Password set on 2026-11-28. Follow-up checks completed |
| MITRE ATT&CK | T1110 (Brute Force): simulated only, no malicious activity identified |

All times are UTC+05:30.

## 1. Summary

A custom rule for three or more failed logons within five minutes produced 28 alerts. One was a planned test. The other 27 targeted the real local account. Investigation found a local logon pattern from Chrome, Edge and the ChatGPT desktop app that is consistent with a blank password check. No evidence of brute force was found. The investigation also found that the account had no password. This was confirmed and a password was set on 2026-11-28.

## 2. Data sources and tools

- Windows Security log, Event ID 4625 (an account failed to log on)
- Hayabusa 4.5.0 with custom correlation rule `failed-logins.yml`
- PowerShell: `Get-WinEvent`, `Get-LocalUser`, `Get-AuthenticodeSignature`, `Get-AppxPackage`

## 3. Initial detection

Rule: three or more Event ID 4625 for the same target user within five minutes. Scan run at 15:13 on an exported log (32,497 events).

| Target user | Alerts | Failed logons in alerts | Alert start times |
|---|---|---|---|
| `soclab-nouser` | 1 | 3 | 11-27 15:09:20 |
| `<USER>` | 27 | 119 | 11-25 16:26:38 to 11-27 13:21:56 |

18 of the alerts started on 11-26, including several between 00:34 and 03:05.

## 4. Test activity

`runas` was run three times with a non-existent user name and an incorrect password.

| Time | Target user | Logon type | Status | SubStatus |
|---|---|---|---|---|
| 15:09:20 | `soclab-nouser` | 2 | `0xc000006d` | `0xc0000064` |
| 15:09:32 | `soclab-nouser` | 2 | `0xc000006d` | `0xc0000064` |
| 15:09:42 | `soclab-nouser` | 2 | `0xc000006d` | `0xc0000064` |

`0xc0000064` indicates that the user name does not exist.

## 5. Investigation of `<USER>` failures

A security log copy was preserved (`security-IR002.evtx`). A query of the live log at about 19:48 returned 190 failures for `<USER>`. This is higher than the figure in section 3 because it includes all retained events, not only those inside alert windows, and was run later.

All 190 had logon type `2`, SubStatus `0xc000006e` (account restriction), logon process `Advapi` and no source IP.

| Process | Events |
|---|---|
| `C:\Users\<USER>\AppData\Local\Google\Chrome\Application\chrome.exe` | 144 |
| `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` | 40 |
| `...\WindowsApps\OpenAI.Codex_26.1120.6357.0_...\app\ChatGPT.exe` | 5 |
| `...\WindowsApps\OpenAI.Codex_26.1120.5083.0_...\app\ChatGPT.exe` | 1 |

## 6. Verification

| Check | Result |
|---|---|
| Chrome signature | Valid, signer Google LLC |
| Edge signature | Valid, signer Microsoft Corporation |
| `OpenAI.Codex` package (version 26.1120.6357.0) | SignatureKind: Store |
| Account source | Local |
| `PasswordRequired` | False |
| `PasswordLastSet` | Empty |

These checks describe the files and account at the time of checking. The older ChatGPT package version was not checked.

## 7. Analysis

[Chromium's source code](https://chromium.googlesource.com/chromium/src/+/master/chrome/browser/password_manager/password_manager_util_win.cc) includes a check that calls `LogonUser` for the current account with an empty password. It treats success or an account restriction error as a sign that the password is blank. The observed events are consistent with this behaviour.

| Hypothesis | Assessment |
|---|---|
| Remote password attack | Not supported: no source IP and no network logon type |
| Local password guessing | Not supported: no wrong-password SubStatus (`0xc000006a`) among these events |
| Application blank password check | Best explanation for the observed pattern |

**Not established**

- Edge and ChatGPT performing the same check is inferred from the matching event pattern. Their code was not reviewed.
- The reason for the high number of repeated checks was not identified.
- Only events still retained in the Security log were examined.

## 8. Security finding: account without a password (remediated)

At the time of investigation (2026-11-27), `PasswordRequired` was False, `PasswordLastSet` was empty and the logon failures returned an account restriction. On 2026-11-28 the account owner confirmed that no password was set.

- **Risk:** a person with physical access to the device may be able to sign in.
- **Remediation:** the owner set a password on the account.
- **Verification:** `Get-LocalUser` showed `PasswordLastSet` as 2026-11-28 13:26:30 (UTC+05:30).

### Follow-up after remediation

A live log query run at about 13:30 on 2026-11-28 covered events since 13:26:30.

| Time | Target user | Logon type | SubStatus | Process |
|---|---|---|---|---|
| 13:29:08 | `<USER>` | 2 | `0xc000006a` | Chrome |
| 13:29:23 | `<USER>` | 2 | `0xc000006a` | Edge |

- The SubStatus changed from `0xc000006e` to `0xc000006a` (wrong password). This fits the same empty-password check now running against an account that has a password. It is an interpretation based on the timing, process and code behaviour described in section 7.
- No ChatGPT app events appeared in this short period.
- Two events are below the threshold of three in five minutes. A third failure for the same user within that window would raise an alert.
- **Decision:** the exclusion was not widened, because excluding wrong-password results from these processes would reduce detection coverage.
- **Lockout policy** (`net accounts`): threshold 10, observation window 10 minutes, duration 10 minutes.
- **Lockout risk:** before the password was set, one alert window held 9 failures. If wrong-password results recur in similar bursts and reach 10 within the observation window, the account could be locked for 10 minutes. No lockout was examined or reported in this follow-up.
- **Open item at that time:** monitor how often these events recur and check for account lockout events (Event ID 4740).

### Second follow-up

A query run at about 21:52 on 2026-11-28 covered Event IDs 4625 and 4740 since 13:26:30.

| Time | Target user | SubStatus | Process |
|---|---|---|---|
| 13:29:08 | `<USER>` | `0xc000006a` | `chrome.exe` |
| 13:29:23 | `<USER>` | `0xc000006a` | `msedge.exe` |
| 14:46:49 | `<USER>` | `0xc000006a` | `svchost.exe` |
| 20:28:23 | `<USER>` | `0xc000006a` | `ChatGPT.exe` |

- No account lockout events (4740) were returned.
- No three failures fell within five minutes, so these events do not reach the correlation threshold.
- The ChatGPT app event also changed to `0xc000006a`. This fits the pattern seen with Chrome and Edge.

**The 14:46:49 event**

| Field | Value |
|---|---|
| Logon type | 2 (interactive) |
| Process path | `C:\Windows\System32\svchost.exe` |
| Logon process | `User32` |
| Source IP | `127.0.0.1` |

- **Assessment:** likely a wrong password entered at sign-in or unlock on this device. No remote source was indicated.
- **Owner statement:** does not remember mistyping the password, but had the laptop with them at the time.
- **Confidence:** not confirmed. The log does not show who typed the password, and a following successful logon (4624) was not examined.
- **Remaining risk:** over this period the events did not approach the lockout threshold of 10. This short period does not rule out later bursts.

## 9. Detection tuning

The base rule now excludes an event only when all of these are true:

- Logon type `2`
- SubStatus `0xc000006e`
- Source IP `-`
- Process path matches the listed Chrome, Edge or ChatGPT paths

### Synthetic tests (Hayabusa 4.3.0, Linux, three events per case)

| Case | Expected | Result |
|---|---|---|
| Chrome probe pattern | No alert | Pass |
| Edge probe pattern | No alert | Pass |
| ChatGPT probe pattern | No alert | Pass |
| Non-existent user | Alert | Pass |
| Wrong password from Chrome | Alert | Pass |
| `chrome.exe` in a different folder | Alert | Pass |
| Same SubStatus from another process | Alert | Pass |
| Network logon type | Alert | Pass |

### Result on the preserved log (Hayabusa 4.5.0)

32,374 events scanned, 1 alert: `soclab-nouser`, count 3, 15:09:20. This is the planned test. The initial and tuned scans used separate log exports, so their event totals differ.

## 10. Limitations

- A blank password attempt made through an excluded program with the same pattern would not alert.
- The Chrome path is inside a user-writable folder. A replaced file at that path would also be excluded, because the rule does not check signatures.
- Since the password was set, browser checks have returned `0xc000006a`, which is not excluded. Repeated checks could raise false positive alerts.
- The rule counts per target user, so attempts spread across many accounts (password spraying) may not alert.
- Single host, manual scans, no real-time alerting.

## 11. Lessons learned

- An alert count is not an attack count. Logon type, SubStatus, source and process were needed to judge these alerts.
- Tuning should be narrow and tested with cases that must still alert.
- Investigating a false positive can reveal a separate weakness.
