# Mini SOC: Windows Threat Detection and Investigation Lab

A beginner home lab for collecting Windows security events, writing detection rules, investigating alerts and documenting the results.

## Objectives

- Collect process and security events on one Windows 11 machine.
- Run safe test activity and find the evidence it leaves.
- Detect that activity with custom Sigma-style rules in Hayabusa.
- Investigate alerts, including false positives, and write incident reports.

## Technologies

Windows 11 Home, Sysmon, Windows Security auditing, PowerShell, Hayabusa 4.5.0, Sigma-style YAML rules, MITRE ATT&CK.

## Architecture

![Lab workflow](docs/architecture.png)

Logs are exported to `.evtx` files and scanned manually. There is no SIEM or real-time alerting in this phase.

## Detection scenarios

| Scenario | Event | ATT&CK | Rule | Report |
|---|---|---|---|---|
| Scheduled task creation | Security 4698 | T1053.005 | [rule](detections/sigma/scheduled-task-creation.yml) | [IR-001](reports/IR-001-scheduled-task.md) |
| Multiple failed logons | Security 4625 | T1110 | [rule](detections/sigma/failed-logins.yml) | [IR-002](reports/IR-002-authentication.md) |
| Local account creation | Security 4720 | T1136.001 | [rule](detections/sigma/local-account-creation.yml) | [IR-003](reports/IR-003-account-creation.md) |
| Encoded PowerShell | Sysmon 1 | T1059.001, T1027.010 | [rule](detections/sigma/suspicious-powershell.yml) | [IR-004](reports/IR-004-powershell.md) |

## Highlight: false positive investigation

The first failed logon rule produced 28 alerts. One was the planned test. The other 27 matched a logon pattern from browsers and a desktop app that is consistent with a blank password check. The investigation also found that the local account had no password, which was then fixed by setting one. After narrow tuning, a scan of a preserved log produced one alert: the test. Details and limitations are in [IR-002](reports/IR-002-authentication.md).

## Getting started

1. Follow the [setup guide](docs/setup-guide.md).
2. Run the [test cases](tests/test-cases.md) on a machine you own.
3. Compare your alerts with the [detection matrix](docs/detection-matrix.md).
4. Triage with the [incident response playbook](docs/incident-response-playbook.md).

## Repository layout

| Folder | Content |
|---|---|
| `detections/sigma/` | Four custom detection rules |
| `reports/` | Four incident reports |
| `docs/` | Setup guide, detection matrix, playbook, diagram |
| `tests/` | Test steps and results |
| `scripts/` | Helper script for export and scanning |
| `evidence/sample-output/` | Sanitized excerpts of detection results |

## Screenshots

### Scheduled task detection
![Scheduled task alert](evidence/screenshots/01-scheduled-task.png)

### Failed logon tuning
![Failed logon tuning](evidence/screenshots/02-failed-logins.png)

### Account creation detection
![Account creation alert](evidence/screenshots/03-account-creation.png)

### Encoded PowerShell detection
![PowerShell alert](evidence/screenshots/04-powershell.png)

### Hayabusa scan summary
![Scan summary](evidence/screenshots/05-hayabusa-summary.png)

## Limitations

- One endpoint, manual log export and scanning.
- Rules were validated against a small number of planned tests.
- Several rules match legitimate activity and need context.

## Future improvements

- Add a Linux endpoint using authentication logs.
- Add centralized collection and a dashboard (for example Wazuh) on suitable hardware.
- Measure false positives over a longer period.

## Privacy

Raw event logs are not published. Host names, user names and identifiers are replaced in reports and sample output.

## AI assistance

Rules, synthetic tests and report drafts were prepared with AI assistance. The lab activity and Windows scans were run by the author.
