# Detection matrix

Results are from scans on the lab machine with Hayabusa 4.5.0.

| Rule | Level | Logic | Events scanned | Alerts | Known gaps |
|---|---|---|---|---|---|
| Scheduled task created | low | Security 4698 | 32,572 | 1 (test) | Task updates (4702) not matched |
| Multiple failed logons (tuned) | medium | 3 or more 4625 per target user in 5 minutes, with probe exclusion | 32,374 | 1 (test) | Password spraying; attempts matching the exclusion |
| Local account created | medium | Security 4720 | 32,363 | 1 (test) | Enablement, group changes and use |
| Encoded PowerShell | medium | Sysmon 1, PowerShell with encoded command parameter | 20,232 | 1 (test) | Other dash characters; encoding inside scripts |

Alert counts describe these exported logs only. They are not a measure of false positive rates.
