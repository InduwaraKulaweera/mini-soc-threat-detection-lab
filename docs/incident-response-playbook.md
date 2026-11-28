# Incident response playbook

## Common triage

1. Record the alert time, rule, host and user.
2. Preserve a copy of the relevant event log.
3. Read the full event, not only the alert title.
4. Check whether the activity was expected.
5. Look for related events before and after.
6. Classify: malicious, benign, false positive or inconclusive.
7. Record evidence, actions and open questions.

## By alert

| Alert | Check first | Possible response if unauthorised |
|---|---|---|
| Scheduled task created | Task command, arguments, trigger, creator | Preserve task XML, disable or remove the task |
| Multiple failed logons | Logon type, SubStatus, process, source IP, later successful logon (4624) | Block the source, reset the password |
| Local account created | Creator, group changes (4732), logons (4624) | Disable the account, review the creator's session |
| Encoded PowerShell | Decoded command, parent process, child processes, network activity | Stop the process, isolate the host |

Escalate when there is evidence of compromise or when the activity cannot be explained.
