# MITRE ATT&CK Mapping

## Overview

Mapping suspicious security events identified during the Splunk SOC laboratory investigation to relevant MITRE ATT&CK techniques.

## Technique Mapping

| Technique ID | Technique | Tactic | Lab Evidence |
|---|---|---|---|
| T1110 | Brute Force | Credential Access | Repeated failed logins - Event ID 4625 |
| T1078 | Valid Accounts | Initial Access | Successful administrator login - Event ID 4624 |
| T1059.001 | PowerShell | Execution | PowerShell process creation - Event ID 4688 |
| T1136 | Create Account | Persistence | Creation of backup_admin - Event ID 4720 |
| T1685.005 | Clear Windows Event Logs | Defense Impairment | Security audit log cleared - Event ID 1102 |

## Observed Indicators

- Source IP: 192.168.1.50
- Affected endpoint: PC-FINANCE
- Target account: admin
- Created account: backup_admin
- Observed process: powershell.exe

## Detection Opportunities

- Monitor repeated authentication failures.
- Correlate failed and successful authentication events.
- Review suspicious PowerShell activity.
- Monitor unexpected account creation.
- Investigate security audit log clearing.

## Assessment

The observed sequence is consistent with potential credential attacks, account abuse, execution, persistence and interference with security monitoring.

Individual events do not independently confirm malicious activity. Additional evidence and environmental context are required.

## Official References

- https://attack.mitre.org/techniques/T1110/
- https://attack.mitre.org/techniques/T1078/
- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1136/
- https://attack.mitre.org/techniques/T1685/005/

## Disclaimer

All findings are based on synthetic educational security logs. Technique mappings represent investigation hypotheses rather than confirmed malicious activity.
