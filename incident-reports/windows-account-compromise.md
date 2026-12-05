# Windows Account Compromise Investigation

## Incident Information

| Field | Details |
|---|---|
| Incident ID | SOC-2026-001 |
| Date | December 5, 2026 |
| Severity | High |
| Environment | Splunk SOC Lab |
| Incident Type | Suspected Account Compromise |
| Status | Investigation Completed - Lab Scenario |

## Executive Summary

A series of failed authentication attempts was followed by a successful administrator login on a simulated finance workstation.

Subsequent events included special privilege assignment, PowerShell execution, account creation, and security audit log clearing.

The observed sequence indicates a potential account compromise requiring escalation and further investigation.

## Investigation Evidence

| Indicator | Value |
|---|---|
| Suspicious Source IP | 192.168.1.50 |
| Affected Host | PC-FINANCE |
| Target Account | admin |
| Created Account | backup_admin |
| Observed Process | powershell.exe |
| Failed Login Attempts | 5 |

## Incident Timeline

| Time | Event ID | Activity |
|---|---|---|
| 10:01:15-10:01:35 | 4625 | Five failed login attempts |
| 10:02:00 | 4624 | Successful administrator login |
| 10:02:01 | 4672 | Special privileges assigned |
| 10:03:15 | 4688 | PowerShell execution |
| 10:04:30 | 4720 | New account created |
| 10:05:10 | 1102 | Security audit log cleared |

## Investigation Methodology

- Security event classification
- Authentication failure analysis
- Source IP extraction
- Account activity investigation
- Event correlation
- Timeline reconstruction
- MITRE ATT&CK mapping

## Recommended Incident Response

1. Escalate the incident to SOC Level 2.
2. Preserve available evidence and security logs.
3. Request isolation of the affected endpoint.
4. Investigate the administrator account and newly created account.
5. Review related authentication activity across other endpoints.
6. Verify the scope of potential compromise.

## Conclusion

The combination of repeated authentication failures, a successful login, account creation, and audit log clearing represents a high-priority suspicious sequence.

Unauthorized access cannot be conclusively confirmed from the available evidence alone.

## Disclaimer

This investigation was performed using synthetic Windows security events in an educational Splunk laboratory. No production systems were affected.
