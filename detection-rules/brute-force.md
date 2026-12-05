# Brute Force Detection Rule

## Overview

Automated detection of repeated failed authentication attempts using Splunk Cloud Platform.

## Detection Details

| Parameter | Value |
|---|---|
| Rule Name | SOC - Potential Brute Force |
| Category | Authentication Security |
| MITRE ATT&CK | T1110 - Brute Force |
| Severity | Medium |
| Threshold | 5 failed attempts |
| Search Window | 5 minutes |
| Detection Type | Scheduled Alert |
| Environment | SOC Lab |

## SPL Detection Query

```spl
index=main sourcetype="soc_auth_v2" "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as failed_attempts by src_ip
| where failed_attempts >= 5
| eval severity=if(failed_attempts>=10,"High","Medium")
```

## Alert Configuration

- Alert Type: Scheduled
- Target Cron Schedule: */5 * * * *
- Earliest Time: -6m@m
- Latest Time: -1m@m
- Trigger Condition: Number of Results > 0
- Trigger Mode: Once
- Action: Add to Triggered Alerts

## Validation Results

| Source IP | Failed Attempts | Expected Result |
|---|---:|---|
| 192.168.1.50 | 5 | Alert |
| 192.168.1.60 | 1 | No Alert |

The automated alert successfully triggered during controlled laboratory testing on December 5, 2026.

## Recommended Investigation

1. Review authentication events.
2. Identify the affected account and endpoint.
3. Check for successful logins following failed attempts.
4. Investigate the source IP.
5. Escalate suspicious activity according to SOC procedures.

## Potential False Positives

- Incorrect passwords
- Misconfigured applications
- Expired credentials
- Shared source IP addresses

## Limitations

This rule uses simplified synthetic authentication logs and educational thresholds. Production deployment requires accurate event timestamps, account-level correlation, scheduling verification and false-positive tuning.

## Reference

https://attack.mitre.org/techniques/T1110/
