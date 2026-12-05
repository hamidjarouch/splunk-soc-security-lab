# SPL Query Library

Practical Splunk Search Processing Language (SPL) queries developed during SOC laboratory exercises.

## 01 - Basic Event Search

```spl
index=main sourcetype="soc_auth_v2"
```

Retrieves authentication events.

## 02 - Total Event Count

```spl
index=main sourcetype="soc_auth_v2"
| stats count
```

Counts all authentication events.

## 03 - Failed Authentication

```spl
index=main sourcetype="soc_auth_v2" "Failed password"
| stats count
```

Counts failed login attempts.

## 04 - Successful Authentication

```spl
index=main sourcetype="soc_auth_v2" "Login successful"
| stats count
```

Counts successful login attempts.

## 05 - IP Address Extraction

```spl
index=main sourcetype="soc_auth_v2"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| table _time src_ip _raw
```

Extracts source IP addresses from authentication logs.

## 06 - Failed Logins by Source IP

```spl
index=main sourcetype="soc_auth_v2" "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as failed_attempts by src_ip
| sort - failed_attempts
```

Identifies sources with repeated authentication failures.

## 07 - Potential Brute Force Detection

```spl
index=main sourcetype="soc_auth_v2" "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| bin _time span=5m
| stats count as failed_attempts by _time src_ip
| where failed_attempts >= 5
| eval severity=if(failed_attempts>=10,"High","Medium")
```

Detects potential brute-force activity using fixed five-minute intervals and educational thresholds.

## 08 - Windows Event Classification

```spl
index=main sourcetype="soc_windows_logs"
| rex "EventID=(?<event_id>\d+)"
| stats count by event_id
| sort - count
```

Classifies simulated Windows security events.

## 09 - Account Compromise Investigation

```spl
index=main sourcetype="soc_windows_logs" "user=admin"
| rex "EventID=(?<event_id>\d+)"
| rex "src_ip=(?<src_ip>\S+)"
| where event_id=4624 OR event_id=4625
| table _time src_ip event_id _raw
| sort 0 _time
```

Investigates successful logins following authentication failures.

## 10 - Suspicious Account Creation

```spl
index=main sourcetype="soc_windows_logs" "EventID=4720"
| rex "\buser=(?<creator>\S+)"
| rex "new_user=(?<created_account>\S+)"
| table _time creator created_account
```

Identifies newly created accounts.

## 11 - Security Audit Log Clearing

```spl
index=main sourcetype="soc_windows_logs" "EventID=1102"
| table _time _raw
```

Searches for security audit log clearing events.

## 12 - Incident Timeline

```spl
index=main sourcetype="soc_windows_logs"
| rex "host=(?<computer>\S+)"
| where computer="PC-FINANCE"
| table _time _raw
| sort 0 _time
```

Reconstructs the incident timeline for the affected computer.

## 13 - JSON Security Dataset Analysis

```spl
index=main host="OTRF-LAB"
| spath
| stats count by EventID
| sort - count
```

Classifies events from the imported Windows laboratory dataset.

## SPL Quick Reference

| Command | Purpose |
|---|---|
| search | Filter events |
| stats | Calculate statistics |
| count | Count events |
| rex | Extract fields using regex |
| spath | Extract structured JSON fields |
| table | Display selected fields |
| where | Apply conditions |
| eval | Create calculated fields |
| sort | Sort results |
| bin | Group values into intervals |
| timechart | Create time-based statistics |

## Limitations

Queries were developed for educational datasets. Production detection rules require additional validation, accurate timestamps, environmental context and false-positive tuning.
