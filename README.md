# Splunk SOC Security Lab

## Project Overview

A hands-on Security Operations Center (SOC) laboratory focused on security monitoring, threat detection, log analysis, and incident investigation using Splunk Cloud Platform.

This project demonstrates practical skills relevant to a Junior SOC Analyst role.

## Technologies & Tools

- Splunk Cloud Platform
- Search Processing Language (SPL)
- Windows Security Logs
- JSON Log Analysis
- MITRE ATT&CK Framework
- OTRF Security Datasets

## Implemented Features

- Security log ingestion and indexing
- Custom source type configuration
- Field extraction using regular expressions
- Failed authentication analysis
- Potential brute-force detection
- Scheduled security alerts
- Automated alert validation
- Security dashboard with seven visualizations
- Windows incident investigation
- Basic threat hunting
- Incident reporting and response recommendations

## SOC Security Dashboard

The dashboard includes:

- Total Security Events
- Failed Logins
- Successful Logins
- Top Failed Login Sources
- Potential Threats
- Authentication Distribution
- Authentication Timeline

## Automated Threat Detection

A scheduled detection rule was configured to identify five or more failed authentication attempts from a single IP address within a five-minute search window.

The alert was successfully triggered using controlled test data.

## Windows Incident Investigation

A simulated account compromise scenario was investigated, involving:

- Multiple failed authentication attempts
- Successful administrator login
- Special privilege assignment
- PowerShell execution
- Suspicious account creation
- Security audit log clearing

The investigation included timeline reconstruction, severity assessment, MITRE ATT&CK mapping, and response recommendations.

## Security Dataset Analysis

Successfully ingested 6,563 Windows laboratory events from the OTRF Security Datasets project.

Further investigation and detection development are in progress.

## Skills Demonstrated

- SIEM Operations
- SPL Fundamentals
- Security Monitoring
- Alert Triage
- Detection Engineering
- Log Analysis
- Threat Hunting
- Incident Investigation
- Security Visualization
- Incident Documentation

## Disclaimer

This project was developed for educational purposes using synthetic security logs and publicly available laboratory datasets. All investigations were performed in a controlled environment.

## Career Focus

Aspiring SOC Analyst and BMIS student developing practical cybersecurity skills, with a long-term focus on Cloud Security.
## Project Screenshots

### SOC Security Monitoring Dashboard

Seven visualizations for authentication monitoring and potential threat detection.

![SOC Dashboard](screenshots/soc-dashboard.png)

### Automated Brute Force Detection

Successfully triggered scheduled security alert during controlled laboratory testing.

![Triggered Alert](screenshots/triggered-alert.png)

### Windows Incident Investigation

Timeline reconstruction of a simulated account compromise using Windows security events.

![Incident Investigation](screenshots/incident-investigation.png)

### Security Dataset Analysis

Ingestion and initial classification of 6,563 Windows laboratory events from OTRF Security Datasets.

![Dataset Analysis](screenshots/dataset-analysis.png)

## Dataset Reference

- [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets)
- [MITRE ATT&CK](https://attack.mitre.org/)

