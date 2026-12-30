# Project 01 – Splunk SOC Home Lab

## Project Overview

This project focuses on building and operating a practical Security Operations Center (SOC) laboratory using Splunk Enterprise, Windows, Sysmon, Linux, and PowerShell.

The objective is to develop hands-on skills in security monitoring, log collection, detection engineering, event correlation, alert management, and incident investigation.

The lab simulates security monitoring scenarios commonly encountered in a Security Operations Center environment.

## Project Objectives

- Deploy and configure a Splunk SIEM environment.
- Collect and analyze Windows Security Event Logs.
- Integrate Sysmon for endpoint activity monitoring.
- Develop and test SPL detection queries.
- Monitor suspicious authentication and process execution activities.
- Configure scheduled security alerts and alert suppression.
- Investigate suspicious events and document findings.
- Develop practical SOC monitoring and incident response skills.

## Technologies and Tools

| Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM, log analysis, detection, and alerting |
| Windows | Endpoint monitoring and security event generation |
| Sysmon | Detailed endpoint activity monitoring |
| PowerShell | System administration, testing, and automation |
| Linux | Supporting laboratory environment |
| Windows Event Logs | Security event collection and investigation |

## Detection Scenarios

The laboratory includes the following detection scenarios:

| # | Detection Scenario | Status |
|---|---|---|
| 01 | Multiple Failed Network Logons | Completed and validated |
| 02 | Successful Login After Multiple Failed Attempts | Planned |
| 03 | Suspicious PowerShell Execution | Completed and validated |
| 04 | Potential Privilege Escalation | Planned |
| 05 | Suspicious Network Connections | Planned |

## Completed Detection Scenario

### 01 – Multiple Failed Network Logons

Implemented and validated a Splunk detection rule designed to identify repeated failed network authentication attempts against the same account.

**Detection characteristics:**

- Windows Security Event ID 4625.
- Network logon monitoring (Logon Type 3).
- Three or more failed attempts within a five-minute time bucket.
- SPL-based event extraction, normalization, and correlation.
- Scheduled Splunk alert execution.
- Medium severity classification.
- Five-minute alert throttling.

The detection was tested using controlled authentication failures against a dedicated laboratory account.

Windows generated the failed authentication events, Splunk successfully collected and correlated them, and the scheduled alert was confirmed to trigger.

**Technical documentation:** [Failed Login Detection](Detection-Rules/Failed-Login-Detection.md)

## Project Structure

```text
01-Splunk-SOC-Lab/
├── README.md
├── Detection-Rules/
│   └── Failed-Login-Detection.md
├── Investigations/
├── Screenshots/
└── Architecture/
```

## Skills Demonstrated

- SIEM deployment and configuration.
- Windows Security Event Log analysis.
- Sysmon endpoint monitoring.
- SPL query development.
- Authentication failure detection.
- Event correlation and aggregation.
- Scheduled alert configuration.
- Alert throttling and validation.
- PowerShell-based security testing.
- Security monitoring and detection engineering.

## Project Status

**In Progress**

The Splunk SOC Home Lab has been deployed and the first authentication failure detection scenario has been successfully implemented and validated.

Additional detection scenarios, investigations, dashboards, and technical documentation will be developed progressively.

## Documentation and Evidence

Technical documentation, SPL detection queries, investigation reports, and screenshots are maintained in their respective project folders.

Each completed detection scenario will include its detection logic, testing methodology, validation results, and supporting technical evidence.

