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

| **Technology**     | **Purpose**                                       |
| ------------------ | ------------------------------------------------- |
| Splunk Enterprise  | SIEM, log analysis, detection, and alerting       |
| Windows            | Endpoint monitoring and security event generation |
| Sysmon             | Detailed endpoint activity monitoring             |
| PowerShell         | System administration, testing, and automation    |
| Linux              | Supporting laboratory environment                 |
| Windows Event Logs | Security event collection and investigation       |

## Detection Scenarios

The laboratory includes the following detection scenarios:

| **#** | **Detection Scenario**                          | **Status**              |
| ----- | ----------------------------------------------- | ----------------------- |
| 01    | Multiple Failed Network Logons                  | Completed and validated |
| 02    | Successful Login After Multiple Failed Attempts | Completed and validated |
| 03    | Suspicious PowerShell Execution                 | Completed and validated |
| 04    | Potential Privilege Escalation                  | Completed and validated |
| 05    | Suspicious Network Connections                  | Planned                 |

## Completed Detection Scenarios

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

**Technical documentation:** [Failed Login Detection](Detection-Rules/01-Failed-Login-Detection.md)

### 02 – Successful Login After Multiple Failed Attempts

Implemented and validated a Splunk detection rule designed to identify successful Windows network logons preceded by at least three failed authentication attempts within a five-minute sliding time window.

**Detection characteristics:**

- Windows Security Event ID 4625 (Failed Logon).
- Windows Security Event ID 4624 (Successful Logon).
- Network logon monitoring (Logon Type 3).
- Correlation based on the same user account, source IP address, destination host, and logon type.
- Five-minute sliding time window using SPL `streamstats`.
- Positive and negative controlled testing.
- Multi-account correlation validation.
- Scheduled Splunk alert execution.
- Five-minute alert throttling.

The detection was tested using three dedicated laboratory accounts. Splunk successfully identified accounts with three failed authentication attempts followed by a successful logon while excluding the account that did not meet the detection threshold.

**Technical documentation:** [Successful Login After Failed Attempts](Detection-Rules/02-Successful-Login-After-Failed-Attempts.md)

### 03 – Suspicious PowerShell Execution

Implemented and validated a detection scenario focused on identifying potentially suspicious PowerShell process execution through Sysmon telemetry and Splunk.

**Detection characteristics:**

- Sysmon Event ID 1 (Process Creation).
- PowerShell process identification.
- Analysis of suspicious command-line execution patterns.
- Examination of process attributes and parent-child relationships.
- Investigation of process execution details.
- Controlled testing and detection validation.

The scenario demonstrates the use of endpoint telemetry and SPL-based analysis to identify and investigate potentially suspicious PowerShell activity.

### 04 – Potential Privilege Escalation

Implemented and validated a Splunk detection rule designed to identify modifications to the local Windows Administrators group that may indicate unauthorized privilege escalation.

**Detection characteristics:**

- Windows Security Event ID 4732 (A member was added to a security-enabled local group).
- Monitoring of local Administrators group membership changes.
- Identification of the account performing the modification.
- Identification of the account added to the privileged group.
- Filtering based on the built-in Administrators group SID.
- Positive and negative controlled testing.
- Scheduled Splunk alert execution.
- High severity classification.

The detection was tested using a dedicated standard local account. The account was temporarily added to the local Administrators group to simulate a privilege escalation scenario.

Splunk successfully detected the modification, identified the responsible account and the added member, and generated the scheduled security alert.

A negative test involving a non-privileged local group confirmed that the detection excluded modifications outside the targeted Administrators group.

**Technical documentation:** [Potential Privilege Escalation](Detection-Rules/04-Potential-Privilege-Escalation.md)

## Project Status

**In Progress**

The Splunk SOC Home Lab has been deployed, and four detection scenarios have been successfully implemented and validated:

- Multiple Failed Network Logons.
- Successful Login After Multiple Failed Attempts.
- Suspicious PowerShell Execution.
- Potential Privilege Escalation.

Additional detection scenarios, investigations, dashboards, and technical documentation will be developed progressively.

## Documentation and Evidence

Technical documentation, SPL detection queries, investigation reports, and screenshots are maintained in their respective project folders.

Each completed detection scenario includes its detection logic, testing methodology, validation results, and supporting technical evidence.

