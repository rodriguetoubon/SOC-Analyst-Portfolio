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
- Build a centralized SOC monitoring dashboard.
- Develop practical SOC monitoring and incident investigation skills.

## Technologies and Tools

| Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM, log analysis, detection, and alerting |
| Windows | Endpoint monitoring and security event generation |
| Sysmon | Detailed endpoint activity monitoring |
| PowerShell | System administration, testing, and automation |
| Linux | Supporting laboratory environment |
| Windows Event Logs | Security event collection and investigation |
| SPL | Search Processing Language for detection and event correlation |

## SOC Home Lab Architecture

The SOC Home Lab is deployed in a virtualized environment using VMware Workstation.

The environment consists of two virtual machines:

- **Ubuntu Server:** Hosts Splunk Enterprise, responsible for log ingestion, indexing, security event analysis, detection, and alerting.
- **Windows Endpoint:** Generates Windows Security Event Logs and Sysmon telemetry. Splunk Universal Forwarder collects and forwards these logs to the Splunk server.

### Architecture Diagram

![Splunk SOC Home Lab Architecture](Architecture/Splunk%20SOC%20Home%20Lab%20Architecture.png)

### Log Collection and Data Flow

1. Windows Security Event Logs and Sysmon generate endpoint telemetry.
2. Splunk Universal Forwarder collects the relevant event logs.
3. Logs are forwarded to Ubuntu Server using TCP port `9997`.
4. Splunk Enterprise receives and indexes the incoming events.
5. SPL detection rules analyze the collected data and identify suspicious activities.
6. Scheduled alerts and the SOC monitoring dashboard support security monitoring and initial investigation.

### Architecture Components

| Component | Role |
|---|---|
| VMware Workstation | Virtualization platform |
| Ubuntu Server | Splunk Enterprise host |
| Splunk Enterprise | SIEM, log ingestion, indexing, detection, and alerting |
| Windows Endpoint | Monitored endpoint |
| Sysmon | Detailed endpoint telemetry collection |
| Splunk Universal Forwarder | Log collection and forwarding |
| TCP 9997 | Splunk receiving port |

### Monitoring and Detection Workflow

The architecture supports centralized security monitoring by collecting endpoint telemetry, analyzing security events, correlating suspicious activities, and generating alerts through Splunk Enterprise.

This environment provides a practical foundation for developing SOC Analyst skills in SIEM operations, detection engineering, security monitoring, and incident investigation.

## Detection Scenarios

The laboratory includes the following five implemented and validated detection scenarios:

| # | Detection Scenario | Status |
|---|---|---|
| 01 | Multiple Failed Network Logons | Completed and validated |
| 02 | Successful Login After Multiple Failed Attempts | Completed and validated |
| 03 | Suspicious PowerShell Execution | Completed and validated |
| 04 | Potential Privilege Escalation | Completed and validated |
| 05 | Suspicious Outbound Network Connections | Completed and validated |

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
- Detection of execution policy bypass attempts.
- Identification of encoded commands and hidden execution patterns.
- Detection of DownloadString-related command-line activity.
- Examination of process attributes and parent-child relationships.
- Controlled testing and detection validation.

The scenario demonstrates the use of endpoint telemetry and SPL-based analysis to identify and investigate potentially suspicious PowerShell activity.

**Technical documentation:** [Suspicious PowerShell Execution](Detection-Rules/03-Suspicious-PowerShell-Execution.md)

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

### 05 – Suspicious Outbound Network Connections

Implemented and validated a Splunk detection rule designed to identify outbound network connections using destination ports outside the established SOC Home Lab baseline.

**Detection characteristics:**

- Windows Filtering Platform Security Event ID 5156.
- Outbound network connection monitoring.
- Identification of destination ports outside the established port baseline.
- Extraction of destination IP addresses and associated processes.
- SPL-based filtering and event aggregation.
- Scheduled Splunk alert execution every minute.
- Five-minute search time range.
- Medium severity classification.
- Five-minute alert throttling.

The detection uses the following established laboratory port baseline:

`53, 67, 80, 137, 443, 5353, 5355, 8000, 9997`

Any outbound connection using a destination port outside this baseline is flagged for investigation.

A controlled PowerShell test was performed using:

```powershell
Test-NetConnection 1.1.1.1 -Port 4444
```

Splunk successfully identified the outbound network event and triggered the configured alert.

**Observed test results:**

- Destination IP: `1.1.1.1`
- Destination port: `4444`
- Initiating process: `powershell.exe`
- Direction: Outbound
- Source IP: `192.168.121.142`
- TCP connection test: Failed

The event was intentionally generated for laboratory validation and was not evidence of a malicious connection.

The detection demonstrates how deviations from an established network baseline can be identified and investigated. An unusual destination port alone does not establish malicious intent.

**Technical documentation:** [Suspicious Outbound Network Port Detection](Detection-Rules/05-suspicious-outbound-network-port.md)

## SOC Security Monitoring Dashboard

A centralized Splunk dashboard was developed to consolidate security monitoring results and provide visibility into the five detection scenarios implemented in the laboratory.

The dashboard includes five monitoring panels:

| Panel | Monitoring Use Case | Data Source |
|---|---|---|
| 01 | Failed Login Attempts | Windows Event ID 4625 |
| 02 | Successful Login After Multiple Failed Attempts | Windows Event IDs 4625 and 4624 |
| 03 | Suspicious PowerShell Execution | Sysmon Event ID 1 |
| 04 | Potential Privilege Escalation | Windows Event ID 4732 |
| 05 | Suspicious Outbound Network Connections | Windows Event ID 5156 |

**Dashboard capabilities:**

- Global time range selection (Last 7 days).
- Centralized visualization of security events.
- Authentication activity monitoring.
- Suspicious PowerShell execution monitoring.
- Privileged group modification monitoring.
- Outbound network connection monitoring.
- Detailed event tables supporting initial investigation.

The dashboard provides a centralized view of the laboratory's detection results and supports initial security event investigation.

**Dashboard documentation and screenshots:** [SOC Security Monitoring Dashboard](Dashboard/README.md)

## Project Status

**In Progress – Five Detection Scenarios Implemented and Validated**

The Splunk SOC Home Lab has been deployed, and all five detection scenarios have been implemented and validated through controlled laboratory testing.

A centralized SOC Security Monitoring Dashboard has also been developed and configured to display the results of these detection scenarios.

**Completed components:**

- Splunk SIEM deployment and configuration.
- Windows Security Event Log collection.
- Sysmon endpoint telemetry integration.
- Five implemented and validated detection scenarios.
- SPL detection query development and testing.
- Scheduled alert configuration and validation.
- Alert throttling and suppression configuration.
- Centralized SOC monitoring dashboard.
- Dashboard visualization and supporting screenshots.
- Technical documentation for detection scenarios.

**Next development objectives:**

- Expand incident investigation exercises.
- Develop additional detection use cases.
- Improve dashboard monitoring and visualization.
- Develop threat hunting scenarios.
- Continue documenting investigation findings and technical evidence.

## Skills Demonstrated

This project demonstrates practical experience in:

- SIEM deployment and administration.
- Splunk Enterprise.
- SPL query development.
- Windows Security Event Log analysis.
- Sysmon endpoint monitoring.
- Security event correlation.
- Authentication monitoring.
- PowerShell threat detection.
- Privilege escalation detection.
- Network security monitoring.
- Security alert configuration and management.
- SOC dashboard development.
- Security monitoring and initial incident investigation.

## Documentation and Evidence

Technical documentation, SPL detection queries, investigation reports, and screenshots are maintained in their respective project folders.

Each completed detection scenario includes its detection logic, testing methodology, validation results, and supporting technical evidence.

The project is continuously improved through additional detection use cases, investigation exercises, and dashboard enhancements.

