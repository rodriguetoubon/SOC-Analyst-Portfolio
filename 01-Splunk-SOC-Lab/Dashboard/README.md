## SOC Security Monitoring Dashboard

A centralized Splunk dashboard designed to provide visibility into security events detected across the SOC Home Lab environment.

### Dashboard Overview

The dashboard consolidates five security monitoring use cases into a single interface, allowing analysts to monitor authentication failures, suspicious login activity, endpoint execution events, privilege group modifications, and unusual outbound network connections.

**Dashboard Features:**
- Global time range selector (Last 7 days).
- Centralized visualization of security events.
- Detailed event tables for investigation.
- Visibility into process, account, host, and network activity.

### Monitoring Panels

| Panel | Detection Use Case | Data Source |
|---|---|---|
| 01 | Failed Login Attempts | Windows Event ID 4625 |
| 02 | Successful Login After Multiple Failed Attempts | Windows Event IDs 4625 and 4624 |
| 03 | Suspicious PowerShell Execution | Sysmon Event ID 1 |
| 04 | Potential Privilege Escalation | Windows Event ID 4732 |
| 05 | Suspicious Outbound Network Connections | Windows Event ID 5156 |

### Detection Results and Observations

During laboratory validation, the dashboard displayed:

- Multiple failed Windows authentication attempts.
- Successful authentication events following repeated failures.
- Suspicious PowerShell execution patterns, including execution policy bypass and DownloadString keywords.
- Modifications involving membership in the local Administrators group.
- Outbound network connections involving non-standard destination ports.

The outbound network monitoring panel identified two events involving destination port **4444**, destination IP address **1.1.1.1**, and the PowerShell process.

These results demonstrate the detection capabilities of the laboratory rules. Suspicious activity does not, by itself, establish malicious intent.

### Dashboard Screenshots

**1. SOC Security Monitoring Dashboard Overview**

![SOC Dashboard Overview](../Screenshots/30-soc-dashboard-overview.png)

**2. PowerShell Execution and Privilege Escalation Monitoring**

![PowerShell and Privilege Monitoring](../Screenshots/31-dashboard-powershell-privilege.png)

**3. Suspicious Outbound Network Connections**

![Outbound Network Monitoring](../Screenshots/32-soc-dashboard-outbound-network.png)

### Project Outcome

The dashboard provides a centralized security monitoring interface integrating five detection scenarios. It demonstrates practical experience with Splunk Enterprise, Windows security event monitoring, Sysmon telemetry, detection visualization, and initial security investigation.
