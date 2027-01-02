## SOC Security Monitoring Dashboard

A centralized Splunk dashboard designed to provide visibility into security events detected across the SOC Home Lab environment.

### Dashboard Overview

The dashboard consolidates five security monitoring use cases into a single interface, allowing analysts to review authentication failures, suspicious login activity, endpoint execution events, privilege group modifications, and unusual outbound network connections.

**Dashboard features:**
- Global time range selector (Last 7 days).
- Centralized visualization of security events.
- Detailed event tables for investigation.
- Process, account, host, and network activity visibility.

### Monitoring Panels

| Panel | Detection Use Case | Data Source |
|---|---|---|
| 01 | Failed Login Attempts | Windows Event ID 4625 |
| 02 | Successful Login After Multiple Failed Attempts | Windows Event IDs 4625 and 4624 |
| 03 | Suspicious PowerShell Execution | Sysmon Event ID 1 |
| 04 | Potential Privilege Escalation | Windows Event ID 4732 |
| 05 | Suspicious Outbound Network Connections | Windows Event ID 5156 |

### Observed Results

During laboratory validation, the dashboard displayed:

- Multiple failed authentication attempts.
- Successful authentication events following repeated failures.
- Suspicious PowerShell execution patterns, including execution policy bypass and DownloadString keywords.
- Modifications involving the local Administrators group.
- Outbound network connections using non-standard destination ports.

The network monitoring panel identified outbound connections involving destination port **4444**, destination IP **1.1.1.1**, and the PowerShell process.

These observations represent suspicious activity identified by the laboratory detection rules. They do not independently establish malicious intent.

### Screenshots

Dashboard overview:

![SOC Dashboard Overview](Screenshots/30-soc-dashboard-overview.png)

PowerShell and privilege escalation monitoring:

![PowerShell and Privilege Monitoring](Screenshots/31-soc-dashboard-powershell-privilege.png)

Outbound network monitoring:

![Outbound Network Monitoring](Screenshots/32-soc-dashboard-outbound-network.png)

### Project Outcome

The dashboard provides a centralized monitoring interface integrating five validated detection scenarios. It demonstrates the use of Splunk Enterprise for security event monitoring, detection visualization, and initial investigation support.
