# Detection Rule 01 – Multiple Failed Network Logons

## 1. Detection Overview

**Detection Name:** Multiple Failed Network Logons  
**Platform:** Splunk Enterprise  
**Log Source:** Windows Security Event Logs  
**Event ID:** 4625 – An account failed to log on  
**Logon Type:** 3 – Network Logon  
**Severity:** Medium  
**Detection Window:** 5 minutes  
**Detection Threshold:** 3 or more failed logon attempts against the same account.

## 2. Detection Objective

The objective of this detection is to identify repeated failed network logon attempts against the same account within a five-minute period.

This behavior may indicate password guessing, automated authentication attempts, or unauthorized access attempts against a Windows system.

The detection uses Windows Security Event ID 4625 and Splunk SPL to identify and correlate failed network logons.

## 3. SPL Detection Query

```spl
index=main EventCode=4625 LogName=Security Logon_Type=3
| rex field=_raw "(?s)Account For Which Logon Failed:\s+Security ID:\s+\S+\s+Account Name:\s+(?<Failed_Account>[^\r\n]+)"
| eval Failed_Account=lower(trim(Failed_Account))
| search Failed_Account="soc-lab-invalid"
| bin _time span=5m
| stats count AS Failed_Attempts values(host) AS Workstations by _time Failed_Account
| where Failed_Attempts >= 3
| sort -_time
```

### Query Explanation

| SPL Component | Purpose |
|---|---|
| `index=main` | Searches the main Splunk index. |
| `EventCode=4625` | Identifies failed Windows logon events. |
| `Logon_Type=3` | Focuses on network logons. |
| `rex` | Extracts the failed account name from the raw event. |
| `eval` | Normalizes the account name to lowercase and removes surrounding whitespace. |
| `bin _time span=5m` | Groups events into five-minute time buckets. |
| `stats count` | Counts failed attempts for each account and time bucket. |
| `where Failed_Attempts >= 3` | Identifies accounts with at least three failures. |

**Laboratory scope:** The query filters on `soc-lab-invalid`, the test account used in this laboratory. Production deployment would require adapting the account filter and detection scope.

## 4. PowerShell Test Script

The following script was used to generate controlled failed network authentication attempts against the laboratory account.

```powershell
1..3 | ForEach-Object {
    net use \\127.0.0.1\IPC$ "MauvaisMotDePasse$_" /user:SOC-LAB-INVALID 2>$null
    Start-Sleep -Seconds 2
}
```

### Expected Windows Events

The test generates failed authentication events recorded in the Windows Security log.

| Event ID | Description |
|---|---|
| 4625 | An account failed to log on. |

The test was performed using an intentionally invalid password against a dedicated laboratory account.

## 5. Splunk Alert Configuration

The SPL detection query was saved as a scheduled Splunk alert.

| Configuration | Value |
|---|---|
| Alert Name | SOC - Multiple Failed Network Logons |
| Alert Type | Scheduled |
| Schedule | Every minute |
| Time Range | Last 5 minutes |
| Trigger Condition | Number of results greater than 0 |
| Severity | Medium |
| Throttling | Enabled |
| Suppression Period | 300 seconds |

The alert is configured to suppress repeated triggers for five minutes after an alert is generated.

## 6. Detection Validation

The detection was validated using controlled failed authentication attempts.

### Windows Validation

Three distinct Windows Security Event ID 4625 records were observed for the laboratory account.

### Splunk Validation

Splunk successfully collected and correlated the three failed logon events.

The detection search returned:

| Field | Observed Result |
|---|---|
| Failed Account | soc-lab-invalid |
| Failed Attempts | 3 |
| Workstation | rodrigue |
| Detection Window | 5 minutes |

### Alert Validation

The scheduled alert successfully generated triggered alert records in Splunk.

A subsequent test confirmed that another alert could be generated after the suppression period elapsed.

## 7. Screenshots and Evidence

### Windows Security Event Generation

Three distinct Windows Security Event ID 4625 records generated during the controlled authentication failure test.

![Windows Failed Logon Events](../Screenshots/10-windows-failed-logon-events.webp)

### Splunk Detection and Alert Triggering

Splunk successfully identified three failed network logon attempts against the same laboratory account within the five-minute detection window.

![Multiple Failed Logons Alert](../Screenshots/09-multiple-failed-logons-alert-triggered.webp)

### Alert Throttling Validation

Validation of the scheduled alert and its five-minute suppression period.

![Splunk Alert Throttling Validation](../Screenshots/11-splunk-alert-throttling-validation.webp)

## 8. Security Analysis

Multiple failed network logons may indicate:

- Password guessing attempts.
- Automated authentication attempts.
- Misconfigured services using outdated credentials.
- Unauthorized access attempts.

A SOC analyst should investigate the targeted account, source address, affected workstation, authentication patterns, and any subsequent successful logons.

Repeated failed logons alone do not establish that an account has been compromised.

## 9. Detection Limitations

- The current rule is scoped to a specific laboratory account.
- The five-minute time bucketing uses fixed time intervals, which may not capture every possible rolling five-minute sequence.
- The current rule focuses on network logons (Logon Type 3).
- Throttling suppresses repeated alerts globally rather than independently for each account.
- Additional correlation with successful logons and endpoint activity would improve investigation context.

## 10. Skills Demonstrated

- Windows Security Event Log analysis.
- Splunk Enterprise and SPL query development.
- Authentication failure monitoring.
- Event correlation and aggregation.
- Scheduled alert configuration.
- Alert throttling and validation.
- Security detection engineering.
