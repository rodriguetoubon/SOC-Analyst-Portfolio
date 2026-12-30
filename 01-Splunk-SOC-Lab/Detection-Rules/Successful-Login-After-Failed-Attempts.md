# Detection Rule 02 – Successful Login After Multiple Failed Attempts

## 1. Detection Overview

This detection scenario identifies successful Windows network logons preceded by at least three failed authentication attempts within a five-minute sliding time window.

The detection uses Windows Security Event Logs collected by Splunk Enterprise to correlate failed and successful authentication activity involving the same user account, source IP address, destination host, and logon type.

The objective is to identify potentially suspicious authentication sequences that may indicate password guessing or unauthorized account access.

## 2. Detection Objective

Detect a successful network authentication following:

- At least three failed authentication attempts.
- Windows Security Event ID 4625.
- A subsequent successful authentication recorded as Event ID 4624.
- The same user account.
- The same source IP address.
- The same destination host.
- Logon Type 3 (Network Logon).
- A five-minute sliding time window.

## 3. Data Sources and Event IDs

| Data Source | Event ID | Description |
|---|---|---|
| Windows Security Logs | 4625 | An account failed to log on |
| Windows Security Logs | 4624 | An account was successfully logged on |

**Logon Type:** 3 – Network Logon.

## 4. SPL Detection Query

```spl
index=main (EventCode=4624 OR EventCode=4625) Logon_Type=3
| eval user=lower(coalesce(TargetUserName,mvindex(Account_Name,-1)))
| eval src=coalesce(IpAddress,Source_Network_Address)
| where isnotnull(user) AND user!="" AND isnotnull(src) AND src!=""
| sort 0 +_time
| streamstats time_window=5m sum(eval(EventCode=4625)) AS Failed_Logons by host user src Logon_Type
| where EventCode=4624 AND Failed_Logons>=3
| table _time host user src Logon_Type Failed_Logons
| sort -_time
```

### Detection Logic

- `EventCode=4625` identifies failed authentication attempts.
- `EventCode=4624` identifies successful authentication.
- `Logon_Type=3` restricts the detection to network logons.
- `eval` normalizes the username and extracts the source IP from available fields.
- `sort 0 +_time` orders events chronologically.
- `streamstats time_window=5m` calculates preceding failed logons within a five-minute sliding window.
- Events are grouped by destination host, user, source IP, and logon type.
- `Failed_Logons>=3` establishes the detection threshold.

## 5. Controlled Testing and Validation

The detection was tested using three dedicated local laboratory accounts.

| Test Account | Failed Attempts Before Successful Logon | Expected Detection | Observed Result |
|---|---:|---|---|
| SOC-LAB-TEST | 3 | Yes | Detected |
| SOC-LAB-TEST2 | 2 | No | Not detected |
| SOC-LAB-TEST3 | 3 | Yes | Detected |

### Positive Test

Three failed network authentication attempts were generated, followed by a successful authentication using the correct password.

Windows generated Event ID 4625 for the failed attempts and Event ID 4624 for the successful logon.

Splunk successfully correlated the events and identified the successful authentication.

### Negative Test

Two failed authentication attempts were followed by a successful logon.

The detection did not return this account because the three-failure threshold was not reached.

### Multi-Account Validation

The three laboratory accounts were evaluated independently.

The detection returned the accounts meeting the threshold without combining failed attempts from different accounts.

## 6. Splunk Alert Configuration

**Alert Name:** SOC - Failed Logons Followed by Successful Login

| Parameter | Configuration |
|---|---|
| Alert Type | Scheduled |
| Execution Schedule | Every minute |
| Cron Expression | `*/1 * * * *` |
| Time Range | Last 5 minutes |
| Trigger Condition | Number of Results greater than 0 |
| Trigger Mode | Once |
| Throttling | Enabled |
| Suppression Period | 5 minutes |
| Trigger Action | Add to Triggered Alerts |

The scheduled alert was successfully triggered during controlled testing.

## 7. Screenshots and Evidence

### Positive Correlation Test

Three failed network logon attempts followed by a successful authentication for the same laboratory account.

![Positive Correlation Test](../Screenshots/13-login-correlation-positive.png)

### Negative Correlation Test

Two failed authentication attempts followed by a successful logon. The detection threshold was not reached.

![Negative Correlation Test](../Screenshots/14-login-correlation-negative.png)

### Multi-Account Correlation

Validation that authentication events from different laboratory accounts are evaluated independently.

![Multi-Account Correlation](../Screenshots/15-multi-account-correlation.png)

### Scheduled Alert Triggering

Evidence of the scheduled Splunk alert being automatically triggered during controlled testing.

![Successful Login Alert Triggered](../Screenshots/16-successful-login-alert-triggered.png)

### Alert Search Results

Detailed results identifying the successful authentication preceded by three failed network logon attempts.

![Successful Login Alert Results](../Screenshots/17-successful-login-alert-results.png)

## 8. Security Analysis

A successful network logon preceded by multiple failed authentication attempts may indicate:

- Password guessing activity.
- Unauthorized access attempts.
- Potential account compromise.
- Suspicious authentication behavior requiring further investigation.

A successful logon following failed attempts does not independently prove that an account has been compromised.

Additional investigation should consider the source IP, user context, authentication patterns, destination host, and whether the successful access was authorized.

## 9. Detection Limitations

- The detection currently focuses on Windows Network Logon events (Logon Type 3).
- Interactive logons and Remote Desktop logons are not covered by this rule.
- The five-minute sliding window uses event timestamps and depends on correct event ordering.
- Delayed or out-of-order event ingestion may affect correlation.
- The source IP may be a loopback address in local laboratory tests.
- Alert throttling is global to the alert and may suppress notifications for other accounts during the suppression period.
- The detection requires further testing in a multi-host environment before production deployment.

## 10. Skills Demonstrated

- Windows Security Event Log analysis.
- Event ID 4624 and 4625 investigation.
- SPL query development.
- Event correlation and temporal analysis.
- Authentication monitoring.
- Detection engineering.
- Scheduled alert configuration.
- Alert throttling.
- Positive and negative detection testing.
- SOC monitoring and investigation.
