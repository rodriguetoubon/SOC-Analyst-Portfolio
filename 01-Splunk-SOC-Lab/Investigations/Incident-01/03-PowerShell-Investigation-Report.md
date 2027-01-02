# Incident 01 – Suspicious PowerShell Execution Investigation

## 1. Incident Overview

| Field | Details |
|---|---|
| Incident ID | SOC-LAB-INC-001 |
| Incident Name | Suspicious PowerShell Execution |
| Environment | Windows Endpoint / Splunk SOC Lab |
| Detection Source | Splunk Enterprise |
| Log Source | Microsoft Sysmon |
| Event ID | 1 – Process Creation |
| Alert Severity | Medium |
| Status | Closed – Controlled Lab Validation |
| Investigation Date | December 28, 2026 |
| Analyst | SOC Analyst – Lab Investigation |

### Executive Summary

This investigation was conducted as part of a controlled SOC laboratory exercise to validate the detection and investigation of potentially suspicious Windows PowerShell activity.

Splunk Enterprise was configured to monitor Sysmon process creation events and identify potentially suspicious PowerShell execution patterns.

A detection rule was developed to identify command-line indicators such as:

- Encoded PowerShell commands.
- Execution policy bypass.
- Hidden PowerShell windows.
- DownloadString keyword usage.

A scheduled Splunk alert was subsequently created and successfully validated using controlled PowerShell test commands.

The investigation focused on identifying the affected user, examining PowerShell command lines, and reconstructing parent-child process relationships.

The observed activity was consistent with the controlled laboratory tests. No evidence of an actual system compromise was established.

---

## 2. Lab Environment and Tools

The following technologies were used:

| Technology | Purpose |
|---|---|
| Windows | Endpoint used for PowerShell execution |
| Sysmon | Windows process monitoring and event generation |
| Splunk Universal Forwarder | Forwarding endpoint logs |
| Splunk Enterprise | SIEM, event analysis, detection and alerting |
| SPL | Search Processing Language used to investigate events |
| PowerShell | Execution environment for controlled test commands |

### Event Source

The investigation primarily used:

`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

The main event examined was:

**Sysmon Event ID 1 – Process Creation**

This event provides information about newly created processes, including their executable paths, command lines, process identifiers, users, and parent process relationships.

---

## 3. Detection Logic

A Splunk search was developed to identify potentially suspicious PowerShell executions.

The detection logic examined the following indicators:

| Detection Indicator | Classification |
|---|---|
| `-EncodedCommand` | Encoded PowerShell Command |
| `-ExecutionPolicy Bypass` | Execution Policy Bypass |
| `-WindowStyle Hidden` | Hidden PowerShell Window |
| `DownloadString` | DownloadString Keyword Detected |

The search used SPL commands including:

- `rex` – Extracting fields from raw Sysmon XML events.
- `search` – Filtering relevant process creation events.
- `like()` and `match()` – Identifying suspicious command-line patterns.
- `eval` – Assigning detection classifications.
- `table` – Displaying relevant investigation fields.

The rule was designed as an initial indicator-based detection mechanism. It does not independently establish malicious intent.

---

## 4. Alert Configuration and Validation

A scheduled alert was created in Splunk Enterprise.

| Configuration | Value |
|---|---|
| Alert Name | SOC - Suspicious PowerShell Execution |
| Alert Type | Scheduled |
| Search Frequency | Every 5 minutes |
| Search Time Range | Last 5 minutes |
| Trigger Condition | Number of Results greater than 0 |
| Trigger Action | Add to Triggered Alerts |
| Severity | Medium |

### Controlled Validation

A controlled PowerShell command was executed to validate the alert:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Write-Output 'SOC-LAB-ALERT-VALIDATION'"
```

Splunk successfully identified the corresponding process creation event.

The alert was also visible in the Triggered Alerts interface.

Additional controlled tests were conducted to generate command-line indicators associated with hidden execution, encoded commands, and DownloadString keyword usage.

One initial DownloadString test produced a PowerShell syntax error. A subsequent test generated a command-line event containing the keyword, allowing the detection logic to identify it.

No actual remote content download was established by this keyword-only test.

**Validation Result:** The detection logic and alerting workflow successfully identified the controlled test events.

---

## 5. Investigation Findings

### 5.1 User Identification

The investigated process creation events contained the following user account:

`rodrigue\rodri`

This identified the Windows account associated with the observed PowerShell executions.

### 5.2 Process Identification

The investigation identified two PowerShell child processes associated with the controlled validation commands.

| Process | PID | Parent PID |
|---|---:|---:|
| powershell.exe | 4816 | 7708 |
| powershell.exe | 5672 | 7708 |

Both processes were associated with the same PowerShell parent process.

### 5.3 Parent Process Analysis

The parent process was identified as:

| Field | Value |
|---|---|
| Image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Process ID | 7708 |
| Parent Process ID | 2116 |
| Parent Image | `C:\Windows\explorer.exe` |

The parent PowerShell process was launched from the Windows Explorer process.

Its observed command line was:

```text
"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
```

No additional command-line arguments were visible in the examined event.

### 5.4 Process Tree Reconstruction

Based on the Sysmon Event ID 1 records examined, the following parent-child relationships were established:

```text
explorer.exe (PID 2116)
    |
    └── powershell.exe (PID 7708)
            |
            ├── powershell.exe (PID 4816)
            |
            └── powershell.exe (PID 5672)
```

The two child processes were associated with the controlled PowerShell validation activity.

Process GUID and ParentProcessGuid fields were used to examine process relationships more reliably than relying exclusively on numerical PIDs.

### 5.5 Command-Line Analysis

The investigation examined PowerShell command lines containing the laboratory validation markers.

The following indicators were observed during the controlled tests:

- Execution policy bypass.
- Hidden window execution.
- Encoded command execution.
- DownloadString keyword usage.
- Controlled output markers used to identify test executions.

These indicators can occur in legitimate administrative activities as well as malicious PowerShell execution.

Their presence alone is insufficient to establish malicious activity.


## 5.6 MITRE ATT&CK Mapping

The observed PowerShell command-line indicators were reviewed against the MITRE ATT&CK framework to identify relevant adversary techniques.

| Observed Behavior | MITRE ATT&CK Technique | Technique ID | Investigation Context |
|---|---|---|---|
| PowerShell process execution | PowerShell | T1059.001 | PowerShell execution was observed through Sysmon Event ID 1. |
| Encoded command parameter | Obfuscated Files or Information | T1027 | The `-EncodedCommand` parameter was identified in a controlled test command. |
| Execution policy bypass parameter | Impair Defenses: Disable or Modify Tools | T1562.001 | The `-ExecutionPolicy Bypass` parameter was identified during controlled validation. |
| Hidden PowerShell window parameter | Hide Artifacts: Hidden Window | T1564.003 | The `-WindowStyle Hidden` parameter was identified during controlled validation. |

**Assessment:**

The identified command-line indicators are associated with techniques documented in MITRE ATT&CK. However, their presence during controlled laboratory testing does not establish malicious intent or confirm that an actual attack occurred.

The mapping provides a framework for classifying observed behaviors and supporting future detection engineering and threat hunting activities.

---

## 6. Security Assessment

### Findings

The investigation established the following:

1. Sysmon successfully generated process creation events.
2. Splunk successfully received and indexed the relevant events.
3. SPL searches identified the controlled PowerShell test indicators.
4. The scheduled alert was successfully created and triggered during validation.
5. The associated Windows user account was identified.
6. The parent PowerShell process was identified.
7. Parent-child process relationships were reconstructed using Sysmon process identifiers and GUIDs.

### Investigation Limitations

The investigation was performed in a controlled laboratory environment.

The following activities were not established:

- Execution of an actual malicious payload.
- Successful download of a remote malicious file.
- Unauthorized access to the endpoint.
- Persistence or privilege escalation.
- Data exfiltration.
- Actual compromise of the Windows endpoint.

The investigation therefore validates the detection and analysis workflow rather than demonstrating a confirmed security incident.

---

## 7. Conclusion

The SOC laboratory successfully demonstrated an end-to-end PowerShell detection and investigation workflow using Sysmon and Splunk Enterprise.

The detection rule identified selected PowerShell command-line indicators, and the scheduled alert successfully triggered during controlled validation.

The subsequent investigation demonstrated how Sysmon Event ID 1 can be used to identify the user, examine process command lines, and reconstruct parent-child process relationships.

The observed activity was consistent with the controlled laboratory tests.

**Final Assessment:** Controlled laboratory activity – detection and investigation workflow validated. No confirmed compromise identified.

---

## 8. Skills Demonstrated

- SIEM monitoring and log analysis.
- Sysmon event investigation.
- SPL search development.
- PowerShell threat detection.
- Scheduled alert configuration.
- Windows process investigation.
- Parent-child process relationship analysis.
- Process GUID correlation.
- Alert triage and incident assessment.
- Technical investigation documentation.

---

## 9. Evidence and Screenshots

### 9.1 Execution Policy Bypass Detection

![Execution Policy Bypass Detection](Screenshots/09-powershell-executionpolicy-bypass-detection.png)

Splunk identified a PowerShell process using the ExecutionPolicy Bypass parameter.

### 9.2 Encoded PowerShell Command Detection

![Encoded PowerShell Command Detection](Screenshots/10-powershell-encoded-command-detection.png)

The search identified a PowerShell process using the EncodedCommand parameter.

### 9.3 Hidden PowerShell Window Detection

![Hidden PowerShell Window Detection](Screenshots/11-powershell-hidden-window-detection.png)

The search identified PowerShell executions using the WindowStyle Hidden parameter.

### 9.4 DownloadString Keyword Detection

![DownloadString Keyword Detection](Screenshots/12-powershell-downloadstring-detection.png)

The search identified a command line containing the DownloadString keyword.

### 9.5 Scheduled Alert Validation

![Scheduled Alert Triggered](Screenshots/13-splunk-scheduled-alert-triggered.png)

The scheduled Splunk alert successfully generated a triggered alert during laboratory validation.

### 9.6 Alert Event Investigation

![PowerShell Alert Event Investigation](Screenshots/14-powershell-alert-event-investigation.png)

The resulting event was examined to identify the user, process image, command line, and detection classification.

All screenshots should demonstrate actual laboratory results and should not expose passwords, tokens, or other sensitive information.
