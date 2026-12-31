# Detection Rule 04 – Potential Privilege Escalation

## 1. Detection Overview

This detection scenario identifies modifications to local Windows security groups that may result in unauthorized privilege escalation.

The detection focuses on monitoring membership changes involving the local Administrators group using Windows Security Event ID 4732.

The objective is to identify accounts added to the local Administrators group, determine who performed the modification, and generate a security alert through Splunk Enterprise.

This activity may indicate privilege escalation or unauthorized changes to local security permissions.

## 2. Detection Objective

Detect the addition of a member to the local Administrators group through:

- Windows Security Event ID 4732.
- Local security group membership monitoring.
- Identification of the modified group.
- Identification of the account performing the operation.
- Identification of the account added to the group.
- Detection of modifications involving the local Administrators group.
- Scheduled Splunk alert generation.

## 3. Data Sources and Event IDs

| Data Source | Event ID | Description |
|---|---|---|
| Windows Security Logs | 4732 | A member was added to a security-enabled local group |
| Windows Security Logs | 4733 | A member was removed from a security-enabled local group |

**Primary Event ID:** 4732 – A member was added to a security-enabled local group.

The detection primarily monitors Event ID 4732 to identify additions to the local Administrators group.

## 4. SPL Detection Query

```spl
index=main EventCode=4732
| eval groupe_sid=coalesce(TargetSid,mvindex(Security_ID,-1))
| eval groupe=coalesce(Group_Name,GroupName)
| search groupe_sid="S-1-5-32-544" OR groupe="Administrators"
| eval auteur=coalesce(SubjectUserName,mvindex(Account_Name,0))
| eval membre_sid=coalesce(MemberSid,mvindex(Security_ID,1))
| eval membre=if(membre_sid="S-1-5-21-170287918-3280808623-4219300225-1005","SOC-LAB-PRIVTEST",membre_sid)
| table _time host auteur membre membre_sid groupe
| sort -_time
```

### Detection Logic

- `EventCode=4732` identifies successful additions to security-enabled local groups.
- `groupe_sid` extracts the target group's Security Identifier.
- `S-1-5-32-544` identifies the built-in local Administrators group.
- `groupe="Administrators"` provides an additional group-name filter.
- `auteur` identifies the account performing the operation.
- `membre_sid` extracts the Security Identifier of the account added.
- `membre` maps the laboratory account SID to its readable username.
- `table` displays the relevant investigation fields.
- `sort -_time` sorts the results from newest to oldest.

**Important implementation note:**

The SID-to-username mapping in this laboratory query is hardcoded for the dedicated test account `SOC-LAB-PRIVTEST`.

A production implementation should use a dynamic identity-resolution method rather than a fixed SID mapping.

## 5. Controlled Testing and Validation

The detection was tested using a dedicated Windows laboratory account:

**Test Account:** `SOC-LAB-PRIVTEST`

The account was initially created as a standard local user and subsequently added to the local Administrators group to simulate a privilege escalation scenario.

### Positive Test – Administrators Group Modification

The test account was added to the local Administrators group using PowerShell.

Windows generated Security Event ID 4732.

The event identified:

- Subject account: `rodri`
- Target group: `Administrators`
- Target group SID: `S-1-5-32-544`
- Added member SID: ending in `-1005`

Splunk successfully collected the event and identified the group modification.

The member SID was subsequently resolved to:

`RODRIGUE\SOC-LAB-PRIVTEST`

### Negative Test – Non-Privileged Group Modification

A dedicated non-privileged local group named `SOC-LAB-TestGroup` was created.

The laboratory account was added to this group.

Windows generated Event ID 4732 for the group membership modification.

Splunk collected the event, but the detection query returned no results because the target group was not Administrators.

This confirmed that the detection filter excluded the tested non-privileged group.

### Validation Results

| Test Scenario | Expected Result | Observed Result |
|---|---|---|
| Account added to Administrators | Detected | Detected |
| Account added to SOC-LAB-TestGroup | Not detected | Not detected |
| Account identified through SID mapping | Username displayed | Confirmed |
| Scheduled alert triggered | Alert generated | Confirmed |

## 6. Splunk Alert Configuration

**Alert Name:** SOC - Unauthorized Local Administrator Group Modification

| Parameter | Configuration |
|---|---|
| Alert Type | Scheduled |
| Execution Schedule | Every minute |
| Cron Expression | `*/1 * * * *` |
| Time Range | Last 5 minutes |
| Trigger Condition | Number of Results greater than 0 |
| Trigger Mode | Once |
| Throttling | Disabled |
| Trigger Action | Add to Triggered Alerts |
| Severity | High |
| Permissions | Private |

The scheduled alert was successfully triggered during controlled testing.

Splunk generated an alert when the account was added to the local Administrators group.

The alert results identified the affected host, the account performing the modification, the added member, and the target group.

## 7. Screenshots and Evidence

### Laboratory Account Creation

Creation of the dedicated local account used for controlled privilege escalation testing.

![Laboratory Account Creation](../Screenshots/18-powershell-lab-account-creation.png)

### Administrators Group Membership Modification

PowerShell command used to add the laboratory account to the local Administrators group and retrieve the corresponding Windows Security event.

![Administrators Group Membership](../Screenshots/19-powershell-admin-group-membership.png)

### Raw Windows Security Events in Splunk

Evidence of Event ID 4732 events collected from the Windows Security log.

![Raw Event 4732](../Screenshots/20-splunk-raw-event-4732.png)

### Administrators Group Detection

Splunk search results identifying the addition to the local Administrators group.

![Administrators Group Detection](../Screenshots/21-splunk-admin-group-detection.png)

### Privileged Account Identification

Detailed identification of the account performing the modification and the member added to the Administrators group.

![Privileged Account Identification](../Screenshots/22-splunk-privileged-account-identification.png)

### Non-Privileged Group Testing

PowerShell commands used to create a non-privileged group and add the laboratory account.

![Non-Privileged Group Addition](../Screenshots/23-powershell-non-privileged-group-addition.png)

### Non-Privileged Group Event Collection

Splunk evidence showing the Event ID 4732 generated by the addition to the non-privileged group.

![Non-Privileged Group Event](../Screenshots/24-splunk-non-privileged-group-event.png)

### Non-Privileged Group Exclusion

Validation showing that the detection query did not return the non-privileged group membership modification.

![Non-Privileged Group Exclusion](../Screenshots/25-splunk-non-privileged-group-exclusion.png)

### Scheduled Alert Triggering

Evidence of the scheduled Splunk alert being automatically triggered during controlled testing.

![Privilege Escalation Alert Triggered](../Screenshots/26-splunk-privilege-escalation-alert-triggered.png)

### Alert Search Results

Detailed results identifying the account added to the Administrators group and the account responsible for the modification.

![Privilege Escalation Alert Results](../Screenshots/27-splunk-privilege-escalation-alert-results.png)

## 8. Security Analysis

Unauthorized modifications to local administrator group membership may indicate privilege escalation or unauthorized access.

Potential security implications include:

- Unauthorized administrative access.
- Privilege escalation following account compromise.
- Modification of local security permissions.
- Increased access to sensitive system resources.
- Potential preparation for further malicious activity.

The detection provides visibility into local administrator group membership changes and helps SOC analysts identify potentially suspicious privilege modifications.

However, an addition to the Administrators group does not independently establish malicious activity.

The analyst should investigate:

- The account performing the modification.
- The account added to the group.
- The affected endpoint.
- The timing and context of the modification.
- Whether the change was authorized.
- Related authentication and process execution events.

## 9. Detection Limitations

The current implementation has several limitations:

- The detection focuses on Windows Security Event ID 4732.
- The rule monitors the built-in local Administrators group identified by SID `S-1-5-32-544`.
- The SID-to-username mapping is hardcoded for the laboratory account.
- The detection does not independently determine whether a group membership modification was authorized.
- Event ID 4733 (member removal) is not included in the primary detection query.
- Global and domain security group modifications require additional monitoring rules.
- The detection requires further testing across multiple Windows endpoints.
- Scheduled execution introduces a delay between event generation and alert notification.

Further development should include dynamic SID resolution, multi-host testing, and correlation with additional Windows security events.

## 10. Skills Demonstrated

- Windows local account and group administration.
- Windows Security Event Log analysis.
- Event ID 4732 investigation.
- PowerShell-based security testing.
- Splunk SIEM configuration.
- SPL query development.
- Security group membership monitoring.
- Privilege escalation detection.
- Positive and negative detection testing.
- Scheduled alert configuration.
- Security alert validation.
- SOC monitoring and investigation.
