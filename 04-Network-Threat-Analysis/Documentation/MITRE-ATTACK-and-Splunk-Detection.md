
# MITRE ATT&CK Mapping & Splunk Detection

## 1. Project Overview

This document maps observed network activities to relevant MITRE ATT&CK techniques and proposes Splunk Search Processing Language (SPL) queries to detect similar behaviors.

The objective is to demonstrate how packet-level network investigation can be translated into actionable SOC detection use cases.

**Tools:** Wireshark, MITRE ATT&CK, Splunk  
**Project:** Network Threat Analysis & Incident Investigation

## 2. MITRE ATT&CK Technique Mapping

### 2.1 Remote System Discovery – T1018

**Tactic:** Discovery  
**Technique ID:** T1018

**Observed Behavior:**

**Assessment:** The observed ARP activity is consistent with local network host discovery. It may be mapped to T1018 (Remote System Discovery), although the exact discovery method and tool cannot be established from the available evidence.

**Evidence:**
- Source: 192.168.2.111
- 507 ARP requests
- 10 active hosts discovered
- Sequential host discovery activity

**Assessment:** The observed ARP activity is consistent with local network host discovery. It may be mapped to T1018 (Remote System Discovery), although the exact discovery method and tool cannot be established from the available evidence.

**Confidence:** Medium – the behavior is observed, but the exact tool used is not established.

Reference: https://attack.mitre.org/techniques/T1018/

### 2.2 Network Service Discovery – T1046

**Tactic:** Discovery  
**Technique ID:** T1046

**Observed Behavior:**

The suspicious host performed TCP SYN scans against two internal systems.

The scans identified multiple exposed services, including FTP, HTTP, RDP and SMB.

**Evidence:**
- Source: 192.168.2.111
- Targets: 192.168.2.107 and 192.168.2.108
- Approximately 1,999 SYN packets against .108
- Approximately 1,076 SYN packets against .107

**Assessment:** Strongly consistent with network service discovery through port scanning.

**Confidence:** High.

Reference: https://attack.mitre.org/techniques/T1046/

### 2.3 Brute Force – T1110

**Tactic:** Credential Access  
**Technique ID:** T1110

**Observed Behavior:**

Repeated FTP authentication attempts were identified against two internal systems.

Against 192.168.2.108, approximately 180 username/password combinations were attempted before successful authentication.

**Evidence:**
- Source: 192.168.2.111
- Target: 192.168.2.108
- FTP authentication attempts
- Successful server response code 230

**Assessment:** Consistent with brute-force password guessing.

**Confidence:** High.

Reference: https://attack.mitre.org/techniques/T1110/

### 2.4 Valid Accounts – T1078

**Tactic:** Initial Access, Persistence, Privilege Escalation and Defense Evasion  
**Technique ID:** T1078

**Observed Behavior:**

Following repeated authentication attempts, the FTP server accepted valid account credentials.

The authenticated session was subsequently used to list and retrieve files.

**Evidence:**
- Target: 192.168.2.108
- Successful FTP authentication
- Server response code 230
- Subsequent LIST and RETR commands

**Assessment:** The successful FTP authentication demonstrates the use of valid account credentials. However, the available evidence does not establish whether the credentials were compromised or whether their use was unauthorized.

**Confidence:** High for successful account use; the account's default or compromised status cannot be independently established from the available evidence.

| Observed Activity | MITRE ATT&CK Technique | Technique ID | Tactic |
|---|---|---|---|
| ARP-based host discovery | Remote System Discovery | T1018 | Discovery |
| TCP SYN port scanning | Network Service Discovery | T1046 | Discovery |
| FTP password guessing | Brute Force | T1110 | Credential Access |
| Successful authentication using valid credentials | Valid Accounts | T1078 | Initial Access / Persistence / Privilege Escalation / Defense Evasion |

Reference: https://attack.mitre.org/techniques/T1078/

## 3. Splunk Detection Use Cases

The following SPL examples demonstrate how a SOC analyst could detect similar behaviors.

**Important implementation note:**

These are proposed detection queries, not results obtained from the original PCAPNG files.

They assume that network telemetry has been ingested into Splunk and normalized into the fields described below.

The example index is `network`. Adapt the index, sourcetypes and field names to your actual data source.

### 3.1 Detection: Abnormal ARP Reconnaissance

**Objective:** Identify unusually high volumes of ARP requests from a single source.

Illustrative normalized fields:
- `event_type`
- `src_mac`
- `src_ip`
- `dest_ip`

```spl
index=network event_type="arp_request"
| bin _time span=10s
| stats count dc(dest_ip) as unique_targets by _time src_mac src_ip
| where count > 50
| sort - count
```

**Detection Logic:**

- Groups ARP requests into 10-second windows.
- Counts requests from each source.
- Measures the number of unique destination IPs.
- Flags unusually high request volumes.

The threshold of 50 is an initial laboratory value and must be tuned to the environment.

### 3.2 Detection: TCP Port Scan Detection

**Objective:** Detect hosts attempting connections to numerous destination ports.

Illustrative Zeek connection fields:
- `id.orig_h`
- `id.resp_h`
- `id.resp_p`
- `proto`

```spl
index=network sourcetype="zeek:conn" proto=tcp
| bin _time span=1m
| stats dc(id.resp_p) as unique_ports
        count as connection_attempts
        by _time id.orig_h id.resp_h
| where unique_ports > 20
| sort - unique_ports
```

**Detection Logic:**

- Counts unique destination ports.
- Groups activity by source and destination.
- Identifies hosts probing multiple services.

The threshold is illustrative and should be tuned to normal network behavior.

### 3.3 Detection: FTP Brute-Force Attempts

**Objective:** Identify repeated FTP authentication failures.

Illustrative Zeek FTP fields:
- `id.orig_h`
- `id.resp_h`
- `reply_code`

```spl
index=network sourcetype="zeek:ftp"
| where reply_code="530"
| bin _time span=5m
| stats count as failed_attempts
        by _time id.orig_h id.resp_h user
| where failed_attempts >= 10
| sort - failed_attempts
```

**Detection Logic:**

- Identifies unsuccessful FTP server responses.
- Counts failures by source and destination.
- Flags repeated authentication failures.

Validate the FTP response codes and field mappings in your actual logs before deploying this query.

### 3.4 Detection: Successful FTP Authentication

**Objective:** Identify successful FTP authentication events.

```spl
index=network sourcetype="zeek:ftp"
| where reply_code="230"
| table _time id.orig_h id.resp_h user reply_code
| sort - _time
```

**Detection Logic:**

- Identifies FTP response code 230.
- Displays the source and destination.
- Records the account associated with the authentication event.

A successful login is not automatically malicious. Correlate it with preceding failures and unusual source activity.

### 3.5 Detection: Repeated FTP Authentication Failures and Successful Login

**Objective:** Identify a potential brute-force attack followed by successful authentication.

```spl
index=network sourcetype="zeek:ftp"
| eval auth_result=case(
    reply_code==230, "success",
    reply_code>=400, "failure",
    true(), "other"
)
| where auth_result!="other"
| stats count(eval(auth_result=="failure")) as failures
        count(eval(auth_result=="success")) as successes
        by id.orig_h id.resp_h user
| where failures>=10 AND successes>=1
| sort - failures
```

**Detection Logic:**

- Counts failed authentication responses.
- Counts successful authentication responses.
- Identifies source and destination combinations with repeated failures followed by success.

This query identifies source and destination combinations with repeated FTP authentication failures and at least one successful login. It does not establish the chronological order of these events. For production use, implement time-window correlation to verify that failed authentication attempts occurred before a successful login.

### 3.6 Detection: FTP File Retrieval

**Objective:** Identify FTP file retrieval operations and detect potentially suspicious download activity.

**Illustrative Zeek FTP fields:**

- id.orig_h
- id.resp_h
- command
- arg

**Splunk SPL Query:**

```spl
index=network sourcetype="zeek:ftp"
| where command="RETR"
| stats count as file_retrieval_attempts
        values(arg) as requested_files
        by id.orig_h id.resp_h
| where file_retrieval_attempts >= 3
| sort - file_retrieval_attempts
```

**Detection Logic:**

- Identifies FTP RETR commands.
- Counts file retrieval requests.
- Records the requested filenames.
- Groups activity by source and destination.
- Flags repeated file retrieval activity for further investigation.

**Investigation Consideration:**

A RETR command indicates a file retrieval request, but it does not independently prove that the file transfer was completed.

FTP response codes and associated data connections should be examined to confirm successful transfers.

## 4. SOC Detection Workflow

The proposed detection workflow is:

1. Collect network traffic and authentication telemetry.
2. Normalize the relevant fields.
3. Search for abnormal ARP and TCP scanning patterns.
4. Identify repeated FTP authentication failures.
5. Correlate failed attempts with successful logins.
6. Investigate suspicious authenticated sessions.
7. Document findings and escalate confirmed incidents.

## 5. Detection Limitations

- ARP detection requires telemetry that records ARP requests; ordinary Zeek connection logs are not sufficient.
- Port scanning detection requires reliable connection telemetry.
- FTP authentication detection requires logs that expose relevant authentication responses.
- Thresholds must be adjusted to the organization's baseline.
- A successful authentication event alone does not establish malicious activity.
- These SPL queries have not yet been validated against an imported Splunk dataset.

## 6. Skills Demonstrated

- MITRE ATT&CK Mapping
- Network Threat Detection
- SIEM Detection Engineering
- Splunk Search Processing Language
- Authentication Monitoring
- Network Reconnaissance Detection
- Incident Investigation
- Detection Logic Development

## 7. Conclusion

This project demonstrates how network traffic investigation findings can be translated into structured threat classifications and SIEM detection opportunities.

By combining Wireshark analysis, MITRE ATT&CK mapping and proposed Splunk detection queries, the investigation provides a foundation for developing practical SOC monitoring capabilities.

---

**Project:** Network Threat Analysis & Incident Investigation  
**Tools:** Wireshark, MITRE ATT&CK, Splunk  
**Project Type:** Individual Academic Project
