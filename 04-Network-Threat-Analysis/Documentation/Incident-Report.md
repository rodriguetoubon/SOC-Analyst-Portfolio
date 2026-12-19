
# Network Security Incident Investigation Report

## 1. Executive Summary

An investigation of six PCAPNG network captures identified suspicious activities originating from an internal host, 192.168.2.111.

The investigation revealed a sequence of activities involving:

- Network reconnaissance.
- TCP port scanning.
- Repeated FTP connection and authentication attempts.
- Successful FTP authentication following repeated authentication attempts.
- Directory enumeration and file downloads.

The investigation confirmed successful access to the FTP service hosted on 192.168.2.108 following repeated authentication attempts.

Three FTP file retrieval operations were observed and confirmed through FTP response code 226.

The retrieved files were:

- file.doc (129 bytes)
- Payment.txt.txt (0 bytes)
- Test.txt.txt (0 bytes)

The contents of file.doc included entries associated with a password dictionary. The other two files were empty at the time of capture.

Although successful FTP authentication and file retrieval were confirmed, the available evidence does not establish whether the access was authorized or whether sensitive financial information was successfully exfiltrated.

## 2. Investigation Scope and Methodology

### Scope

Six network traffic capture files were examined using Wireshark.

The investigation focused on:

- Identifying suspicious communication patterns.
- Examining ARP requests and host discovery.
- Investigating TCP SYN scanning activity.
- Analyzing FTP authentication attempts.
- Verifying successful authentication.
- Examining directory listing and file retrieval operations.

### Methodology

The investigation followed a structured network analysis process:

1. Review protocol distribution and network conversations.
2. Identify unusual traffic volumes and communication patterns.
3. Examine ARP requests and identify discovered hosts.
4. Investigate TCP connection attempts and scan responses.
5. Analyze FTP authentication requests and server responses.
6. Reconstruct the sequence of suspicious activities and successful FTP access.
7. Evaluate the observed file transfer activity.
8. Formulate mitigation recommendations.

## 3. Systems Identified

| System Role | IP Address | Investigation Findings |
|---|---|---|
| Suspicious Source Host | 192.168.2.111 | Origin of reconnaissance, port scanning and FTP authentication attempts |
| Primary Target | 192.168.2.108 | Successful FTP authentication and file retrieval |
| Secondary Target | 192.168.2.107 | Port scanning and unsuccessful FTP connection attempts |

The source host was associated with MAC address 00:0c:29:d0:d8:a2.

## 4. Technical Findings

### 4.1 Network Reconnaissance – ARP Analysis

Capture: file01.pcapng

The analysis identified:

- 507 ARP who-has requests.
- Approximately 2.7 seconds of reconnaissance activity.
- 10 active hosts discovered.
- Sequential requests targeting the 192.168.2.0/24 subnet.

The volume and sequential pattern of ARP requests were consistent with automated host discovery rather than ordinary network communication.

**Assessment:** Suspicious network reconnaissance activity originating from 192.168.2.111.

### 4.2 TCP Port Scanning

Captures: file02.pcapng and file04.pcapng

The source host performed TCP SYN scanning against two internal systems.

**Target: 192.168.2.108**

- Approximately 1,999 SYN packets.
- Scanning duration: approximately 4.6 seconds.
- Identified responsive TCP ports (SYN/ACK responses):
  - 21 – FTP
  - 80 – HTTP
  - 3389 – RDP

**Target: 192.168.2.107**

- Approximately 1,076 SYN packets.
- Scanning duration: approximately 5.4 seconds.
- Identified responsive TCP ports (SYN/ACK responses):
  - 80 – HTTP
  - 135 – RPC
  - 139 – NetBIOS
  - 445 – SMB
  - 3389 – RDP
  - 5357 – Web Services for Devices

**Assessment:** The high volume of sequential TCP SYN requests indicated automated port scanning activity.

### 4.3 FTP Authentication Investigation

Captures: file05.pcapng and file06.pcapng

Two distinct FTP-related activities were identified against internal systems.

**Target 1: 192.168.2.107**

- Approximately 720 TCP connection attempts targeting FTP port 21.
- Duration: approximately 22 seconds.
- TCP port 21 was closed.
- Connection attempts were rejected with TCP RST responses.
- No FTP session was established.
- No FTP authentication exchange was observed.

**Result:** Unsuccessful FTP connection attempts.

**Target 2: 192.168.2.108**

- Approximately 180 username/password combinations were attempted.
- Attempts occurred within less than 100 milliseconds.
- Multiple parallel connections were observed.
- One authentication attempt was accepted.
- FTP response code 230 confirmed successful authentication.

**Result:** Successful FTP authentication following repeated authentication attempts.

**Assessment:** The observed activity against 192.168.2.108 was consistent with an automated FTP brute-force attempt that resulted in successful authentication.

### 4.4 FTP Session Analysis and File Retrieval

Capture: file07.pcapng

Three RETR commands were observed, corresponding to three file retrieval operations.

All three file transfers were confirmed by FTP response code 226 (Transfer complete).

An additional FTP response code 226 was associated with the completion of the directory listing operation (LIST), rather than a file retrieval operation.

The retrieved files were:

| File | Size | Observed Activity |
|---|---:|---|
| file.doc | 129 bytes | Retrieved |
| Payment.txt.txt | 0 bytes | Retrieved (empty file) |
| Test.txt.txt | 0 bytes | Retrieved (empty file) |

The contents of file.doc included entries associated with a password dictionary.

The other two files were empty at the time of capture.

**Assessment:** Successful FTP authentication and three file retrieval operations were confirmed. However, the available evidence does not establish whether the access was authorized or whether sensitive financial information was successfully exfiltrated.

## 5. Incident Assessment

The investigation established a sequence of suspicious activities originating from 192.168.2.111.

The observed activity progressed through four principal stages:

1. Internal network reconnaissance.
2. TCP port scanning and service identification.
3. FTP connection attempts against 192.168.2.107 and brute-force authentication attempts against 192.168.2.108.
4. Successful FTP authentication and file retrieval from 192.168.2.108.

The observed activity is consistent with an automated FTP brute-force attempt that resulted in successful authentication and subsequent file retrieval. This pattern raises concerns about potential unauthorized access.

The investigation confirms that the suspicious internal host 192.168.2.111 established a successful FTP session and subsequently retrieved files from 192.168.2.108.

The observed sequence demonstrates network reconnaissance, service enumeration, automated FTP authentication attempts, successful authentication and subsequent file retrieval.

Although three file retrieval operations were confirmed, two files contained no data at the time of capture.

The available evidence is insufficient to conclude that sensitive financial information was successfully exfiltrated.

## 6. Security Recommendations

### 6.1 Detection and Monitoring

- Deploy network monitoring and intrusion detection solutions.
- Detect abnormal ARP request volumes.
- Monitor sequential TCP SYN scanning activity.
- Alert on repeated FTP authentication failures followed by successful authentication.
- Centralize authentication and network security logs in a SIEM.

### 6.2 Account Security

- Disable unnecessary or shared accounts.
- Enforce strong and unique passwords.
- Implement account lockout policies.
- Apply authentication rate limiting.
- Monitor repeated authentication failures.

### 6.3 Secure Network Services

- Replace plaintext FTP with SFTP or FTPS.
- Restrict unnecessary network services.
- Apply firewall rules to sensitive ports.
- Limit RDP and SMB access to authorized systems.

### 6.4 Incident Response

- Isolate the identified source and affected FTP server for investigation.
- Reset potentially exposed credentials.
- Review FTP server logs.
- Verify the integrity of transferred files.
- Investigate whether additional unauthorized access occurred.

## 7. Skills Demonstrated

- Network Traffic Analysis
- Wireshark Investigation
- ARP Reconnaissance Analysis
- TCP SYN Scan Detection
- FTP Protocol Analysis
- Brute-Force Investigation
- Incident Reconstruction
- Evidence-Based Reporting
- Security Recommendations
- Network Protocol Analysis
- Security Incident Investigation and Reporting
- MITRE ATT&CK Mapping
- Security Event Correlation
- Technical Documentation

## 8. Evidence and Limitations

### 8.1 Evidence Sources

The investigation was based on six PCAPNG network traffic captures analyzed using Wireshark.

The collected evidence included:

- ARP requests associated with internal network reconnaissance.
- TCP SYN packets indicating port scanning activity.
- FTP connection attempts and authentication exchanges.
- FTP response codes confirming successful authentication.
- FTP LIST and RETR commands identifying and retrieving files.
- FTP response code 226 confirming completed transfer operations.

### 8.2 Investigation Limitations

The investigation was limited to the network traffic available in the provided packet captures.

The following limitations were identified:

- The identity of the individual or process operating the source host was not established.
- The investigation did not establish how the FTP credentials were originally obtained.
- The packet captures do not establish whether additional unauthorized activities occurred outside the observed period.
- Two retrieved files were empty at the time of capture.
- The available evidence does not establish successful financial data exfiltration.
- No independent verification of the FTP server's file system or authentication logs was performed.

The findings and conclusions are therefore based exclusively on the available network evidence.

## 9. Conclusion

This investigation demonstrates the importance of network traffic monitoring and protocol-level analysis in identifying suspicious activities and investigating unauthorized access.

By examining six packet captures, the investigation reconstructed a sequence of reconnaissance, scanning, authentication attempts, successful FTP access and subsequent file retrieval.

The findings highlight the importance of secure authentication, network segmentation, centralized monitoring and timely incident response.

---

**Project Type:** Individual Academic Project  
**Program:** Cybersecurity Analysis  
**Analysis Tool:** Wireshark
