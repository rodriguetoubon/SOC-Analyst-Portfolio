
# Network Threat Analysis & Incident Investigation

**Category:** Network Security | Threat Detection | Digital Forensics  
**Tools:** Wireshark, TCP/IP, FTP, PCAPNG  
**Project Type:** Individual Academic Project  
**Program:** Cybersecurity Analysis – Algonquin College

## 1. Project Overview

This project involved the investigation of seven network packet capture (PCAPNG) files to identify suspicious network activity, analyze potential attacks, determine whether unauthorized access was successful, and assess the impact on internal resources.

The investigation focused on identifying an internal host responsible for suspicious network behavior and reconstructing the sequence of activities using Wireshark.

## 2. Investigation Objectives

- Identify suspicious network activities.
- Detect network reconnaissance and port scanning.
- Investigate repeated FTP authentication attempts.
- Determine whether unauthorized access was successful.
- Identify accessed and transferred files.
- Develop security recommendations to prevent similar incidents.

## 3. Tools and Technologies

| Tool / Technology | Purpose |
|---|---|
| Wireshark | Network packet analysis |
| PCAPNG | Network traffic evidence |
| TCP/IP | Network communication analysis |
| FTP | Authentication and file transfer investigation |
| ARP | Host discovery analysis |
| TCP SYN/ACK | Port scanning investigation |

## 4. Key Findings

### 4.1 Network Reconnaissance

The investigation identified 507 ARP requests originating from the suspicious host within approximately 2.7 seconds.

Ten active hosts were identified through the reconnaissance activity.

### 4.2 TCP Port Scanning

Two internal hosts were subjected to TCP SYN scanning:

- 192.168.2.108
- 192.168.2.107

The analysis identified several exposed services, including FTP, HTTP, RDP, SMB and RPC.

### 4.3 FTP Brute-Force Investigation

Two separate FTP attack attempts were identified.

- Target 192.168.2.107: FTP access attempts failed because the FTP port was closed.
- Target 192.168.2.108: An FTP authentication attempt succeeded, as confirmed by FTP response code 230.

### 4.4 Unauthorized Access and File Transfers

Following successful authentication, the investigation identified FTP directory listing and three file download operations.

Two of the transferred files were empty at the time of capture.

The evidence confirms unauthorized FTP access and file transfers, but does not establish that financial information was successfully stolen.

## 5. Incident Timeline

| Stage | Activity | Result |
|---|---|---|
| 1 | ARP reconnaissance | 10 hosts discovered |
| 2 | TCP SYN scanning | Exposed services identified |
| 3 | FTP brute-force against .107 | Failed |
| 4 | FTP brute-force against .108 | Successful authentication |
| 5 | FTP directory listing | Three files identified |
| 6 | FTP file retrieval | Three download operations observed |

## 6. Security Recommendations

- Replace unencrypted FTP with SFTP or FTPS.
- Enforce strong password policies.
- Implement account lockout and authentication rate limiting.
- Monitor abnormal ARP and TCP scanning activity.
- Restrict access to unnecessary network services.
- Centralize authentication logs in a SIEM.
- Investigate and isolate compromised systems.

## 7. Skills Demonstrated

- Network Traffic Analysis
- Wireshark Packet Investigation
- Network Reconnaissance Detection
- TCP SYN Scan Analysis
- FTP Authentication Analysis
- Brute-Force Attack Investigation
- Incident Timeline Reconstruction
- Security Reporting
- Incident Mitigation Recommendations

## 8. Project Documentation

Detailed investigation notes, Wireshark display filters, sanitized evidence, and the incident report will be added to this repository.

---

*Individual academic project developed as part of the Cybersecurity Analysis program at Algonquin College.*

