# Network Threat Analysis & Incident Investigation

**Network Security | Digital Forensics | Threat Detection**

## Project Overview

An individual network security investigation involving six PCAPNG files analyzed with Wireshark.

The objective was to identify suspicious network activity, investigate potential attacks, assess authentication events, and evaluate the observed impact.

## Investigation Highlights

- Identified suspicious ARP-based host discovery activity.
- Investigated TCP SYN port scanning against two internal hosts.
- Analyzed repeated FTP credential attempts.
- Identified successful FTP authentication following repeated credential attempts.
- Investigated FTP directory listing and file retrieval activity.
- Developed security recommendations and illustrative SIEM detection queries.

## Key Findings

| **Activity** | **Result** |
|---|---|
| ARP host discovery | 10 active hosts identified |
| TCP SYN scanning | Two internal targets identified |
| FTP connection attempts against .107 | Unsuccessful; port 21 was closed |
| FTP authentication against .108 | Successful authentication observed |
| FTP file retrieval | Three RETR commands observed; one non-empty file identified |

## Investigation Evidence

The following screenshots provide visual evidence of the network activities identified during the investigation.

### 1. ARP Host Discovery
![ARP Host Discovery](Screenshots/01-arp-host-discovery.png)

Identified ARP-based host discovery activity involving multiple internal network addresses.

### 2. TCP SYN Port Scanning
![TCP SYN Scan - Host 192.168.2.107](Screenshots/02a-tcp-syn-scan-192.168.2.107.png)

![TCP SYN Scan - Host 192.168.2.108](Screenshots/02b-tcp-syn-scan-192.168.2.108.png)

Observed TCP SYN scanning activity targeting two internal hosts.

### 3. FTP Authentication Investigation
![FTP Failed Authentication](Screenshots/04a-ftp-failed-authentication.png)

![FTP Successful Authentication](Screenshots/04b-ftp-successful-authentication.png)

Identified repeated FTP authentication failures followed by a successful login response.

### 4. FTP Directory Listing and File Retrieval
![FTP Directory Listing and File Retrieval](Screenshots/05-ftp-directory-listing-and-file-retrieval.png)

Observed one directory listing command and three file retrieval requests.

### 5. FTP Transfer Completion
![FTP Transfer Completion](Screenshots/06-ftp-transfer-completion.png)

Observed FTP server responses indicating transfer completion.

## Tools and Technologies

- Wireshark
- PCAPNG
- TCP/IP
- ARP
- FTP
- TCP SYN Analysis
- MITRE ATT&CK
- Splunk SPL (detection query development)

## Technical Documentation

### Incident Investigation

- [Detailed Incident Report](Documentation/Incident-Report.md)
- [Incident Timeline](Documentation/Incident-Timeline.md)

### Detection Engineering

- [MITRE ATT&CK Mapping & Splunk Detection](Documentation/MITRE-ATTACK-and-Splunk-Detection.md)

### Wireshark Analysis

- [Wireshark Display Filters](Wireshark/Display-Filters.md)

## Skills Demonstrated

- Network Traffic Analysis
- Wireshark Investigation
- Network Reconnaissance Analysis
- TCP Port Scanning Detection
- FTP Authentication Investigation
- Brute-Force Behavior Analysis
- Incident Reconstruction
- MITRE ATT&CK Mapping
- SIEM Detection Logic Development
- Evidence-Based Reporting
- Security Mitigation Recommendations

## Project Information

**Project Type:** Individual Academic Project  
**Program:** Cybersecurity Analysis – Algonquin College  
**Analysis Tool:** Wireshark  
**Evidence:** Six PCAPNG network captures

---

*This project demonstrates practical network investigation skills through packet-level analysis, evidence correlation, incident reconstruction, and security reporting.*

**Note:** The Splunk detection queries are illustrative and have not yet been validated against an imported Splunk dataset.
