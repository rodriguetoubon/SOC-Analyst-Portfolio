
# Network Threat Analysis & Incident Investigation

**Network Security | Digital Forensics | Threat Detection**

## Project Overview

An individual network security investigation involving seven PCAPNG files analyzed with Wireshark.

The objective was to identify suspicious network activity, investigate potential attacks, determine whether unauthorized access occurred, and assess the observed impact.

## Investigation Highlights

- Identified suspicious ARP reconnaissance activity.
- Investigated TCP SYN port scanning.
- Analyzed repeated FTP authentication attempts.
- Confirmed successful unauthorized FTP authentication.
- Investigated FTP directory listing and file retrieval.
- Developed security recommendations.

## Key Findings

| Activity | Result |
|---|---|
| ARP reconnaissance | 10 active hosts discovered |
| TCP SYN scanning | Two internal targets identified |
| FTP attack against .107 | Unsuccessful |
| FTP attack against .108 | Successful authentication |
| FTP file retrieval | Three downloads observed |

## Tools and Technologies

- Wireshark
- PCAPNG
- TCP/IP
- ARP
- FTP
- TCP SYN Analysis

## Technical Documentation

### Incident Investigation

- [Detailed Incident Report](Documentation/Incident-Report.md)
- [Incident Timeline](Documentation/Incident-Timeline.md)

### Wireshark Analysis

- [Wireshark Display Filters](Wireshark/Display-Filters.md)

## Skills Demonstrated

- Network Traffic Analysis
- Network Reconnaissance Investigation
- Port Scanning Analysis
- FTP Authentication Investigation
- Incident Reconstruction
- Evidence-Based Reporting
- Security Mitigation Recommendations

## Project Information

**Project Type:** Individual Academic Project  
**Program:** Cybersecurity Analysis – Algonquin College  
**Analysis Tool:** Wireshark  
**Evidence:** Seven PCAPNG network captures

---

*This project demonstrates practical network investigation skills through packet-level analysis and evidence-based incident reporting.*
