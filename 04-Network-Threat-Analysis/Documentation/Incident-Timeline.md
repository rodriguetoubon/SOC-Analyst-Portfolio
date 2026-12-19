
# Network Security Incident Timeline

## 1. Investigation Overview

**Source Host:** 192.168.2.111  
**Primary Target:** 192.168.2.108  
**Secondary Target:** 192.168.2.107  
**Analysis Tool:** Wireshark  
**Evidence Sources:** Six PCAPNG files

This timeline reconstructs the suspicious activities identified during the network traffic investigation.

## 2. Attack Timeline

| Evidence File | Activity | Source | Target | Result |
|---|---|---|---|---|
| file01.pcapng | ARP reconnaissance | 192.168.2.111 | 192.168.2.0/24 | 10 active hosts discovered |
| file02.pcapng | TCP SYN scan | 192.168.2.111 | 192.168.2.108 | FTP, HTTP and RDP identified |
| file04.pcapng | TCP SYN scan | 192.168.2.111 | 192.168.2.107 | HTTP, RPC, SMB and RDP services identified |
| file05.pcapng | FTP connection attempts | 192.168.2.111 | 192.168.2.107:21 | Unsuccessful |
| file06.pcapng | FTP authentication attempts | 192.168.2.111 | 192.168.2.108:21 | Successful authentication |
| file07.pcapng | FTP directory listing and file retrieval | 192.168.2.111 | 192.168.2.108 | Three file retrieval operations confirmed (file.doc, Payment.txt.txt and Test.txt.txt). |

## 3. Incident Progression

### Phase 1 – Network Discovery

The suspicious host generated 507 ARP requests in approximately 2.7 seconds.

Ten active hosts were discovered within the internal network.

### Phase 2 – Service Enumeration

TCP SYN scanning identified exposed services on two internal systems.

The primary target exposed FTP, HTTP and RDP services.

The secondary target exposed HTTP, RPC, SMB and RDP services.

### Phase 3 – FTP Access and Authentication Attempts

The source host attempted to access the FTP service on two targets.

The connection attempts against 192.168.2.107 were rejected because TCP port 21 was closed. No FTP authentication exchange occurred.

The attempts against 192.168.2.108 included approximately 180 username/password combinations.

### Phase 4 – Successful Authentication

FTP response code 230 confirmed successful authentication against 192.168.2.108.

An authenticated FTP session was subsequently established.

### Phase 5 – File Access and Retrieval

The attacker issued a directory listing command and identified three files.

- file.doc
- Payment.txt.txt
- Test.txt.txt

All three file retrieval operations were confirmed by FTP response code 226 (Transfer complete).

The retrieved files were:

- file.doc (129 bytes)
- Payment.txt.txt (0 bytes)
- Test.txt.txt (0 bytes)

One additional FTP response code 226 corresponded to the directory listing operation (LIST), rather than a file download.

Two retrieved files were empty at the time of capture.

One additional 226 response corresponded to the directory listing operation (LIST), not a file download.

## 4. Incident Outcome

| Investigation Question | Finding |
|---|---|
| Was reconnaissance observed? | Yes |
| Was port scanning observed? | Yes |
| Were FTP brute-force attempts observed? | Yes, against 192.168.2.108 |
| Were unsuccessful FTP connection attempts observed? | Yes, against 192.168.2.107 |
| Was unauthorized authentication successful? | Yes |
| Was file retrieval observed? | Yes, three retrieval operations |
| Was financial data theft confirmed? | No |

## 5. Key Takeaways

- Internal network reconnaissance should be monitored.
- Repeated authentication failures followed by success require investigation.
- FTP exposes credentials and file contents when used without encryption.
- Network traffic analysis can reconstruct suspicious activity across multiple captures.
- SIEM correlation can help detect similar attack patterns.

---

**Project:** Network Threat Analysis & Incident Investigation  
**Tool:** Wireshark  
**Project Type:** Individual Academic Project

