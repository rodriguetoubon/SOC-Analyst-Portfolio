
# Wireshark Display Filters – Network Investigation

## 1. Project Overview

This document contains Wireshark display filters used during the investigation of seven PCAPNG files.

The filters support network reconnaissance analysis, TCP port scanning investigation, FTP authentication analysis, and file transfer examination.

## 2. Network Reconnaissance

### Filter 1 – ARP Requests

```wireshark
arp.opcode == 1
```

**Purpose:** Display ARP requests used to identify active hosts on the local network.

### Filter 2 – ARP Requests from the Suspicious Host

```wireshark
arp.opcode == 1 && eth.src == 00:0c:29:d0:d8:a2
```

**Purpose:** Isolate ARP requests originating from the identified suspicious host.

## 3. TCP Port Scanning Analysis

### Filter 3 – TCP SYN Requests

```wireshark
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

**Purpose:** Identify initial TCP SYN packets commonly associated with connection attempts and SYN scanning.

### Filter 4 – Traffic Between the Source and Primary Target

```wireshark
ip.addr == 192.168.2.108 && ip.addr == 192.168.2.111
```

**Purpose:** Examine communication between the suspicious host and the primary FTP target.

### Filter 5 – SYN/ACK Responses

```wireshark
tcp.flags.syn == 1 && tcp.flags.ack == 1
```

**Purpose:** Identify TCP responses indicating that a service may be listening on a port.

## 4. FTP Investigation

### Filter 6 – FTP Traffic

```wireshark
ftp
```

**Purpose:** Display FTP protocol traffic for authentication and file transfer investigation.

### Filter 7 – FTP Authentication Commands

```wireshark
ftp.request.command == "USER" || ftp.request.command == "PASS"
```

**Purpose:** Identify FTP username and password command requests.

**Security note:** FTP authentication may expose credentials in plaintext. Do not publish actual passwords or sensitive packet contents.

### Filter 8 – FTP Traffic Between Source and Primary Target

```wireshark
ip.addr == 192.168.2.111 && ip.addr == 192.168.2.108 && tcp.port == 21
```

**Purpose:** Isolate FTP control-channel communication between the suspicious host and the primary target.

## 5. Investigation Workflow

The following workflow was used during the analysis:

1. Identify suspicious ARP activity.
2. Isolate TCP SYN requests.
3. Examine TCP responses to identify exposed services.
4. Filter FTP communication.
5. Investigate authentication requests and server responses.
6. Examine FTP directory listing and file retrieval commands.
7. Correlate observations across the seven captures.

## 6. Skills Demonstrated

- Wireshark Display Filter Usage
- ARP Traffic Analysis
- TCP SYN Scan Investigation
- FTP Protocol Analysis
- Authentication Monitoring
- Network Evidence Correlation
- Packet-Level Investigation

---

**Tool:** Wireshark  
**Project:** Network Threat Analysis & Incident Investigation
