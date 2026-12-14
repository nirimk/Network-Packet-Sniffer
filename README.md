# Packet Lens – Network Packet Sniffer

### Project Description

Packet Lens is a Python-based Network Packet Sniffer that reads, captures and analyses network packets. It displays packet information such as source and destination addresses, protocols, ports, packet lengths and TCP flags.

The project helps users understand network communication and identify unusual network activity using packet analysis.

## Features

- Reads and analyses PCAP packet capture files.
- Supports live packet capturing.
- Parses Ethernet frames and IPv4 packets.
- Identifies TCP, UDP, ICMP, ARP, IPv6 and other supported protocols.
- Displays source and destination MAC and IP addresses.
- Displays TCP and UDP port information.
- Identifies TCP flags such as SYN, ACK, FIN and RST.
- Calculates and checks IPv4 header checksums.
- Displays packet payload information.
- Provides packet statistics and traffic summaries.
- Identifies unusual packets, including fragmented and truncated packets.
- Detects possible TCP SYN port-scanning activity.
- Supports packet filtering.

## Technologies Used

- **Programming Language:** Python
- **Concepts:** Computer Networks, Packet Analysis and Network Protocols
- **File Format:** PCAP

## Project Files

| File / Folder | Description |
|---|---|
| `packets.py` | Parses Ethernet, IPv4, TCP and UDP packets and calculates checksums. |
| `capture.py` | Handles PCAP file reading, writing and packet capturing. |
| `stats.py` | Calculates packet statistics and traffic summaries. |
| `sniff.py` | Main command-line application. |
| `check.py` | Automated testing file. |
| `data/` | Contains the supplied practice PCAP files. |
| `Screenshots/` | Contains project output and testing screenshots. |

## How to Run the Project

Open the project folder in VS Code or PowerShell.

### 1. Run automated checks

```bash
python check.py
```

### 2. Analyse the office practice capture

```bash
python sniff.py data/office.pcap
```

### 3. Display the traffic summary

```bash
python sniff.py data/office.pcap --summary
```

### 4. Analyse the raw IP capture

```bash
python sniff.py data/raw-ip.pcap
```

### 5. Filter packets by port

```bash
python sniff.py data/office.pcap --port 80
```

## Test Results

The project was tested using the provided automated test file.

**Result: 16/16 checks passed.**

The automated checks verified packet parsing, checksum calculation, PCAP handling, packet statistics and capture functionality.

## Sample Packet Analysis

The supplied `data/office.pcap` practice file contained:

- **Total packets:** 196
- **Data transferred:** 71.1 KB
- **Capture duration:** 58.8 seconds
- **IPv4 packets:** 176
- **ARP packets:** 14
- **IPv6 packets:** 4
- **LLDP packets:** 2
- **TCP packets:** 142
- **UDP packets:** 25
- **ICMP packets:** 8

The analysis also identified fragmented packets, a truncated packet and an incorrect IPv4 checksum.

A possible SYN port scan was detected from `192.168.1.66` towards `192.168.1.10`, involving 25 destination ports.

These results are from the supplied practice capture file.

## Screenshots

### 1. Packet Details

Shows packet information, source and destination addresses, and protocol details.

[Packet Details](Screenshots/packet-details.png)

### 2. Traffic Summary

Shows packet counts, protocols, top ports, TCP flags and unusual traffic findings.

[Traffic Summary](Screenshots/traffic-summary.png)

### 3. Automated Test Results

Shows all 16 automated checks passing successfully.

[All Checks Passed](Screenshots/all-checks-passed.png)

## What I Learned

Through this project, I learned how network packets are structured and how different network protocols communicate. I gained practical knowledge of Ethernet, IPv4, TCP, UDP, PCAP files, checksums and network traffic analysis.

## Conclusion

Packet Lens demonstrates the working of a network packet sniffer using Python. It can analyse practice packet capture files, display packet details, calculate traffic statistics and identify unusual network activity.

