# Network Traffic Analyzer with MITRE ATT&CK Mapping

A Python-based network traffic analysis tool that detects suspicious patterns in network traffic and maps findings to the [MITRE ATT&CK](https://attack.mitre.org/) framework.

## Features

- **Port Scan Detection** (T1046) — Identifies hosts scanning multiple ports
- **Brute Force Detection** (T1110) — Flags repeated authentication attempts
- **Data Exfiltration Detection** (T1048) — Alerts on large outbound data transfers
- **DNS Tunneling Detection** (T1071.004) — Detects excessive DNS queries
- **Cleartext Protocol Detection** (T1040) — Identifies insecure FTP, Telnet, HTTP usage
- **Lateral Movement Detection** (T1021) — Tracks internal host-to-host connections via SSH, RDP, SMB
- **C2 Beaconing Detection** (T1571) — Flags regular connections to non-standard ports
- **JSON Report Export** — Structured output for integration with SIEM tools

## Installation

```bash
git clone https://github.com/[your-username]/network-traffic-analyzer.git
cd network-traffic-analyzer
# No external dependencies required — uses Python standard library only
```

**Requirements:** Python 3.8+

## Usage

### Quick Demo (generates sample attack data)
```bash
python network_analyzer.py --demo
```

### Analyze a CSV File
```bash
python network_analyzer.py -f traffic.csv
```

### Analyze and Export JSON Report
```bash
python network_analyzer.py -f traffic.csv -o report
```

### Generate Sample Data Only
```bash
python network_analyzer.py --generate-sample sample_traffic.csv
```

## CSV Input Format

| Column | Description | Example |
|--------|-------------|---------|
| timestamp | ISO format timestamp | 2026-03-15T08:15:30 |
| src_ip | Source IP address | 192.168.1.10 |
| dst_ip | Destination IP address | 203.0.113.5 |
| src_port | Source port | 52341 |
| dst_port | Destination port | 443 |
| protocol | Protocol (TCP/UDP/DNS) | TCP |
| bytes | Packet size in bytes | 1500 |
| flags | TCP flags | SYN,ACK |
| info | Additional info | Normal traffic |

## Sample Output

```
==========================================================
  ANALYSIS REPORT
==========================================================

--- Traffic Statistics ---
  Total Packets Analyzed:  482
  Unique Source IPs:       45
  Unique Destination IPs:  30

--- Alerts Summary ---
  Total Alerts: 12
  CRITICAL: 1
  HIGH: 5
  MEDIUM: 6

--- Detailed Alerts ---

  [CRITICAL] ALERT-0001
  Type: data_exfiltration
  MITRE ATT&CK: T1048 - Exfiltration Over Alternative Protocol
  Tactic: Exfiltration
  Details: Large data transfer: 192.168.1.25 -> 203.0.113.99 (2.45 MB)
```

## MITRE ATT&CK Techniques Covered

| Technique ID | Name | Tactic |
|-------------|------|--------|
| T1046 | Network Service Scanning | Discovery |
| T1110 | Brute Force | Credential Access |
| T1048 | Exfiltration Over Alternative Protocol | Exfiltration |
| T1071.004 | Application Layer Protocol: DNS | Command and Control |
| T1040 | Network Sniffing | Credential Access |
| T1021 | Remote Services | Lateral Movement |
| T1571 | Non-Standard Port | Command and Control |

## Project Structure

```
network-traffic-analyzer/
├── network_analyzer.py    # Main analysis engine
├── README.md              # Documentation
├── requirements.txt       # Dependencies (stdlib only)
├── sample_traffic.csv     # Generated sample data (after demo run)
└── LICENSE                # MIT License
```

## Future Enhancements

- [ ] PCAP file parsing with `scapy` integration
- [ ] Real-time traffic monitoring mode
- [ ] Elasticsearch/Splunk export integration
- [ ] GeoIP lookup for external IPs
- [ ] Machine learning-based anomaly detection

## License

MIT License — see [LICENSE](LICENSE) for details.

## Author

**[Your Name]** — MS Computer Science, Clark University
- Concentration: Cybersecurity & Healthcare Information Systems
- [LinkedIn](https://linkedin.com/in/your-profile) | [GitHub](https://github.com/your-username)
