#!/usr/bin/env python3
"""
Network Traffic Analyzer with MITRE ATT&CK Mapping
====================================================
Analyzes network traffic (pcap files or live CSV logs) to detect suspicious
patterns and maps findings to MITRE ATT&CK techniques.

Author: [Your Name]
GitHub: github.com/[your-username]/network-traffic-analyzer
"""

import csv
import json
import os
import sys
import argparse
from datetime import datetime
from collections import defaultdict, Counter


# ============================================================
# MITRE ATT&CK TECHNIQUE MAPPING
# ============================================================
MITRE_ATTACK_MAP = {
    "port_scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Scanning",
        "tactic": "Discovery",
        "description": "Adversaries may scan for open ports to identify services running on remote hosts.",
        "severity": "MEDIUM",
        "mitre_url": "https://attack.mitre.org/techniques/T1046/"
    },
    "brute_force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain access to accounts.",
        "severity": "HIGH",
        "mitre_url": "https://attack.mitre.org/techniques/T1110/"
    },
    "data_exfiltration": {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "description": "Adversaries may exfiltrate data using a protocol other than command and control.",
        "severity": "CRITICAL",
        "mitre_url": "https://attack.mitre.org/techniques/T1048/"
    },
    "dns_tunneling": {
        "technique_id": "T1071.004",
        "technique_name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using DNS to avoid detection.",
        "severity": "HIGH",
        "mitre_url": "https://attack.mitre.org/techniques/T1071/004/"
    },
    "cleartext_protocol": {
        "technique_id": "T1040",
        "technique_name": "Network Sniffing",
        "tactic": "Credential Access",
        "description": "Cleartext protocols (FTP, Telnet, HTTP) expose credentials to sniffing attacks.",
        "severity": "MEDIUM",
        "mitre_url": "https://attack.mitre.org/techniques/T1040/"
    },
    "lateral_movement": {
        "technique_id": "T1021",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use remote services (SSH, RDP, SMB) to move laterally.",
        "severity": "HIGH",
        "mitre_url": "https://attack.mitre.org/techniques/T1021/"
    },
    "c2_communication": {
        "technique_id": "T1571",
        "technique_name": "Non-Standard Port",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate over non-standard ports to bypass filtering.",
        "severity": "HIGH",
        "mitre_url": "https://attack.mitre.org/techniques/T1571/"
    },
}

# Known suspicious/common attack ports
SUSPICIOUS_PORTS = {
    4444: "Metasploit default",
    5555: "Common RAT",
    1234: "Common backdoor",
    31337: "Back Orifice",
    6667: "IRC (common C2)",
    6697: "IRC over TLS (common C2)",
    8080: "HTTP proxy (potential C2)",
    9090: "Common web admin",
    3389: "RDP",
    445: "SMB",
    135: "MSRPC",
}

CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 80: "HTTP", 25: "SMTP", 110: "POP3", 143: "IMAP"}
LATERAL_MOVEMENT_PORTS = {22: "SSH", 3389: "RDP", 445: "SMB", 5985: "WinRM", 5986: "WinRM-HTTPS"}


# ============================================================
# TRAFFIC ANALYZER ENGINE
# ============================================================
class NetworkTrafficAnalyzer:
    """Core analysis engine for detecting suspicious network patterns."""

    def __init__(self, config=None):
        self.config = config or self._default_config()
        self.packets = []
        self.alerts = []
        self.stats = {
            "total_packets": 0,
            "unique_sources": set(),
            "unique_destinations": set(),
            "protocols": Counter(),
            "ports": Counter(),
        }

    @staticmethod
    def _default_config():
        return {
            "port_scan_threshold": 15,       # Unique ports from single IP
            "brute_force_threshold": 10,      # Failed connections to auth ports
            "data_exfil_threshold": 1000000,  # Bytes (1MB) outbound to single IP
            "dns_query_threshold": 50,        # DNS queries in short window
            "c2_beacon_threshold": 5,         # Regular interval connections
            "time_window_seconds": 60,        # Analysis time window
        }

    def load_csv(self, filepath):
        """Load network traffic from CSV file."""
        print(f"\n[*] Loading traffic data from: {filepath}")
        with open(filepath, "r") as f:
            reader = csv.DictReader(f)
            for row in reader:
                packet = {
                    "timestamp": row.get("timestamp", ""),
                    "src_ip": row.get("src_ip", ""),
                    "dst_ip": row.get("dst_ip", ""),
                    "src_port": int(row.get("src_port", 0)),
                    "dst_port": int(row.get("dst_port", 0)),
                    "protocol": row.get("protocol", "TCP").upper(),
                    "bytes": int(row.get("bytes", 0)),
                    "flags": row.get("flags", ""),
                    "info": row.get("info", ""),
                }
                self.packets.append(packet)
        self.stats["total_packets"] = len(self.packets)
        print(f"[+] Loaded {len(self.packets)} packets")
        return self

    def analyze(self):
        """Run all detection modules on loaded traffic."""
        print("\n" + "=" * 60)
        print("  NETWORK TRAFFIC ANALYSIS ENGINE")
        print("=" * 60)

        self._compute_stats()
        self._detect_port_scanning()
        self._detect_brute_force()
        self._detect_data_exfiltration()
        self._detect_dns_tunneling()
        self._detect_cleartext_protocols()
        self._detect_lateral_movement()
        self._detect_c2_beaconing()
        self._detect_suspicious_ports()

        return self

    def _compute_stats(self):
        """Compute basic traffic statistics."""
        for pkt in self.packets:
            self.stats["unique_sources"].add(pkt["src_ip"])
            self.stats["unique_destinations"].add(pkt["dst_ip"])
            self.stats["protocols"][pkt["protocol"]] += 1
            self.stats["ports"][pkt["dst_port"]] += 1

    def _add_alert(self, alert_type, details):
        """Add a detection alert with MITRE ATT&CK mapping."""
        mitre = MITRE_ATTACK_MAP.get(alert_type, {})
        alert = {
            "id": f"ALERT-{len(self.alerts) + 1:04d}",
            "timestamp": datetime.now().isoformat(),
            "type": alert_type,
            "severity": mitre.get("severity", "INFO"),
            "mitre_technique_id": mitre.get("technique_id", "N/A"),
            "mitre_technique_name": mitre.get("technique_name", "N/A"),
            "mitre_tactic": mitre.get("tactic", "N/A"),
            "mitre_url": mitre.get("mitre_url", ""),
            "details": details,
        }
        self.alerts.append(alert)

    def _detect_port_scanning(self):
        """Detect port scanning activity (T1046)."""
        print("\n[*] Checking for port scanning activity...")
        src_to_ports = defaultdict(set)
        for pkt in self.packets:
            src_to_ports[pkt["src_ip"]].add(pkt["dst_port"])

        for src_ip, ports in src_to_ports.items():
            if len(ports) >= self.config["port_scan_threshold"]:
                self._add_alert("port_scan", {
                    "source_ip": src_ip,
                    "unique_ports_scanned": len(ports),
                    "sample_ports": sorted(list(ports))[:20],
                    "message": f"Host {src_ip} scanned {len(ports)} unique ports"
                })
                print(f"  [!] Port scan detected: {src_ip} -> {len(ports)} ports")

    def _detect_brute_force(self):
        """Detect brute force attempts (T1110)."""
        print("[*] Checking for brute force attempts...")
        auth_ports = {22, 23, 21, 3389, 445, 3306, 1433, 5432}
        src_auth_attempts = defaultdict(int)

        for pkt in self.packets:
            if pkt["dst_port"] in auth_ports:
                src_auth_attempts[(pkt["src_ip"], pkt["dst_ip"], pkt["dst_port"])] += 1

        for (src, dst, port), count in src_auth_attempts.items():
            if count >= self.config["brute_force_threshold"]:
                self._add_alert("brute_force", {
                    "source_ip": src,
                    "target_ip": dst,
                    "target_port": port,
                    "attempt_count": count,
                    "message": f"Brute force detected: {src} -> {dst}:{port} ({count} attempts)"
                })
                print(f"  [!] Brute force: {src} -> {dst}:{port} ({count} attempts)")

    def _detect_data_exfiltration(self):
        """Detect potential data exfiltration (T1048)."""
        print("[*] Checking for data exfiltration...")
        outbound_bytes = defaultdict(int)

        for pkt in self.packets:
            outbound_bytes[(pkt["src_ip"], pkt["dst_ip"])] += pkt["bytes"]

        for (src, dst), total_bytes in outbound_bytes.items():
            if total_bytes >= self.config["data_exfil_threshold"]:
                mb = total_bytes / (1024 * 1024)
                self._add_alert("data_exfiltration", {
                    "source_ip": src,
                    "destination_ip": dst,
                    "total_bytes": total_bytes,
                    "total_mb": round(mb, 2),
                    "message": f"Large data transfer: {src} -> {dst} ({mb:.2f} MB)"
                })
                print(f"  [!] Exfiltration risk: {src} -> {dst} ({mb:.2f} MB)")

    def _detect_dns_tunneling(self):
        """Detect DNS tunneling (T1071.004)."""
        print("[*] Checking for DNS tunneling...")
        dns_counts = defaultdict(int)

        for pkt in self.packets:
            if pkt["dst_port"] == 53 or pkt["protocol"] == "DNS":
                dns_counts[pkt["src_ip"]] += 1

        for src_ip, count in dns_counts.items():
            if count >= self.config["dns_query_threshold"]:
                self._add_alert("dns_tunneling", {
                    "source_ip": src_ip,
                    "query_count": count,
                    "message": f"Excessive DNS queries from {src_ip}: {count} queries"
                })
                print(f"  [!] DNS tunneling risk: {src_ip} ({count} queries)")

    def _detect_cleartext_protocols(self):
        """Detect use of cleartext protocols (T1040)."""
        print("[*] Checking for cleartext protocol usage...")
        cleartext_usage = defaultdict(lambda: defaultdict(int))

        for pkt in self.packets:
            if pkt["dst_port"] in CLEARTEXT_PORTS:
                proto_name = CLEARTEXT_PORTS[pkt["dst_port"]]
                cleartext_usage[proto_name][(pkt["src_ip"], pkt["dst_ip"])] += 1

        for proto, connections in cleartext_usage.items():
            for (src, dst), count in connections.items():
                if count >= 3:
                    self._add_alert("cleartext_protocol", {
                        "protocol": proto,
                        "source_ip": src,
                        "destination_ip": dst,
                        "packet_count": count,
                        "message": f"Cleartext {proto} traffic: {src} -> {dst} ({count} packets)"
                    })
                    print(f"  [!] Cleartext {proto}: {src} -> {dst} ({count} packets)")

    def _detect_lateral_movement(self):
        """Detect lateral movement (T1021)."""
        print("[*] Checking for lateral movement...")
        internal_prefixes = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                             "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                             "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                             "172.30.", "172.31.", "192.168.")

        lateral_connections = defaultdict(set)
        for pkt in self.packets:
            if (pkt["dst_port"] in LATERAL_MOVEMENT_PORTS and
                    pkt["src_ip"].startswith(internal_prefixes) and
                    pkt["dst_ip"].startswith(internal_prefixes)):
                lateral_connections[pkt["src_ip"]].add(
                    (pkt["dst_ip"], pkt["dst_port"])
                )

        for src_ip, targets in lateral_connections.items():
            if len(targets) >= 3:
                self._add_alert("lateral_movement", {
                    "source_ip": src_ip,
                    "targets": [{"ip": t[0], "port": t[1]} for t in targets],
                    "unique_targets": len(targets),
                    "message": f"Lateral movement: {src_ip} connected to {len(targets)} internal hosts"
                })
                print(f"  [!] Lateral movement: {src_ip} -> {len(targets)} hosts")

    def _detect_c2_beaconing(self):
        """Detect C2 beaconing on non-standard ports (T1571)."""
        print("[*] Checking for C2 beaconing...")
        standard_ports = {80, 443, 53, 22, 25, 110, 143, 993, 995, 587, 8080, 8443}

        non_standard = defaultdict(int)
        for pkt in self.packets:
            if pkt["dst_port"] not in standard_ports and pkt["dst_port"] > 1024:
                non_standard[(pkt["src_ip"], pkt["dst_ip"], pkt["dst_port"])] += 1

        for (src, dst, port), count in non_standard.items():
            if count >= self.config["c2_beacon_threshold"]:
                self._add_alert("c2_communication", {
                    "source_ip": src,
                    "destination_ip": dst,
                    "port": port,
                    "connection_count": count,
                    "message": f"C2 beacon risk: {src} -> {dst}:{port} ({count} connections)"
                })
                print(f"  [!] C2 beacon: {src} -> {dst}:{port} ({count} connections)")

    def _detect_suspicious_ports(self):
        """Flag connections to known suspicious ports."""
        print("[*] Checking for known suspicious ports...")
        for pkt in self.packets:
            if pkt["dst_port"] in SUSPICIOUS_PORTS:
                reason = SUSPICIOUS_PORTS[pkt["dst_port"]]
                self._add_alert("c2_communication", {
                    "source_ip": pkt["src_ip"],
                    "destination_ip": pkt["dst_ip"],
                    "port": pkt["dst_port"],
                    "reason": reason,
                    "message": f"Suspicious port: {pkt['src_ip']} -> {pkt['dst_ip']}:{pkt['dst_port']} ({reason})"
                })

    # ============================================================
    # REPORTING
    # ============================================================
    def print_report(self):
        """Print a formatted analysis report to console."""
        print("\n" + "=" * 60)
        print("  ANALYSIS REPORT")
        print("=" * 60)

        # Statistics
        print(f"\n--- Traffic Statistics ---")
        print(f"  Total Packets Analyzed:  {self.stats['total_packets']}")
        print(f"  Unique Source IPs:       {len(self.stats['unique_sources'])}")
        print(f"  Unique Destination IPs:  {len(self.stats['unique_destinations'])}")
        print(f"  Protocols:               {dict(self.stats['protocols'])}")
        print(f"  Top 10 Destination Ports: {self.stats['ports'].most_common(10)}")

        # Alerts by severity
        print(f"\n--- Alerts Summary ---")
        print(f"  Total Alerts: {len(self.alerts)}")

        severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        severity_counts = Counter(a["severity"] for a in self.alerts)
        for sev in severity_order:
            count = severity_counts.get(sev, 0)
            if count > 0:
                print(f"  {sev}: {count}")

        # Detailed alerts
        if self.alerts:
            print(f"\n--- Detailed Alerts ---")
            for alert in sorted(self.alerts, key=lambda x: severity_order.index(x["severity"])):
                print(f"\n  [{alert['severity']}] {alert['id']}")
                print(f"  Type: {alert['type']}")
                print(f"  MITRE ATT&CK: {alert['mitre_technique_id']} - {alert['mitre_technique_name']}")
                print(f"  Tactic: {alert['mitre_tactic']}")
                print(f"  Details: {alert['details']['message']}")
                if alert['mitre_url']:
                    print(f"  Reference: {alert['mitre_url']}")
        else:
            print("\n  [+] No suspicious activity detected.")

        print("\n" + "=" * 60)
        return self

    def export_json(self, filepath):
        """Export analysis results to JSON."""
        report = {
            "report_generated": datetime.now().isoformat(),
            "statistics": {
                "total_packets": self.stats["total_packets"],
                "unique_sources": len(self.stats["unique_sources"]),
                "unique_destinations": len(self.stats["unique_destinations"]),
                "protocols": dict(self.stats["protocols"]),
                "top_ports": self.stats["ports"].most_common(20),
            },
            "alerts_summary": {
                "total": len(self.alerts),
                "by_severity": dict(Counter(a["severity"] for a in self.alerts)),
                "by_tactic": dict(Counter(a["mitre_tactic"] for a in self.alerts)),
            },
            "alerts": self.alerts,
            "mitre_techniques_observed": list(set(
                a["mitre_technique_id"] for a in self.alerts if a["mitre_technique_id"] != "N/A"
            )),
        }

        with open(filepath, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] Report exported to: {filepath}")
        return self


# ============================================================
# SAMPLE DATA GENERATOR (for testing/demo)
# ============================================================
def generate_sample_data(filepath):
    """Generate sample network traffic CSV for demonstration."""
    import random

    print(f"[*] Generating sample traffic data: {filepath}")
    internal_ips = [f"192.168.1.{i}" for i in range(10, 50)]
    external_ips = [f"203.0.113.{i}" for i in range(1, 20)]
    attacker_ip = "10.0.0.99"

    rows = []
    base_time = datetime(2026, 3, 15, 8, 0, 0)

    # Normal traffic
    for i in range(200):
        src = random.choice(internal_ips)
        dst = random.choice(external_ips)
        ts = base_time.replace(minute=random.randint(0, 59), second=random.randint(0, 59))
        rows.append({
            "timestamp": ts.isoformat(),
            "src_ip": src, "dst_ip": dst,
            "src_port": random.randint(49152, 65535), "dst_port": random.choice([80, 443, 53, 8080]),
            "protocol": random.choice(["TCP", "TCP", "UDP"]),
            "bytes": random.randint(64, 15000),
            "flags": "ACK", "info": "Normal traffic"
        })

    # Port scan simulation
    for port in range(1, 100):
        ts = base_time.replace(minute=15, second=port % 60)
        rows.append({
            "timestamp": ts.isoformat(),
            "src_ip": attacker_ip, "dst_ip": "192.168.1.20",
            "src_port": random.randint(49152, 65535), "dst_port": port,
            "protocol": "TCP", "bytes": 64, "flags": "SYN", "info": "Port scan"
        })

    # Brute force simulation (SSH)
    for i in range(25):
        ts = base_time.replace(minute=20, second=i * 2)
        rows.append({
            "timestamp": ts.isoformat(),
            "src_ip": attacker_ip, "dst_ip": "192.168.1.30",
            "src_port": random.randint(49152, 65535), "dst_port": 22,
            "protocol": "TCP", "bytes": 128, "flags": "SYN", "info": "SSH attempt"
        })

    # Data exfiltration simulation
    for i in range(20):
        ts = base_time.replace(minute=30, second=i * 3)
        rows.append({
            "timestamp": ts.isoformat(),
            "src_ip": "192.168.1.25", "dst_ip": "203.0.113.99",
            "src_port": random.randint(49152, 65535), "dst_port": 443,
            "protocol": "TCP", "bytes": random.randint(50000, 200000),
            "flags": "ACK,PSH", "info": "Large transfer"
        })

    # DNS tunneling simulation
    for i in range(60):
        ts = base_time.replace(minute=35, second=i % 60)
        rows.append({
            "timestamp": ts.isoformat(),
            "src_ip": "192.168.1.15", "dst_ip": "8.8.8.8",
            "src_port": random.randint(49152, 65535), "dst_port": 53,
            "protocol": "DNS", "bytes": random.randint(64, 512),
            "flags": "", "info": "DNS query"
        })

    # Cleartext FTP traffic
    for i in range(10):
        ts = base_time.replace(minute=40, second=i * 5)
        rows.append({
            "timestamp": ts.isoformat(),
            "src_ip": "192.168.1.35", "dst_ip": "192.168.1.5",
            "src_port": random.randint(49152, 65535), "dst_port": 21,
            "protocol": "TCP", "bytes": random.randint(64, 4096),
            "flags": "ACK", "info": "FTP connection"
        })

    # Lateral movement simulation
    for target in ["192.168.1.11", "192.168.1.12", "192.168.1.13", "192.168.1.14"]:
        for i in range(3):
            ts = base_time.replace(minute=45, second=i * 10)
            rows.append({
                "timestamp": ts.isoformat(),
                "src_ip": "192.168.1.25", "dst_ip": target,
                "src_port": random.randint(49152, 65535),
                "dst_port": random.choice([22, 445, 3389]),
                "protocol": "TCP", "bytes": random.randint(128, 2048),
                "flags": "SYN", "info": "Internal connection"
            })

    # C2 beaconing simulation
    for i in range(10):
        ts = base_time.replace(minute=50, second=i * 6)
        rows.append({
            "timestamp": ts.isoformat(),
            "src_ip": "192.168.1.40", "dst_ip": "203.0.113.50",
            "src_port": random.randint(49152, 65535), "dst_port": 4444,
            "protocol": "TCP", "bytes": random.randint(64, 512),
            "flags": "ACK", "info": "Suspicious connection"
        })

    # Write CSV
    fieldnames = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
                   "protocol", "bytes", "flags", "info"]
    with open(filepath, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in sorted(rows, key=lambda x: x["timestamp"]):
            writer.writerow(row)

    print(f"[+] Generated {len(rows)} sample packets")


# ============================================================
# CLI INTERFACE
# ============================================================
def main():
    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer with MITRE ATT&CK Mapping",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python network_analyzer.py --demo                     Run with sample data
  python network_analyzer.py -f traffic.csv             Analyze a CSV file
  python network_analyzer.py -f traffic.csv -o report   Analyze and export report
        """
    )
    parser.add_argument("-f", "--file", help="Path to CSV traffic file")
    parser.add_argument("-o", "--output", help="Output JSON report filename (without extension)")
    parser.add_argument("--demo", action="store_true", help="Generate and analyze sample data")
    parser.add_argument("--generate-sample", help="Generate sample CSV at specified path")

    args = parser.parse_args()

    if args.generate_sample:
        generate_sample_data(args.generate_sample)
        return

    if args.demo:
        sample_path = "sample_traffic.csv"
        generate_sample_data(sample_path)
        args.file = sample_path

    if not args.file:
        parser.print_help()
        print("\nError: Please provide a traffic file (-f) or use --demo mode")
        sys.exit(1)

    if not os.path.exists(args.file):
        print(f"Error: File not found: {args.file}")
        sys.exit(1)

    # Run analysis
    analyzer = NetworkTrafficAnalyzer()
    analyzer.load_csv(args.file)
    analyzer.analyze()
    analyzer.print_report()

    if args.output:
        analyzer.export_json(f"{args.output}.json")

    print(f"\n[+] Analysis complete. {len(analyzer.alerts)} alerts generated.")


if __name__ == "__main__":
    main()
