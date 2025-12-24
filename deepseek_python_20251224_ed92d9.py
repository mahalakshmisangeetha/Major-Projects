import pyshark
from collections import Counter
import re
import pandas as pd

class PCAPAnalyzer:
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
        self.protocols = Counter()
        self.top_talkers = Counter()
        self.dns_queries = []
        self.suspicious_activities = []

    def analyze(self):
        try:
            cap = pyshark.FileCapture(self.pcap_file, display_filter='tcp or udp or icmp or dns or http')
            for packet in cap:
                self._count_protocols(packet)
                self._count_talkers(packet)
                self._extract_dns(packet)
                self._detect_suspicious(packet)
            cap.close()
        except Exception as e:
            print(f"Error reading PCAP: {e}")

    def _count_protocols(self, packet):
        if hasattr(packet, 'highest_layer'):
            self.protocols[packet.highest_layer] += 1

    def _count_talkers(self, packet):
        if hasattr(packet, 'ip'):
            src = packet.ip.src
            dst = packet.ip.dst
            self.top_talkers[(src, dst)] += 1

    def _extract_dns(self, packet):
        if hasattr(packet, 'dns') and hasattr(packet.dns, 'qry_name'):
            self.dns_queries.append(packet.dns.qry_name)

    def _detect_suspicious(self, packet):
        # Detect plaintext credentials in HTTP
        if hasattr(packet, 'http') and hasattr(packet.http, 'authorization'):
            self.suspicious_activities.append(f"Plaintext auth in HTTP: {packet.http.authorization}")
        # Detect port scanning patterns
        if hasattr(packet, 'tcp') and hasattr(packet.tcp, 'flags'):
            if packet.tcp.flags == '0x0002':  # SYN only
                self.suspicious_activities.append(f"SYN scan detected from {packet.ip.src}")

    def generate_report(self):
        print("=== PCAP ANALYSIS REPORT ===\n")
        print(f"File: {self.pcap_file}\n")
        print("Protocol Distribution:")
        for proto, count in self.protocols.most_common():
            print(f"  {proto}: {count}")
        print("\nTop 5 Conversations:")
        for (src, dst), count in self.top_talkers.most_common(5):
            print(f"  {src} -> {dst}: {count} packets")
        print("\nDNS Queries (Sample):")
        for query in list(set(self.dns_queries))[:10]:
            print(f"  {query}")
        print("\nSuspicious Activities Detected:")
        for act in list(set(self.suspicious_activities))[:5]:
            print(f"  - {act}")

if __name__ == "__main__":
    analyzer = PCAPAnalyzer("sample.pcap")  # Change to your file
    analyzer.analyze()
    analyzer.generate_report()