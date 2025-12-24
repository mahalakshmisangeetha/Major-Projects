import socket
import nmap
import requests
from urllib.parse import urlparse
import concurrent.futures

class VAPTTool:
    def __init__(self, target):
        self.target = target
        self.open_ports = []
        self.services = {}
        self.vulnerabilities = []

    def scan_ports(self):
        nm = nmap.PortScanner()
        try:
            nm.scan(self.target, arguments='-sS -T4 -F')  # SYN scan, top ports
            for proto in nm[self.target].all_protocols():
                for port in nm[self.target][proto]:
                    if nm[self.target][proto][port]['state'] == 'open':
                        self.open_ports.append(port)
                        service = nm[self.target][proto][port]['name']
                        self.services[port] = service
        except Exception as e:
            print(f"Port scan failed: {e}")

    def check_http_headers(self, port):
        try:
            url = f"http://{self.target}:{port}"
            resp = requests.get(url, timeout=5)
            headers = resp.headers
            security_headers = ['X-Frame-Options', 'X-Content-Type-Options', 'Strict-Transport-Security']
            missing = [h for h in security_headers if h not in headers]
            if missing:
                self.vulnerabilities.append(f"Missing security headers on port {port}: {missing}")
        except:
            pass

    def suggest_vulnerabilities(self):
        vuln_map = {
            'ftp': 'Weak FTP configuration or anonymous login',
            'ssh': 'Weak SSH keys or default credentials',
            'http': 'Possible web vulnerabilities (XSS, SQLi)',
            'telnet': 'Unencrypted credentials transmission',
            'mysql': 'Default or weak database credentials'
        }
        for port, service in self.services.items():
            for key, desc in vuln_map.items():
                if key in service:
                    self.vulnerabilities.append(f"Port {port} ({service}): {desc}")

    def run(self):
        print(f"Scanning target: {self.target}")
        self.scan_ports()
        with concurrent.futures.ThreadPoolExecutor() as executor:
            executor.map(self.check_http_headers, self.open_ports)
        self.suggest_vulnerabilities()
        self.report()

    def report(self):
        print("\n=== VAPT SCAN REPORT ===\n")
        print("Target:", self.target)
        print("\nOpen Ports & Services:")
        for port, service in self.services.items():
            print(f"  Port {port}: {service}")
        print("\nPotential Vulnerabilities/Issues:")
        for vuln in self.vulnerabilities:
            print(f"  - {vuln}")
        print("\n[+] Scan completed.")

if __name__ == "__main__":
    target = input("Enter IP/Domain to scan: ")
    tool = VAPTTool(target)
    tool.run()