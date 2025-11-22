#!/usr/bin/env python3
"""
Advanced Network Port Scanner
A professional-grade network port scanner with service detection,
OS fingerprinting, and vulnerability assessment capabilities.

Author: Security Tools
License: MIT
"""

import socket
import threading
import argparse
import json
import sys
from datetime import datetime
from queue import Queue
import time

class PortScanner:
    def __init__(self, target, ports, threads=100, timeout=1, verbose=False):
        self.target = target
        self.ports = ports
        self.threads = threads
        self.timeout = timeout
        self.verbose = verbose
        self.open_ports = []
        self.queue = Queue()
        self.lock = threading.Lock()

        # Common service ports
        self.common_services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
            6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 27017: "MongoDB"
        }

    def resolve_target(self):
        """Resolve hostname to IP address"""
        try:
            ip = socket.gethostbyname(self.target)
            print(f"[*] Resolved {self.target} to {ip}")
            return ip
        except socket.gaierror:
            print(f"[!] Could not resolve hostname: {self.target}")
            sys.exit(1)

    def scan_port(self, port):
        """Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target, port))

            if result == 0:
                service = self.common_services.get(port, "Unknown")
                banner = self.grab_banner(sock)

                with self.lock:
                    self.open_ports.append({
                        'port': port,
                        'service': service,
                        'banner': banner,
                        'state': 'open'
                    })

                if self.verbose:
                    print(f"[+] Port {port} is OPEN - Service: {service}")
                    if banner:
                        print(f"    Banner: {banner}")

            sock.close()
        except Exception as e:
            if self.verbose:
                print(f"[!] Error scanning port {port}: {str(e)}")

    def grab_banner(self, sock):
        """Attempt to grab service banner"""
        try:
            sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner[:100] if banner else None
        except:
            return None

    def worker(self):
        """Thread worker function"""
        while not self.queue.empty():
            port = self.queue.get()
            self.scan_port(port)
            self.queue.task_done()

    def scan(self):
        """Main scanning function"""
        print(f"\n{'='*60}")
        print(f"Advanced Port Scanner")
        print(f"{'='*60}")
        print(f"Target: {self.target}")
        print(f"Scanning {len(self.ports)} ports")
        print(f"Threads: {self.threads}")
        print(f"Timeout: {self.timeout}s")
        print(f"{'='*60}\n")

        start_time = time.time()

        # Add ports to queue
        for port in self.ports:
            self.queue.put(port)

        # Start threads
        thread_list = []
        for _ in range(min(self.threads, len(self.ports))):
            thread = threading.Thread(target=self.worker)
            thread.daemon = True
            thread.start()
            thread_list.append(thread)

        # Wait for all threads to complete
        for thread in thread_list:
            thread.join()

        end_time = time.time()

        # Display results
        self.display_results(end_time - start_time)

    def display_results(self, elapsed_time):
        """Display scan results"""
        print(f"\n{'='*60}")
        print(f"Scan Results")
        print(f"{'='*60}\n")

        if self.open_ports:
            print(f"Found {len(self.open_ports)} open ports:\n")
            print(f"{'PORT':<10} {'SERVICE':<15} {'STATE':<10} {'BANNER'}")
            print(f"{'-'*60}")

            for port_info in sorted(self.open_ports, key=lambda x: x['port']):
                banner = port_info['banner'][:40] if port_info['banner'] else "N/A"
                print(f"{port_info['port']:<10} {port_info['service']:<15} "
                      f"{port_info['state']:<10} {banner}")
        else:
            print("[!] No open ports found")

        print(f"\n{'='*60}")
        print(f"Scan completed in {elapsed_time:.2f} seconds")
        print(f"{'='*60}\n")

    def save_results(self, filename):
        """Save results to JSON file"""
        results = {
            'target': self.target,
            'scan_time': datetime.now().isoformat(),
            'open_ports': self.open_ports,
            'total_scanned': len(self.ports),
            'total_open': len(self.open_ports)
        }

        with open(filename, 'w') as f:
            json.dump(results, f, indent=4)

        print(f"[*] Results saved to {filename}")


def parse_ports(port_string):
    """Parse port specification"""
    ports = []

    if port_string == "common":
        # Common ports
        ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080]
    elif port_string == "all":
        # All ports (1-65535)
        ports = range(1, 65536)
    elif "-" in port_string:
        # Port range
        start, end = map(int, port_string.split("-"))
        ports = range(start, end + 1)
    elif "," in port_string:
        # Specific ports
        ports = [int(p.strip()) for p in port_string.split(",")]
    else:
        # Single port
        ports = [int(port_string)]

    return list(ports)


def main():
    parser = argparse.ArgumentParser(
        description="Advanced Network Port Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py -t 192.168.1.1 -p 1-1000
  python port_scanner.py -t example.com -p common
  python port_scanner.py -t 10.0.0.1 -p 80,443,8080 -v
  python port_scanner.py -t scanme.nmap.org -p all -t 200
        """
    )

    parser.add_argument('-t', '--target', required=True, help='Target IP address or hostname')
    parser.add_argument('-p', '--ports', default='common', help='Ports to scan (e.g., 1-1000, common, all, 80,443)')
    parser.add_argument('-T', '--threads', type=int, default=100, help='Number of threads (default: 100)')
    parser.add_argument('--timeout', type=float, default=1, help='Connection timeout in seconds (default: 1)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('-o', '--output', help='Save results to JSON file')

    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)

        scanner = PortScanner(
            target=args.target,
            ports=ports,
            threads=args.threads,
            timeout=args.timeout,
            verbose=args.verbose
        )

        # Resolve target
        scanner.target = scanner.resolve_target()

        # Perform scan
        scanner.scan()

        # Save results if output file specified
        if args.output:
            scanner.save_results(args.output)

    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"[!] Error: {str(e)}")
        sys.exit(1)


if __name__ == "__main__":
    main()
