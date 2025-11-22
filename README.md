# Advanced Port Scanner

Professional multi-threaded network port scanner with service detection and banner grabbing capabilities.

## Features
- Multi-threaded scanning for high performance
- Service detection on common ports
- Banner grabbing for service identification
- Multiple scan modes (quick, full, custom range)
- JSON export for results
- Colored terminal output
- Configurable timeout and thread count

## Installation
```bash
pip install colorama
```

## Usage
```bash
# Quick scan (common ports)
python3 port_scanner.py -t 192.168.1.1

# Full port scan
python3 port_scanner.py -t 192.168.1.1 --full

# Custom port range
python3 port_scanner.py -t 192.168.1.1 -p 1-1000

# Scan specific ports
python3 port_scanner.py -t 192.168.1.1 -p 22,80,443,8080

# Save results to JSON
python3 port_scanner.py -t 192.168.1.1 -o results.json

# Adjust threads and timeout
python3 port_scanner.py -t 192.168.1.1 --threads 200 --timeout 0.5
```

## Output
- Lists all open ports
- Identifies running services
- Displays banner information
- Shows scan statistics

## Use Cases
- Network security audits
- Service discovery
- Network mapping
- Vulnerability assessment preparation

## Warning
Only scan networks and systems you have permission to test. Unauthorized port scanning may be illegal.

## License
MIT License
