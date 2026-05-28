# PortScanner

A multi-threaded port scanner with service identification, banner grabbing, and vulnerability detection.

## Features

- TCP and UDP port scanning
- Service identification via banner analysis, active probing, and fingerprint matching
- Banner grabbing with protocol-specific probes (HTTP, FTP, SSH, SMTP, MySQL, PostgreSQL, Redis, IRC, SMB, etc.)
- Vulnerability detection via OSV API, NVD API, and local plugin checks
- Host discovery using ICMP ping sweep
- Customizable scan profiles (common ports, web services, databases, etc.)
- IP range support (e.g., 192.168.1.1-254, 192.168.1.1-192.168.1.254)
- HTML report generation
- Graphical user interface built with customtkinter

## Requirements

- Python 3.8+
- Windows (uses ipconfig for network info, ping for host discovery)
- Dependencies listed in requirements.txt

## Quick Start

```
pip install -r requirements.txt
python main.py
```

### Command Line Options

```
python main.py --target 192.168.1.1 --ports 22,80,443 --tcp
python main.py --target 192.168.1.1-254 --ports all --tcp
python main.py --target 10.0.0.1 --ports 1-1024 --tcp --no-gui
```

## Project Structure

```
PortScanner/
  core/             Scan engine and network utilities
    scanner.py      PortScanner, NetworkUtils, IP range parsing
  probes/           Protocol-specific probes for banner grabbing
    tcp.py          TCP probe definitions
    udp.py          UDP probe definitions
  fingerprint/      Banner parsing and fingerprinting
    banner.py       Banner text assembly
    binary.py       Binary protocol fingerprint detection
    mysql.py        MySQL handshake parser
    smb.py          SMB negotiation parser
    netbios.py      NetBIOS session parser
    vmware.py       VMware authentication banner parser
    version_hints.py Version extraction from banners
  identify/         Service identification
    service.py      Service name extraction from banners
    well_known_ports.py IANA port-to-service mapping
  vuln/             Vulnerability detection
    vulndb.py       OSV and NVD API integration
    identity.py     Software identity resolution pipeline
    plugins.py      Local vulnerability check plugins
    cpe_map.py      CPE vendor/product mapping
  ui/               Graphical user interface
    gui.py          customtkinter-based GUI
  report/           HTML report generation
    report.py       Report builder
  main.py           Application entry point
```

## How It Works

1. Obtain the local IP and subnet mask via ipconfig or UDP socket routing
2. Calculate the subnet range using bitwise operations on IP and mask
3. Discover live hosts via multi-threaded ICMP ping
4. For each host, scan ports using a thread pool
5. On open ports, grab banners using protocol-specific probes
6. Identify the service from the banner, fingerprint, or port number
7. Resolve software identity (product name and version)
8. Query OSV and NVD APIs for known vulnerabilities
9. Run local plugins for behavior-level vulnerability detection
10. Generate HTML report with findings

## API Usage

This tool uses the following public APIs:
- OSV API (osv.dev) - Open Source Vulnerability database, no key required
- NVD API (nvd.nist.gov) - National Vulnerability Database, no key required

## License

MIT
