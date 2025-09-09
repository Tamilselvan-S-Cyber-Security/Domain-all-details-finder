# Website All Details Finder

A comprehensive Python-based CLI tool for network reconnaissance and website analysis. This tool performs DNS lookups, network tests, port scans, and web analysis with results displayed in table format and exported to HTML with watermark.

**Author: S.Tamilselvan Cyber Wolf**

## 🚀 Enhanced Version Available!

The enhanced version (`enhanced_scanner.py`) includes:
- **Loading animations** for each scan operation
- **Extended payload lists** for comprehensive scanning
- **Advanced directory/file discovery**
- **Banner grabbing** with service detection
- **Vulnerability scanning payloads**
- **Enhanced HTML export** with statistics and better styling

## Features

### DNS Analysis
- DNS Record Lookup (A, AAAA, MX, NS, TXT, CNAME, SOA, PTR)
- Reverse DNS Lookup
- DNS Server Analysis
- Zone Transfer Testing

### Network Tests
- Ping Test
- Traceroute
- TCP Port Scan
- UDP Port Scan
- Subnet Analysis

### IP Analysis
- IP Address Resolution
- IP Geolocation Lookup
- Reverse IP Lookup
- ASN Lookup
- IP Type Detection (Private/Public)

### Web Analysis
- HTTP Headers Analysis
- Page Link Extraction
- Meta Information Extraction
- Server Information
- Content Analysis

### Additional Features
- WHOIS Lookup
- Subdomain Discovery
- Banner Grabbing
- HTML Export with Watermark
- Colored CLI Output
- Table Format Results

## Installation

1. Clone or download the repository
2. Install required dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage
```bash
# Standard version
python website_scanner.py <target_url>

# Enhanced version (recommended)
python enhanced_scanner.py <target_url>
```

### Examples
```bash
# Scan a website (enhanced version)
python enhanced_scanner.py https://example.com

# Scan a domain
python enhanced_scanner.py example.com

# Scan an IP address
python enhanced_scanner.py 192.168.1.1

# Skip HTML export
python enhanced_scanner.py example.com --no-export
```

### Command Line Options
- `target`: Target URL, domain, or IP address to scan
- `--no-export`: Skip HTML export (results only displayed in terminal)

## Output

The tool provides:
1. **Terminal Output**: Colored, formatted results in table format
2. **HTML Export**: Comprehensive report with watermark saved as `scan_results_<target>_<timestamp>.html`

## HTML Export Features

- Professional styling with gradient headers
- Organized sections for each analysis type
- Responsive design
- Watermark: "S.Tamilselvan Cyber Wolf"
- Timestamp and target information
- Table format for easy reading

## Requirements

- Python 3.7+
- Internet connection for external lookups
- Administrator/root privileges recommended for some network tests

## Dependencies

- `requests`: HTTP requests
- `dnspython`: DNS operations
- `python-whois`: WHOIS lookups
- `beautifulsoup4`: HTML parsing
- `tabulate`: Table formatting
- `colorama`: Colored terminal output
- `ipwhois`: IP information
- `geoip2`: Geolocation data
- `lxml`: XML/HTML parsing

## Legal Notice

This tool is for educational and authorized testing purposes only. Always ensure you have permission to scan the target systems. The author is not responsible for any misuse of this tool.

## License

This project is provided as-is for educational purposes.

---

**S.Tamilselvan Cyber Wolf** - Network Security Tool


```
# Basic usage
python cyberwolf.py https://example.com

# Curl-only testing
python cyberwolf.py https://example.com --curl-only

# Skip ZIP export
python cyberwolf.py https://example.com --no-zip

# Skip HTML export
python cyberwolf.py https://example.com --no-html

# Quick scan
python cyberwolf.py https://example.com --quick-scan

# Verbose output
python cyberwolf.py https://example.com --verbose

```