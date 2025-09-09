#!/usr/bin/env python3
"""
Website All Details Finder - Comprehensive Network & Web Analysis Tool
Author: S.Tamilselvan Cyber Wolf
"""

import argparse
import socket
import subprocess
import sys
import time
import json
import requests
from datetime import datetime
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
import dns.resolver
import dns.reversename
import whois
import ipaddress
import concurrent.futures
import threading
from tabulate import tabulate
import ipwhois
import geoip2.database
import geoip2.errors
from colorama import init, Fore, Style
import itertools
import random
import string

# Initialize colorama for cross-platform colored output
init()

class WebsiteScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.results = {}
        self.start_time = datetime.now()
        
    def print_banner(self):
        banner = f"""
{Fore.CYAN}
╔═════════════════════════════════════════════════════════════════════════════════════════╗
║                    ***WOLF WEBSITE DETAILS FINDER ***                                   ║
║                        S.Tamilselvan Cyber Wolf                                         ║
╚═════════════════════════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(banner)
        
    def get_domain_from_url(self, url):
        """Extract domain from URL"""
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        parsed = urlparse(url)
        return parsed.netloc or parsed.path.split('/')[0]
    
    def dns_lookup(self, domain):
        """Perform comprehensive DNS lookups"""
        print(f"{Fore.YELLOW}[+] Performing DNS lookups...{Style.RESET_ALL}")
        dns_results = {}
        
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR']
        
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                dns_results[record_type] = [str(rdata) for rdata in answers]
            except Exception as e:
                dns_results[record_type] = [f"Error: {str(e)}"]
        
        # Reverse DNS lookup
        try:
            ip = socket.gethostbyname(domain)
            reverse_dns = socket.gethostbyaddr(ip)
            dns_results['Reverse DNS'] = [reverse_dns[0]]
        except Exception as e:
            dns_results['Reverse DNS'] = [f"Error: {str(e)}"]
        
        self.results['DNS Records'] = dns_results
        return dns_results
    
    def network_tests(self, domain):
        """Perform network connectivity tests"""
        print(f"{Fore.YELLOW}[+] Running network tests...{Style.RESET_ALL}")
        network_results = {}
        
        # Ping test
        try:
            if sys.platform.startswith('win'):
                result = subprocess.run(['ping', '-n', '4', domain], 
                                      capture_output=True, text=True, timeout=30)
            else:
                result = subprocess.run(['ping', '-c', '4', domain], 
                                      capture_output=True, text=True, timeout=30)
            network_results['Ping'] = result.stdout
        except Exception as e:
            network_results['Ping'] = f"Error: {str(e)}"
        
        # Traceroute
        try:
            if sys.platform.startswith('win'):
                result = subprocess.run(['tracert', '-h', '15', domain], 
                                      capture_output=True, text=True, timeout=60)
            else:
                result = subprocess.run(['traceroute', '-m', '15', domain], 
                                      capture_output=True, text=True, timeout=60)
            network_results['Traceroute'] = result.stdout
        except Exception as e:
            network_results['Traceroute'] = f"Error: {str(e)}"
        
        self.results['Network Tests'] = network_results
        return network_results
    
    def port_scan(self, domain, ports=None):
        """Perform TCP port scan"""
        print(f"{Fore.YELLOW}[+] Scanning ports...{Style.RESET_ALL}")
        if ports is None:
            ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080]
        
        open_ports = []
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((domain, port))
                sock.close()
                if result == 0:
                    return port
            except:
                pass
            return None
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            future_to_port = {executor.submit(scan_port, port): port for port in ports}
            for future in concurrent.futures.as_completed(future_to_port):
                port = future.result()
                if port:
                    open_ports.append(port)
        
        self.results['Open Ports'] = open_ports
        return open_ports
    
    def ip_analysis(self, domain):
        """Perform IP address analysis"""
        print(f"{Fore.YELLOW}[+] Analyzing IP information...{Style.RESET_ALL}")
        ip_results = {}
        
        try:
            ip = socket.gethostbyname(domain)
            ip_results['IP Address'] = ip
            
            # IP Geolocation (using free service)
            try:
                response = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
                geo_data = response.json()
                ip_results['Geolocation'] = {
                    'Country': geo_data.get('country', 'N/A'),
                    'Region': geo_data.get('regionName', 'N/A'),
                    'City': geo_data.get('city', 'N/A'),
                    'ISP': geo_data.get('isp', 'N/A'),
                    'Organization': geo_data.get('org', 'N/A'),
                    'AS': geo_data.get('as', 'N/A')
                }
            except Exception as e:
                ip_results['Geolocation'] = f"Error: {str(e)}"
            
            # Subnet information
            try:
                ip_obj = ipaddress.ip_address(ip)
                ip_results['IP Type'] = 'Private' if ip_obj.is_private else 'Public'
                ip_results['IP Version'] = 'IPv4' if ip_obj.version == 4 else 'IPv6'
            except Exception as e:
                ip_results['IP Type'] = f"Error: {str(e)}"
                
        except Exception as e:
            ip_results['Error'] = str(e)
        
        self.results['IP Analysis'] = ip_results
        return ip_results
    
    def whois_lookup(self, domain):
        """Perform WHOIS lookup"""
        print(f"{Fore.YELLOW}[+] Performing WHOIS lookup...{Style.RESET_ALL}")
        try:
            w = whois.whois(domain)
            whois_data = {
                'Domain Name': w.domain_name,
                'Registrar': w.registrar,
                'Creation Date': w.creation_date,
                'Expiration Date': w.expiration_date,
                'Updated Date': w.updated_date,
                'Name Servers': w.name_servers,
                'Status': w.status,
                'Emails': w.emails,
                'Organization': w.org,
                'Country': w.country
            }
            self.results['WHOIS'] = whois_data
            return whois_data
        except Exception as e:
            error_data = {'Error': str(e)}
            self.results['WHOIS'] = error_data
            return error_data
    
    def web_analysis(self, url):
        """Perform web analysis"""
        print(f"{Fore.YELLOW}[+] Analyzing website...{Style.RESET_ALL}")
        web_results = {}
        
        try:
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url
            
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
            
            response = requests.get(url, headers=headers, timeout=30, allow_redirects=True)
            
            # HTTP Headers
            web_results['HTTP Headers'] = dict(response.headers)
            web_results['Status Code'] = response.status_code
            web_results['Final URL'] = response.url
            web_results['Server'] = response.headers.get('Server', 'N/A')
            web_results['Content Type'] = response.headers.get('Content-Type', 'N/A')
            web_results['Content Length'] = len(response.content)
            
            # Extract links
            try:
                soup = BeautifulSoup(response.content, 'html.parser')
                links = []
                for link in soup.find_all('a', href=True):
                    href = link['href']
                    if href.startswith('http'):
                        links.append(href)
                    elif href.startswith('/'):
                        links.append(urljoin(url, href))
                
                web_results['Page Links'] = links[:50]  # Limit to first 50 links
                
                # Page title
                title = soup.find('title')
                web_results['Page Title'] = title.get_text().strip() if title else 'N/A'
                
                # Meta description
                meta_desc = soup.find('meta', attrs={'name': 'description'})
                web_results['Meta Description'] = meta_desc.get('content', 'N/A') if meta_desc else 'N/A'
                
            except Exception as e:
                web_results['Page Analysis Error'] = str(e)
            
        except Exception as e:
            web_results['Error'] = str(e)
        
        self.results['Web Analysis'] = web_results
        return web_results
    
    def subdomain_scan(self, domain):
        """Scan for common subdomains"""
        print(f"{Fore.YELLOW}[+] Scanning for subdomains...{Style.RESET_ALL}")
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'test', 'dev', 'staging', 'api',
            'blog', 'shop', 'store', 'support', 'help', 'docs', 'portal',
            'app', 'mobile', 'cdn', 'static', 'assets', 'img', 'images'
        ]
        
        found_subdomains = []
        
        def check_subdomain(subdomain):
            try:
                full_domain = f"{subdomain}.{domain}"
                socket.gethostbyname(full_domain)
                return full_domain
            except:
                return None
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            future_to_subdomain = {executor.submit(check_subdomain, sub): sub for sub in common_subdomains}
            for future in concurrent.futures.as_completed(future_to_subdomain):
                result = future.result()
                if result:
                    found_subdomains.append(result)
        
        self.results['Subdomains'] = found_subdomains
        return found_subdomains
    
    def display_results(self):
        """Display results in table format"""
        print(f"\n{Fore.GREEN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}SCAN RESULTS FOR: {self.target_url}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}{'='*80}{Style.RESET_ALL}")
        
        for category, data in self.results.items():
            print(f"\n{Fore.CYAN}[{category}]{Style.RESET_ALL}")
            print("-" * 50)
            
            if isinstance(data, dict):
                table_data = []
                for key, value in data.items():
                    if isinstance(value, list):
                        value_str = ', '.join(map(str, value[:5]))  # Limit display
                        if len(value) > 5:
                            value_str += f" ... (+{len(value)-5} more)"
                    else:
                        value_str = str(value)
                    table_data.append([key, value_str])
                
                print(tabulate(table_data, headers=['Field', 'Value'], tablefmt='grid'))
            
            elif isinstance(data, list):
                if data:
                    print(tabulate([[item] for item in data], headers=['Item'], tablefmt='grid'))
                else:
                    print("No items found")
            
            else:
                print(str(data))
    
    def export_to_html(self):
        """Export results to HTML file with watermark"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"scan_results_{self.target_url.replace('://', '_').replace('/', '_')}_{timestamp}.html"
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Website Scan Results - {self.target_url}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
            color: #333;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 20px;
            text-align: center;
        }}
        .watermark {{
            position: fixed;
            bottom: 10px;
            right: 10px;
            background: rgba(0,0,0,0.7);
            color: white;
            padding: 5px 10px;
            border-radius: 5px;
            font-size: 12px;
            z-index: 1000;
        }}
        .section {{
            background: white;
            margin: 20px 0;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        .section h2 {{
            color: #667eea;
            border-bottom: 2px solid #667eea;
            padding-bottom: 10px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 10px 0;
        }}
        th, td {{
            border: 1px solid #ddd;
            padding: 12px;
            text-align: left;
        }}
        th {{
            background-color: #f8f9fa;
            font-weight: bold;
        }}
        tr:nth-child(even) {{
            background-color: #f9f9f9;
        }}
        .timestamp {{
            color: #666;
            font-size: 14px;
        }}
        .error {{
            color: #dc3545;
            background-color: #f8d7da;
            padding: 10px;
            border-radius: 5px;
            margin: 10px 0;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Website All Details Finder</h1>
        <h2>Scan Results for: {self.target_url}</h2>
        <p class="timestamp">Scan completed on: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
    </div>
"""
        
        for category, data in self.results.items():
            html_content += f"""
    <div class="section">
        <h2>{category}</h2>
"""
            
            if isinstance(data, dict):
                html_content += "<table><tr><th>Field</th><th>Value</th></tr>"
                for key, value in data.items():
                    if isinstance(value, list):
                        value_str = ', '.join(map(str, value))
                    else:
                        value_str = str(value)
                    html_content += f"<tr><td>{key}</td><td>{value_str}</td></tr>"
                html_content += "</table>"
            
            elif isinstance(data, list):
                if data:
                    html_content += "<table><tr><th>Item</th></tr>"
                    for item in data:
                        html_content += f"<tr><td>{item}</td></tr>"
                    html_content += "</table>"
                else:
                    html_content += "<p>No items found</p>"
            
            else:
                html_content += f"<p>{str(data)}</p>"
            
            html_content += "</div>"
        
        html_content += f"""
    <div class="watermark">
        S.Tamilselvan Cyber Wolf
    </div>
</body>
</html>
"""
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"\n{Fore.GREEN}[+] Results exported to: {filename}{Style.RESET_ALL}")
        return filename
    
    def run_full_scan(self):
        """Run complete scan"""
        self.print_banner()
        domain = self.get_domain_from_url(self.target_url)
        
        print(f"{Fore.CYAN}[*] Starting comprehensive scan of: {self.target_url}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Target domain: {domain}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Scan started at: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}\n")
        
        # Run all scans
        self.dns_lookup(domain)
        self.network_tests(domain)
        self.port_scan(domain)
        self.ip_analysis(domain)
        self.whois_lookup(domain)
        self.web_analysis(self.target_url)
        self.subdomain_scan(domain)
        
        # Display results
        self.display_results()
        
        # Export to HTML
        html_file = self.export_to_html()
        
        end_time = datetime.now()
        duration = end_time - self.start_time
        
        print(f"\n{Fore.GREEN}[+] Scan completed in: {duration.total_seconds():.2f} seconds{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] Results saved to: {html_file}{Style.RESET_ALL}")

def main():
    parser = argparse.ArgumentParser(
        description="Website All Details Finder - Comprehensive Network & Web Analysis Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python website_scanner.py https://example.com
  python website_scanner.py example.com
  python website_scanner.py 192.168.1.1
        """
    )
    
    parser.add_argument('target', help='Target URL or IP address to scan')
    parser.add_argument('--no-export', action='store_true', help='Skip HTML export')
    
    args = parser.parse_args()
    
    try:
        scanner = WebsiteScanner(args.target)
        scanner.run_full_scan()
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}[!] Scan interrupted by user{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"{Fore.RED}[!] Error: {str(e)}{Style.RESET_ALL}")
        sys.exit(1)

if __name__ == "__main__":
    main()
