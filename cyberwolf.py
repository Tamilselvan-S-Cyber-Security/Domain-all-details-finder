#!/usr/bin/env python3
"""
Enhanced Website All Details Finder - Comprehensive Network & Web Analysis Tool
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
import os
import zipfile
import tempfile
import shutil

# Initialize colorama for cross-platform colored output
init()

class LoadingAnimation:
    def __init__(self, message="Loading", style="dots"):
        self.message = message
        self.style = style
        self.running = False
        self.thread = None
        
    def _animate(self):
        if self.style == "dots":
            chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        elif self.style == "bars":
            chars = "▁▃▄▅▆▇█▇▆▅▄▃"
        elif self.style == "spinner":
            chars = "|/-\\"
        else:
            chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
            
        i = 0
        while self.running:
            print(f"\r{Fore.CYAN}{self.message} {chars[i % len(chars)]}{Style.RESET_ALL}", end="", flush=True)
            time.sleep(0.1)
            i += 1
    
    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._animate)
        self.thread.daemon = True
        self.thread.start()
    
    def stop(self, success_message="✓ Complete"):
        self.running = False
        if self.thread:
            self.thread.join()
        print(f"\r{Fore.GREEN}{success_message}{Style.RESET_ALL}")

class EnhancedWebsiteScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.results = {}
        self.start_time = datetime.now()
        
        # Enhanced payload lists
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 993, 995,
            1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200,
            27017, 11211, 5984, 15672, 8161, 9090, 3000, 5000, 8000,
            8888, 9000, 9200, 9300, 10000, 1080, 3128, 8081, 8090,
            8889, 9001, 9002, 9003, 9004, 9005, 9006, 9007, 9008, 9009
        ]
        
        self.extended_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'test', 'dev', 'staging', 'api',
            'blog', 'shop', 'store', 'support', 'help', 'docs', 'portal',
            'app', 'mobile', 'cdn', 'static', 'assets', 'img', 'images',
            'media', 'files', 'download', 'upload', 'secure', 'ssl', 'vpn',
            'remote', 'backup', 'db', 'database', 'sql', 'mysql', 'postgres',
            'redis', 'cache', 'memcached', 'elastic', 'kibana', 'grafana',
            'jenkins', 'git', 'svn', 'ci', 'cd', 'deploy', 'prod', 'production',
            'beta', 'alpha', 'demo', 'sandbox', 'lab', 'research', 'tools',
            'monitor', 'status', 'health', 'metrics', 'logs', 'analytics',
            'stats', 'report', 'dashboard', 'panel', 'control', 'manage',
            'config', 'settings', 'preferences', 'account', 'user', 'users',
            'profile', 'profiles', 'login', 'auth', 'oauth', 'sso', 'ldap',
            'ad', 'active-directory', 'exchange', 'outlook', 'owa', 'webmail',
            'email', 'smtp', 'pop', 'imap', 'calendar', 'contacts', 'tasks',
            'notes', 'wiki', 'confluence', 'jira', 'bitbucket', 'github',
            'gitlab', 'docker', 'registry', 'k8s', 'kubernetes', 'helm',
            'prometheus', 'alertmanager', 'consul', 'vault', 'nomad',
            'terraform', 'ansible', 'puppet', 'chef', 'salt', 'vagrant'
        ]
        
        self.directory_payloads = [
            'admin', 'administrator', 'login', 'wp-admin', 'wp-login',
            'phpmyadmin', 'pma', 'mysql', 'sql', 'database', 'db',
            'backup', 'backups', 'old', 'test', 'testing', 'dev',
            'development', 'staging', 'stage', 'prod', 'production',
            'api', 'v1', 'v2', 'v3', 'api/v1', 'api/v2', 'rest',
            'graphql', 'soap', 'xml', 'json', 'rss', 'feed', 'sitemap',
            'robots.txt', 'sitemap.xml', 'crossdomain.xml', 'clientaccesspolicy.xml',
            'favicon.ico', 'apple-touch-icon.png', 'manifest.json',
            'config', 'configuration', 'settings', 'setup', 'install',
            'installer', 'upgrade', 'update', 'maintenance', 'error',
            'errors', '404', '500', '403', '401', 'unauthorized',
            'forbidden', 'not-found', 'index', 'home', 'default',
            'public', 'private', 'secure', 'protected', 'hidden',
            'secret', 'confidential', 'internal', 'intranet', 'extranet',
            'portal', 'dashboard', 'panel', 'control', 'manage',
            'management', 'console', 'terminal', 'shell', 'cmd',
            'exec', 'execute', 'run', 'start', 'stop', 'restart',
            'status', 'health', 'ping', 'monitor', 'monitoring',
            'logs', 'log', 'logging', 'debug', 'trace', 'audit',
            'reports', 'report', 'analytics', 'stats', 'statistics',
            'metrics', 'performance', 'benchmark', 'test', 'tests',
            'unit', 'integration', 'e2e', 'coverage', 'docs',
            'documentation', 'help', 'faq', 'support', 'contact',
            'about', 'info', 'information', 'readme', 'changelog',
            'license', 'terms', 'privacy', 'policy', 'legal',
            'disclaimer', 'copyright', 'trademark', 'patent'
        ]
        
        self.vulnerability_payloads = [
            'admin.php', 'admin.html', 'admin.asp', 'admin.aspx',
            'administrator.php', 'login.php', 'login.html', 'login.asp',
            'wp-admin/', 'phpmyadmin/', 'pma/', 'mysql/', 'sql/',
            'backup/', 'backups/', 'old/', 'test/', 'testing/',
            'dev/', 'development/', 'staging/', 'stage/', 'prod/',
            'production/', 'api/', 'v1/', 'v2/', 'v3/', 'rest/',
            'graphql/', 'soap/', 'xml/', 'json/', 'rss/', 'feed/',
            'sitemap.xml', 'robots.txt', 'crossdomain.xml',
            'clientaccesspolicy.xml', 'favicon.ico', 'manifest.json',
            'config.php', 'configuration.php', 'settings.php',
            'setup.php', 'install.php', 'installer.php', 'upgrade.php',
            'update.php', 'maintenance.php', 'error.php', 'errors.php',
            '404.php', '500.php', '403.php', '401.php', 'unauthorized.php',
            'forbidden.php', 'not-found.php', 'index.php', 'home.php',
            'default.php', 'public.php', 'private.php', 'secure.php',
            'protected.php', 'hidden.php', 'secret.php', 'confidential.php',
            'internal.php', 'intranet.php', 'extranet.php', 'portal.php',
            'dashboard.php', 'panel.php', 'control.php', 'manage.php',
            'management.php', 'console.php', 'terminal.php', 'shell.php',
            'cmd.php', 'exec.php', 'execute.php', 'run.php', 'start.php',
            'stop.php', 'restart.php', 'status.php', 'health.php',
            'ping.php', 'monitor.php', 'monitoring.php', 'logs.php',
            'log.php', 'logging.php', 'debug.php', 'trace.php', 'audit.php',
            'reports.php', 'report.php', 'analytics.php', 'stats.php',
            'statistics.php', 'metrics.php', 'performance.php', 'benchmark.php',
            'test.php', 'tests.php', 'unit.php', 'integration.php',
            'e2e.php', 'coverage.php', 'docs.php', 'documentation.php',
            'help.php', 'faq.php', 'support.php', 'contact.php',
            'about.php', 'info.php', 'information.php', 'readme.php',
            'changelog.php', 'license.php', 'terms.php', 'privacy.php',
            'policy.php', 'legal.php', 'disclaimer.php', 'copyright.php',
            'trademark.php', 'patent.php'
        ]
        
        # Curl test payloads
        self.curl_tests = {
            'basic_tests': [
                {'name': 'Basic GET Request', 'command': 'curl -s -w "%{http_code}|%{time_total}|%{size_download}" -o /dev/null'},
                {'name': 'Headers Only', 'command': 'curl -I -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'Follow Redirects', 'command': 'curl -L -s -w "%{http_code}|%{time_total}|%{redirect_url}" -o /dev/null'},
                {'name': 'Verbose Output', 'command': 'curl -v -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'SSL/TLS Test', 'command': 'curl --insecure -s -w "%{http_code}|%{time_total}|%{ssl_verify_result}" -o /dev/null'}
            ],
            'http_methods': [
                {'name': 'GET Request', 'command': 'curl -X GET -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'POST Request', 'command': 'curl -X POST -d "test=data" -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'PUT Request', 'command': 'curl -X PUT -d "test=data" -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'DELETE Request', 'command': 'curl -X DELETE -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'HEAD Request', 'command': 'curl -X HEAD -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'OPTIONS Request', 'command': 'curl -X OPTIONS -s -w "%{http_code}|%{time_total}" -o /dev/null'}
            ],
            'header_tests': [
                {'name': 'Custom User-Agent', 'command': 'curl -H "User-Agent: CyberWolf-Scanner/1.0" -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'JSON Content-Type', 'command': 'curl -H "Content-Type: application/json" -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'Authorization Header', 'command': 'curl -H "Authorization: Bearer test" -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'Custom Headers', 'command': 'curl -H "X-Forwarded-For: 127.0.0.1" -H "X-Real-IP: 127.0.0.1" -s -w "%{http_code}|%{time_total}" -o /dev/null'}
            ],
            'security_tests': [
                {'name': 'SQL Injection Test', 'command': 'curl -G -d "id=1\' OR \'1\'=\'1" -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'XSS Test', 'command': 'curl -G -d "search=<script>alert(1)</script>" -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'Path Traversal Test', 'command': 'curl -G -d "file=../../../etc/passwd" -s -w "%{http_code}|%{time_total}" -o /dev/null'},
                {'name': 'Command Injection Test', 'command': 'curl -G -d "cmd=;ls" -s -w "%{http_code}|%{time_total}" -o /dev/null'}
            ]
        }
        
    def print_banner(self):
        banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════════════════════╗
║                Enhanced Website All Details Finder v2.0                ║
║                        S.Tamilselvan Cyber Wolf                        ║
╚══════════════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(banner)
        
    def get_domain_from_url(self, url):
        """Extract domain from URL"""
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        parsed = urlparse(url)
        return parsed.netloc or parsed.path.split('/')[0]
    
    def dns_lookup(self, domain):
        """Perform comprehensive DNS lookups with loading animation and fallback methods"""
        loader = LoadingAnimation("Performing DNS lookups", "dots")
        loader.start()
        
        dns_results = {}
        
        # Extended DNS record types
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR', 'SRV', 'CAA', 'DNSKEY', 'DS', 'NSEC', 'NSEC3']
        
        # Try different DNS servers if default fails
        dns_servers = [
            '8.8.8.8',      # Google DNS
            '1.1.1.1',      # Cloudflare DNS
            '208.67.222.222', # OpenDNS
            '9.9.9.9'       # Quad9 DNS
        ]
        
        for record_type in record_types:
            success = False
            for dns_server in dns_servers:
                try:
                    resolver = dns.resolver.Resolver()
                    resolver.nameservers = [dns_server]
                    resolver.timeout = 5
                    resolver.lifetime = 10
                    answers = resolver.resolve(domain, record_type)
                    dns_results[record_type] = [str(rdata) for rdata in answers]
                    success = True
                    break
                except Exception as e:
                    continue
            
            if not success:
                dns_results[record_type] = [f"Error: DNS resolution failed for {record_type}"]
        
        # Reverse DNS lookup with fallback
        try:
            ip = socket.gethostbyname(domain)
            reverse_dns = socket.gethostbyaddr(ip)
            dns_results['Reverse DNS'] = [reverse_dns[0]]
        except Exception as e:
            dns_results['Reverse DNS'] = [f"Error: {str(e)}"]
        
        # DNS Zone Transfer attempt with better error handling
        try:
            ns_servers = dns.resolver.resolve(domain, 'NS')
            zone_transfer_results = []
            for ns in ns_servers:
                try:
                    zone = dns.zone.from_xfr(dns.query.xfr(str(ns), domain))
                    zone_transfer_results.append(f"Zone transfer successful from {ns}")
                except Exception as e:
                    zone_transfer_results.append(f"Zone transfer failed from {ns}: {str(e)}")
            dns_results['Zone Transfer'] = zone_transfer_results
        except Exception as e:
            dns_results['Zone Transfer'] = [f"Error: {str(e)}"]
        
        loader.stop("✓ DNS lookup complete")
        self.results['DNS Records'] = dns_results
        return dns_results
    
    def network_tests(self, domain):
        """Perform network connectivity tests with loading animation"""
        loader = LoadingAnimation("Running network tests", "bars")
        loader.start()
        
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
        
        loader.stop("✓ Network tests complete")
        self.results['Network Tests'] = network_results
        return network_results
    
    def enhanced_port_scan(self, domain, ports=None):
        """Enhanced port scan with more comprehensive port list"""
        loader = LoadingAnimation("Scanning ports", "spinner")
        loader.start()
        
        if ports is None:
            ports = self.common_ports
        
        open_ports = []
        service_info = {}
        
        def scan_port_with_banner(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((domain, port))
                if result == 0:
                    # Try to grab banner
                    try:
                        sock.send(b'GET / HTTP/1.1\r\nHost: ' + domain.encode() + b'\r\n\r\n')
                        banner = sock.recv(1024).decode('utf-8', errors='ignore')
                        if banner:
                            service_info[port] = banner[:200]  # Limit banner length
                    except:
                        pass
                    sock.close()
                    return port
                sock.close()
            except:
                pass
            return None
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
            future_to_port = {executor.submit(scan_port_with_banner, port): port for port in ports}
            for future in concurrent.futures.as_completed(future_to_port):
                port = future.result()
                if port:
                    open_ports.append(port)
        
        loader.stop(f"✓ Port scan complete - Found {len(open_ports)} open ports")
        self.results['Open Ports'] = open_ports
        self.results['Service Banners'] = service_info
        return open_ports, service_info
    
    def ip_analysis(self, domain):
        """Perform IP address analysis with loading animation"""
        loader = LoadingAnimation("Analyzing IP information", "dots")
        loader.start()
        
        ip_results = {}
        
        try:
            ip = socket.gethostbyname(domain)
            ip_results['IP Address'] = ip
            
            # IP Geolocation (using multiple services)
            geo_services = [
                f"http://ip-api.com/json/{ip}",
                f"https://ipapi.co/{ip}/json/",
                f"https://ipinfo.io/{ip}/json"
            ]
            
            for service_url in geo_services:
                try:
                    response = requests.get(service_url, timeout=10)
                    geo_data = response.json()
                    if 'ip-api.com' in service_url:
                        ip_results['Geolocation'] = {
                            'Country': geo_data.get('country', 'N/A'),
                            'Region': geo_data.get('regionName', 'N/A'),
                            'City': geo_data.get('city', 'N/A'),
                            'ISP': geo_data.get('isp', 'N/A'),
                            'Organization': geo_data.get('org', 'N/A'),
                            'AS': geo_data.get('as', 'N/A'),
                            'Timezone': geo_data.get('timezone', 'N/A')
                        }
                    break
                except:
                    continue
            
            # Subnet information
            try:
                ip_obj = ipaddress.ip_address(ip)
                ip_results['IP Type'] = 'Private' if ip_obj.is_private else 'Public'
                ip_results['IP Version'] = 'IPv4' if ip_obj.version == 4 else 'IPv6'
                
                # Calculate subnet
                if ip_obj.version == 4:
                    network = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                    ip_results['Subnet'] = str(network)
                    ip_results['Network Range'] = f"{network.network_address} - {network.broadcast_address}"
            except Exception as e:
                ip_results['IP Type'] = f"Error: {str(e)}"
                
        except Exception as e:
            ip_results['Error'] = str(e)
        
        loader.stop("✓ IP analysis complete")
        self.results['IP Analysis'] = ip_results
        return ip_results
    
    def whois_lookup(self, domain):
        """Perform WHOIS lookup with loading animation and fallback methods"""
        loader = LoadingAnimation("Performing WHOIS lookup", "bars")
        loader.start()
        
        whois_data = {}
        
        # Method 1: Try python-whois library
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
                'Country': w.country,
                'Registrant': w.registrant,
                'Admin': w.admin,
                'Tech': w.tech
            }
            loader.stop("✓ WHOIS lookup complete")
            self.results['WHOIS'] = whois_data
            return whois_data
        except Exception as e:
            print(f"\n{Fore.YELLOW}[!] python-whois failed: {str(e)}{Style.RESET_ALL}")
            
        # Method 2: Try online WHOIS API services
        try:
            whois_apis = [
                f"https://whoisjson.com/api/v1/whois?domain={domain}",
                f"https://api.whoisjson.com/v1/{domain}",
                f"https://whoisjson.com/api/v1/whois?domain={domain}&format=json"
            ]
            
            for api_url in whois_apis:
                try:
                    response = requests.get(api_url, timeout=10, headers={
                        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                    })
                    if response.status_code == 200:
                        data = response.json()
                        whois_data = {
                            'Domain Name': data.get('domain_name', domain),
                            'Registrar': data.get('registrar', 'N/A'),
                            'Creation Date': data.get('creation_date', 'N/A'),
                            'Expiration Date': data.get('expiration_date', 'N/A'),
                            'Updated Date': data.get('updated_date', 'N/A'),
                            'Name Servers': data.get('name_servers', 'N/A'),
                            'Status': data.get('status', 'N/A'),
                            'Emails': data.get('emails', 'N/A'),
                            'Organization': data.get('organization', 'N/A'),
                            'Country': data.get('country', 'N/A'),
                            'Registrant': data.get('registrant', 'N/A'),
                            'Admin': data.get('admin', 'N/A'),
                            'Tech': data.get('tech', 'N/A'),
                            'Source': 'Online API'
                        }
                        loader.stop("✓ WHOIS lookup complete (API)")
                        self.results['WHOIS'] = whois_data
                        return whois_data
                except:
                    continue
        except Exception as e:
            print(f"\n{Fore.YELLOW}[!] Online WHOIS APIs failed: {str(e)}{Style.RESET_ALL}")
        
        # Method 3: Try system whois command
        try:
            if sys.platform.startswith('win'):
                result = subprocess.run(['whois', domain], capture_output=True, text=True, timeout=30)
            else:
                result = subprocess.run(['whois', domain], capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout:
                # Parse basic WHOIS information from command output
                whois_text = result.stdout
                whois_data = {
                    'Domain Name': domain,
                    'Raw WHOIS Data': whois_text[:1000] + "..." if len(whois_text) > 1000 else whois_text,
                    'Source': 'System whois command'
                }
                
                # Try to extract key information
                lines = whois_text.split('\n')
                for line in lines:
                    line = line.strip()
                    if ':' in line:
                        key, value = line.split(':', 1)
                        key = key.strip().lower()
                        value = value.strip()
                        
                        if 'registrar' in key:
                            whois_data['Registrar'] = value
                        elif 'creation' in key or 'created' in key:
                            whois_data['Creation Date'] = value
                        elif 'expiration' in key or 'expires' in key:
                            whois_data['Expiration Date'] = value
                        elif 'updated' in key:
                            whois_data['Updated Date'] = value
                        elif 'name server' in key or 'nserver' in key:
                            if 'Name Servers' not in whois_data:
                                whois_data['Name Servers'] = []
                            whois_data['Name Servers'].append(value)
                        elif 'status' in key:
                            if 'Status' not in whois_data:
                                whois_data['Status'] = []
                            whois_data['Status'].append(value)
                
                loader.stop("✓ WHOIS lookup complete (System)")
                self.results['WHOIS'] = whois_data
                return whois_data
        except Exception as e:
            print(f"\n{Fore.YELLOW}[!] System whois command failed: {str(e)}{Style.RESET_ALL}")
        
        # Method 4: Try alternative online services
        try:
            # Try using a different approach with requests
            whois_urls = [
                f"https://www.whois.com/whois/{domain}",
                f"https://whois.net/domain/{domain}",
                f"https://www.whois.net/whois/{domain}"
            ]
            
            for url in whois_urls:
                try:
                    response = requests.get(url, timeout=15, headers={
                        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                    })
                    if response.status_code == 200:
                        # Basic fallback data
                        whois_data = {
                            'Domain Name': domain,
                            'Registrar': 'N/A - Check manually',
                            'Creation Date': 'N/A - Check manually',
                            'Expiration Date': 'N/A - Check manually',
                            'Updated Date': 'N/A - Check manually',
                            'Name Servers': 'N/A - Check manually',
                            'Status': 'N/A - Check manually',
                            'Source': f'Manual check required - {url}',
                            'Note': 'WHOIS lookup failed. Please check manually using online WHOIS services.'
                        }
                        loader.stop("⚠ WHOIS lookup partial (Manual check required)")
                        self.results['WHOIS'] = whois_data
                        return whois_data
                except:
                    continue
        except Exception as e:
            print(f"\n{Fore.YELLOW}[!] Alternative WHOIS services failed: {str(e)}{Style.RESET_ALL}")
        
        # Final fallback
        error_data = {
            'Domain Name': domain,
            'Error': 'All WHOIS lookup methods failed',
            'Possible Causes': [
                'Network connectivity issues',
                'WHOIS servers are down or blocking requests',
                'Domain may not exist or be invalid',
                'Rate limiting from WHOIS servers'
            ],
            'Recommendations': [
                'Check your internet connection',
                'Try again later',
                'Use online WHOIS services manually',
                'Verify the domain name is correct'
            ],
            'Manual WHOIS URLs': [
                f'https://www.whois.com/whois/{domain}',
                f'https://whois.net/domain/{domain}',
                f'https://www.whois.net/whois/{domain}'
            ]
        }
        
        loader.stop("✗ WHOIS lookup failed - All methods exhausted")
        self.results['WHOIS'] = error_data
        return error_data
    
    def enhanced_web_analysis(self, url):
        """Enhanced web analysis with loading animation"""
        loader = LoadingAnimation("Analyzing website", "spinner")
        loader.start()
        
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
            web_results['Response Time'] = response.elapsed.total_seconds()
            
            # Security headers
            security_headers = [
                'X-Frame-Options', 'X-Content-Type-Options', 'X-XSS-Protection',
                'Strict-Transport-Security', 'Content-Security-Policy',
                'Referrer-Policy', 'Permissions-Policy'
            ]
            web_results['Security Headers'] = {
                header: response.headers.get(header, 'Not Set') 
                for header in security_headers
            }
            
            # Extract links and analyze content
            try:
                soup = BeautifulSoup(response.content, 'html.parser')
                links = []
                external_links = []
                internal_links = []
                
                for link in soup.find_all('a', href=True):
                    href = link['href']
                    if href.startswith('http'):
                        links.append(href)
                        if self.get_domain_from_url(href) != self.get_domain_from_url(url):
                            external_links.append(href)
                        else:
                            internal_links.append(href)
                    elif href.startswith('/'):
                        full_url = urljoin(url, href)
                        links.append(full_url)
                        internal_links.append(full_url)
                
                web_results['Total Links'] = len(links)
                web_results['External Links'] = external_links[:20]  # Limit display
                web_results['Internal Links'] = internal_links[:20]  # Limit display
                
                # Page analysis
                title = soup.find('title')
                web_results['Page Title'] = title.get_text().strip() if title else 'N/A'
                
                # Meta tags
                meta_tags = {}
                for meta in soup.find_all('meta'):
                    name = meta.get('name') or meta.get('property')
                    content = meta.get('content')
                    if name and content:
                        meta_tags[name] = content
                web_results['Meta Tags'] = meta_tags
                
                # Forms analysis
                forms = []
                for form in soup.find_all('form'):
                    form_info = {
                        'action': form.get('action', 'N/A'),
                        'method': form.get('method', 'GET'),
                        'inputs': [input_tag.get('name', 'N/A') for input_tag in form.find_all('input')]
                    }
                    forms.append(form_info)
                web_results['Forms'] = forms
                
                # Scripts and stylesheets
                scripts = [script.get('src', 'inline') for script in soup.find_all('script')]
                stylesheets = [link.get('href', 'N/A') for link in soup.find_all('link', rel='stylesheet')]
                web_results['Scripts'] = scripts[:10]  # Limit display
                web_results['Stylesheets'] = stylesheets[:10]  # Limit display
                
            except Exception as e:
                web_results['Page Analysis Error'] = str(e)
            
        except Exception as e:
            web_results['Error'] = str(e)
        
        loader.stop("✓ Web analysis complete")
        self.results['Web Analysis'] = web_results
        return web_results
    
    def enhanced_subdomain_scan(self, domain):
        """Enhanced subdomain scan with more payloads"""
        loader = LoadingAnimation("Scanning for subdomains", "dots")
        loader.start()
        
        found_subdomains = []
        
        def check_subdomain(subdomain):
            try:
                full_domain = f"{subdomain}.{domain}"
                socket.gethostbyname(full_domain)
                return full_domain
            except:
                return None
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            future_to_subdomain = {executor.submit(check_subdomain, sub): sub for sub in self.extended_subdomains}
            for future in concurrent.futures.as_completed(future_to_subdomain):
                result = future.result()
                if result:
                    found_subdomains.append(result)
        
        loader.stop(f"✓ Subdomain scan complete - Found {len(found_subdomains)} subdomains")
        self.results['Subdomains'] = found_subdomains
        return found_subdomains
    
    def directory_discovery(self, url):
        """Directory and file discovery"""
        loader = LoadingAnimation("Discovering directories and files", "bars")
        loader.start()
        
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        found_directories = []
        found_files = []
        
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
        def check_path(path):
            try:
                full_url = urljoin(url, path)
                response = requests.head(full_url, headers=headers, timeout=5, allow_redirects=False)
                if response.status_code == 200:
                    return path, response.status_code, response.headers.get('Content-Type', 'N/A')
                elif response.status_code in [301, 302, 307, 308]:
                    return path, response.status_code, response.headers.get('Location', 'N/A')
            except:
                pass
            return None
        
        # Check directories
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            future_to_path = {executor.submit(check_path, f"{dir}/"): dir for dir in self.directory_payloads[:50]}
            for future in concurrent.futures.as_completed(future_to_path):
                result = future.result()
                if result:
                    found_directories.append(result)
        
        # Check files
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            future_to_path = {executor.submit(check_path, file): file for file in self.vulnerability_payloads[:50]}
            for future in concurrent.futures.as_completed(future_to_path):
                result = future.result()
                if result:
                    found_files.append(result)
        
        loader.stop(f"✓ Directory discovery complete - Found {len(found_directories)} dirs, {len(found_files)} files")
        self.results['Directories'] = found_directories
        self.results['Files'] = found_files
        return found_directories, found_files
    
    def curl_testing(self, url):
        """Perform comprehensive curl-based HTTP testing"""
        loader = LoadingAnimation("Running curl-based HTTP tests", "spinner")
        loader.start()
        
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        curl_results = {}
        
        def run_curl_test(test_name, command):
            try:
                # Add URL to command and run
                full_command = f"{command} '{url}'"
                result = subprocess.run(full_command, shell=True, capture_output=True, text=True, timeout=30)
                
                if result.returncode == 0:
                    # Parse curl output
                    output = result.stdout.strip()
                    if '|' in output:
                        parts = output.split('|')
                        return {
                            'status': 'success',
                            'http_code': parts[0] if len(parts) > 0 else 'N/A',
                            'time_total': parts[1] if len(parts) > 1 else 'N/A',
                            'additional_info': parts[2] if len(parts) > 2 else 'N/A',
                            'raw_output': output
                        }
                    else:
                        return {
                            'status': 'success',
                            'raw_output': output
                        }
                else:
                    return {
                        'status': 'error',
                        'error': result.stderr.strip() if result.stderr else 'Unknown error',
                        'return_code': result.returncode
                    }
            except subprocess.TimeoutExpired:
                return {
                    'status': 'timeout',
                    'error': 'Command timed out after 30 seconds'
                }
            except Exception as e:
                return {
                    'status': 'error',
                    'error': str(e)
                }
        
        # Run all curl tests
        for category, tests in self.curl_tests.items():
            category_results = {}
            for test in tests:
                test_result = run_curl_test(test['name'], test['command'])
                category_results[test['name']] = test_result
            curl_results[category] = category_results
        
        # Additional advanced curl tests
        advanced_tests = {
            'Advanced Tests': {
                'Cookie Test': run_curl_test('Cookie Test', 'curl -c cookies.txt -b cookies.txt -s -w "%{http_code}|%{time_total}" -o /dev/null'),
                'Compression Test': run_curl_test('Compression Test', 'curl -H "Accept-Encoding: gzip,deflate" -s -w "%{http_code}|%{time_total}|%{size_download}" -o /dev/null'),
                'Keep-Alive Test': run_curl_test('Keep-Alive Test', 'curl -H "Connection: keep-alive" -s -w "%{http_code}|%{time_total}" -o /dev/null'),
                'Range Request Test': run_curl_test('Range Request Test', 'curl -H "Range: bytes=0-1023" -s -w "%{http_code}|%{time_total}" -o /dev/null'),
                'HTTP/2 Test': run_curl_test('HTTP/2 Test', 'curl --http2 -s -w "%{http_code}|%{time_total}|%{http_version}" -o /dev/null')
            }
        }
        
        curl_results.update(advanced_tests)
        
        loader.stop(f"✓ Curl testing complete - {len(curl_results)} test categories")
        self.results['Curl Tests'] = curl_results
        return curl_results
    
    def display_results(self):
        """Display results in enhanced table format"""
        print(f"\n{Fore.GREEN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}ENHANCED SCAN RESULTS FOR: {self.target_url}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}{'='*80}{Style.RESET_ALL}")
        
        for category, data in self.results.items():
            print(f"\n{Fore.CYAN}[{category}]{Style.RESET_ALL}")
            print("-" * 50)
            
            if isinstance(data, dict):
                table_data = []
                for key, value in data.items():
                    if isinstance(value, list):
                        value_str = ', '.join(map(str, value[:3]))  # Limit display
                        if len(value) > 3:
                            value_str += f" ... (+{len(value)-3} more)"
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
        """Export results to enhanced HTML file with watermark"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"enhanced_scan_results_{self.target_url.replace('://', '_').replace('/', '_')}_{timestamp}.html"
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Enhanced Website Scan Results - {self.target_url}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: #333;
            min-height: 100vh;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 15px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
            overflow: hidden;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }}
        .header h1 {{
            margin: 0;
            font-size: 2.5em;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }}
        .header h2 {{
            margin: 10px 0 0 0;
            font-size: 1.5em;
            opacity: 0.9;
        }}
        .watermark {{
            position: fixed;
            bottom: 20px;
            right: 20px;
            background: rgba(0,0,0,0.8);
            color: white;
            padding: 10px 15px;
            border-radius: 25px;
            font-size: 14px;
            font-weight: bold;
            z-index: 1000;
            box-shadow: 0 4px 15px rgba(0,0,0,0.3);
        }}
        .section {{
            margin: 30px;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 4px 15px rgba(0,0,0,0.1);
            border-left: 5px solid #667eea;
        }}
        .section h2 {{
            color: #667eea;
            border-bottom: 3px solid #667eea;
            padding-bottom: 15px;
            margin-bottom: 20px;
            font-size: 1.8em;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
            background: white;
            border-radius: 8px;
            overflow: hidden;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        th, td {{
            border: 1px solid #e0e0e0;
            padding: 15px;
            text-align: left;
        }}
        th {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            font-weight: bold;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        tr:nth-child(even) {{
            background-color: #f8f9fa;
        }}
        tr:hover {{
            background-color: #e3f2fd;
            transform: scale(1.01);
            transition: all 0.3s ease;
        }}
        .timestamp {{
            color: #666;
            font-size: 16px;
            margin-top: 10px;
        }}
        .error {{
            color: #dc3545;
            background: linear-gradient(135deg, #ff6b6b 0%, #ee5a52 100%);
            color: white;
            padding: 15px;
            border-radius: 8px;
            margin: 15px 0;
            font-weight: bold;
        }}
        .success {{
            color: #28a745;
            background: linear-gradient(135deg, #51cf66 0%, #40c057 100%);
            color: white;
            padding: 15px;
            border-radius: 8px;
            margin: 15px 0;
            font-weight: bold;
        }}
        .stats {{
            display: flex;
            justify-content: space-around;
            margin: 20px 0;
            flex-wrap: wrap;
        }}
        .stat-item {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
            margin: 10px;
            min-width: 150px;
        }}
        .stat-number {{
            font-size: 2em;
            font-weight: bold;
            display: block;
        }}
        .stat-label {{
            font-size: 0.9em;
            opacity: 0.9;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Enhanced Website All Details Finder</h1>
            <h2>Scan Results for: {self.target_url}</h2>
            <p class="timestamp">Scan completed on: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
        </div>
"""
        
        # Add statistics
        total_items = sum(len(v) if isinstance(v, (list, dict)) else 1 for v in self.results.values())
        open_ports = len(self.results.get('Open Ports', []))
        subdomains = len(self.results.get('Subdomains', []))
        directories = len(self.results.get('Directories', []))
        files = len(self.results.get('Files', []))
        
        html_content += f"""
        <div class="stats">
            <div class="stat-item">
                <span class="stat-number">{total_items}</span>
                <span class="stat-label">Total Items Found</span>
            </div>
            <div class="stat-item">
                <span class="stat-number">{open_ports}</span>
                <span class="stat-label">Open Ports</span>
            </div>
            <div class="stat-item">
                <span class="stat-number">{subdomains}</span>
                <span class="stat-label">Subdomains</span>
            </div>
            <div class="stat-item">
                <span class="stat-number">{directories + files}</span>
                <span class="stat-label">Directories/Files</span>
            </div>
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
                    html_content += "<div class='error'>No items found</div>"
            
            else:
                html_content += f"<div class='success'>{str(data)}</div>"
            
            html_content += "</div>"
        
        html_content += f"""
    </div>
    <div class="watermark">
        S.Tamilselvan Cyber Wolf
    </div>
</body>
</html>
"""
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"\n{Fore.GREEN}[+] Enhanced results exported to: {filename}{Style.RESET_ALL}")
        return filename
    
    def export_to_zip(self):
        """Export all results to a comprehensive ZIP file"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        zip_filename = f"cyberwolf_scan_{self.target_url.replace('://', '_').replace('/', '_')}_{timestamp}.zip"
        
        # Create temporary directory for organizing files
        temp_dir = tempfile.mkdtemp()
        
        try:
            # Create HTML report
            html_file = self.export_to_html()
            html_dest = os.path.join(temp_dir, "scan_report.html")
            shutil.copy2(html_file, html_dest)
            
            # Create JSON report
            json_file = os.path.join(temp_dir, "scan_results.json")
            with open(json_file, 'w', encoding='utf-8') as f:
                json.dump(self.results, f, indent=2, default=str)
            
            # Create detailed text report
            txt_file = os.path.join(temp_dir, "scan_summary.txt")
            with open(txt_file, 'w', encoding='utf-8') as f:
                f.write(f"CyberWolf Website Scanner - Detailed Report\n")
                f.write(f"{'='*60}\n")
                f.write(f"Target: {self.target_url}\n")
                f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Scanner: S.Tamilselvan Cyber Wolf\n")
                f.write(f"{'='*60}\n\n")
                
                for category, data in self.results.items():
                    f.write(f"\n[{category}]\n")
                    f.write("-" * 50 + "\n")
                    
                    if isinstance(data, dict):
                        for key, value in data.items():
                            if isinstance(value, list):
                                f.write(f"{key}: {', '.join(map(str, value))}\n")
                            else:
                                f.write(f"{key}: {str(value)}\n")
                    elif isinstance(data, list):
                        for item in data:
                            f.write(f"- {item}\n")
                    else:
                        f.write(f"{str(data)}\n")
            
            # Create curl commands file
            curl_file = os.path.join(temp_dir, "curl_commands.txt")
            with open(curl_file, 'w', encoding='utf-8') as f:
                f.write(f"CyberWolf Curl Commands for {self.target_url}\n")
                f.write(f"{'='*60}\n\n")
                
                for category, tests in self.curl_tests.items():
                    f.write(f"\n[{category.upper()}]\n")
                    f.write("-" * 30 + "\n")
                    for test in tests:
                        f.write(f"# {test['name']}\n")
                        f.write(f"{test['command']} '{self.target_url}'\n\n")
            
            # Create scan metadata
            metadata_file = os.path.join(temp_dir, "scan_metadata.json")
            metadata = {
                'target_url': self.target_url,
                'scan_start_time': self.start_time.isoformat(),
                'scan_end_time': datetime.now().isoformat(),
                'scanner_version': 'CyberWolf v2.0',
                'scanner_author': 'S.Tamilselvan Cyber Wolf',
                'total_categories': len(self.results),
                'scan_duration': (datetime.now() - self.start_time).total_seconds()
            }
            with open(metadata_file, 'w', encoding='utf-8') as f:
                json.dump(metadata, f, indent=2)
            
            # Create ZIP file
            with zipfile.ZipFile(zip_filename, 'w', zipfile.ZIP_DEFLATED) as zipf:
                for root, dirs, files in os.walk(temp_dir):
                    for file in files:
                        file_path = os.path.join(root, file)
                        arcname = os.path.relpath(file_path, temp_dir)
                        zipf.write(file_path, arcname)
            
            print(f"\n{Fore.GREEN}[+] Comprehensive ZIP report created: {zip_filename}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}[*] ZIP contains:{Style.RESET_ALL}")
            print(f"  {Fore.YELLOW}• scan_report.html{Style.RESET_ALL} - Full HTML report")
            print(f"  {Fore.YELLOW}• scan_results.json{Style.RESET_ALL} - Raw JSON data")
            print(f"  {Fore.YELLOW}• scan_summary.txt{Style.RESET_ALL} - Text summary")
            print(f"  {Fore.YELLOW}• curl_commands.txt{Style.RESET_ALL} - Curl commands used")
            print(f"  {Fore.YELLOW}• scan_metadata.json{Style.RESET_ALL} - Scan information")
            
            return zip_filename
            
        finally:
            # Clean up temporary directory
            shutil.rmtree(temp_dir, ignore_errors=True)
    
    def check_network_connectivity(self):
        """Check basic network connectivity before starting scan"""
        print(f"{Fore.YELLOW}[*] Checking network connectivity...{Style.RESET_ALL}")
        
        connectivity_tests = [
            ("Google DNS (8.8.8.8)", "8.8.8.8"),
            ("Cloudflare DNS (1.1.1.1)", "1.1.1.1"),
            ("Google.com", "google.com"),
            ("Cloudflare.com", "cloudflare.com")
        ]
        
        connectivity_results = {}
        
        for test_name, test_target in connectivity_tests:
            try:
                if test_target.replace('.', '').isdigit():
                    # IP address test
                    socket.gethostbyaddr(test_target)
                else:
                    # Domain test
                    socket.gethostbyname(test_target)
                connectivity_results[test_name] = "✓ Connected"
            except Exception as e:
                connectivity_results[test_name] = f"✗ Failed: {str(e)}"
        
        # Display connectivity results
        print(f"{Fore.CYAN}Network Connectivity Status:{Style.RESET_ALL}")
        for test_name, result in connectivity_results.items():
            if "✓" in result:
                print(f"  {Fore.GREEN}{result}{Style.RESET_ALL}")
            else:
                print(f"  {Fore.RED}{result}{Style.RESET_ALL}")
        
        # Check if we have basic connectivity
        connected_tests = sum(1 for result in connectivity_results.values() if "✓" in result)
        if connected_tests == 0:
            print(f"\n{Fore.RED}[!] WARNING: No network connectivity detected!{Style.RESET_ALL}")
            print(f"{Fore.RED}[!] Some features may not work properly.{Style.RESET_ALL}")
        elif connected_tests < len(connectivity_tests):
            print(f"\n{Fore.YELLOW}[!] WARNING: Limited network connectivity detected!{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}[!] Some features may not work properly.{Style.RESET_ALL}")
        else:
            print(f"\n{Fore.GREEN}[+] Network connectivity verified!{Style.RESET_ALL}")
        
        print()
        return connectivity_results

    def run_enhanced_scan(self):
        """Run complete enhanced scan with loading animations"""
        self.print_banner()
        domain = self.get_domain_from_url(self.target_url)
        
        print(f"{Fore.CYAN}[*] Starting enhanced comprehensive scan of: {self.target_url}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Target domain: {domain}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Scan started at: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}\n")
        
        # Check network connectivity first
        connectivity = self.check_network_connectivity()
        
        # Run all enhanced scans with loading animations
        self.dns_lookup(domain)
        self.network_tests(domain)
        self.enhanced_port_scan(domain)
        self.ip_analysis(domain)
        self.whois_lookup(domain)
        self.enhanced_web_analysis(self.target_url)
        self.enhanced_subdomain_scan(domain)
        self.directory_discovery(self.target_url)
        self.curl_testing(self.target_url)
        
        # Add connectivity results to final output
        self.results['Network Connectivity'] = connectivity
        
        # Display results
        self.display_results()
        
        # Export to HTML
        html_file = self.export_to_html()
        
        # Export to ZIP
        zip_file = self.export_to_zip()
        
        end_time = datetime.now()
        duration = end_time - self.start_time
        
        print(f"\n{Fore.GREEN}[+] Enhanced scan completed in: {duration.total_seconds():.2f} seconds{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] HTML report: {html_file}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] ZIP archive: {zip_file}{Style.RESET_ALL}")

def main():
    parser = argparse.ArgumentParser(
        description="CyberWolf Website Scanner - Comprehensive Network & Web Analysis Tool with Curl Testing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cyberwolf.py https://example.com
  python cyberwolf.py example.com
  python cyberwolf.py 192.168.1.1
  python cyberwolf.py https://example.com --curl-only
  python cyberwolf.py https://example.com --no-zip
  python cyberwolf.py https://example.com --quick-scan

Curl Testing Features:
  • Basic HTTP methods (GET, POST, PUT, DELETE, HEAD, OPTIONS)
  • Header manipulation and testing
  • Security vulnerability testing (SQLi, XSS, Path Traversal)
  • SSL/TLS testing and debugging
  • Authentication testing
  • Cookie and session testing
  • HTTP/2 and compression testing

Export Options:
  • HTML report with professional styling
  • ZIP archive with all results and metadata
  • JSON data for programmatic analysis
  • Curl commands for manual testing
        """
    )
    
    parser.add_argument('target', help='Target URL or IP address to scan')
    parser.add_argument('--curl-only', action='store_true', help='Run only curl-based HTTP tests')
    parser.add_argument('--no-zip', action='store_true', help='Skip ZIP export (HTML only)')
    parser.add_argument('--no-html', action='store_true', help='Skip HTML export (ZIP only)')
    parser.add_argument('--quick-scan', action='store_true', help='Run quick scan (skip time-consuming tests)')
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable verbose output')
    
    args = parser.parse_args()
    
    try:
        scanner = EnhancedWebsiteScanner(args.target)
        
        if args.curl_only:
            # Run only curl tests
            print(f"{Fore.CYAN}[*] Running curl-only scan for: {args.target}{Style.RESET_ALL}")
            scanner.curl_testing(args.target)
            scanner.display_results()
        else:
            # Run full scan
            scanner.run_enhanced_scan()
            
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}[!] Scan interrupted by user{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"{Fore.RED}[!] Error: {str(e)}{Style.RESET_ALL}")
        sys.exit(1)

if __name__ == "__main__":
    main()
