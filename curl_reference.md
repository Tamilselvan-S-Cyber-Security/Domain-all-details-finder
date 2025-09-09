# CyberWolf Curl Commands Reference

This document contains all the curl commands used by the CyberWolf scanner for comprehensive HTTP testing.

## Basic Usage

```bash
# Basic GET request
curl http://example.com

# Headers only
curl -I http://example.com

# Follow redirects
curl -L http://example.com

# Silent mode with progress
curl -s -w "%{http_code}|%{time_total}|%{size_download}" -o /dev/null http://example.com
```

## HTTP Methods

```bash
# GET Request
curl -X GET http://example.com

# POST Request
curl -X POST -d "param=value" http://example.com

# PUT Request
curl -X PUT -d "param=value" http://example.com

# DELETE Request
curl -X DELETE http://example.com

# HEAD Request
curl -X HEAD http://example.com

# OPTIONS Request
curl -X OPTIONS http://example.com
```

## Headers & Cookies

```bash
# Custom User-Agent
curl -H "User-Agent: CyberWolf-Scanner/1.0" http://example.com

# JSON Content-Type
curl -H "Content-Type: application/json" http://example.com

# Authorization Header
curl -H "Authorization: Bearer TOKEN" http://example.com

# Multiple Headers
curl -H "X-Forwarded-For: 127.0.0.1" -H "X-Real-IP: 127.0.0.1" http://example.com

# Send Cookies
curl -b "name=value" http://example.com

# Save Cookies
curl -c cookies.txt http://example.com

# Load Cookies
curl -b cookies.txt http://example.com
```

## Authentication

```bash
# Basic Authentication
curl -u user:password http://example.com

# NTLM Authentication
curl --ntlm -u user:password http://example.com

# Digest Authentication
curl --digest -u user:password http://example.com

# Bearer Token
curl -H "Authorization: Bearer YOUR_TOKEN" http://example.com
```

## File Operations

```bash
# Download File
curl -O http://example.com/file.zip

# Download with Custom Name
curl -o myfile.zip http://example.com/file.zip

# Resume Download
curl -C - -O http://example.com/file.zip

# Upload File
curl -F "file=@myfile.txt" http://example.com/upload

# FTP Upload
curl -T myfile.txt ftp://example.com/remote/path/
```

## Proxies

```bash
# HTTP Proxy
curl -x http://proxy:8080 http://example.com

# SOCKS5 Proxy
curl -x socks5://127.0.0.1:9050 http://example.com

# SOCKS4 Proxy
curl -x socks4://127.0.0.1:9050 http://example.com
```

## SSL/TLS

```bash
# Ignore SSL Warnings
curl --insecure https://example.com

# Custom CA Certificate
curl --cacert ca.pem https://example.com

# Client Certificate
curl --cert client.pem --key key.pem https://example.com

# SSL Version
curl --sslv3 https://example.com
curl --tlsv1.0 https://example.com
curl --tlsv1.1 https://example.com
curl --tlsv1.2 https://example.com
curl --tlsv1.3 https://example.com
```

## Debugging & Verbose

```bash
# Verbose Output
curl -v http://example.com

# Extra Verbose
curl -vvv http://example.com

# Trace to File
curl --trace trace.txt http://example.com

# ASCII Trace
curl --trace-ascii trace.txt http://example.com

# Show Response Headers
curl -D headers.txt http://example.com
```

## Advanced Options

```bash
# Silent Mode
curl -s http://example.com

# Progress Bar
curl -# -O http://example.com/file.zip

# HTTP Status Code Only
curl -w '%{http_code}\n' -o /dev/null -s http://example.com

# Connection Timeout
curl --connect-timeout 30 http://example.com

# Maximum Time
curl --max-time 60 http://example.com

# Retry on Failure
curl --retry 3 http://example.com

# Retry Delay
curl --retry-delay 5 http://example.com
```

## Security Testing

```bash
# SQL Injection Test
curl -G -d "id=1' OR '1'='1" http://example.com

# XSS Test
curl -G -d "search=<script>alert(1)</script>" http://example.com

# Path Traversal Test
curl -G -d "file=../../../etc/passwd" http://example.com

# Command Injection Test
curl -G -d "cmd=;ls" http://example.com

# LDAP Injection Test
curl -G -d "user=*)(uid=*))(|(uid=*" http://example.com
```

## Performance Testing

```bash
# Compression Test
curl -H "Accept-Encoding: gzip,deflate" http://example.com

# Keep-Alive Test
curl -H "Connection: keep-alive" http://example.com

# Range Request Test
curl -H "Range: bytes=0-1023" http://example.com

# HTTP/2 Test
curl --http2 http://example.com

# HTTP/1.1 Test
curl --http1.1 http://example.com
```

## Output Formatting

```bash
# JSON Output
curl -H "Accept: application/json" http://example.com

# XML Output
curl -H "Accept: application/xml" http://example.com

# Custom Output Format
curl -w "HTTP Code: %{http_code}\nTime: %{time_total}s\nSize: %{size_download} bytes\n" http://example.com

# Write to File
curl -o output.html http://example.com

# Append to File
curl -a output.log http://example.com
```

## CyberWolf Specific Commands

The CyberWolf scanner uses these curl commands for comprehensive testing:

### Basic Tests
```bash
curl -s -w "%{http_code}|%{time_total}|%{size_download}" -o /dev/null http://example.com
curl -I -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -L -s -w "%{http_code}|%{time_total}|%{redirect_url}" -o /dev/null http://example.com
curl -v -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl --insecure -s -w "%{http_code}|%{time_total}|%{ssl_verify_result}" -o /dev/null http://example.com
```

### HTTP Methods
```bash
curl -X GET -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -X POST -d "test=data" -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -X PUT -d "test=data" -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -X DELETE -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -X HEAD -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -X OPTIONS -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
```

### Security Tests
```bash
curl -G -d "id=1' OR '1'='1" -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -G -d "search=<script>alert(1)</script>" -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -G -d "file=../../../etc/passwd" -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
curl -G -d "cmd=;ls" -s -w "%{http_code}|%{time_total}" -o /dev/null http://example.com
```

## Notes

- All commands use `-s` for silent mode to reduce output noise
- `-w` format string provides structured output for parsing
- `-o /dev/null` discards response body to focus on headers and timing
- Timeout values are set to prevent hanging on unresponsive servers
- Security tests are designed to be non-destructive and safe for testing

## CyberWolf Integration

These curl commands are automatically executed by the CyberWolf scanner and results are:
- Parsed and analyzed
- Stored in JSON format
- Included in HTML reports
- Exported to ZIP archives
- Available for manual execution via generated command files
