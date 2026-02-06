# Advanced Security Tools MCP Server

Additional professional security tools complementing your existing security toolkit.

## Purpose

This MCP server provides advanced security testing capabilities including fast scanning, vulnerability detection, passive reconnaissance, and cryptographic utilities.

## New Features

### Fast Scanning
- **masscan_scan** - Ultra-fast port scanner for internet-scale scanning
- **httpx_probe** - Fast HTTP toolkit with tech detection
- **ffuf_fuzz** - High-speed web fuzzer

### Vulnerability Detection
- **nuclei_scan** - Community-powered vulnerability scanner with templates
- **wapiti_scan** - Web application vulnerability scanner
- **testssl_scan** - Comprehensive SSL/TLS testing
- **sslyze_scan** - Fast SSL/TLS scanner

### Passive Reconnaissance
- **subfinder_scan** - Passive subdomain discovery
- **amass_enum** - OWASP's comprehensive enumeration
- **sublist3r_enum** - Multi-engine subdomain search
- **theHarvester_osint** - Email and name harvester
- **crt_sh_search** - Certificate transparency logs

### DNS Enumeration
- **dnsenum_scan** - Multithreaded DNS enumeration
- **fierce_dns** - Aggressive DNS reconnaissance

### WAF & Technology Detection
- **wafw00f_detect** - WAF detection and fingerprinting
- **whatweb_scan** - Web technology identifier (1800+ plugins)

### Advanced Intelligence
- **censys_search** - Internet-wide device search
- **urlscan_submit** - Submit URLs for analysis
- **securitytrails_domain** - Historical DNS/WHOIS data
- **binaryedge_search** - Internet scanning data

### Reconnaissance Framework
- **recon_ng_scan** - Full-featured modular reconnaissance

### Cryptographic Utilities
- **hash_identifier** - Identify hash types
- **base64_encode** / **base64_decode** - Base64 encoding/decoding
- **jwt_decode** - JWT token decoder
- **url_encode** / **url_decode** - URL encoding/decoding
- **rot13_cipher** - ROT13 cipher

## Prerequisites

- Docker Desktop with MCP Toolkit enabled
- Docker MCP CLI plugin
- Optional API keys for enhanced features

## API Keys (Optional)

- **CENSYS_API_ID** + **CENSYS_API_SECRET** - Censys search
- **URLSCAN_API_KEY** - URLScan.io submissions
- **SECURITYTRAILS_API_KEY** - Historical DNS data
- **BINARYEDGE_API_KEY** - Internet scanning data

## Installation

See step-by-step instructions below.

## Usage Examples

- "Scan example.com with nuclei for vulnerabilities"
- "Find subdomains of example.com using subfinder"
- "Fuzz http://example.com/FUZZ for hidden directories"
- "Check if example.com is behind a WAF"
- "Search certificate transparency logs for *.example.com"
- "Decode this JWT token"
- "Identify this hash type"
- "Test SSL configuration on example.com:443"

## Architecture
```
Claude Desktop → MCP Gateway → Advanced Security Server → Security Tools
                                          ↓
                                Docker Desktop Secrets
                                (API Keys)
```

## Legal Notice

⚠️ Only use on systems you have authorization to test. Unauthorized testing is illegal.

## License

MIT License
File 5: CLAUDE.md
markdown# Advanced Security Tools - Implementation Guide

## Overview

This server provides 30+ additional security tools focusing on fast scanning, passive reconnaissance, vulnerability detection, and cryptographic utilities.

## Key Differentiators

### Speed-Focused Tools
- **masscan**: Scans entire internet port ranges in minutes
- **httpx**: Lightning-fast HTTP probing
- **ffuf**: High-performance fuzzing

### Passive Reconnaissance
- Certificate transparency logs
- Search engine harvesting
- DNS enumeration without active scanning
- Historical data analysis

### Specialized Scanners
- WAF detection
- SSL/TLS comprehensive testing
- Web technology fingerprinting
- Nuclei template-based scanning

### Cryptographic Utilities
- Hash identification
- Encoding

Tool Categories
1. Ultra-Fast Scanning
masscan - Internet-scale port scanning

Scans 16 million IPs per second
Entire IPv4 space in ~6 minutes
Custom port ranges and rates

httpx - HTTP probing at scale

Fast URL validation
Technology detection
Screenshot capabilities
Status code filtering

ffuf - Web fuzzing

Directory/file discovery
Parameter fuzzing
Virtual host discovery
Extension enumeration

2. Vulnerability Detection
nuclei - Template-based scanning

5000+ community templates
CVE detection
Misconfiguration checks
Custom template support
Severity filtering

wapiti - Web vulnerability scanner

XSS detection
SQL injection
File inclusion
Command injection
CRLF injection

3. Passive Subdomain Discovery
subfinder - Multi-source passive discovery

30+ data sources
No active scanning
Recursive enumeration
Silent operation

amass - OWASP enumeration

DNS enumeration
Subdomain brute forcing
ASN discovery
Network mapping

sublist3r - Search engine harvesting

Google, Bing, Yahoo, Baidu
ASN lookups
Port scanning integration

theHarvester - Email/name harvesting

Public source gathering
Email discovery
Name extraction
DNS lookups

4. Certificate Intelligence
crt_sh_search - Certificate Transparency

Discovers subdomains via SSL certs
Historical certificate data
Wildcard support
Expired certificate filtering

5. SSL/TLS Testing
testssl_scan - Comprehensive testing

Protocol support analysis
Cipher suite evaluation
Vulnerability checks (BEAST, POODLE, Heartbleed)
Certificate validation

sslyze_scan - Fast SSL analysis

Certificate information
Compression testing
Heartbleed detection
Session resumption

6. WAF & Technology Detection
wafw00f_detect - WAF fingerprinting

Detects 140+ WAFs
CloudFlare, Akamai, AWS WAF, etc.
Bypass technique suggestions

whatweb_scan - Technology identification

1800+ plugins
CMS detection
Framework identification
Server fingerprinting
Aggression levels (1-4)

7. Advanced Intelligence Services
censys_search - Internet-wide scanning

Device discovery
Certificate searches
Service identification
Historical data

urlscan_submit - Automated URL analysis

Screenshot capture
DOM analysis
Network requests
Security headers

securitytrails_domain - Historical data

DNS history
WHOIS history
Subdomain changes
IP history

binaryedge_search - Internet scanning

Port scan data
Service banners
Vulnerability data

8. DNS Reconnaissance
dnsenum_scan - Multithreaded DNS

Zone transfer attempts
Subdomain brute forcing
Reverse lookups
Google scraping

fierce_dns - Aggressive enumeration

Non-contiguous IP discovery
Subdomain brute forcing
Wide scanning mode

9. Cryptographic Utilities
hash_identifier - Hash type detection

MD5, SHA1, SHA256, SHA512
bcrypt, scrypt
NTLM, MD5crypt
Length-based detection

base64_encode/decode - Base64 operations

Standard encoding/decoding
URL-safe variants

jwt_decode - JWT analysis

Header extraction
Payload extraction
No signature verification

url_encode/decode - URL operations

Percent encoding
Query string handling

rot13_cipher - Simple cipher

Reversible encoding
Text obfuscation

10. Reconnaissance Framework
recon_ng_scan - Modular framework

90+ modules
Database-driven
Workspace support
API integrations


## Performance Considerations

### Timeout Management
- Fast scans: 60s
- Standard scans: 300s
- Passive recon: 180s
- API calls: 10-30s

### Rate Limiting
- Masscan: Configurable rate parameter
- API services: Respect provider limits
- Passive tools: No rate limits needed

### Resource Usage
- Masscan: High CPU/network
- Nuclei: Moderate (template-dependent)
- Subfinder: Low (passive only)
- Utilities: Minimal

## Best Practices

### Scanning Strategy
1. Start with passive reconnaissance
2. Identify live hosts with httpx
3. Deep scan with nuclei/wapiti
4. Test SSL with testssl/sslyze
5. Check WAF presence before fuzzing

### API Key Management
- Store in Docker secrets
- Never hardcode in scripts
- Rotate regularly
- Monitor usage limits

### Legal Compliance
- Always obtain authorization
- Respect rate limits
- Follow responsible disclosure
- Document permission

## Common Workflows

### Full Domain Assessment
```
1. crt_sh_search - Find subdomains via certificates
2. subfinder_scan - Passive subdomain discovery
3. httpx_probe - Validate live hosts
4. nuclei_scan - Vulnerability detection
5. whatweb_scan - Technology fingerprinting
```

### Web Application Testing
```
1. wafw00f_detect - Check for WAF
2. whatweb_scan - Identify technologies
3. ffuf_fuzz - Directory enumeration
4. nuclei_scan - Template-based vuln scanning
5. wapiti_scan - Active vulnerability testing
```

### SSL/TLS Analysis
```
1. testssl_scan - Comprehensive testing
2. sslyze_scan - Fast verification
3. crt_sh_search - Certificate history
```

### Passive Intelligence
```
1. theHarvester_osint - Email/name gathering
2. securitytrails_domain - Historical DNS
3. censys_search - Device discovery
4. binaryedge_search - Service enumeration
Troubleshooting
Tool Not Found

Verify installation in Dockerfile
Check PATH configuration
Test with which <tool>

API Errors

Verify credentials
Check rate limits
Validate API key format
Review quota usage

Timeout Issues

Increase timeout values
Reduce scan scope
Use faster presets
Check network connectivity

False Positives

Verify with multiple tools
Manual validation recommended
Check tool versions
Review detection rules

