# OSINT Research MCP Server

A comprehensive Model Context Protocol (MCP) server that provides AI assistants with passive reconnaissance and OSINT (Open-Source Intelligence) capabilities for authorized security research, defensive analysis, and educational purposes.

⚠️ LEGAL DISCLAIMER: This tool is designed ONLY for:
- Authorized security research on systems you own
- Defensive security analysis
- Educational and training purposes
- Penetration testing with explicit written permission

Unauthorized scanning of systems may violate laws including the Computer Fraud and Abuse Act (USA), Computer Misuse Act (UK), and similar legislation worldwide.

## Purpose

This MCP server enables security researchers, IT professionals, and students to conduct comprehensive passive reconnaissance using vetted OSINT tools and public data sources. All tools focus on publicly available information and legal data gathering methods.

## Features

### Passive DNS Reconnaissance
- **`dns_lookup`** - Query DNS records (A, AAAA, MX, NS, TXT, SOA, CNAME, PTR)
- **`subdomain_enum`** - Enumerate subdomains using common, medium, or extensive wordlists
- **`whois_lookup`** - Retrieve WHOIS registration data including registrar and dates

### SSL/TLS Analysis
- **`ssl_certificate_check`** - Analyze SSL certificates, validity periods, issuers, and SANs

### Infrastructure Intelligence
- **`shodan_host_lookup`** - Query Shodan for host details, services, and vulnerabilities
- **`shodan_search`** - Search Shodan database with custom queries
- **`port_scan`** - Scan for open ports (common, top100, top1000, all, or custom)
- **`ip_geolocation`** - Get geographic location, ISP, and ASN information for IPs
- **`reverse_ip_lookup`** - Find other domains hosted on the same IP

### Email & Breach Intelligence
- **`email_harvester`** - Discover email addresses from public sources
- **`breach_check`** - Check if emails appear in known data breaches (HIBP)

### Web Intelligence
- **`tech_detection`** - Identify technologies, frameworks, CMS, and analytics
- **`robots_sitemap_check`** - Analyze robots.txt and sitemap.xml for site structure
- **`wayback_lookup`** - Query Wayback Machine for historical snapshots

### Analysis & Reporting
- **`generate_osint_report`** - Generate comprehensive correlated intelligence report
- **`list_scanned_targets`** - View all targets with stored scan data
- **`clear_target_data`** - Remove stored data for a specific target
- **`export_scan_data`** - Export scan results as JSON

## Prerequisites

- Docker Desktop with MCP Toolkit enabled
- Docker MCP CLI plugin (`docker mcp` command)
- API Keys (optional but recommended):
  - Shodan API key (https://account.shodan.io/)
  - VirusTotal API key (https://www.virustotal.com/gui/my-apikey)
  - Censys API credentials (https://censys.io/account/api)
  - Have I Been Pwned API key (https://haveibeenpwned.com/API/Key)

## Installation

See the step-by-step instructions provided with the files.

## Usage Examples

In Claude Desktop, you can ask:

### Basic Reconnaissance
- "Run a DNS lookup on example.com for MX records"
- "Find all subdomains for example.com using the extensive wordlist"
- "Check the WHOIS information for example.com"
- "Analyze the SSL certificate for example.com"

### Infrastructure Analysis
- "Look up 8.8.8.8 on Shodan"
- "Search Shodan for apache servers in Germany"
- "Scan example.com for common open ports"
- "What's the geolocation of 1.1.1.1?"
- "Find other domains hosted on 93.184.216.34"

### Email & Breach Intelligence
- "Harvest emails from example.com"
- "Check if test@example.com has been in any breaches"

### Web Intelligence
- "What technologies is example.com using?"
- "Check the robots.txt and sitemap for example.com"
- "Look up example.com in the Wayback Machine"

### Comprehensive Analysis
- "Generate a full OSINT report for example.com"
- "Show me all targets I've scanned"
- "Export the scan data for example.com as JSON"
- "Clear all data for example.com"

## Workflow Example

1. Start with basic reconnaissance:
```
   "Run DNS lookup, WHOIS, and subdomain enumeration for target.com"
```

2. Analyze infrastructure:
```
   "Check SSL certificate and scan for open ports on target.com"
```

3. Check for exposed services:
```
   "Look up the IP address from the DNS results on Shodan"
```

4. Generate comprehensive report:
```
   "Generate an OSINT report for target.com"
```

## Architecture
```
Claude Desktop → MCP Gateway → OSINT MCP Server → External APIs/Tools
                      ↓
              Docker Desktop Secrets
              (SHODAN_API_KEY, etc.)
```

The server uses:
- **httpx** for async HTTP requests to external APIs
- **subprocess** for executing system tools (dig, whois, nmap, openssl)
- **BeautifulSoup** for HTML/XML parsing
- **In-memory storage** for data correlation across tools

## Security Features

- Non-root execution in Docker container
- API keys stored securely in Docker secrets
- No persistent storage of sensitive data
- Comprehensive logging to stderr
- Input sanitization and validation
- Rate limiting awareness (HIBP)
- Timeout protection on all operations

## Development

### Local Testing
```bash
# Set environment variables for testing
export SHODAN_API_KEY="your-key"
export HIBP_API_KEY="your-key"

# Run directly
python osint_server.py

# Test MCP protocol
echo '{"jsonrpc":"2.0","method":"tools/list","id":1}' | python osint_server.py
```

### Adding New Tools

1. Add the function to osint_server.py
2. Decorate with @mcp.tool()
3. Use single-line docstring
4. Default parameters to empty strings
5. Return formatted string with emojis
6. Include error handling
7. Store results with store_scan_data()
8. Update the catalog entry with the new tool name
9. Rebuild the Docker image

### Data Correlation

The server maintains an in-memory dictionary (`osint_data_store`) that stores all scan results organized by target. This enables:
- Cross-referencing findings across tools
- Generating comprehensive reports
- Calculating exposure risk scores
- Identifying patterns and correlations

## Troubleshooting

### Tools Not Appearing
- Verify Docker image built successfully: `docker images | grep osint`
- Check catalog and registry files for syntax errors
- Ensure Claude Desktop config includes custom catalog
- Restart Claude Desktop completely

### Authentication Errors
- Verify secrets with `docker mcp secret list`
- Ensure secret names match exactly: `SHODAN_API_KEY`, `HIBP_API_KEY`, etc.
- Check API key validity on provider websites

### Scan Failures
- Verify target domain/IP is valid and accessible
- Check Docker container logs: `docker logs <container_name>`
- Ensure network connectivity from Docker
- Some tools require API keys to function

### Rate Limiting
- HIBP API without key: limited to 1 request per 1.5 seconds
- Shodan free tier: 1 query/second, 100 queries/month
- Consider upgrading API plans for heavy use

## Ethical Use Guidelines

1. **Authorization**: Only scan systems you own or have explicit written permission to test
2. **Scope**: Stay within the authorized scope of engagement
3. **Rate Limiting**: Respect API rate limits and don't overwhelm targets
4. **Responsible Disclosure**: Report vulnerabilities responsibly
5. **Privacy**: Handle discovered data ethically and securely
6. **Compliance**: Follow all applicable laws and regulations
7. **Documentation**: Keep records of authorization and findings

## Risk Assessment Scoring

The `generate_osint_report` tool calculates an exposure score based on:
- Number of exposed subdomains (higher = more attack surface)
- Open ports and services (especially high-risk ports like RDP, SSH)
- Known vulnerabilities from Shodan
- Data breaches affecting discovered emails
- Historical data availability
- Technology stack visibility

Scores:
- 0-19: 🟢 LOW - Minimal exposure
- 20-49: 🟡 MEDIUM - Moderate exposure
- 50-74: 🟠 HIGH - Significant exposure
- 75+: 🔴 CRITICAL - Severe exposure

## License

MIT License

Copyright (c) 2025 OSINT MCP Server

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Support & Contributing

For issues, improvements, or contributions, please:
1. Test thoroughly in isolated environments
2. Document all changes
3. Follow the existing code patterns
4. Maintain security best practices
5. Update documentation accordingly

## Acknowledgments

This server integrates data from:
- Shodan (https://www.shodan.io/)
- Have I Been Pwned (https://haveibeenpwned.com/)
- Wayback Machine (https://web.archive.org/)
- IP Geolocation (https://ipapi.co/)
- System tools: dig, whois, nmap, openssl

All trademarks and registered trademarks are the property of their respective owners.# OSINT Research MCP Server

A comprehensive Model Context Protocol (MCP) server that provides AI assistants with passive reconnaissance and OSINT (Open-Source Intelligence) capabilities for authorized security research, defensive analysis, and educational purposes.

⚠️ LEGAL DISCLAIMER: This tool is designed ONLY for:
- Authorized security research on systems you own
- Defensive security analysis
- Educational and training purposes
- Penetration testing with explicit written permission

Unauthorized scanning of systems may violate laws including the Computer Fraud and Abuse Act (USA), Computer Misuse Act (UK), and similar legislation worldwide.

## Purpose

This MCP server enables security researchers, IT professionals, and students to conduct comprehensive passive reconnaissance using vetted OSINT tools and public data sources. All tools focus on publicly available information and legal data gathering methods.

## Features

### Passive DNS Reconnaissance
- **`dns_lookup`** - Query DNS records (A, AAAA, MX, NS, TXT, SOA, CNAME, PTR)
- **`subdomain_enum`** - Enumerate subdomains using common, medium, or extensive wordlists
- **`whois_lookup`** - Retrieve WHOIS registration data including registrar and dates

### SSL/TLS Analysis
- **`ssl_certificate_check`** - Analyze SSL certificates, validity periods, issuers, and SANs

### Infrastructure Intelligence
- **`shodan_host_lookup`** - Query Shodan for host details, services, and vulnerabilities
- **`shodan_search`** - Search Shodan database with custom queries
- **`port_scan`** - Scan for open ports (common, top100, top1000, all, or custom)
- **`ip_geolocation`** - Get geographic location, ISP, and ASN information for IPs
- **`reverse_ip_lookup`** - Find other domains hosted on the same IP

### Email & Breach Intelligence
- **`email_harvester`** - Discover email addresses from public sources
- **`breach_check`** - Check if emails appear in known data breaches (HIBP)

### Web Intelligence
- **`tech_detection`** - Identify technologies, frameworks, CMS, and analytics
- **`robots_sitemap_check`** - Analyze robots.txt and sitemap.xml for site structure
- **`wayback_lookup`** - Query Wayback Machine for historical snapshots

### Analysis & Reporting
- **`generate_osint_report`** - Generate comprehensive correlated intelligence report
- **`list_scanned_targets`** - View all targets with stored scan data
- **`clear_target_data`** - Remove stored data for a specific target
- **`export_scan_data`** - Export scan results as JSON

## Prerequisites

- Docker Desktop with MCP Toolkit enabled
- Docker MCP CLI plugin (`docker mcp` command)
- API Keys (optional but recommended):
  - Shodan API key (https://account.shodan.io/)
  - VirusTotal API key (https://www.virustotal.com/gui/my-apikey)
  - Censys API credentials (https://censys.io/account/api)
  - Have I Been Pwned API key (https://haveibeenpwned.com/API/Key)

## Installation

See the step-by-step instructions provided with the files.

## Usage Examples

In Claude Desktop, you can ask:

### Basic Reconnaissance
- "Run a DNS lookup on example.com for MX records"
- "Find all subdomains for example.com using the extensive wordlist"
- "Check the WHOIS information for example.com"
- "Analyze the SSL certificate for example.com"

### Infrastructure Analysis
- "Look up 8.8.8.8 on Shodan"
- "Search Shodan for apache servers in Germany"
- "Scan example.com for common open ports"
- "What's the geolocation of 1.1.1.1?"
- "Find other domains hosted on 93.184.216.34"

### Email & Breach Intelligence
- "Harvest emails from example.com"
- "Check if test@example.com has been in any breaches"

### Web Intelligence
- "What technologies is example.com using?"
- "Check the robots.txt and sitemap for example.com"
- "Look up example.com in the Wayback Machine"

### Comprehensive Analysis
- "Generate a full OSINT report for example.com"
- "Show me all targets I've scanned"
- "Export the scan data for example.com as JSON"
- "Clear all data for example.com"

## Workflow Example

1. Start with basic reconnaissance:
```
   "Run DNS lookup, WHOIS, and subdomain enumeration for target.com"
```

2. Analyze infrastructure:
```
   "Check SSL certificate and scan for open ports on target.com"
```

3. Check for exposed services:
```
   "Look up the IP address from the DNS results on Shodan"
```

4. Generate comprehensive report:
```
   "Generate an OSINT report for target.com"
```

## Architecture
```
Claude Desktop → MCP Gateway → OSINT MCP Server → External APIs/Tools
                      ↓
              Docker Desktop Secrets
              (SHODAN_API_KEY, etc.)
```

The server uses:
- **httpx** for async HTTP requests to external APIs
- **subprocess** for executing system tools (dig, whois, nmap, openssl)
- **BeautifulSoup** for HTML/XML parsing
- **In-memory storage** for data correlation across tools

## Security Features

- Non-root execution in Docker container
- API keys stored securely in Docker secrets
- No persistent storage of sensitive data
- Comprehensive logging to stderr
- Input sanitization and validation
- Rate limiting awareness (HIBP)
- Timeout protection on all operations

## Development

### Local Testing
```bash
# Set environment variables for testing
export SHODAN_API_KEY="your-key"
export HIBP_API_KEY="your-key"

# Run directly
python osint_server.py

# Test MCP protocol
echo '{"jsonrpc":"2.0","method":"tools/list","id":1}' | python osint_server.py
```

### Adding New Tools

1. Add the function to osint_server.py
2. Decorate with @mcp.tool()
3. Use single-line docstring
4. Default parameters to empty strings
5. Return formatted string with emojis
6. Include error handling
7. Store results with store_scan_data()
8. Update the catalog entry with the new tool name
9. Rebuild the Docker image

### Data Correlation

The server maintains an in-memory dictionary (`osint_data_store`) that stores all scan results organized by target. This enables:
- Cross-referencing findings across tools
- Generating comprehensive reports
- Calculating exposure risk scores
- Identifying patterns and correlations

## Troubleshooting

### Tools Not Appearing
- Verify Docker image built successfully: `docker images | grep osint`
- Check catalog and registry files for syntax errors
- Ensure Claude Desktop config includes custom catalog
- Restart Claude Desktop completely

### Authentication Errors
- Verify secrets with `docker mcp secret list`
- Ensure secret names match exactly: `SHODAN_API_KEY`, `HIBP_API_KEY`, etc.
- Check API key validity on provider websites

### Scan Failures
- Verify target domain/IP is valid and accessible
- Check Docker container logs: `docker logs <container_name>`
- Ensure network connectivity from Docker
- Some tools require API keys to function

### Rate Limiting
- HIBP API without key: limited to 1 request per 1.5 seconds
- Shodan free tier: 1 query/second, 100 queries/month
- Consider upgrading API plans for heavy use

## Ethical Use Guidelines

1. **Authorization**: Only scan systems you own or have explicit written permission to test
2. **Scope**: Stay within the authorized scope of engagement
3. **Rate Limiting**: Respect API rate limits and don't overwhelm targets
4. **Responsible Disclosure**: Report vulnerabilities responsibly
5. **Privacy**: Handle discovered data ethically and securely
6. **Compliance**: Follow all applicable laws and regulations
7. **Documentation**: Keep records of authorization and findings

## Risk Assessment Scoring

The `generate_osint_report` tool calculates an exposure score based on:
- Number of exposed subdomains (higher = more attack surface)
- Open ports and services (especially high-risk ports like RDP, SSH)
- Known vulnerabilities from Shodan
- Data breaches affecting discovered emails
- Historical data availability
- Technology stack visibility

Scores:
- 0-19: 🟢 LOW - Minimal exposure
- 20-49: 🟡 MEDIUM - Moderate exposure
- 50-74: 🟠 HIGH - Significant exposure
- 75+: 🔴 CRITICAL - Severe exposure

## License

MIT License

Copyright (c) 2025 OSINT MCP Server

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Support & Contributing

For issues, improvements, or contributions, please:
1. Test thoroughly in isolated environments
2. Document all changes
3. Follow the existing code patterns
4. Maintain security best practices
5. Update documentation accordingly

## Acknowledgments

This server integrates data from:
- Shodan (https://www.shodan.io/)
- Have I Been Pwned (https://haveibeenpwned.com/)
- Wayback Machine (https://web.archive.org/)
- IP Geolocation (https://ipapi.co/)
- System tools: dig, whois, nmap, openssl

All trademarks and registered trademarks are the property of their respective owners.