# OSINT Research MCP Server

A comprehensive Model Context Protocol (MCP) server that provides AI assistants with passive reconnaissance and OSINT (Open-Source Intelligence) capabilities for authorized security research, defensive analysis, and educational purposes.

## ⚠️ Legal Disclaimer
This tool is designed **ONLY** for:
- Authorized security research on systems you own.
- Defensive security analysis.
- Educational and training purposes.
- Penetration testing with explicit **written permission**.

**Unauthorized scanning is illegal.**

## Features

### 🔍 Passive DNS Reconnaissance
- **`dns_lookup`**: Query DNS records (A, MX, NS, TXT, etc.).
- **`subdomain_enum`**: Enumerate subdomains using wordlists.
- **`whois_lookup`**: Retrieve WHOIS registration data.

### 🔐 SSL/TLS Analysis
- **`ssl_certificate_check`**: Analyze SSL certificates, issuers, and SANs.

### 🏗️ Infrastructure Intelligence
- **`shodan_host_lookup`**: Query Shodan for host details and vulnerabilities.
- **`shodan_search`**: Search Shodan database.
- **`port_scan`**: Scan for open ports (common/top100/custom).
- **`ip_geolocation`**: Get geographic and ISP info.
- **`reverse_ip_lookup`**: Find domains on the same IP.

### 📧 Email & Breach Intelligence
- **`email_harvester`**: Discover public email addresses.
- **`breach_check`**: Check emails against HIBP database.

### 🕸️ Web Intelligence
- **`tech_detection`**: Identify technologies (CMS, frameworks).
- **`robots_sitemap_check`**: Analyze robots.txt and sitemap.xml.
- **`wayback_lookup`**: Query Wayback Machine snapshots.

### 📊 Analysis & Reporting
- **`generate_osint_report`**: Generate correlated intelligence reports.
- **`list_scanned_targets`** / **`clear_target_data`**: Manage scan data.
- **`export_scan_data`**: Export results as JSON.

## Prerequisites
- Docker Desktop with MCP Toolkit.
- Docker MCP CLI plugin.
- **API Keys (Recommended)**:
  - Shodan, VirusTotal, Censys, Have I Been Pwned.

## Configuration
Store API keys in Docker Desktop Secrets as environment variables:
- `SHODAN_API_KEY`
- `HIBP_API_KEY`
- `VIRUSTOTAL_API_KEY`

## Architecture
```mermaid
graph LR
    Claude[Claude Desktop] --> Gateway[MCP Gateway]
    Gateway --> Server[OSINT MCP Server]
    Server --> APIs[External APIs & Tools]
    APIs --> Web((Public Internet))
    
    subgraph "Docker Container"
        Server
        Storage[(In-Memory Store)]
    end
```

## Risk Assessment Scoring
The reporting tool calculates exposure scores (0-100+):
- 🟢 **LOW (0-19)**: Minimal exposure.
- 🟡 **MEDIUM (20-49)**: Moderate exposure.
- 🟠 **HIGH (50-74)**: Significant exposure.
- 🔴 **CRITICAL (75+)**: Severe exposure.

## License
MIT License
