# Advanced Security Tools MCP Server

This MCP server provides 30+ additional security tools focusing on fast scanning, passive reconnaissance, vulnerability detection, and cryptographic utilities. It is designed to complement your existing security toolkit with professional-grade capabilities.

## Key Features

### 🚀 Ultra-Fast Scanning
- **`masscan_scan`**: Internet-scale port scanner (scans entire internet in minutes).
- **`httpx_probe`**: Fast HTTP toolkit with technology detection.
- **`ffuf_fuzz`**: High-speed web fuzzer for directory and parameter discovery.

### 🛡️ Vulnerability Detection
- **`nuclei_scan`**: Community-powered vulnerability scanner with 5000+ templates.
- **`wapiti_scan`**: Web application vulnerability scanner (XSS, SQLi, etc.).
- **`testssl_scan`**: Comprehensive SSL/TLS testing and validation.
- **`sslyze_scan`**: Fast SSL/TLS scanner for certificate info and vulnerabilities.

### 🔍 Passive Reconnaissance
- **`subfinder_scan`**: Passive subdomain discovery using 30+ sources.
- **`amass_enum`**: OWASP's comprehensive enumeration framework.
- **`sublist3r_enum`**: Multi-engine subdomain search.
- **`theHarvester_osint`**: Email and name harvester from public sources.
- **`crt_sh_search`**: Search Certificate Transparency logs.

### 🔒 Cryptographic Utilities
- **`hash_identifier`**: Identify hash types (MD5, SHA, etc.).
- **`base64_encode` / `base64_decode`**: Base64 operations.
- **`jwt_decode`**: Parse and analyze JWT tokens.
- **`url_encode` / `url_decode`**: URL encoding utilities.
- **`rot13_cipher`**: Simple text obfuscation.

### 🌐 Advanced Intelligence
- **`censys_search`**: Internet-wide device search.
- **`urlscan_submit`**: Submit URLs for automated forensic analysis.
- **`securitytrails_domain`**: Historical DNS and WHOIS data.
- **`binaryedge_search`**: Internet scanning data.

## Installation

### Prerequisites
- Docker Desktop with MCP Toolkit enabled.
- Docker MCP CLI plugin.

### Setup
1. Clone this repository.
2. Build the Docker image:
   ```bash
   docker build -t advanced-mcp-server .
   ```
3. Run the server (see Usage).

## Configuration
Optional API keys can be provided for enhanced features:

| Variable | Service | Description |
|----------|---------|-------------|
| `CENSYS_API_ID` | Censys | Device search |
| `CENSYS_API_SECRET` | Censys | Device search auth |
| `URLSCAN_API_KEY` | URLScan.io | URL analysis submissions |
| `SECURITYTRAILS_API_KEY` | SecurityTrails | Historical DNS data |
| `BINARYEDGE_API_KEY` | BinaryEdge | Internet scan data |

## Architecture
```mermaid
graph LR
    Claude[Claude Desktop] --> Gateway[MCP Gateway]
    Gateway --> Server[Advanced Security Server]
    Server --> Tools[Security Tools]
    Tools --> Internet((Internet))
    
    subgraph "Docker Container"
        Server
        Tools
        Secrets[API Keys]
    end
```

## Legal Notice
⚠️ **Usage Restricted**: This tool is for **authorized testing only**. Scanning targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state, and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program.

## License
MIT License
