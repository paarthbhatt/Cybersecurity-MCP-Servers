#!/usr/bin/env python3
"""
OSINT MCP Server - Comprehensive Open Source Intelligence Gathering
WARNING: Use only on authorized targets. Unauthorized scanning is illegal.
"""
import os
import sys
import logging
import json
import subprocess
import socket
import ssl
import re
from datetime import datetime, timezone
from urllib.parse import urlparse, quote
import httpx
import dns.resolver
import dns.reversename
from mcp.server.fastmcp import FastMCP

# Configure logging to stderr
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    stream=sys.stderr
)
logger = logging.getLogger("osint-server")

# Initialize MCP server
mcp = FastMCP("osint")

# Configuration - Load API keys from environment
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY", "rLGC1ju82XIs52aJRtJUC3Z9JAAAWCj9")
CENSYS_API_ID = os.environ.get("CENSYS_API_ID", "censys_LHK1LWgA_KCMB4nFSffoXanmvnCVYJMKS")
CENSYS_API_SECRET = os.environ.get("CENSYS_API_SECRET", "censys_LHK1LWgA_KCMB4nFSffoXanmvnCVYJMKS")
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "dc1c1b073547b225e8083c2d5d01d7dd041f624f0e1fc022a1347e905e69a51d")
HIBP_API_KEY = os.environ.get("HIBP_API_KEY", "db192f959742455f98106687df692c68")

# Extended timeouts for robust operations
DEFAULT_TIMEOUT = 120
HTTP_TIMEOUT = 60

# === UTILITY FUNCTIONS ===

def safe_execute(command, timeout=DEFAULT_TIMEOUT):
    """Execute shell command with extended timeout and capture output."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=isinstance(command, str)
        )
        return {
            "success": result.returncode == 0,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
            "returncode": result.returncode
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "stdout": "",
            "stderr": f"Command timed out after {timeout} seconds",
            "returncode": -1
        }
    except Exception as e:
        return {
            "success": False,
            "stdout": "",
            "stderr": str(e),
            "returncode": -1
        }

def format_timestamp():
    """Get current UTC timestamp."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

def validate_domain(domain):
    """Basic domain validation."""
    pattern = r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    return re.match(pattern, domain) is not None

def validate_ip(ip):
    """Basic IP validation."""
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False

# === DNS RECONNAISSANCE TOOLS ===

@mcp.tool()
async def dns_lookup(domain: str = "", record_type: str = "A") -> str:
    """Perform DNS lookup for specified record type (A, AAAA, MX, NS, TXT, SOA, CNAME, PTR)."""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    domain = domain.strip()
    record_type = record_type.strip().upper() or "A"
    
    logger.info(f"DNS lookup: {domain} ({record_type})")
    
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 30
        resolver.lifetime = 30
        
        answers = resolver.resolve(domain, record_type)
        
        results = []
        for rdata in answers:
            results.append(str(rdata))
        
        output = f"""🌐 DNS Lookup Results
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Domain: {domain}
Record Type: {record_type}
Timestamp: {format_timestamp()}

Records Found: {len(results)}
{chr(10).join(f"  • {r}" for r in results)}
"""
        return output
        
    except dns.resolver.NXDOMAIN:
        return f"❌ Domain not found: {domain}"
    except dns.resolver.NoAnswer:
        return f"⚠️ No {record_type} records found for {domain}"
    except dns.resolver.Timeout:
        return f"⏱️ DNS lookup timed out for {domain}"
    except Exception as e:
        logger.error(f"DNS lookup error: {e}")
        return f"❌ DNS lookup failed: {str(e)}"

@mcp.tool()
async def dns_comprehensive(domain: str = "") -> str:
    """Perform comprehensive DNS enumeration (A, AAAA, MX, NS, TXT, SOA records)."""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    domain = domain.strip()
    logger.info(f"Comprehensive DNS scan: {domain}")
    
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
    results = {}
    
    for rtype in record_types:
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 30
            answers = resolver.resolve(domain, rtype)
            results[rtype] = [str(rdata) for rdata in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
            results[rtype] = []
        except Exception as e:
            results[rtype] = [f"Error: {str(e)}"]
    
    output = f"""🌐 Comprehensive DNS Analysis
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Domain: {domain}
Timestamp: {format_timestamp()}

"""
    
    for rtype, records in results.items():
        if records:
            output += f"\n{rtype} Records ({len(records)}):\n"
            for record in records:
                output += f"  • {record}\n"
    
    return output

@mcp.tool()
async def reverse_dns(ip: str = "") -> str:
    """Perform reverse DNS lookup on an IP address."""
    if not ip.strip():
        return "❌ Error: IP address is required"
    
    ip = ip.strip()
    logger.info(f"Reverse DNS: {ip}")
    
    try:
        addr = dns.reversename.from_address(ip)
        resolver = dns.resolver.Resolver()
        resolver.timeout = 30
        answers = resolver.resolve(addr, "PTR")
        
        results = [str(rdata) for rdata in answers]
        
        return f"""🔍 Reverse DNS Lookup
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
IP Address: {ip}
Timestamp: {format_timestamp()}

Hostnames Found:
{chr(10).join(f"  • {r}" for r in results)}
"""
    except Exception as e:
        return f"❌ Reverse DNS failed: {str(e)}"

@mcp.tool()
async def subdomain_enumeration(domain: str = "", wordlist: str = "common") -> str:
    """Enumerate subdomains using common wordlist (common, extended, or custom comma-separated list)."""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    domain = domain.strip()
    logger.info(f"Subdomain enumeration: {domain}")
    
    # Define wordlists
    wordlists = {
        "common": ["www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2", 
                   "webdisk", "ns", "cpanel", "whm", "autodiscover", "autoconfig", "m", "imap",
                   "test", "ns3", "dns", "blog", "pop3", "dev", "www2", "admin", "forum", "news",
                   "vpn", "ns4", "mail2", "new", "mysql", "old", "lists", "support", "mobile", "mx",
                   "static", "docs", "beta", "shop", "sql", "secure", "demo", "cp", "calendar", "wiki",
                   "web", "media", "email", "images", "img", "www1", "intranet", "portal", "video",
                   "sip", "dns2", "api", "cdn", "stats", "dns1", "ns5", "app", "ssh", "management"],
        "extended": ["www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
                     "admin", "blog", "dev", "test", "staging", "api", "cdn", "app", "portal",
                     "dashboard", "secure", "vpn", "ssh", "git", "jenkins", "gitlab", "bitbucket",
                     "grafana", "kibana", "prometheus", "elastic", "kafka", "redis", "mongodb",
                     "mysql", "postgres", "oracle", "mssql", "db", "database", "backup", "old",
                     "new", "beta", "alpha", "prod", "production", "qa", "uat", "preprod"]
    }
    
    # Select wordlist
    if wordlist.strip() in wordlists:
        subdomains = wordlists[wordlist.strip()]
    elif "," in wordlist:
        subdomains = [s.strip() for s in wordlist.split(",")]
    else:
        subdomains = wordlists["common"]
    
    found = []
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    
    for sub in subdomains:
        fqdn = f"{sub}.{domain}"
        try:
            answers = resolver.resolve(fqdn, "A")
            ips = [str(rdata) for rdata in answers]
            found.append(f"{fqdn} -> {', '.join(ips)}")
        except:
            pass
    
    if found:
        return f"""🔍 Subdomain Enumeration Results
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Domain: {domain}
Wordlist: {wordlist}
Timestamp: {format_timestamp()}

Found {len(found)} active subdomains:
{chr(10).join(f"  ✅ {s}" for s in found)}
"""
    else:
        return f"⚠️ No subdomains found for {domain} using {wordlist} wordlist"

# === WHOIS & DOMAIN INFO ===

@mcp.tool()
async def whois_lookup(domain: str = "") -> str:
    """Perform WHOIS lookup for domain registration information."""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    domain = domain.strip()
    logger.info(f"WHOIS lookup: {domain}")
    
    result = safe_execute(f"whois {domain}", timeout=60)
    
    if result["success"]:
        return f"""📋 WHOIS Information
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Domain: {domain}
Timestamp: {format_timestamp()}

{result['stdout']}
"""
    else:
        return f"❌ WHOIS lookup failed: {result['stderr']}"

# === SSL/TLS CERTIFICATE INSPECTION ===

@mcp.tool()
async def ssl_certificate_info(hostname: str = "", port: str = "443") -> str:
    """Retrieve SSL/TLS certificate information from a host."""
    if not hostname.strip():
        return "❌ Error: Hostname is required"
    
    hostname = hostname.strip()
    port_int = int(port.strip()) if port.strip() else 443
    
    logger.info(f"SSL cert check: {hostname}:{port_int}")
    
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port_int), timeout=30) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                
                output = f"""🔒 SSL/TLS Certificate Information
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Host: {hostname}:{port_int}
Timestamp: {format_timestamp()}

Subject:
"""
                for item in cert.get('subject', []):
                    for key, value in item:
                        output += f"  • {key}: {value}\n"
                
                output += f"\nIssuer:\n"
                for item in cert.get('issuer', []):
                    for key, value in item:
                        output += f"  • {key}: {value}\n"
                
                output += f"\nValidity:\n"
                output += f"  • Not Before: {cert.get('notBefore', 'N/A')}\n"
                output += f"  • Not After: {cert.get('notAfter', 'N/A')}\n"
                
                output += f"\nVersion: {cert.get('version', 'N/A')}\n"
                output += f"Serial Number: {cert.get('serialNumber', 'N/A')}\n"
                
                sans = cert.get('subjectAltName', [])
                if sans:
                    output += f"\nSubject Alternative Names ({len(sans)}):\n"
                    for san_type, san_value in sans:
                        output += f"  • {san_type}: {san_value}\n"
                
                return output
                
    except Exception as e:
        logger.error(f"SSL cert error: {e}")
        return f"❌ SSL certificate check failed: {str(e)}"

# === PORT SCANNING ===

@mcp.tool()
async def port_scan(target: str = "", ports: str = "common", scan_type: str = "syn") -> str:
    """Perform port scan using nmap (common, top100, top1000, or custom range like 1-1000)."""
    if not target.strip():
        return "❌ Error: Target IP or domain is required"
    
    target = target.strip()
    ports = ports.strip() or "common"
    scan_type = scan_type.strip() or "syn"
    
    logger.info(f"Port scan: {target} (ports: {ports}, type: {scan_type})")
    
    # Map port presets
    port_map = {
        "common": "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,8080,8443",
        "top100": "--top-ports 100",
        "top1000": "--top-ports 1000"
    }
    
    port_arg = port_map.get(ports, f"-p {ports}")
    
    # Map scan types
    scan_map = {
        "syn": "-sS",
        "tcp": "-sT",
        "udp": "-sU",
        "version": "-sV",
        "aggressive": "-A"
    }
    
    scan_arg = scan_map.get(scan_type, "-sS")
    
    # Build nmap command
    cmd = f"nmap {scan_arg} {port_arg} -Pn --max-retries 2 --host-timeout 300s {target}"
    
    result = safe_execute(cmd, timeout=600)
    
    if result["success"]:
        return f"""⚡ Port Scan Results
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Target: {target}
Scan Type: {scan_type}
Ports: {ports}
Timestamp: {format_timestamp()}

{result['stdout']}
"""
    else:
        return f"❌ Port scan failed: {result['stderr']}"

# === NETWORK INTELLIGENCE ===

@mcp.tool()
async def ip_geolocation(ip: str = "") -> str:
    """Get geolocation and ASN information for an IP address using ip-api.com."""
    if not ip.strip():
        return "❌ Error: IP address is required"
    
    ip = ip.strip()
    logger.info(f"IP geolocation: {ip}")
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(
                f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting,query"
            )
            data = response.json()
            
            if data.get("status") == "success":
                return f"""🌍 IP Geolocation Information
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
IP Address: {data.get('query', ip)}
Timestamp: {format_timestamp()}

Location:
  • Country: {data.get('country', 'N/A')} ({data.get('countryCode', 'N/A')})
  • Region: {data.get('regionName', 'N/A')} ({data.get('region', 'N/A')})
  • City: {data.get('city', 'N/A')}
  • ZIP: {data.get('zip', 'N/A')}
  • Coordinates: {data.get('lat', 'N/A')}, {data.get('lon', 'N/A')}
  • Timezone: {data.get('timezone', 'N/A')}

Network:
  • ISP: {data.get('isp', 'N/A')}
  • Organization: {data.get('org', 'N/A')}
  • AS: {data.get('as', 'N/A')}
  • AS Name: {data.get('asname', 'N/A')}

Flags:
  • Mobile: {data.get('mobile', False)}
  • Proxy: {data.get('proxy', False)}
  • Hosting: {data.get('hosting', False)}
"""
            else:
                return f"❌ Geolocation failed: {data.get('message', 'Unknown error')}"
                
    except Exception as e:
        logger.error(f"Geolocation error: {e}")
        return f"❌ Geolocation lookup failed: {str(e)}"

@mcp.tool()
async def shodan_search(query: str = "", limit: str = "10") -> str:
    """Search Shodan for hosts matching query (requires SHODAN_API_KEY)."""
    if not query.strip():
        return "❌ Error: Search query is required"
    
    if not SHODAN_API_KEY:
        return "❌ Error: SHODAN_API_KEY not configured"
    
    query = query.strip()
    limit_int = int(limit.strip()) if limit.strip() else 10
    
    logger.info(f"Shodan search: {query}")
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(
                f"https://api.shodan.io/shodan/host/search",
                params={"key": SHODAN_API_KEY, "query": query, "limit": limit_int}
            )
            response.raise_for_status()
            data = response.json()
            
            results = data.get("matches", [])
            total = data.get("total", 0)
            
            output = f"""🔍 Shodan Search Results
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Query: {query}
Total Results: {total}
Showing: {len(results)} results
Timestamp: {format_timestamp()}

"""
            
            for idx, result in enumerate(results, 1):
                output += f"\n[{idx}] {result.get('ip_str', 'N/A')}:{result.get('port', 'N/A')}\n"
                output += f"  • Organization: {result.get('org', 'N/A')}\n"
                output += f"  • Location: {result.get('location', {}).get('city', 'N/A')}, {result.get('location', {}).get('country_name', 'N/A')}\n"
                output += f"  • Hostnames: {', '.join(result.get('hostnames', [])) or 'None'}\n"
                output += f"  • Product: {result.get('product', 'N/A')}\n"
                output += f"  • Version: {result.get('version', 'N/A')}\n"
                
                banner = result.get('data', '')[:200]
                if banner:
                    output += f"  • Banner: {banner}...\n"
            
            return output
            
    except httpx.HTTPStatusError as e:
        return f"❌ Shodan API error: {e.response.status_code}"
    except Exception as e:
        logger.error(f"Shodan error: {e}")
        return f"❌ Shodan search failed: {str(e)}"

@mcp.tool()
async def shodan_host_info(ip: str = "") -> str:
    """Get detailed Shodan information for a specific IP (requires SHODAN_API_KEY)."""
    if not ip.strip():
        return "❌ Error: IP address is required"
    
    if not SHODAN_API_KEY:
        return "❌ Error: SHODAN_API_KEY not configured"
    
    ip = ip.strip()
    logger.info(f"Shodan host info: {ip}")
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(
                f"https://api.shodan.io/shodan/host/{ip}",
                params={"key": SHODAN_API_KEY}
            )
            response.raise_for_status()
            data = response.json()
            
            output = f"""📊 Shodan Host Information
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
IP: {data.get('ip_str', ip)}
Timestamp: {format_timestamp()}

General:
  • Organization: {data.get('org', 'N/A')}
  • ISP: {data.get('isp', 'N/A')}
  • ASN: {data.get('asn', 'N/A')}
  • Location: {data.get('city', 'N/A')}, {data.get('region_code', 'N/A')}, {data.get('country_name', 'N/A')}
  • Hostnames: {', '.join(data.get('hostnames', [])) or 'None'}
  • Domains: {', '.join(data.get('domains', [])) or 'None'}
  • OS: {data.get('os', 'N/A')}

Open Ports: {', '.join(str(p) for p in data.get('ports', []))}

Services Detected ({len(data.get('data', []))}):
"""
            
            for service in data.get('data', []):
                output += f"\n  Port {service.get('port', 'N/A')}/{service.get('transport', 'tcp')}:\n"
                output += f"    • Product: {service.get('product', 'N/A')}\n"
                output += f"    • Version: {service.get('version', 'N/A')}\n"
                
                banner = service.get('data', '')[:150]
                if banner:
                    output += f"    • Banner: {banner}...\n"
            
            vulns = data.get('vulns', [])
            if vulns:
                output += f"\n⚠️ Vulnerabilities Found ({len(vulns)}):\n"
                for vuln in vulns[:10]:
                    output += f"  • {vuln}\n"
            
            return output
            
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            return f"⚠️ No Shodan information found for {ip}"
        return f"❌ Shodan API error: {e.response.status_code}"
    except Exception as e:
        logger.error(f"Shodan host error: {e}")
        return f"❌ Shodan host lookup failed: {str(e)}"

# === VIRUSTOTAL INTEGRATION ===

@mcp.tool()
async def virustotal_domain(domain: str = "") -> str:
    """Check domain reputation on VirusTotal (requires VIRUSTOTAL_API_KEY)."""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    if not VIRUSTOTAL_API_KEY:
        return "❌ Error: VIRUSTOTAL_API_KEY not configured"
    
    domain = domain.strip()
    logger.info(f"VirusTotal domain check: {domain}")
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(
                f"https://www.virustotal.com/api/v3/domains/{domain}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY}
            )
            response.raise_for_status()
            data = response.json()
            
            attrs = data.get('data', {}).get('attributes', {})
            stats = attrs.get('last_analysis_stats', {})
            
            return f"""🛡️ VirusTotal Domain Report
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Domain: {domain}
Timestamp: {format_timestamp()}

Reputation: {attrs.get('reputation', 'N/A')}
Categories: {', '.join(attrs.get('categories', {}).values()) or 'None'}

Last Analysis Stats:
  • Malicious: {stats.get('malicious', 0)}
  • Suspicious: {stats.get('suspicious', 0)}
  • Harmless: {stats.get('harmless', 0)}
  • Undetected: {stats.get('undetected', 0)}

DNS Records:
  • A: {', '.join(r.get('value', '') for r in attrs.get('last_dns_records', []) if r.get('type') == 'A')[:5] or 'None'}
  • MX: {', '.join(r.get('value', '') for r in attrs.get('last_dns_records', []) if r.get('type') == 'MX')[:3] or 'None'}

Last HTTPS Certificate:
  • Issuer: {attrs.get('last_https_certificate', {}).get('issuer', {}).get('O', 'N/A')}
  • Valid From: {attrs.get('last_https_certificate', {}).get('validity', {}).get('not_before', 'N/A')}
  • Valid To: {attrs.get('last_https_certificate', {}).get('validity', {}).get('not_after', 'N/A')}
"""
            
    except httpx.HTTPStatusError as e:
        return f"❌ VirusTotal API error: {e.response.status_code}"
    except Exception as e:
        logger.error(f"VirusTotal error: {e}")
        return f"❌ VirusTotal lookup failed: {str(e)}"

@mcp.tool()
async def virustotal_ip(ip: str = "") -> str:
    """Check IP reputation on VirusTotal (requires VIRUSTOTAL_API_KEY)."""
    if not ip.strip():
        return "❌ Error: IP address is required"
    
    if not VIRUSTOTAL_API_KEY:
        return "❌ Error: VIRUSTOTAL_API_KEY not configured"
    
    ip = ip.strip()
    logger.info(f"VirusTotal IP check: {ip}")
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY}
            )
            response.raise_for_status()
            data = response.json()
            
            attrs = data.get('data', {}).get('attributes', {})
            stats = attrs.get('last_analysis_stats', {})
            
            return f"""🛡️ VirusTotal IP Report
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
IP Address: {ip}
Timestamp: {format_timestamp()}

Network: {attrs.get('network', 'N/A')}
ASN: {attrs.get('asn', 'N/A')}
AS Owner: {attrs.get('as_owner', 'N/A')}
Country: {attrs.get('country', 'N/A')}

Last Analysis Stats:
  • Malicious: {stats.get('malicious', 0)}
  • Suspicious: {stats.get('suspicious', 0)}
  • Harmless: {stats.get('harmless', 0)}
  • Undetected: {stats.get('undetected', 0)}

Reputation: {attrs.get('reputation', 'N/A')}
"""
            
    except httpx.HTTPStatusError as e:
        return f"❌ VirusTotal API error: {e.response.status_code}"
    except Exception as e:
        logger.error(f"VirusTotal error: {e}")
        return f"❌ VirusTotal lookup failed: {str(e)}"

# === EMAIL INTELLIGENCE ===

@mcp.tool()
async def haveibeenpwned_email(email: str = "") -> str:
    """Check if email appears in known data breaches using Have I Been Pwned API."""
    if not email.strip():
        return "❌ Error: Email address is required"
    
    email = email.strip()
    logger.info(f"HIBP check: {email}")
    
    headers = {"User-Agent": "OSINT-MCP-Server"}
    if HIBP_API_KEY:
        headers["hibp-api-key"] = HIBP_API_KEY
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}",
                headers=headers
            )
            
            if response.status_code == 404:
                return f"✅ Good news! {email} has not been found in any known data breaches."
            
            response.raise_for_status()
            breaches = response.json()
            
            output = f"""⚠️ Data Breach Report
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Email: {email}
Breaches Found: {len(breaches)}
Timestamp: {format_timestamp()}

"""
            
            for breach in breaches:
                output += f"\n🔴 {breach.get('Name', 'Unknown')}\n"
                output += f"  • Date: {breach.get('BreachDate', 'N/A')}\n"
                output += f"  • Compromised Data: {', '.join(breach.get('DataClasses', []))}\n"
                output += f"  • Description: {breach.get('Description', 'N/A')[:150]}...\n"
            
            return output
            
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 429:
            return "⏱️ Rate limit exceeded. Please try again later or add HIBP_API_KEY."
        return f"❌ HIBP API error: {e.response.status_code}"
    except Exception as e:
        logger.error(f"HIBP error: {e}")
        return f"❌ Have I Been Pwned check failed: {str(e)}"

@mcp.tool()
async def email_pattern_discovery(domain: str = "", pattern: str = "common") -> str:
    """Generate common email patterns for a domain (firstname.lastname, flastname, etc)."""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    domain = domain.strip()
    logger.info(f"Email pattern discovery: {domain}")
    
    patterns = {
        "common": [
            "firstname.lastname@{domain}",
            "firstname@{domain}",
            "flastname@{domain}",
            "firstnamelastname@{domain}",
            "firstname_lastname@{domain}",
            "lastname.firstname@{domain}",
            "info@{domain}",
            "contact@{domain}",
            "admin@{domain}",
            "support@{domain}"
        ],
        "extended": [
            "firstname.lastname@{domain}",
            "firstname@{domain}",
            "flastname@{domain}",
            "firstnamelastname@{domain}",
            "firstname_lastname@{domain}",
            "lastname.firstname@{domain}",
            "f.lastname@{domain}",
            "firstname.l@{domain}",
            "info@{domain}",
            "contact@{domain}",
            "admin@{domain}",
            "support@{domain}",
            "sales@{domain}",
            "hello@{domain}",
            "mail@{domain}",
            "webmaster@{domain}",
            "hr@{domain}",
            "careers@{domain}"
        ]
    }
    
    selected = patterns.get(pattern.strip(), patterns["common"])
    
    output = f"""📧 Email Pattern Discovery
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Domain: {domain}
Pattern Set: {pattern}
Timestamp: {format_timestamp()}

Common Email Patterns:
"""
    
    for p in selected:
        output += f"  • {p.format(domain=domain)}\n"
    
    return output

# === WEB RECONNAISSANCE ===

@mcp.tool()
async def wayback_machine(url: str = "", limit: str = "10") -> str:
    """Query Wayback Machine for historical snapshots of a URL."""
    if not url.strip():
        return "❌ Error: URL is required"
    
    url = url.strip()
    limit_int = int(limit.strip()) if limit.strip() else 10
    
    logger.info(f"Wayback Machine: {url}")
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(
                f"http://web.archive.org/cdx/search/cdx",
                params={
                    "url": url,
                    "output": "json",
                    "limit": limit_int,
                    "fl": "timestamp,original,statuscode,mimetype"
                }
            )
            response.raise_for_status()
            data = response.json()
            
            if len(data) <= 1:
                return f"⚠️ No historical snapshots found for {url}"
            
            output = f"""📚 Wayback Machine Results
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
URL: {url}
Snapshots Found: {len(data) - 1}
Timestamp: {format_timestamp()}

Recent Snapshots:
"""
            
            for entry in data[1:]:
                timestamp, original, status, mimetype = entry
                date = datetime.strptime(timestamp, "%Y%m%d%H%M%S").strftime("%Y-%m-%d %H:%M:%S")
                archive_url = f"https://web.archive.org/web/{timestamp}/{original}"
                output += f"\n  • {date} - Status: {status} - Type: {mimetype}\n"
                output += f"    {archive_url}\n"
            
            return output
            
    except Exception as e:
        logger.error(f"Wayback error: {e}")
        return f"❌ Wayback Machine query failed: {str(e)}"

@mcp.tool()
async def robots_txt(url: str = "") -> str:
    """Fetch and analyze robots.txt file from a website."""
    if not url.strip():
        return "❌ Error: URL is required"
    
    url = url.strip()
    
    # Ensure proper URL format
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    
    parsed = urlparse(url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    
    logger.info(f"Fetching robots.txt: {robots_url}")
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(robots_url)
            response.raise_for_status()
            
            return f"""🤖 robots.txt Analysis
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
URL: {robots_url}
Status: {response.status_code}
Timestamp: {format_timestamp()}

Content:
{response.text}
"""
            
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            return f"⚠️ No robots.txt found at {robots_url}"
        return f"❌ HTTP error: {e.response.status_code}"
    except Exception as e:
        logger.error(f"robots.txt error: {e}")
        return f"❌ Failed to fetch robots.txt: {str(e)}"

@mcp.tool()
async def web_technology_detection(url: str = "") -> str:
    """Detect web technologies, frameworks, and CMS using HTTP headers and content analysis."""
    if not url.strip():
        return "❌ Error: URL is required"
    
    url = url.strip()
    
    # Ensure proper URL format
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    
    logger.info(f"Technology detection: {url}")
    
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=True) as client:
            response = await client.get(url)
            response.raise_for_status()
            
            # Analyze headers
            headers = response.headers
            content = response.text
            
            detected = []
            
            # Server detection
            if "server" in headers:
                detected.append(f"Server: {headers['server']}")
            
            # Powered-by detection
            if "x-powered-by" in headers:
                detected.append(f"Powered By: {headers['x-powered-by']}")
            
            # Framework detection from headers
            framework_headers = ["x-aspnet-version", "x-aspnetmvc-version", "x-drupal-cache", "x-generator"]
            for h in framework_headers:
                if h in headers:
                    detected.append(f"{h.replace('x-', '').title()}: {headers[h]}")
            
            # CMS detection from content
            cms_patterns = {
                "WordPress": ["wp-content", "wp-includes"],
                "Drupal": ["/sites/default/files", "Drupal.settings"],
                "Joomla": ["/components/com_", "Joomla!"],
                "Magento": ["/skin/frontend/", "Mage.Cookies"],
                "Shopify": ["cdn.shopify.com", "Shopify.theme"],
                "Wix": ["wix.com", "parastorage.com"],
                "Squarespace": ["squarespace.com", "static.squarespace"],
            }
            
            for cms, patterns in cms_patterns.items():
                if any(p in content for p in patterns):
                    detected.append(f"CMS: {cms}")
            
            # JavaScript framework detection
            js_frameworks = {
                "React": ["react.js", "_react", "data-reactroot"],
                "Vue.js": ["vue.js", "data-v-"],
                "Angular": ["ng-version", "angular.js"],
                "jQuery": ["jquery.js", "jquery.min.js"],
                "Bootstrap": ["bootstrap.css", "bootstrap.js"],
            }
            
            for framework, patterns in js_frameworks.items():
                if any(p in content.lower() for p in patterns):
                    detected.append(f"Framework: {framework}")
            
            # Cookie analysis
            cookies = response.cookies
            if cookies:
                for cookie in cookies:
                    detected.append(f"Cookie: {cookie}")
            
            output = f"""🔍 Web Technology Detection
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
URL: {url}
Status Code: {response.status_code}
Timestamp: {format_timestamp()}

Detected Technologies:
"""
            
            if detected:
                for tech in detected:
                    output += f"  ✅ {tech}\n"
            else:
                output += "  ⚠️ No specific technologies detected\n"
            
            # Security headers
            output += f"\nSecurity Headers:\n"
            security_headers = [
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "x-xss-protection"
            ]
            
            for sh in security_headers:
                if sh in headers:
                    output += f"  ✅ {sh.title()}: {headers[sh]}\n"
                else:
                    output += f"  ❌ {sh.title()}: Not set\n"
            
            return output
            
    except Exception as e:
        logger.error(f"Technology detection error: {e}")
        return f"❌ Technology detection failed: {str(e)}"

# === COMPREHENSIVE OSINT SCAN ===

@mcp.tool()
async def comprehensive_osint_scan(target: str = "") -> str:
    """Perform comprehensive OSINT scan combining multiple reconnaissance techniques."""
    if not target.strip():
        return "❌ Error: Target domain or IP is required"
    
    target = target.strip()
    logger.info(f"Comprehensive OSINT scan: {target}")
    
    output = f"""🎯 COMPREHENSIVE OSINT SCAN
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Target: {target}
Scan Started: {format_timestamp()}

⚠️ AUTHORIZATION WARNING ⚠️
Ensure you have explicit authorization to scan this target.
Unauthorized scanning may be illegal in your jurisdiction.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""
    
    # Phase 1: DNS Reconnaissance
    output += "🔍 PHASE 1: DNS RECONNAISSANCE\n\n"
    output += await dns_comprehensive(target) + "\n\n"
    
    # Phase 2: WHOIS
    output += "🔍 PHASE 2: WHOIS LOOKUP\n\n"
    output += await whois_lookup(target) + "\n\n"
    
    # Phase 3: Subdomain Enumeration
    output += "🔍 PHASE 3: SUBDOMAIN ENUMERATION\n\n"
    output += await subdomain_enumeration(target, "common") + "\n\n"
    
    # Phase 4: SSL Certificate
    output += "🔍 PHASE 4: SSL/TLS CERTIFICATE\n\n"
    output += await ssl_certificate_info(target, "443") + "\n\n"
    
    # Phase 5: Web Technologies
    output += "🔍 PHASE 5: WEB TECHNOLOGY DETECTION\n\n"
    output += await web_technology_detection(f"https://{target}") + "\n\n"
    
    # Phase 6: Wayback Machine
    output += "🔍 PHASE 6: HISTORICAL DATA (WAYBACK MACHINE)\n\n"
    output += await wayback_machine(target, "5") + "\n\n"
    
    output += f"""━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Scan Completed: {format_timestamp()}

⚡ NEXT STEPS:
  • Review all findings carefully
  • Correlate data across sections
  • Perform deeper analysis on interesting findings
  • Document all results for reporting

📋 RECOMMENDED FOLLOW-UP SCANS:
  • Port scan: port_scan
  • IP geolocation: ip_geolocation
  • Shodan lookup: shodan_host_info
  • VirusTotal check: virustotal_domain
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
    
    return output

# === SERVER STARTUP ===

if __name__ == "__main__":
    logger.info("Starting OSINT MCP server...")
    logger.info("⚠️  USE ONLY ON AUTHORIZED TARGETS ⚠️")
    
    # Log API key status
    if SHODAN_API_KEY:
        logger.info("✅ Shodan API key configured")
    if VIRUSTOTAL_API_KEY:
        logger.info("✅ VirusTotal API key configured")
    if HIBP_API_KEY:
        logger.info("✅ Have I Been Pwned API key configured")
    
    try:
        mcp.run(transport='stdio')
    except Exception as e:
        logger.error(f"Server error: {e}", exc_info=True)
        sys.exit(1)