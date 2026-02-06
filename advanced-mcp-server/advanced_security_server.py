#!/usr/bin/env python3
"""Advanced Security MCP Server - Additional security tools and advanced reconnaissance capabilities."""
import os
import sys
import logging
import asyncio
import json
import subprocess
import base64
import hashlib
from datetime import datetime, timezone
import httpx
from mcp.server.fastmcp import FastMCP

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    stream=sys.stderr
)
logger = logging.getLogger("advanced-security-server")

mcp = FastMCP("advanced-security")

TIMEOUT = 300
DOCKER_TIMEOUT = 600

def run_command(cmd, timeout=TIMEOUT, shell=True):
    """Execute command with robust error handling."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=shell
        )
        return result.stdout if result.returncode == 0 else result.stderr
    except subprocess.TimeoutExpired:
        return f"⏱️ Command timed out after {timeout}s"
    except Exception as e:
        return f"❌ Execution error: {str(e)}"

def run_in_docker(image, cmd, timeout=DOCKER_TIMEOUT):
    """Execute command in isolated Docker container."""
    docker_cmd = f"docker run --rm {image} {cmd}"
    return run_command(docker_cmd, timeout=timeout)

@mcp.tool()
async def masscan_scan(target: str = "", ports: str = "0-65535", rate: str = "1000") -> str:
    """Ultra-fast port scanner - scans entire internet-scale port ranges in seconds"""
    if not target.strip():
        return "❌ Error: Target is required"
    
    cmd = f"masscan {target} -p{ports} --rate {rate}"
    logger.info(f"Running masscan: {cmd}")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"⚡ Masscan Results:\n\n{output}"

@mcp.tool()
async def nuclei_scan(target: str = "", templates: str = "", severity: str = "", exclude_severity: str = "") -> str:
    """Fast vulnerability scanner using community templates - CVEs, misconfigurations, exposures"""
    if not target.strip():
        return "❌ Error: Target is required"
    
    cmd = f"nuclei -u {target}"
    
    if templates.strip():
        cmd += f" -t {templates}"
    if severity.strip():
        cmd += f" -s {severity}"
    if exclude_severity.strip():
        cmd += f" -es {exclude_severity}"
    
    logger.info(f"Running nuclei: {cmd}")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"🔬 Nuclei Scan Results:\n\n{output}"

@mcp.tool()
async def subfinder_scan(domain: str = "", sources: str = "", recursive: str = "", silent: str = "true") -> str:
    """Passive subdomain discovery using multiple sources - discovers subdomains without direct scanning"""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    cmd = f"subfinder -d {domain}"
    
    if sources.strip():
        cmd += f" -sources {sources}"
    if recursive.strip():
        cmd += " -recursive"
    if silent == "true":
        cmd += " -silent"
    
    logger.info(f"Running subfinder: {cmd}")
    output = run_command(cmd, timeout=120)
    return f"🔍 Subfinder Results:\n\n{output}"

@mcp.tool()
async def amass_enum(domain: str = "", passive: str = "true", brute: str = "", timeout_mins: str = "10") -> str:
    """In-depth DNS enumeration and network mapping - OWASP's comprehensive subdomain discovery"""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    cmd = f"amass enum -d {domain} -timeout {timeout_mins}"
    
    if passive == "true":
        cmd += " -passive"
    if brute.strip():
        cmd += " -brute"
    
    logger.info(f"Running amass: {cmd}")
    output = run_command(cmd, timeout=int(timeout_mins) * 60)
    return f"🌐 Amass Enumeration:\n\n{output}"

@mcp.tool()
async def httpx_probe(targets: str = "", status_code: str = "", tech_detect: str = "true", screenshot: str = "") -> str:
    """Fast HTTP toolkit - probes URLs for status codes, technologies, and responses"""
    if not targets.strip():
        return "❌ Error: Target(s) required (comma-separated or newline-separated)"
    
    target_list = targets.replace(",", "\n")
    cmd = f"echo '{target_list}' | httpx"
    
    if status_code.strip():
        cmd += f" -mc {status_code}"
    if tech_detect == "true":
        cmd += " -tech-detect"
    if screenshot.strip():
        cmd += " -screenshot"
    
    logger.info(f"Running httpx")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"🌐 HTTPx Probe Results:\n\n{output}"

@mcp.tool()
async def ffuf_fuzz(url: str = "", wordlist: str = "common", extensions: str = "", method: str = "GET", match_codes: str = "200,204,301,302,307,401,403") -> str:
    """Fast web fuzzer - discovers hidden files, directories, and parameters using FUZZ keyword"""
    if not url.strip():
        return "❌ Error: URL with FUZZ keyword is required (e.g., http://example.com/FUZZ)"
    
    if "FUZZ" not in url:
        return "❌ Error: URL must contain FUZZ keyword as placeholder"
    
    wordlists = {
        "common": "/usr/share/wordlists/dirb/common.txt",
        "medium": "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "small": "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
        "params": "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"
    }
    
    wl = wordlists.get(wordlist, wordlist)
    cmd = f"ffuf -u {url} -w {wl} -mc {match_codes} -X {method}"
    
    if extensions.strip():
        cmd += f" -e {extensions}"
    
    logger.info(f"Running ffuf: {cmd}")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"⚡ FFUF Fuzzing Results:\n\n{output}"

@mcp.tool()
async def wafw00f_detect(url: str = "", findall: str = "") -> str:
    """Web Application Firewall (WAF) detection and fingerprinting"""
    if not url.strip():
        return "❌ Error: URL is required"
    
    cmd = f"wafw00f {url}"
    if findall.strip():
        cmd += " -a"
    
    logger.info(f"Running wafw00f: {cmd}")
    output = run_command(cmd, timeout=60)
    return f"🛡️ WAF Detection Results:\n\n{output}"

@mcp.tool()
async def testssl_scan(target: str = "", protocols: str = "", ciphers: str = "", vulnerabilities: str = "true") -> str:
    """Comprehensive SSL/TLS testing - checks protocols, ciphers, and vulnerabilities"""
    if not target.strip():
        return "❌ Error: Target (host:port) is required"
    
    cmd = f"testssl.sh {target}"
    
    if protocols.strip():
        cmd += " --protocols"
    if ciphers.strip():
        cmd += " --ciphers"
    if vulnerabilities == "true":
        cmd += " --vulnerable"
    
    logger.info(f"Running testssl: {cmd}")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"🔒 SSL/TLS Test Results:\n\n{output}"

@mcp.tool()
async def sslyze_scan(target: str = "", certinfo: str = "true", compression: str = "true", heartbleed: str = "true") -> str:
    """Fast SSL/TLS scanner - analyzes SSL configurations and vulnerabilities"""
    if not target.strip():
        return "❌ Error: Target (host:port) is required"
    
    cmd = f"sslyze {target}"
    
    flags = []
    if certinfo == "true":
        flags.append("--certinfo")
    if compression == "true":
        flags.append("--compression")
    if heartbleed == "true":
        flags.append("--heartbleed")
    
    if flags:
        cmd += " " + " ".join(flags)
    
    logger.info(f"Running sslyze: {cmd}")
    output = run_command(cmd, timeout=120)
    return f"🔐 SSLyze Results:\n\n{output}"

@mcp.tool()
async def wapiti_scan(url: str = "", modules: str = "", scope: str = "page", format_type: str = "txt") -> str:
    """Web application vulnerability scanner - XSS, SQL injection, file inclusion, etc."""
    if not url.strip():
        return "❌ Error: URL is required"
    
    cmd = f"wapiti -u {url} --scope {scope} -f {format_type}"
    
    if modules.strip():
        cmd += f" -m {modules}"
    
    logger.info(f"Running wapiti: {cmd}")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"🔍 Wapiti Scan Results:\n\n{output}"

@mcp.tool()
async def whatweb_scan(target: str = "", aggression: str = "1", plugins: str = "") -> str:
    """Web technology identifier - identifies CMS, frameworks, servers, and 1800+ plugins"""
    if not target.strip():
        return "❌ Error: Target is required"
    
    cmd = f"whatweb -a {aggression} {target}"
    
    if plugins.strip():
        cmd += f" -p {plugins}"
    
    logger.info(f"Running whatweb: {cmd}")
    output = run_command(cmd, timeout=60)
    return f"🔍 WhatWeb Results:\n\n{output}"

@mcp.tool()
async def sublist3r_enum(domain: str = "", engines: str = "", bruteforce: str = "", ports: str = "") -> str:
    """Fast subdomain enumeration using OSINT - searches multiple search engines"""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    cmd = f"sublist3r -d {domain}"
    
    if engines.strip():
        cmd += f" -e {engines}"
    if bruteforce.strip():
        cmd += " -b"
    if ports.strip():
        cmd += f" -p {ports}"
    
    logger.info(f"Running sublist3r: {cmd}")
    output = run_command(cmd, timeout=180)
    return f"🔍 Sublist3r Results:\n\n{output}"

@mcp.tool()
async def theHarvester_osint(domain: str = "", sources: str = "all", limit: str = "500", dns_lookup: str = "true") -> str:
    """E-mail, subdomain and name harvester - gathers intelligence from public sources"""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    cmd = f"theHarvester -d {domain} -b {sources} -l {limit}"
    
    if dns_lookup == "true":
        cmd += " -n"
    
    logger.info(f"Running theHarvester: {cmd}")
    output = run_command(cmd, timeout=180)
    return f"📧 theHarvester OSINT Results:\n\n{output}"

@mcp.tool()
async def dnsenum_scan(domain: str = "", threads: str = "5", subfile: str = "") -> str:
    """Multithreaded DNS enumeration - zone transfers, brute forcing, reverse lookups"""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    cmd = f"dnsenum --threads {threads} {domain}"
    
    if subfile.strip():
        cmd += f" -f {subfile}"
    
    logger.info(f"Running dnsenum: {cmd}")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"🌐 DNSenum Results:\n\n{output}"

@mcp.tool()
async def fierce_dns(domain: str = "", subdomains: str = "", wide: str = "", delay: str = "0") -> str:
    """DNS reconnaissance and subdomain brute forcing - discovers non-contiguous IP space"""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    cmd = f"fierce --domain {domain} --delay {delay}"
    
    if subdomains.strip():
        cmd += f" --subdomain-file {subdomains}"
    if wide.strip():
        cmd += " --wide"
    
    logger.info(f"Running fierce: {cmd}")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"🔥 Fierce DNS Results:\n\n{output}"

@mcp.tool()
async def recon_ng_scan(domain: str = "", modules: str = "", workspace: str = "default") -> str:
    """Full-featured reconnaissance framework - modular web reconnaissance"""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    cmd = f"recon-ng -w {workspace} -m {modules if modules else 'recon/domains-hosts/hackertarget'} -o SOURCE={domain}"
    
    logger.info(f"Running recon-ng: {cmd}")
    output = run_command(cmd, timeout=TIMEOUT)
    return f"🔎 Recon-ng Results:\n\n{output}"

@mcp.tool()
async def censys_search(query: str = "", search_type: str = "hosts", pages: str = "1") -> str:
    """Internet-wide search engine for devices and networks - requires CENSYS_API_ID and CENSYS_API_SECRET, or CENSYS_PAT for token auth"""
    api_id = os.environ.get("CENSYS_API_ID", "")
    api_secret = os.environ.get("CENSYS_API_SECRET", "")
    pat = os.environ.get("CENSYS_PAT", "")
    
    # Support both API ID/Secret and PAT authentication
    if not pat and (not api_id or not api_secret):
        return "❌ Error: Either CENSYS_PAT or CENSYS_API_ID and CENSYS_API_SECRET environment variables required"
    if not query.strip():
        return "❌ Error: Query is required"
    
    try:
        async with httpx.AsyncClient() as client:
            headers = {}
            auth = None
            
            if pat:
                # Use PAT with Bearer token authentication
                headers["Authorization"] = f"Bearer {pat}"
                url = f"https://api.censys.io/api/v1/{search_type}"
                params = {"q": query, "per_page": 100, "page": pages}
                response = await client.get(url, headers=headers, params=params, timeout=30)
            else:
                # Use API ID and Secret with HTTP Basic Auth
                auth = (api_id, api_secret)
                url = f"https://search.censys.io/api/v2/{search_type}/search"
                data = {"q": query, "per_page": 100, "pages": int(pages)}
                response = await client.post(url, auth=auth, json=data, timeout=30)
            
            result = response.json()
            
            # Handle different response formats
            if "result" in result:
                hits = result.get("result", {}).get("hits", [])
            elif "hits" in result:
                hits = result.get("hits", [])
            else:
                hits = []
            
            results = []
            for hit in hits:
                results.append(json.dumps(hit, indent=2))
            
            return f"🔍 Censys Search Results:\n\n" + "\n---\n".join(results[:10])
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def urlscan_submit(url: str = "", visibility: str = "public") -> str:
    """Submit URL to urlscan.io for analysis - website scanner and information gatherer"""
    if not url.strip():
        return "❌ Error: URL is required"
    
    api_key = os.environ.get("URLSCAN_API_KEY", "")
    
    try:
        async with httpx.AsyncClient() as client:
            headers = {"API-Key": api_key} if api_key else {}
            data = {"url": url, "visibility": visibility}
            
            response = await client.post(
                "https://urlscan.io/api/v1/scan/",
                headers=headers,
                json=data,
                timeout=10
            )
            result = response.json()
            
            return f"""🔍 URLScan Submitted:
URL: {url}
Result URL: {result.get('result')}
API URL: {result.get('api')}
Visibility: {visibility}
UUID: {result.get('uuid')}

Visit the result URL in a few seconds to see the full analysis."""
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def crt_sh_search(domain: str = "", wildcard: str = "true", expired: str = "false") -> str:
    """Certificate transparency log search - discovers subdomains via SSL certificates"""
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    try:
        search_domain = f"%.{domain}" if wildcard == "true" else domain
        
        async with httpx.AsyncClient() as client:
            url = "https://crt.sh/"
            params = {"q": search_domain, "output": "json"}
            
            response = await client.get(url, params=params, timeout=30)
            data = response.json()
            
            unique_names = set()
            for cert in data:
                name = cert.get("name_value", "")
                if name:
                    unique_names.update(name.split("\n"))
            
            results = sorted(unique_names)
            
            if not expired == "true":
                results = [r for r in results if "expired" not in r.lower()]
            
            return f"🔒 Certificate Transparency Results ({len(results)} found):\n\n" + "\n".join(results[:100])
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def securitytrails_domain(domain: str = "", history: str = "", subdomains: str = "true") -> str:
    """Historical DNS and WHOIS data - requires SECURITYTRAILS_API_KEY"""
    api_key = os.environ.get("SECURITYTRAILS_API_KEY", "")
    if not api_key:
        return "❌ Error: SECURITYTRAILS_API_KEY environment variable required"
    if not domain.strip():
        return "❌ Error: Domain is required"
    
    try:
        async with httpx.AsyncClient() as client:
            headers = {"APIKEY": api_key}
            results = []
            
            if subdomains == "true":
                url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
                response = await client.get(url, headers=headers, timeout=10)
                data = response.json()
                subs = data.get("subdomains", [])
                results.append(f"Subdomains ({len(subs)}):\n" + "\n".join(subs[:50]))
            
            if history.strip():
                url = f"https://api.securitytrails.com/v1/history/{domain}/dns/{history}"
                response = await client.get(url, headers=headers, timeout=10)
                data = response.json()
                results.append(f"\nDNS History ({history}):\n" + json.dumps(data, indent=2))
            
            return f"🔍 SecurityTrails Data:\n\n" + "\n---\n".join(results)
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def shodan_search(query: str = "", facets: str = "", minify: str = "true") -> str:
    """Internet scanning and device search - requires SHODAN_API_KEY"""
    api_key = os.environ.get("SHODAN_API_KEY", "")
    if not api_key:
        return "❌ Error: SHODAN_API_KEY environment variable required"
    if not query.strip():
        return "❌ Error: Query is required"
    
    try:
        async with httpx.AsyncClient() as client:
            url = "https://api.shodan.io/shodan/host/search"
            params = {
                "key": api_key,
                "query": query,
                "minify": minify == "true"
            }
            
            if facets.strip():
                params["facets"] = facets
            
            response = await client.get(url, params=params, timeout=30)
            data = response.json()
            
            results = []
            for match in data.get("matches", [])[:10]:
                ip = match.get("ip_str", "Unknown")
                port = match.get("port", "Unknown")
                org = match.get("org", "Unknown")
                product = match.get("product", "Unknown")
                version = match.get("version", "")
                
                result = f"IP: {ip}:{port}\nOrg: {org}\nProduct: {product}"
                if version:
                    result += f" {version}"
                results.append(result)
            
            total = data.get("total", 0)
            return f"🔍 Shodan Search Results ({total} total):\n\n" + "\n---\n".join(results)
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def hash_identifier(hash_value: str = "") -> str:
    """Identify hash type from hash string - detects MD5, SHA1, SHA256, bcrypt, etc."""
    if not hash_value.strip():
        return "❌ Error: Hash value is required"
    
    hash_len = len(hash_value)
    hash_types = []
    
    if hash_len == 32:
        hash_types.append("MD5")
        hash_types.append("NTLM")
    elif hash_len == 40:
        hash_types.append("SHA1")
    elif hash_len == 64:
        hash_types.append("SHA256")
    elif hash_len == 96:
        hash_types.append("SHA384")
    elif hash_len == 128:
        hash_types.append("SHA512")
    
    if hash_value.startswith("$2a$") or hash_value.startswith("$2b$") or hash_value.startswith("$2y$"):
        hash_types.append("bcrypt")
    elif hash_value.startswith("$6$"):
        hash_types.append("SHA512crypt")
    elif hash_value.startswith("$5$"):
        hash_types.append("SHA256crypt")
    elif hash_value.startswith("$1$"):
        hash_types.append("MD5crypt")
    
    if not hash_types:
        hash_types.append("Unknown")
    
    return f"🔐 Hash Identification:\n\nHash: {hash_value}\nLength: {hash_len}\nPossible Types: {', '.join(hash_types)}"

@mcp.tool()
async def base64_decode(encoded: str = "") -> str:
    """Decode base64 encoded string"""
    if not encoded.strip():
        return "❌ Error: Encoded string is required"
    
    try:
        decoded = base64.b64decode(encoded).decode('utf-8')
        return f"🔓 Base64 Decoded:\n\n{decoded}"
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def base64_encode(plaintext: str = "") -> str:
    """Encode string to base64"""
    if not plaintext.strip():
        return "❌ Error: Plaintext is required"
    
    try:
        encoded = base64.b64encode(plaintext.encode()).decode('utf-8')
        return f"🔒 Base64 Encoded:\n\n{encoded}"
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def jwt_decode(token: str = "") -> str:
    """Decode JWT token without verification - shows header and payload"""
    if not token.strip():
        return "❌ Error: JWT token is required"
    
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return "❌ Error: Invalid JWT format"
        
        header = base64.b64decode(parts[0] + "==").decode('utf-8')
        payload = base64.b64decode(parts[1] + "==").decode('utf-8')
        
        return f"""🔓 JWT Decoded:

HEADER:
{header}

PAYLOAD:
{payload}

SIGNATURE (not verified):
{parts[2]}"""
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def url_encode(text: str = "") -> str:
    """URL encode a string"""
    if not text.strip():
        return "❌ Error: Text is required"
    
    try:
        from urllib.parse import quote
        encoded = quote(text)
        return f"🔒 URL Encoded:\n\n{encoded}"
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def url_decode(encoded: str = "") -> str:
    """URL decode a string"""
    if not encoded.strip():
        return "❌ Error: Encoded string is required"
    
    try:
        from urllib.parse import unquote
        decoded = unquote(encoded)
        return f"🔓 URL Decoded:\n\n{decoded}"
    except Exception as e:
        return f"❌ Error: {str(e)}"

@mcp.tool()
async def rot13_cipher(text: str = "") -> str:
    """Apply ROT13 cipher - encodes and decodes (reversible)"""
    if not text.strip():
        return "❌ Error: Text is required"
    
    try:
        import codecs
        result = codecs.encode(text, 'rot_13')
        return f"🔄 ROT13:\n\n{result}"
    except Exception as e:
        return f"❌ Error: {str(e)}"

if __name__ == "__main__":
    logger.info("Starting Advanced Security MCP server...")
    
    try:
        mcp.run(transport='stdio')
    except Exception as e:
        logger.error(f"Server error: {e}", exc_info=True)
        sys.exit(1)