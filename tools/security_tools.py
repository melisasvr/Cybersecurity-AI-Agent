"""
CAI Security Tools - Passive & Active reconnaissance tools
All tools are designed for ethical, authorized use only.
"""

import socket
import ssl
import json
import re
import requests
import validators
from datetime import datetime
from typing import Optional
from langchain.tools import tool


# ─── Validators ──────────────────────────────────────────────────────────────

def _is_valid_target(target: str) -> bool:
    target = target.strip()
    return bool(
        validators.domain(target)
        or validators.ipv4(target)
        or validators.url(target)
    )


def _clean_target(target: str) -> str:
    t = target.strip().lower()
    t = re.sub(r"^https?://", "", t)
    t = t.split("/")[0]
    return t


# ─── Tool definitions ────────────────────────────────────────────────────────

@tool
def dns_lookup(target: str) -> str:
    """
    Perform DNS lookups for a domain: resolves A, MX, NS, TXT, CNAME records.
    Input: a domain name (e.g. example.com).
    Returns JSON with all found DNS records.
    """
    try:
        import dns.resolver
        domain = _clean_target(target)
        results = {}
        record_types = ["A", "MX", "NS", "TXT", "CNAME", "AAAA"]
        for rtype in record_types:
            try:
                answers = dns.resolver.resolve(domain, rtype, lifetime=5)
                results[rtype] = [str(r) for r in answers]
            except Exception:
                results[rtype] = []
        # Reverse DNS on first A record
        if results.get("A"):
            try:
                ptr = socket.gethostbyaddr(results["A"][0])
                results["PTR"] = ptr[0]
            except Exception:
                results["PTR"] = "N/A"
        return json.dumps({"status": "success", "domain": domain, "records": results}, indent=2)
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})


@tool
def whois_lookup(target: str) -> str:
    """
    Perform WHOIS lookup on a domain or IP address.
    Returns registrar info, creation/expiry dates, nameservers, and registrant details.
    Input: domain name or IP address.
    """
    try:
        import whois
        domain = _clean_target(target)
        w = whois.whois(domain)
        data = {
            "domain_name": str(w.domain_name) if w.domain_name else "N/A",
            "registrar": str(w.registrar) if w.registrar else "N/A",
            "creation_date": str(w.creation_date) if w.creation_date else "N/A",
            "expiration_date": str(w.expiration_date) if w.expiration_date else "N/A",
            "updated_date": str(w.updated_date) if w.updated_date else "N/A",
            "name_servers": list(w.name_servers) if w.name_servers else [],
            "status": str(w.status) if w.status else "N/A",
            "emails": list(w.emails) if w.emails else [],
            "org": str(w.org) if w.org else "N/A",
            "country": str(w.country) if w.country else "N/A",
        }
        return json.dumps({"status": "success", "whois": data}, indent=2)
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})


@tool
def ssl_certificate_check(target: str) -> str:
    """
    Inspect SSL/TLS certificate for a domain: validity, issuer, subject, SANs, expiry, cipher.
    Detects misconfigurations like expired certs, weak protocols, and mismatched domains.
    Input: domain name.
    """
    try:
        domain = _clean_target(target)
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(10)
            s.connect((domain, 443))
            cert = s.getpeercert()
            cipher = s.cipher()

        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - datetime.utcnow()).days

        san_list = []
        for t, v in cert.get("subjectAltName", []):
            san_list.append(f"{t}:{v}")

        issues = []
        if days_left < 0:
            issues.append("CRITICAL: Certificate has EXPIRED")
        elif days_left < 30:
            issues.append(f"WARNING: Certificate expires in {days_left} days")
        if cipher and cipher[1] in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            issues.append(f"WARNING: Weak protocol in use: {cipher[1]}")

        data = {
            "domain": domain,
            "subject": dict(x[0] for x in cert.get("subject", [])),
            "issuer": dict(x[0] for x in cert.get("issuer", [])),
            "valid_from": str(not_before),
            "valid_until": str(not_after),
            "days_remaining": days_left,
            "san": san_list,
            "cipher": list(cipher) if cipher else [],
            "version": cert.get("version"),
            "issues_found": issues,
        }
        return json.dumps({"status": "success", "certificate": data}, indent=2)
    except ssl.SSLCertVerificationError as e:
        return json.dumps({"status": "error", "issue": "SSL verification failed", "detail": str(e)})
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})


@tool
def http_headers_analysis(target: str) -> str:
    """
    Retrieve and analyse HTTP/HTTPS response headers for a web target.
    Checks for missing security headers: HSTS, CSP, X-Frame-Options, X-Content-Type,
    Referrer-Policy, Permissions-Policy, CORS misconfig, server version disclosure.
    Input: URL or domain.
    """
    try:
        url = target.strip()
        if not url.startswith("http"):
            url = "https://" + _clean_target(url)

        resp = requests.get(url, timeout=10, allow_redirects=True,
                            headers={"User-Agent": "CAI-SecurityBot/1.0"})

        headers = dict(resp.headers)
        security_headers = {
            "Strict-Transport-Security": headers.get("Strict-Transport-Security"),
            "Content-Security-Policy": headers.get("Content-Security-Policy"),
            "X-Frame-Options": headers.get("X-Frame-Options"),
            "X-Content-Type-Options": headers.get("X-Content-Type-Options"),
            "Referrer-Policy": headers.get("Referrer-Policy"),
            "Permissions-Policy": headers.get("Permissions-Policy"),
            "X-XSS-Protection": headers.get("X-XSS-Protection"),
            "Access-Control-Allow-Origin": headers.get("Access-Control-Allow-Origin"),
        }

        missing = [h for h, v in security_headers.items() if not v]
        misconfigs = []

        cors = headers.get("Access-Control-Allow-Origin", "")
        if cors == "*":
            misconfigs.append("CORS: Wildcard origin (*) is overly permissive")

        server = headers.get("Server", "")
        x_powered = headers.get("X-Powered-By", "")
        info_disclosure = {}
        if server:
            info_disclosure["Server"] = server
        if x_powered:
            info_disclosure["X-Powered-By"] = x_powered

        data = {
            "url": url,
            "status_code": resp.status_code,
            "final_url": resp.url,
            "security_headers": security_headers,
            "missing_security_headers": missing,
            "misconfigurations": misconfigs,
            "information_disclosure": info_disclosure,
            "all_headers": headers,
        }
        return json.dumps({"status": "success", "analysis": data}, indent=2)
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})


@tool
def port_scanner(target: str) -> str:
    """
    Scan common TCP ports on a host to identify open services.
    Covers top 30 common ports (21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, etc.).
    Input: IP address or domain name.
    Returns open ports with their common service names.
    """
    try:
        host = _clean_target(target)
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            return json.dumps({"status": "error", "message": f"Cannot resolve host: {host}"})

        common_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
            143: "IMAP", 443: "HTTPS", 445: "SMB", 587: "SMTP-TLS",
            993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
            6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
            8888: "Dev-Server", 9200: "Elasticsearch", 27017: "MongoDB",
        }

        open_ports = []
        risky_ports = []
        risky = {21, 23, 135, 139, 445, 3389, 5900, 6379, 9200, 27017}

        for port, svc in common_ports.items():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1)
            result = s.connect_ex((ip, port))
            s.close()
            if result == 0:
                entry = {"port": port, "service": svc, "state": "open"}
                open_ports.append(entry)
                if port in risky:
                    risky_ports.append(entry)

        return json.dumps({
            "status": "success",
            "host": host,
            "ip": ip,
            "open_ports": open_ports,
            "total_open": len(open_ports),
            "risky_ports": risky_ports,
            "scan_time": datetime.utcnow().isoformat(),
        }, indent=2)
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})


@tool
def subdomain_enumerator(target: str) -> str:
    """
    Enumerate subdomains of a target domain using a wordlist approach + DNS resolution.
    Discovers hidden attack surfaces, admin panels, staging environments, etc.
    Input: base domain (e.g. example.com).
    """
    try:
        domain = _clean_target(target)
        import dns.resolver

        wordlist = [
            "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
            "vpn", "remote", "portal", "blog", "shop", "store", "app",
            "cdn", "static", "assets", "media", "img", "images",
            "mx", "smtp", "pop", "imap", "ns1", "ns2", "dns",
            "login", "auth", "sso", "oauth", "id", "account",
            "dashboard", "panel", "console", "manage", "management",
            "internal", "intranet", "private", "secure", "ssl",
            "beta", "alpha", "old", "legacy", "v1", "v2", "api-v1", "api-v2",
            "status", "monitor", "metrics", "grafana", "kibana",
            "jenkins", "ci", "cd", "git", "gitlab", "github",
            "docs", "help", "support", "kb", "wiki",
        ]

        found = []
        for sub in wordlist:
            fqdn = f"{sub}.{domain}"
            try:
                answers = dns.resolver.resolve(fqdn, "A", lifetime=2)
                ips = [str(r) for r in answers]
                found.append({"subdomain": fqdn, "ips": ips})
            except Exception:
                pass

        return json.dumps({
            "status": "success",
            "domain": domain,
            "subdomains_found": found,
            "count": len(found),
        }, indent=2)
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})


@tool
def vulnerability_search(query: str) -> str:
    """
    Search for known CVEs and vulnerabilities related to a technology, software, or version.
    Input: a technology name, product, or CVE ID (e.g. 'Apache 2.4.49', 'CVE-2021-44228', 'nginx').
    Returns recent CVE data from the NVD API.
    """
    try:
        base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {}
        if query.upper().startswith("CVE-"):
            params["cveId"] = query.upper()
        else:
            params["keywordSearch"] = query
            params["resultsPerPage"] = 5
            params["startIndex"] = 0

        resp = requests.get(base_url, params=params, timeout=15,
                            headers={"User-Agent": "CAI-SecurityBot/1.0"})

        if resp.status_code != 200:
            return json.dumps({"status": "error", "message": f"NVD API returned {resp.status_code}"})

        data = resp.json()
        cves = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            metrics = cve.get("metrics", {})
            cvss_score = None
            cvss_severity = None
            for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if key in metrics and metrics[key]:
                    cvss_data = metrics[key][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    cvss_severity = cvss_data.get("baseSeverity") or metrics[key][0].get("baseSeverity")
                    break

            desc = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break

            cves.append({
                "id": cve.get("id"),
                "published": cve.get("published"),
                "modified": cve.get("lastModified"),
                "description": desc[:400] + "..." if len(desc) > 400 else desc,
                "cvss_score": cvss_score,
                "cvss_severity": cvss_severity,
            })

        return json.dumps({
            "status": "success",
            "query": query,
            "total_results": data.get("totalResults", 0),
            "cves": cves,
        }, indent=2)
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})


@tool
def security_headers_generator(policy_type: str) -> str:
    """
    Generate recommended security headers for a web application.
    Input: policy type - 'strict', 'moderate', or 'api'.
    Returns headers with explanations for defensive hardening.
    """
    try:
        policies = {
            "strict": {
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Embedder-Policy": "require-corp",
                "Cross-Origin-Resource-Policy": "same-origin",
                "Cache-Control": "no-store",
            },
            "moderate": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; font-src 'self' https:; connect-src 'self'",
                "X-Frame-Options": "SAMEORIGIN",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            },
            "api": {
                "Strict-Transport-Security": "max-age=63072000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Cache-Control": "no-store",
                "Access-Control-Allow-Origin": "<SPECIFY_YOUR_ORIGIN>",
                "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
                "Access-Control-Allow-Headers": "Authorization, Content-Type",
                "Content-Security-Policy": "default-src 'none'",
            },
        }

        chosen = policies.get(policy_type.lower(), policies["moderate"])
        return json.dumps({
            "status": "success",
            "policy_type": policy_type,
            "recommended_headers": chosen,
            "total_headers": len(chosen),
        }, indent=2)
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})


# ─── Tool registry ────────────────────────────────────────────────────────────

ALL_TOOLS = [
    dns_lookup,
    whois_lookup,
    ssl_certificate_check,
    http_headers_analysis,
    port_scanner,
    subdomain_enumerator,
    vulnerability_search,
    security_headers_generator,
]

TOOL_DESCRIPTIONS = {
    "dns_lookup": "🔍 DNS Lookup — Resolve DNS records (A, MX, NS, TXT, CNAME)",
    "whois_lookup": "📋 WHOIS Lookup — Domain registration & ownership info",
    "ssl_certificate_check": "🔒 SSL/TLS Analysis — Certificate validity, issuer, ciphers",
    "http_headers_analysis": "🛡️ HTTP Headers — Security header audit & misconfiguration check",
    "port_scanner": "🔌 Port Scanner — Detect open ports and exposed services",
    "subdomain_enumerator": "🌐 Subdomain Enum — Discover hidden subdomains",
    "vulnerability_search": "⚠️ CVE Search — Search NVD for known vulnerabilities",
    "security_headers_generator": "⚙️ Header Generator — Generate hardened security headers",
}
