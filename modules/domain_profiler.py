"""
Domain intelligence profiler.
Uses dnspython (DNS records), python-whois (WHOIS), and crt.sh (certificate transparency / subdomains).
"""

import requests

try:
    from config.settings import REQUEST_TIMEOUT, USER_AGENT
except ImportError:
    USER_AGENT = "Mozilla/5.0"
    REQUEST_TIMEOUT = 20


def profile_domain(domain: str) -> dict:
    """
    Collect intelligence on a domain:
      - DNS records (A, MX, NS, TXT, SOA)
      - WHOIS registration data
      - SSL certificate history and subdomains (crt.sh)
    Returns empty dict on complete failure.
    """
    print(f"[+] Profiling domain: {domain}")

    result: dict = {
        "domain": domain,
        "dns": {},
        "whois": {},
        "subdomains": [],
        "ssl_certs": [],
        "sources": [],
    }

    # ── DNS ───────────────────────────────────────────────────────────────────
    result["dns"] = _dns_lookup(domain)
    if result["dns"]:
        result["sources"].append("DNS")

    # ── WHOIS ─────────────────────────────────────────────────────────────────
    result["whois"] = _whois_lookup(domain)
    if result["whois"]:
        result["sources"].append("WHOIS")

    # ── crt.sh certificate transparency ──────────────────────────────────────
    subdomains, certs = _crtsh_lookup(domain)
    result["subdomains"] = subdomains[:50]
    result["ssl_certs"] = certs[:20]
    if subdomains or certs:
        result["sources"].append("crt.sh")

    print(
        f"[+] Domain profile: {len(result['subdomains'])} subdomains, {len(result['ssl_certs'])} certs"
    )
    return result


def _dns_lookup(domain: str) -> dict:
    try:
        import dns.resolver
    except ImportError:
        print("[!] dnspython not installed. Run: pip install dnspython")
        return {}

    records: dict = {}
    for rtype in ("A", "MX", "NS", "TXT", "SOA"):
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=10)
            records[rtype] = [str(r) for r in answers]
        except Exception:
            pass
    return records


def _whois_lookup(domain: str) -> dict:
    try:
        import whois
    except ImportError:
        print("[!] python-whois not installed. Run: pip install python-whois")
        return {}

    try:
        w = whois.whois(domain)
        return {
            "registrar": w.registrar,
            "creation_date": str(w.creation_date) if w.creation_date else None,
            "expiration_date": str(w.expiration_date) if w.expiration_date else None,
            "updated_date": str(w.updated_date) if w.updated_date else None,
            "name_servers": list(w.name_servers) if w.name_servers else [],
            "status": w.status if isinstance(w.status, list) else ([w.status] if w.status else []),
            "emails": list(w.emails) if w.emails else [],
            "country": w.country,
            "org": w.org,
        }
    except Exception as e:
        print(f"[X] WHOIS error for {domain}: {e}")
        return {}


def _crtsh_lookup(domain: str) -> tuple[list[str], list[dict]]:
    """Query crt.sh for certificate transparency records."""
    try:
        r = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT,
        )
        if r.status_code != 200:
            return [], []
        data = r.json()
    except Exception as e:
        print(f"[X] crt.sh error: {e}")
        return [], []

    subdomains: set[str] = set()
    certs: list[dict] = []

    for entry in data:
        name = entry.get("name_value", "")
        for sub in name.split("\n"):
            sub = sub.strip().lstrip("*.")
            if sub and domain in sub:
                subdomains.add(sub)

        certs.append(
            {
                "issuer": entry.get("issuer_name"),
                "not_before": entry.get("not_before"),
                "not_after": entry.get("not_after"),
                "common_name": entry.get("common_name"),
            }
        )

    return sorted(subdomains), certs
