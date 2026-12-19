"""
IP address OSINT profiler.
Uses ipinfo.io (free, no key needed for basic data), optional Shodan API,
and optional AbuseIPDB API.
"""

import re

import requests

try:
    from config.settings import (
        ABUSEIPDB_API_KEY,
        IPINFO_TOKEN,
        REQUEST_TIMEOUT,
        SHODAN_API_KEY,
    )
except ImportError:
    IPINFO_TOKEN = ""
    SHODAN_API_KEY = ""
    ABUSEIPDB_API_KEY = ""
    REQUEST_TIMEOUT = 15


def reinit():
    """Re-read API keys after hot reload."""
    global IPINFO_TOKEN, SHODAN_API_KEY, ABUSEIPDB_API_KEY
    try:
        from config.settings import ABUSEIPDB_API_KEY as _a
        from config.settings import IPINFO_TOKEN as _i
        from config.settings import SHODAN_API_KEY as _s

        IPINFO_TOKEN = _i
        SHODAN_API_KEY = _s
        ABUSEIPDB_API_KEY = _a
    except ImportError:
        pass


_IPV4_RE = re.compile(r"^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$")


def profile_ip(ip_address: str, progress_cb=None) -> dict:
    """
    Profile an IP address: geolocation, ISP, Shodan ports, AbuseIPDB reputation.
    Returns empty dict if the IP is invalid or all requests fail.

    Args:
        ip_address: IPv4 address string
        progress_cb: Optional callable(str) for progress logging
    """

    def _log(msg):
        if progress_cb:
            progress_cb(msg)

    if not _IPV4_RE.match(ip_address.strip()):
        _log(f"[!] IP Profiler: '{ip_address}' does not look like a valid IPv4 address.")
        return {}

    _log(f"[+] Profiling IP: {ip_address}")
    result: dict = {"ip": ip_address, "sources": []}

    # ── ipinfo.io ─────────────────────────────────────────────────────────────
    _log("[+] Querying ipinfo.io (geolocation, ISP)...")
    ipinfo_url = f"https://ipinfo.io/{ip_address}/json"
    if IPINFO_TOKEN:
        ipinfo_url += f"?token={IPINFO_TOKEN}"
    try:
        r = requests.get(ipinfo_url, timeout=REQUEST_TIMEOUT)
        if r.status_code in (401, 403):
            result["_ipinfo_auth_error"] = True
            _log(f"[X] ipinfo.io auth error: HTTP {r.status_code}")
        elif r.status_code == 200:
            data = r.json()
            result.update(
                {
                    "hostname": data.get("hostname"),
                    "city": data.get("city"),
                    "region": data.get("region"),
                    "country": data.get("country"),
                    "location": data.get("loc"),  # "lat,lon"
                    "org": data.get("org"),  # "ASN Org name"
                    "postal": data.get("postal"),
                    "timezone": data.get("timezone"),
                }
            )
            # Privacy data (VPN/Tor/Proxy) is only available on paid plans.
            # Only include these fields if the privacy object is actually present
            # in the response — never default to False (misleading on free tier).
            privacy = data.get("privacy")
            if privacy and isinstance(privacy, dict):
                result["is_vpn"] = privacy.get("vpn", False)
                result["is_tor"] = privacy.get("tor", False)
                result["is_proxy"] = privacy.get("proxy", False)
                _log(
                    f"    ipinfo.io privacy: VPN={result.get('is_vpn')}, Tor={result.get('is_tor')}"
                )
            result["sources"].append("ipinfo.io")
            _log(
                f"    ipinfo.io: {data.get('org', '?')} | {data.get('city', '?')}, {data.get('country', '?')}"
            )
        else:
            _log(f"[!] ipinfo.io: HTTP {r.status_code}")
    except requests.RequestException as e:
        _log(f"[X] ipinfo.io error: {e}")

    # ── Shodan (if key configured) ─────────────────────────────────────────────
    if SHODAN_API_KEY:
        _log("[+] Querying Shodan (ports, vulns, OS)...")
        try:
            r2 = requests.get(
                f"https://api.shodan.io/shodan/host/{ip_address}",
                params={"key": SHODAN_API_KEY},
                timeout=REQUEST_TIMEOUT,
            )
            if r2.status_code == 200:
                sh = r2.json()
                result["open_ports"] = sh.get("ports", [])
                result["os"] = sh.get("os")
                result["shodan_tags"] = sh.get("tags", [])
                result["last_update"] = sh.get("last_update")
                result["vulns"] = list(sh.get("vulns", {}).keys())[:10]
                result["sources"].append("Shodan")
                _log(f"    Shodan: {len(result['open_ports'])} ports, {len(result['vulns'])} vulns")
            elif r2.status_code in (401, 403):
                result["_shodan_auth_error"] = True
                _log(f"[X] Shodan auth error: HTTP {r2.status_code}")
            elif r2.status_code == 404:
                _log(f"[!] Shodan: no data for {ip_address}")
        except requests.RequestException as e:
            _log(f"[X] Shodan error: {e}")
    else:
        _log("[-] Shodan: skipped (no API key)")

    # ── AbuseIPDB (requires free API key) ──────────────────────────────────────
    if ABUSEIPDB_API_KEY:
        _log("[+] Querying AbuseIPDB (abuse reputation)...")
        try:
            r3 = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={
                    "Accept": "application/json",
                    "Key": ABUSEIPDB_API_KEY,
                },
                params={"ipAddress": ip_address, "maxAgeInDays": 90},
                timeout=REQUEST_TIMEOUT,
            )
            if r3.status_code in (401, 403):
                result["_abuseipdb_auth_error"] = True
                _log(f"[X] AbuseIPDB auth error: HTTP {r3.status_code}")
            elif r3.status_code == 200:
                ab = r3.json().get("data", {})
                result["abuse_confidence"] = ab.get("abuseConfidenceScore")
                result["total_reports"] = ab.get("totalReports")
                result["last_reported"] = ab.get("lastReportedAt")
                result["sources"].append("AbuseIPDB")
                _log(
                    f"    AbuseIPDB: score={ab.get('abuseConfidenceScore', '?')}, reports={ab.get('totalReports', '?')}"
                )
            else:
                _log(f"[!] AbuseIPDB: HTTP {r3.status_code}")
        except requests.RequestException as e:
            _log(f"[X] AbuseIPDB error: {e}")
    else:
        _log("[-] AbuseIPDB: skipped (no API key)")

    _log(f"[+] IP profiling complete (sources: {', '.join(result.get('sources', [])) or 'none'})")
    return {k: v for k, v in result.items() if v is not None}
