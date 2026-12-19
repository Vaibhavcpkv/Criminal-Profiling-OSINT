"""
Extended key-free OSINT intelligence collectors.

Adds verified, high-signal public sources on top of the core scrapers:

  Username : Keybase, GitLab, Hacker News, Dev.to, Bluesky, Mastodon, npm,
             Docker Hub, PyPI  (+ cross-platform identity correlation)
  Email    : Gravatar public profile, disposable-domain detection,
             MX / SPF / DMARC posture, domain registration age (RDAP)
  IP       : Shodan InternetDB (ports, CVEs, hostnames), GreyNoise community,
             RDAP network ownership, ip-api proxy / hosting / mobile flags
  Domain   : RDAP registration, subdomain discovery (HackerTarget),
             SPF / DMARC / TXT posture, HTTPS security headers,
             InternetDB exposure of the resolved IP

Every collector returns a list of normalized finding dicts:
    {"type", "value", "source_name", "source_url", "confidence", "extra"}
plus a status tuple so the UI can show honest Found / No hit / Skipped states.

Design rules:
  * Only report "found" when the source returns positive, structured evidence.
  * A network / TLS failure is "skipped" (could not check), never "not found".
  * TLS certificate verification is never disabled.
"""

from __future__ import annotations

import hashlib
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from functools import lru_cache
from typing import Callable

import requests

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) OSINT-Profiler/2.1"
_TIMEOUT = 10

FOUND = "done"
NOT_FOUND = "not_found"
SKIPPED = "skipped"


def _get(url: str, **kw) -> requests.Response:
    headers = {"User-Agent": _UA, "Accept": "application/json, text/html;q=0.8"}
    headers.update(kw.pop("headers", {}))
    timeout = kw.pop("timeout", _TIMEOUT)
    return requests.get(url, headers=headers, timeout=timeout, **kw)


def _skip_reason(exc: Exception) -> str:
    s = str(exc)
    if "CERTIFICATE_VERIFY_FAILED" in s or "SSLError" in type(exc).__name__ or "SSL" in s:
        return "blocked by network firewall (TLS interception) - try another network"
    if isinstance(exc, requests.Timeout):
        return "timed out"
    return f"network error ({type(exc).__name__})"


def _f(ftype, value, source, url="", conf="high", **extra) -> dict:
    return {
        "type": ftype,
        "value": value,
        "source_name": source,
        "source_url": url,
        "confidence": conf,
        "extra": {k: v for k, v in extra.items() if v not in (None, "", [], {})},
    }


def _lines(*pairs) -> str:
    return "\n".join(f"{k}: {v}" for k, v in pairs if v not in (None, "", [], 0))


# ═════════════════════════════════════════════════════════════════════════════
# USERNAME COLLECTORS
# Each returns (status, [findings], detail)
# ═════════════════════════════════════════════════════════════════════════════


def _u_keybase(u: str):
    r = _get(f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}")
    them = (r.json().get("them") or [None])[0] if r.status_code == 200 else None
    if not them:
        return NOT_FOUND, [], "no Keybase account"
    basics = them.get("basics", {}) or {}
    prof = them.get("profile", {}) or {}
    proofs = (them.get("proofs_summary") or {}).get("all", []) or []
    linked = [f"{p.get('proof_type')}: {p.get('nametag')}" for p in proofs if p.get("nametag")]
    url = f"https://keybase.io/{basics.get('username', u)}"
    out = [
        _f(
            "keybase_profile",
            _lines(
                ("Account found", basics.get("username", u)),
                ("Name", prof.get("full_name")),
                ("Location", prof.get("location")),
                ("Bio", prof.get("bio")),
                ("Cryptographically verified identities", len(linked) or None),
            ),
            "Keybase",
            url,
            "high",
            full_name=prof.get("full_name"),
            location=prof.get("location"),
            linked_accounts=linked,
        )
    ]
    for p in linked[:15]:
        out.append(
            _f(
                "keybase_verified_proof",
                p,
                "Keybase",
                url,
                "high",
                note="Signed proof - owner cryptographically proved control of this account",
            )
        )
    return FOUND, out, f"{len(linked)} verified identity proofs"


def _u_gitlab(u: str):
    r = _get(f"https://gitlab.com/api/v4/users?username={u}")
    data = r.json() if r.status_code == 200 else []
    if not data:
        return NOT_FOUND, [], "no GitLab account"
    d = data[0]
    detail = {}
    try:
        detail = _get(f"https://gitlab.com/api/v4/users/{d['id']}").json()
    except Exception:
        pass
    return (
        FOUND,
        [
            _f(
                "gitlab_profile",
                _lines(
                    ("Account found", d.get("username")),
                    ("Name", d.get("name")),
                    ("Bio", detail.get("bio")),
                    ("Location", detail.get("location")),
                    ("Organization", detail.get("organization")),
                    ("Website", detail.get("website_url")),
                    ("Joined", (detail.get("created_at") or "")[:10]),
                ),
                "GitLab",
                d.get("web_url", ""),
                "high",
                full_name=d.get("name"),
                location=detail.get("location"),
                website=detail.get("website_url"),
            )
        ],
        "profile found",
    )


def _u_hackernews(u: str):
    r = _get(f"https://hacker-news.firebaseio.com/v0/user/{u}.json")
    d = r.json() if r.status_code == 200 else None
    if not d:
        return NOT_FOUND, [], "no Hacker News account"
    created = datetime.fromtimestamp(d.get("created", 0), tz=timezone.utc).strftime("%Y-%m-%d")
    about = re.sub(r"<[^>]+>", " ", d.get("about", "") or "").strip()
    return (
        FOUND,
        [
            _f(
                "hackernews_profile",
                _lines(
                    ("Account found", d.get("id")),
                    ("Karma", d.get("karma")),
                    ("Joined", created),
                    ("Submissions", len(d.get("submitted", []) or [])),
                    ("About", about[:300]),
                ),
                "Hacker News",
                f"https://news.ycombinator.com/user?id={u}",
                "high",
            )
        ],
        f"karma {d.get('karma')}",
    )


def _u_devto(u: str):
    r = _get(f"https://dev.to/api/users/by_username?url={u}")
    if r.status_code != 200:
        return NOT_FOUND, [], "no Dev.to account"
    d = r.json()
    return (
        FOUND,
        [
            _f(
                "devto_profile",
                _lines(
                    ("Account found", d.get("username")),
                    ("Name", d.get("name")),
                    ("Location", d.get("location")),
                    ("Bio", d.get("summary")),
                    ("Linked Twitter", d.get("twitter_username")),
                    ("Linked GitHub", d.get("github_username")),
                    ("Website", d.get("website_url")),
                    ("Joined", d.get("joined_at")),
                ),
                "Dev.to",
                f"https://dev.to/{u}",
                "high",
                full_name=d.get("name"),
                location=d.get("location"),
                linked_accounts=[
                    x
                    for x in (
                        f"twitter: {d.get('twitter_username')}"
                        if d.get("twitter_username")
                        else None,
                        f"github: {d.get('github_username')}" if d.get("github_username") else None,
                    )
                    if x
                ],
            )
        ],
        "profile found",
    )


def _u_bluesky(u: str):
    handle = u if "." in u else f"{u}.bsky.social"
    r = _get(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={handle}")
    if r.status_code != 200:
        return NOT_FOUND, [], "no Bluesky account"
    d = r.json()
    return (
        FOUND,
        [
            _f(
                "bluesky_profile",
                _lines(
                    ("Account found", d.get("handle")),
                    ("Name", d.get("displayName")),
                    ("Bio", (d.get("description") or "")[:300]),
                    ("Followers", d.get("followersCount")),
                    ("Following", d.get("followsCount")),
                    ("Posts", d.get("postsCount")),
                    ("Joined", (d.get("createdAt") or "")[:10]),
                ),
                "Bluesky",
                f"https://bsky.app/profile/{d.get('handle')}",
                "high",
                full_name=d.get("displayName"),
            )
        ],
        "profile found",
    )


_MASTODON_INSTANCES = ("mastodon.social", "infosec.exchange", "mastodon.online", "fosstodon.org")


def _u_mastodon(u: str):
    hits = []
    for inst in _MASTODON_INSTANCES:
        try:
            r = _get(f"https://{inst}/api/v1/accounts/lookup?acct={u}", timeout=7)
            if r.status_code == 200:
                d = r.json()
                note = re.sub(r"<[^>]+>", " ", d.get("note", "") or "").strip()
                hits.append(
                    _f(
                        "mastodon_profile",
                        _lines(
                            ("Account found", f"@{d.get('acct')}@{inst}"),
                            ("Name", d.get("display_name")),
                            ("Bio", note[:300]),
                            ("Followers", d.get("followers_count")),
                            ("Posts", d.get("statuses_count")),
                            ("Joined", (d.get("created_at") or "")[:10]),
                        ),
                        "Mastodon",
                        d.get("url", ""),
                        "high",
                        full_name=d.get("display_name"),
                    )
                )
        except Exception:
            continue
    if not hits:
        return NOT_FOUND, [], f"not on {len(_MASTODON_INSTANCES)} major instances"
    return FOUND, hits, f"found on {len(hits)} instance(s)"


def _u_npm(u: str):
    r = _get(f"https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=10")
    objs = r.json().get("objects", []) if r.status_code == 200 else []
    pkgs = [
        o["package"]["name"]
        for o in objs
        if any(
            (m.get("username") or "").lower() == u.lower()
            for m in o["package"].get("maintainers", []) or []
        )
    ]
    if not pkgs:
        return NOT_FOUND, [], "no npm packages"
    return (
        FOUND,
        [
            _f(
                "npm_maintainer",
                f"Maintains {len(pkgs)} npm package(s): {', '.join(pkgs[:10])}",
                "npm",
                f"https://www.npmjs.com/~{u}",
                "high",
                packages=pkgs,
            )
        ],
        f"{len(pkgs)} packages",
    )


def _u_dockerhub(u: str):
    r = _get(f"https://hub.docker.com/v2/users/{u}/")
    if r.status_code != 200:
        return NOT_FOUND, [], "no Docker Hub account"
    d = r.json()
    return (
        FOUND,
        [
            _f(
                "dockerhub_profile",
                _lines(
                    ("Account found", d.get("username")),
                    ("Name", d.get("full_name")),
                    ("Location", d.get("location")),
                    ("Company", d.get("company")),
                    ("Joined", (d.get("date_joined") or "")[:10]),
                ),
                "Docker Hub",
                f"https://hub.docker.com/u/{u}",
                "high",
                full_name=d.get("full_name"),
                location=d.get("location"),
            )
        ],
        "profile found",
    )


def _u_pypi(u: str):
    r = _get(f"https://pypi.org/user/{u}/", headers={"Accept": "text/html"})
    if r.status_code == 404:
        return NOT_FOUND, [], "no PyPI account"
    if r.status_code != 200:
        return SKIPPED, [], f"HTTP {r.status_code}"
    html = r.text or ""
    # Fastly client-side anti-bot challenge returns HTTP 200 with /_fs-ch-* assets.
    if "_fs-ch-" in html or "Client Challenge" in html:
        return SKIPPED, [], "protected by PyPI anti-bot challenge"
    # Require genuine PyPI user profile markers before reporting a match.
    if 'class="author-profile' not in html and 'class="profile-section' not in html:
        return NOT_FOUND, [], "no PyPI account"
    pkgs = re.findall(r'class="package-snippet__title">([^<]+)<', html)
    return (
        FOUND,
        [
            _f(
                "pypi_profile",
                _lines(
                    ("Account found", u),
                    ("Published packages", len(pkgs) or None),
                    ("Packages", ", ".join(p.strip() for p in pkgs[:10])),
                ),
                "PyPI",
                f"https://pypi.org/user/{u}/",
                "high",
            )
        ],
        f"{len(pkgs)} packages",
    )


USERNAME_SOURCES: dict[str, Callable] = {
    "Keybase": _u_keybase,
    "GitLab": _u_gitlab,
    "Hacker News": _u_hackernews,
    "Dev.to": _u_devto,
    "Bluesky": _u_bluesky,
    "Mastodon": _u_mastodon,
    "npm": _u_npm,
    "Docker Hub": _u_dockerhub,
    "PyPI": _u_pypi,
}


def _norm_name(s: str) -> str:
    return re.sub(r"[^a-z ]", "", (s or "").lower()).strip()


def correlate_identity(findings: list[dict]) -> list[dict]:
    """Cross-source agreement on real name / location → corroborated identity facts."""
    names: dict[str, set] = {}
    locs: dict[str, set] = {}
    links: set[str] = set()
    for f in findings:
        ex = f.get("extra", {})
        if ex.get("full_name") and len(_norm_name(ex["full_name"])) >= 3:
            names.setdefault(_norm_name(ex["full_name"]), set()).add(f["source_name"])
        if ex.get("location"):
            locs.setdefault(ex["location"].strip().lower(), set()).add(f["source_name"])
        for l in ex.get("linked_accounts", []) or []:
            links.add(l)
    out = []
    for n, srcs in names.items():
        if len(srcs) >= 2:
            out.append(
                _f(
                    "identity_corroborated_name",
                    f"Real name '{n.title()}' confirmed independently on {len(srcs)} platforms: {', '.join(sorted(srcs))}",
                    "Identity Correlation",
                    "",
                    "high",
                    sources=sorted(srcs),
                )
            )
    for l, srcs in locs.items():
        if len(srcs) >= 2:
            out.append(
                _f(
                    "identity_corroborated_location",
                    f"Location '{l.title()}' confirmed on {len(srcs)} platforms: {', '.join(sorted(srcs))}",
                    "Identity Correlation",
                    "",
                    "high",
                    sources=sorted(srcs),
                )
            )
    if links:
        out.append(
            _f(
                "identity_linked_accounts",
                "Self-declared linked accounts: " + "; ".join(sorted(links)[:20]),
                "Identity Correlation",
                "",
                "medium",
                linked=sorted(links),
            )
        )
    return out


# ═════════════════════════════════════════════════════════════════════════════
# EMAIL / DOMAIN SHARED HELPERS
# ═════════════════════════════════════════════════════════════════════════════


@lru_cache(maxsize=1)
def _disposable_domains() -> frozenset:
    try:
        r = _get("https://disposable.github.io/disposable-email-domains/domains.txt", timeout=12)
        if r.status_code == 200:
            return frozenset(x.strip().lower() for x in r.text.splitlines() if x.strip())
    except Exception:
        pass
    return frozenset()


def _doh(name: str, rtype: str) -> list[str]:
    r = _get(f"https://dns.google/resolve?name={name}&type={rtype}")
    return (
        [a.get("data", "").strip('"') for a in (r.json().get("Answer") or [])]
        if r.status_code == 200
        else []
    )


def _rdap_domain(domain: str) -> dict:
    r = _get(f"https://rdap.org/domain/{domain}")
    if r.status_code != 200:
        return {}
    d = r.json()
    ev = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in d.get("events", []) or []}
    registrar = ""
    for ent in d.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
    return {
        "registered": ev.get("registration"),
        "expires": ev.get("expiration"),
        "updated": ev.get("last changed"),
        "registrar": registrar,
        "nameservers": [n.get("ldhName", "").lower() for n in d.get("nameservers", []) or []],
        "status": d.get("status", []),
    }


def _age_days(iso: str | None) -> int | None:
    try:
        return (
            datetime.now(timezone.utc) - datetime.fromisoformat(iso).replace(tzinfo=timezone.utc)
        ).days
    except Exception:
        return None


def _email_posture(domain: str) -> list[dict]:
    out = []
    mx = _doh(domain, "MX")
    txt = _doh(domain, "TXT")
    dmarc = _doh(f"_dmarc.{domain}", "TXT")
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    out.append(
        _f(
            "email_mx_records",
            f"MX: {', '.join(m.split()[-1] for m in mx) or 'NONE - domain cannot receive email'}",
            "DNS",
            conf="high" if mx else "medium",
        )
    )
    out.append(
        _f(
            "email_spf",
            spf[0][:200] if spf else "No SPF record - email from this domain is easily spoofed",
            "DNS",
            conf="high",
        )
    )
    out.append(
        _f(
            "email_dmarc",
            dmarc[0][:200] if dmarc else "No DMARC policy - spoofing protection missing",
            "DNS",
            conf="high",
        )
    )
    return out


# ═════════════════════════════════════════════════════════════════════════════
# EMAIL
# ═════════════════════════════════════════════════════════════════════════════


def _e_gravatar(email: str):
    h = hashlib.md5(email.strip().lower().encode()).hexdigest()
    r = _get(f"https://en.gravatar.com/{h}.json")
    if r.status_code != 200:
        return NOT_FOUND, [], "no Gravatar profile"
    e = (r.json().get("entry") or [{}])[0]
    accts = [
        f"{a.get('shortname') or a.get('domain')}: {a.get('url')}"
        for a in e.get("accounts", []) or []
    ]
    urls = [u.get("value") for u in e.get("urls", []) or [] if u.get("value")]
    out = [
        _f(
            "gravatar_profile",
            _lines(
                ("Gravatar profile found", e.get("preferredUsername")),
                ("Name", e.get("displayName") or (e.get("name") or {}).get("formatted")),
                ("Location", e.get("currentLocation")),
                ("About", (e.get("aboutMe") or "")[:300]),
                ("Linked accounts", len(accts) or None),
            ),
            "Gravatar",
            e.get("profileUrl", ""),
            "high",
            full_name=e.get("displayName"),
            location=e.get("currentLocation"),
            linked_accounts=accts,
            avatar=f"https://www.gravatar.com/avatar/{h}?s=200",
        )
    ]
    for a in accts[:15]:
        out.append(_f("gravatar_linked_account", a, "Gravatar", e.get("profileUrl", ""), "high"))
    for u in urls[:10]:
        out.append(_f("gravatar_linked_url", u, "Gravatar", u, "medium"))
    return FOUND, out, f"{len(accts)} linked accounts"


def _e_domain_intel(email: str):
    domain = email.split("@")[-1].lower()
    out = []
    disp = _disposable_domains()
    if disp:
        is_disp = domain in disp
        out.append(
            _f(
                "email_disposable",
                f"{domain} is a DISPOSABLE / throwaway email provider"
                if is_disp
                else f"{domain} is not a known disposable provider",
                "Disposable Domain List",
                conf="high",
            )
        )
    out += _email_posture(domain)
    free = {
        "gmail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "proton.me",
        "protonmail.com",
        "icloud.com",
        "aol.com",
        "yandex.com",
        "gmx.com",
        "zoho.com",
        "live.com",
        "rediffmail.com",
    }
    if domain not in free:
        rd = _rdap_domain(domain)
        if rd.get("registered"):
            age = _age_days(rd["registered"])
            out.append(
                _f(
                    "email_domain_age",
                    f"Domain registered {rd['registered']} ({age} days old)"
                    + (" - VERY NEW, higher fraud risk" if age is not None and age < 180 else ""),
                    "RDAP",
                    f"https://rdap.org/domain/{domain}",
                    "high",
                )
            )
    return FOUND, out, f"{len(out)} domain checks"


EMAIL_SOURCES = {"Gravatar": _e_gravatar, "Email Domain Intel": _e_domain_intel}


# ═════════════════════════════════════════════════════════════════════════════
# IP
# ═════════════════════════════════════════════════════════════════════════════


def _i_internetdb(ip: str):
    r = _get(f"https://internetdb.shodan.io/{ip}")
    if r.status_code == 404:
        return NOT_FOUND, [], "no exposed services recorded"
    if r.status_code != 200:
        return SKIPPED, [], f"HTTP {r.status_code}"
    d = r.json()
    out = []
    if d.get("ports"):
        out.append(
            _f(
                "ip_open_ports",
                f"Open ports: {', '.join(map(str, d['ports']))}",
                "Shodan InternetDB",
                f"https://internetdb.shodan.io/{ip}",
                "high",
                ports=d["ports"],
            )
        )
    for v in (d.get("vulns") or [])[:25]:
        out.append(
            _f(
                "vulnerability",
                v,
                "Shodan InternetDB",
                f"https://nvd.nist.gov/vuln/detail/{v}",
                "high",
            )
        )
    if d.get("hostnames"):
        out.append(
            _f("ip_hostnames", ", ".join(d["hostnames"][:15]), "Shodan InternetDB", conf="high")
        )
    if d.get("tags"):
        out.append(_f("ip_tags", ", ".join(d["tags"]), "Shodan InternetDB", conf="medium"))
    if d.get("cpes"):
        out.append(_f("ip_software", ", ".join(d["cpes"][:15]), "Shodan InternetDB", conf="medium"))
    return FOUND, out, f"{len(d.get('ports') or [])} ports, {len(d.get('vulns') or [])} CVEs"


def _i_greynoise(ip: str):
    r = _get(f"https://api.greynoise.io/v3/community/{ip}")
    if r.status_code not in (200, 404):
        return SKIPPED, [], f"HTTP {r.status_code}"
    d = r.json()
    if d.get("riot"):
        v = f"Known benign business service ({d.get('name', 'unknown')})"
    elif d.get("noise"):
        v = f"ACTIVELY SCANNING THE INTERNET - classification: {d.get('classification', 'unknown')}"
    else:
        v = "Not observed scanning the internet (not a known scanner / botnet node)"
    return (
        FOUND,
        [
            _f(
                "ip_reputation_greynoise",
                v,
                "GreyNoise",
                d.get("link", ""),
                "high",
                classification=d.get("classification"),
            )
        ],
        "checked",
    )


def _i_rdap(ip: str):
    r = _get(f"https://rdap.org/ip/{ip}")
    if r.status_code != 200:
        return SKIPPED, [], f"HTTP {r.status_code}"
    d = r.json()
    abuse = ""
    org = ""
    for ent in d.get("entities", []) or []:
        card = (ent.get("vcardArray") or [None, []])[1]
        fn = next((i[3] for i in card if i and i[0] == "fn"), "")
        em = next((i[3] for i in card if i and i[0] == "email"), "")
        if "abuse" in (ent.get("roles") or []) and em:
            abuse = em
        if "registrant" in (ent.get("roles") or []) and fn:
            org = fn
        for sub in ent.get("entities", []) or []:
            sc = (sub.get("vcardArray") or [None, []])[1]
            se = next((i[3] for i in sc if i and i[0] == "email"), "")
            if "abuse" in (sub.get("roles") or []) and se and not abuse:
                abuse = se
    rng = f"{d.get('startAddress')} - {d.get('endAddress')}"
    return (
        FOUND,
        [
            _f(
                "ip_network_owner",
                _lines(
                    ("Network", d.get("name")),
                    ("Owner", org),
                    ("Range", rng),
                    ("Country", d.get("country")),
                    ("Abuse contact", abuse),
                ),
                "RDAP",
                f"https://rdap.org/ip/{ip}",
                "high",
                abuse_email=abuse,
            )
        ],
        "ownership resolved",
    )


def _i_ipapi(ip: str):
    r = _get(
        f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,mobile,proxy,hosting,reverse"
    )
    d = r.json() if r.status_code == 200 else {}
    if d.get("status") != "success":
        return SKIPPED, [], "lookup failed"
    flags = [
        n
        for n, k in (
            ("VPN / proxy", "proxy"),
            ("Hosting / datacenter", "hosting"),
            ("Mobile carrier", "mobile"),
        )
        if d.get(k)
    ]
    return (
        FOUND,
        [
            _f(
                "ip_connection_type",
                _lines(
                    ("Connection type", ", ".join(flags) or "Residential / business broadband"),
                    ("ISP", d.get("isp")),
                    ("ASN", d.get("as")),
                    ("Reverse DNS", d.get("reverse")),
                    (
                        "Location",
                        ", ".join(
                            x for x in (d.get("city"), d.get("regionName"), d.get("country")) if x
                        ),
                    ),
                ),
                "ip-api",
                "",
                "high",
                proxy=d.get("proxy"),
                hosting=d.get("hosting"),
                mobile=d.get("mobile"),
            )
        ],
        ", ".join(flags) or "residential",
    )


IP_SOURCES = {
    "Shodan InternetDB": _i_internetdb,
    "GreyNoise": _i_greynoise,
    "RDAP Network": _i_rdap,
    "Connection Type": _i_ipapi,
}


# ═════════════════════════════════════════════════════════════════════════════
# DOMAIN
# ═════════════════════════════════════════════════════════════════════════════


def _d_rdap(domain: str):
    rd = _rdap_domain(domain)
    if not rd:
        return SKIPPED, [], "RDAP unavailable"
    age = _age_days(rd.get("registered"))
    return (
        FOUND,
        [
            _f(
                "domain_registration",
                _lines(
                    ("Registered", rd.get("registered")),
                    ("Age", f"{age} days" if age is not None else None),
                    ("Expires", rd.get("expires")),
                    ("Last updated", rd.get("updated")),
                    ("Registrar", rd.get("registrar")),
                    ("Nameservers", ", ".join(rd.get("nameservers", [])[:6])),
                    ("Status", ", ".join(rd.get("status", [])[:4])),
                ),
                "RDAP",
                f"https://rdap.org/domain/{domain}",
                "high",
                newly_registered=(age is not None and age < 180),
            )
        ],
        f"{age} days old" if age is not None else "registered",
    )


def _d_subdomains(domain: str):
    r = _get(f"https://api.hackertarget.com/hostsearch/?q={domain}")
    if r.status_code != 200 or "error" in r.text.lower()[:60] or "API count exceeded" in r.text:
        return SKIPPED, [], "subdomain API limit reached"
    rows = [l.split(",") for l in r.text.strip().splitlines() if "," in l]
    if not rows:
        return NOT_FOUND, [], "no subdomains"
    out = [_f("subdomain", f"{h}  ->  {ip}", "HackerTarget", conf="high") for h, ip in rows[:40]]
    return FOUND, out, f"{len(rows)} hosts"


def _d_posture(domain: str):
    out = _email_posture(domain)
    try:
        r = requests.get(
            f"https://{domain}", headers={"User-Agent": _UA}, timeout=_TIMEOUT, allow_redirects=True
        )
        h = {k.lower(): v for k, v in r.headers.items()}
        wanted = {
            "strict-transport-security": "HSTS",
            "content-security-policy": "CSP",
            "x-frame-options": "Clickjacking protection",
            "x-content-type-options": "MIME sniffing protection",
        }
        missing = [label for k, label in wanted.items() if k not in h]
        out.append(
            _f(
                "web_security_headers",
                f"HTTPS OK (HTTP {r.status_code}). Missing headers: {', '.join(missing) or 'none'}",
                "HTTP Headers",
                r.url,
                "high",
                server=h.get("server"),
            )
        )
        if h.get("server") or h.get("x-powered-by"):
            out.append(
                _f(
                    "web_technology",
                    f"Server: {h.get('server', '-')} | Powered by: {h.get('x-powered-by', '-')}",
                    "HTTP Headers",
                    r.url,
                    "medium",
                )
            )
    except Exception as e:
        out.append(
            _f(
                "web_security_headers",
                f"Website not reachable over HTTPS ({_skip_reason(e)})",
                "HTTP Headers",
                conf="low",
            )
        )
    return FOUND, out, "posture checked"


def _d_exposure(domain: str):
    ips = [a for a in _doh(domain, "A") if re.match(r"^\d+\.\d+\.\d+\.\d+$", a)]
    if not ips:
        return NOT_FOUND, [], "no A record"
    st, f, _ = _i_internetdb(ips[0])
    for x in f:
        x["value"] = f"[{ips[0]}] {x['value']}"
    return st, f, f"checked {ips[0]}"


DOMAIN_SOURCES = {
    "Domain RDAP": _d_rdap,
    "Subdomains": _d_subdomains,
    "Security Posture": _d_posture,
    "Host Exposure": _d_exposure,
}


# ═════════════════════════════════════════════════════════════════════════════
# RUNNER
# ═════════════════════════════════════════════════════════════════════════════


def run_sources(
    sources: dict[str, Callable],
    target: str,
    on_status: Callable[[str, str, str], None] | None = None,
) -> list[dict]:
    """Run collectors in parallel; emit honest status per source; return all findings."""
    all_findings: list[dict] = []

    def _one(name, fn):
        t0 = time.perf_counter()
        try:
            st, found, detail = fn(target)
        except Exception as e:
            st, found, detail = SKIPPED, [], _skip_reason(e)
        return name, st, found, f"{detail} ({time.perf_counter() - t0:.1f}s)"

    with ThreadPoolExecutor(max_workers=min(8, len(sources))) as pool:
        futs = [pool.submit(_one, n, fn) for n, fn in sources.items()]
        for fut in as_completed(futs):
            name, st, found, detail = fut.result()
            all_findings.extend(found)
            if on_status:
                on_status(name, st, detail)
    return all_findings
