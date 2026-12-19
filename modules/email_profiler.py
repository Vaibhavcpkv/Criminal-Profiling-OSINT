"""
Enhanced Email OSINT Profiler
Comprehensive email intelligence gathering with free + paid sources.

FREE sources (no API key):
  - DNS/MX record validation
  - WHOIS domain info
  - Gravatar profile lookup
  - EmailRep.io reputation (limited)
  - Holehe (site registration check)
  - GitHub email search (public commits)
  - Local reputation scoring

PAID sources (optional):
  - HIBP breach + paste checks (needs HIBP_API_KEY)
"""

import hashlib
import re
from datetime import datetime
from typing import Dict

import dns.resolver
import requests
import whois


def _format_whois_date(raw) -> str:
    """Convert WHOIS date (may be list or datetime) to 'YYYY-MM-DD' string."""
    if raw is None:
        return "Unknown"
    if isinstance(raw, list):
        raw = raw[0] if raw else None
    if raw is None:
        return "Unknown"
    if hasattr(raw, "strftime"):
        return raw.strftime("%Y-%m-%d")
    return str(raw) if raw else "Unknown"


def reinit():
    """Hot-reload: no-op — EmailProfiler reads keys at instantiation time.
    Callers (core/worker.py) should construct a fresh EmailProfiler instance
    after reload_settings() so that updated keys take effect."""
    pass


class EmailProfiler:
    """Enhanced email profiling with breach detection, reputation, and social discovery."""

    def __init__(self, hibp_api_key: str = None, emailrep_key: str = None):
        self.hibp_api_key = hibp_api_key
        self.emailrep_key = emailrep_key
        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": "OSINT-Profiler/2.0 (contact: github.com/osint-profiler)"}
        )
        if self.hibp_api_key:
            self.hibp_headers = {"hibp-api-key": self.hibp_api_key, "User-Agent": "OSINT-Profiler"}
        else:
            self.hibp_headers = None

    # ── 1. Validation ─────────────────────────────────────────────────────────

    def validate_email_syntax(self, email: str) -> bool:
        pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
        return bool(re.match(pattern, email))

    # ── 2. MX Records ─────────────────────────────────────────────────────────

    def check_mx_records(self, domain: str) -> Dict:
        try:
            mx_records = dns.resolver.resolve(domain, "MX")
            servers = [str(record.exchange) for record in mx_records]
            return {
                "valid": True,
                "mx_servers": servers,
                "count": len(servers),
                "primary": servers[0] if servers else None,
            }
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return {
                "valid": False,
                "mx_servers": [],
                "count": 0,
                "primary": None,
                "error": "Domain does not exist or has no MX records",
            }
        except Exception as e:
            return {"valid": False, "mx_servers": [], "count": 0, "primary": None, "error": str(e)}

    # ── 3. WHOIS ──────────────────────────────────────────────────────────────

    def get_domain_whois(self, domain: str) -> Dict:
        try:
            w = whois.whois(domain)
            return {
                "success": True,
                "registrar": getattr(w, "registrar", "Unknown") or "Unknown",
                "creation_date": _format_whois_date(getattr(w, "creation_date", None)),
                "expiration_date": _format_whois_date(getattr(w, "expiration_date", None)),
                "name_servers": getattr(w, "name_servers", []) or [],
                "emails": getattr(w, "emails", []) or [],
                "org": getattr(w, "org", "Unknown") or "Unknown",
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    # ── 4. HIBP Breaches (PAID) ───────────────────────────────────────────────

    def check_hibp_breaches(self, email: str) -> Dict:
        if not self.hibp_api_key:
            return {
                "success": False,
                "error": "HIBP API key not configured",
                "breaches": [],
                "count": 0,
            }
        try:
            url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
            resp = self.session.get(url, headers=self.hibp_headers, timeout=10)
            if resp.status_code == 200:
                breaches = resp.json()
                breach_list = [
                    {
                        "name": b.get("Name", "Unknown"),
                        "title": b.get("Title", "Unknown"),
                        "domain": b.get("Domain", "Unknown"),
                        "breach_date": b.get("BreachDate", "Unknown"),
                        "added_date": b.get("AddedDate", "Unknown"),
                        "pwn_count": b.get("PwnCount", 0),
                        "description": b.get("Description", ""),
                        "data_classes": b.get("DataClasses", []),
                    }
                    for b in breaches
                ]
                return {
                    "success": True,
                    "breaches": breach_list,
                    "count": len(breach_list),
                    "compromised": True,
                }
            elif resp.status_code == 404:
                return {
                    "success": True,
                    "breaches": [],
                    "count": 0,
                    "compromised": False,
                    "message": "No breaches found",
                }
            elif resp.status_code in (401, 403):
                return {
                    "success": False,
                    "error": f"HIBP returned {resp.status_code}",
                    "_hibp_auth_error": True,
                    "breaches": [],
                    "count": 0,
                }
            else:
                return {
                    "success": False,
                    "error": f"HIBP returned {resp.status_code}",
                    "breaches": [],
                    "count": 0,
                }
        except Exception as e:
            return {"success": False, "error": str(e), "breaches": [], "count": 0}

    # ── 5. HIBP Pastes (PAID) ─────────────────────────────────────────────────

    def check_paste_exposures(self, email: str) -> Dict:
        if not self.hibp_api_key:
            return {
                "success": False,
                "error": "HIBP API key not configured",
                "pastes": [],
                "count": 0,
            }
        try:
            url = f"https://haveibeenpwned.com/api/v3/pasteaccount/{email}"
            resp = self.session.get(url, headers=self.hibp_headers, timeout=10)
            if resp.status_code == 200:
                pastes = resp.json()
                paste_list = [
                    {
                        "source": p.get("Source", "Unknown"),
                        "id": p.get("Id", "Unknown"),
                        "title": p.get("Title") or "No title",
                        "date": p.get("Date", "Unknown"),
                        "email_count": p.get("EmailCount", 0),
                    }
                    for p in pastes[:10]
                ]
                return {
                    "success": True,
                    "pastes": paste_list,
                    "count": len(paste_list),
                    "exposed": True,
                }
            elif resp.status_code == 404:
                return {"success": True, "pastes": [], "count": 0, "exposed": False}
            else:
                return {
                    "success": False,
                    "error": f"HIBP returned {resp.status_code}",
                    "pastes": [],
                    "count": 0,
                }
        except Exception as e:
            return {"success": False, "error": str(e), "pastes": [], "count": 0}

    # ── 6. Gravatar (FREE) ────────────────────────────────────────────────────

    def check_gravatar(self, email: str) -> Dict:
        """Lookup Gravatar profile by email MD5 hash. Completely free."""
        email_hash = hashlib.md5(email.strip().lower().encode()).hexdigest()
        try:
            url = f"https://gravatar.com/{email_hash}.json"
            resp = self.session.get(url, timeout=10)
            if resp.status_code == 404:
                return {"found": False}
            if resp.status_code != 200:
                return {"found": False, "error": f"HTTP {resp.status_code}"}

            data = resp.json()
            entry = data.get("entry", [{}])[0]

            profile = {
                "found": True,
                "display_name": entry.get("displayName", ""),
                "username": entry.get("preferredUsername", ""),
                "profile_url": entry.get("profileUrl", ""),
                "about": entry.get("aboutMe", ""),
                "location": entry.get("currentLocation", ""),
                "avatar_url": entry.get("thumbnailUrl", ""),
            }

            # Extract linked accounts
            accounts = []
            for acc in entry.get("accounts", []):
                accounts.append(
                    {
                        "domain": acc.get("domain", ""),
                        "display": acc.get("display", ""),
                        "url": acc.get("url", ""),
                        "shortname": acc.get("shortname", ""),
                    }
                )
            profile["linked_accounts"] = accounts

            # Extract URLs
            urls = []
            for u in entry.get("urls", []):
                urls.append(
                    {
                        "title": u.get("title", ""),
                        "value": u.get("value", ""),
                    }
                )
            profile["urls"] = urls

            # Name details
            name = entry.get("name", {})
            if name:
                profile["first_name"] = name.get("givenName", "")
                profile["last_name"] = name.get("familyName", "")

            return profile
        except Exception as e:
            return {"found": False, "error": str(e)}

    # ── 7. EmailRep.io (FREE, limited) ────────────────────────────────────────

    def check_emailrep(self, email: str, api_key: str = None) -> Dict:
        """Check EmailRep.io for email reputation. Requires API key (free keys available via emailrep.io)."""
        if not api_key:
            return {
                "success": False,
                "error": "EmailRep API key not configured (get free key at emailrep.io)",
            }
        try:
            url = f"https://emailrep.io/{email}"
            headers = {
                "User-Agent": "OSINT-Profiler/2.0",
                "Accept": "application/json",
                "Key": api_key,
            }
            resp = self.session.get(url, headers=headers, timeout=10)
            if resp.status_code == 429:
                return {"success": False, "error": "Rate limited"}
            if resp.status_code in (401, 403):
                return {
                    "success": False,
                    "error": f"HTTP {resp.status_code}",
                    "_emailrep_auth_error": True,
                }
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}

            data = resp.json()
            details = data.get("details", {})
            return {
                "success": True,
                "reputation": data.get("reputation", "unknown"),
                "suspicious": data.get("suspicious", False),
                "references": data.get("references", 0),
                "blacklisted": details.get("blacklisted", False),
                "malicious_activity": details.get("malicious_activity", False),
                "credentials_leaked": details.get("credentials_leaked", False),
                "data_breach": details.get("data_breach", False),
                "deliverable": details.get("deliverable", False),
                "free_provider": details.get("free_provider", False),
                "profiles": details.get("profiles", []),
                "domain_exists": details.get("domain_exists", False),
                "days_since_domain_creation": details.get("days_since_domain_creation", None),
                "spam": details.get("spam", False),
                "spoofable": details.get("spoofable", False),
                "disposable": details.get("disposable", False),
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    # ── 8. GitHub Email Search (FREE) ─────────────────────────────────────────

    def search_github_commits(self, email: str) -> Dict:
        """Search GitHub public commits for this email. Free, no key needed."""
        try:
            url = f"https://api.github.com/search/commits?q=author-email:{email}&per_page=5"
            headers = {
                "Accept": "application/vnd.github.cloak-preview+json",
                "User-Agent": "OSINT-Profiler/2.0",
            }
            resp = self.session.get(url, headers=headers, timeout=15)
            if resp.status_code != 200:
                return {"found": False, "count": 0, "error": f"HTTP {resp.status_code}"}

            data = resp.json()
            total = data.get("total_count", 0)
            if total == 0:
                return {"found": False, "count": 0}

            commits = []
            usernames = set()
            repos = set()
            for item in data.get("items", [])[:5]:
                commit = item.get("commit", {})
                author = commit.get("author", {})
                repo_name = item.get("repository", {}).get("full_name", "")
                gh_author = item.get("author", {})
                if gh_author and gh_author.get("login"):
                    usernames.add(gh_author["login"])
                if repo_name:
                    repos.add(repo_name)
                commits.append(
                    {
                        "message": commit.get("message", "")[:100],
                        "date": author.get("date", ""),
                        "author_name": author.get("name", ""),
                        "repo": repo_name,
                        "url": item.get("html_url", ""),
                    }
                )

            return {
                "found": True,
                "count": total,
                "github_usernames": list(usernames),
                "repos": list(repos)[:10],
                "commits": commits,
            }
        except Exception as e:
            return {"found": False, "count": 0, "error": str(e)}

    # ── 9. Holehe — Site Registration Check (FREE) ────────────────────────────

    def check_holehe(self, email: str) -> Dict:
        """Check which websites an email is registered on using Holehe."""
        try:
            import holehe.core as holehe_core
            import httpx
            import trio
        except ImportError:
            return {"success": False, "error": "holehe not installed", "sites": []}

        try:
            out = []

            async def _run():
                modules = holehe_core.import_submodules("holehe.modules")
                funcs = holehe_core.get_functions(modules)
                async with httpx.AsyncClient(timeout=15) as client:
                    for func in funcs:
                        try:
                            await holehe_core.launch_module(func, email, client, out)
                        except Exception:
                            pass

            trio.run(_run)

            registered = [s for s in out if s.get("exists") is True]
            rate_limited = [s for s in out if s.get("rateLimit") is True]

            sites = [
                {
                    "name": s.get("name", "Unknown"),
                    "exists": s.get("exists", False),
                    "email_recovery": s.get("emailrecovery"),
                    "phone_recovery": s.get("phoneNumber"),
                }
                for s in registered
            ]

            return {
                "success": True,
                "registered_sites": sites,
                "registered_count": len(registered),
                "checked_count": len(out),
                "rate_limited_count": len(rate_limited),
            }
        except Exception as e:
            return {"success": False, "error": str(e), "sites": []}

    # ── 10. Local Reputation Scoring ──────────────────────────────────────────

    def check_email_reputation(self, email: str, domain: str) -> Dict:
        reputation = {"score": 100, "flags": [], "risk_level": "low"}

        disposable_domains = [
            "tempmail.com",
            "guerrillamail.com",
            "10minutemail.com",
            "mailinator.com",
            "throwaway.email",
            "temp-mail.org",
            "yopmail.com",
            "sharklasers.com",
            "guerrillamailblock.com",
            "grr.la",
            "dispostable.com",
            "trashmail.com",
            "fakeinbox.com",
            "maildrop.cc",
            "discard.email",
            "getnada.com",
            "mohmal.com",
            "tempail.com",
            "burnermail.io",
            "harakirimail.com",
        ]

        if domain.lower() in disposable_domains:
            reputation["score"] -= 50
            reputation["flags"].append("Disposable email domain")

        if "+" in email.split("@")[0]:
            reputation["flags"].append("Email alias detected (+ symbol)")

        local = email.split("@")[0]
        if sum(c.isdigit() for c in local) > 5:
            reputation["score"] -= 10
            reputation["flags"].append("Suspicious number pattern in username")

        if len(local) <= 2:
            reputation["score"] -= 15
            reputation["flags"].append("Very short local part")

        if reputation["score"] >= 70:
            reputation["risk_level"] = "low"
        elif reputation["score"] >= 40:
            reputation["risk_level"] = "medium"
        else:
            reputation["risk_level"] = "high"

        return reputation

    # ── Master Profile Method ─────────────────────────────────────────────────

    def profile_email(self, email: str) -> Dict:
        """Complete email profiling — runs all free + available paid checks."""
        print(f"\n[*] Starting email profiling for: {email}")

        results = {
            "email": email,
            "timestamp": datetime.now().isoformat(),
            "valid": False,
            "findings": [],
        }

        # 1. Validate syntax
        print("[*] Validating email syntax...")
        if not self.validate_email_syntax(email):
            results["findings"].append(
                {"type": "validation", "status": "failed", "message": "Invalid email syntax"}
            )
            self.session.close()
            return results

        results["valid"] = True
        results["findings"].append(
            {"type": "validation", "status": "passed", "message": "Email syntax is valid"}
        )

        domain = email.split("@")[1]
        results["domain"] = domain

        # 2. MX records
        print("[*] Checking MX records...")
        mx_info = self.check_mx_records(domain)
        results["mx_records"] = mx_info
        results["findings"].append(
            {
                "type": "mx_records",
                "status": "valid" if mx_info["valid"] else "invalid",
                "message": f"Domain has {mx_info['count']} MX server(s)"
                if mx_info["valid"]
                else "Domain cannot receive emails",
                "details": mx_info,
            }
        )

        # 3. WHOIS
        print("[*] Fetching domain WHOIS...")
        whois_info = self.get_domain_whois(domain)
        results["whois"] = whois_info
        if whois_info["success"]:
            results["findings"].append(
                {
                    "type": "whois",
                    "status": "found",
                    "message": f"Domain registered by {whois_info.get('registrar', 'Unknown')}",
                    "details": whois_info,
                }
            )

        # 4. Gravatar (FREE)
        print("[*] Checking Gravatar profile...")
        gravatar = self.check_gravatar(email)
        results["gravatar"] = gravatar
        if gravatar.get("found"):
            name = gravatar.get("display_name") or gravatar.get("username", "")
            loc = gravatar.get("location", "")
            msg = f"Gravatar profile: {name}"
            if loc:
                msg += f" ({loc})"
            results["findings"].append(
                {
                    "type": "gravatar",
                    "status": "found",
                    "message": msg,
                    "confidence": "high",
                    "details": gravatar,
                }
            )
            print(f"[✓] Gravatar: found profile for {name}")
        else:
            print("[*] Gravatar: no profile found")

        # 5. GitHub commit search (FREE)
        print("[*] Searching GitHub commits...")
        github = self.search_github_commits(email)
        results["github_commits"] = github
        if github.get("found"):
            usernames = github.get("github_usernames", [])
            msg = f"Found in {github['count']} public GitHub commit(s)"
            if usernames:
                msg += f" — usernames: {', '.join(usernames)}"
            results["findings"].append(
                {
                    "type": "github_commits",
                    "status": "found",
                    "message": msg,
                    "confidence": "high",
                    "details": github,
                }
            )
            print(f"[✓] GitHub: {github['count']} commits, users: {usernames}")
        else:
            print("[*] GitHub: no public commits found")

        # 6. EmailRep.io (needs free API key from emailrep.io)
        print("[*] Checking EmailRep.io...")
        emailrep = self.check_emailrep(email, api_key=self.emailrep_key)
        results["emailrep"] = emailrep
        if emailrep.get("success"):
            rep = emailrep.get("reputation", "unknown")
            profiles = emailrep.get("profiles", [])
            leaked = emailrep.get("credentials_leaked", False)
            breach = emailrep.get("data_breach", False)

            msg = f"Reputation: {rep}"
            if profiles:
                msg += f" — profiles: {', '.join(profiles)}"
            if leaked:
                msg += " — CREDENTIALS LEAKED"
            if breach:
                msg += " — DATA BREACH DETECTED"

            results["findings"].append(
                {
                    "type": "emailrep",
                    "status": rep,
                    "message": msg,
                    "confidence": "high" if not emailrep.get("suspicious") else "medium",
                    "details": emailrep,
                }
            )
            print(f"[✓] EmailRep: {rep} reputation, {len(profiles)} profiles")

            # If EmailRep says breach/leaked and we have no HIBP key, this is valuable
            if (leaked or breach) and not self.hibp_api_key:
                results["findings"].append(
                    {
                        "type": "breach",
                        "status": "compromised",
                        "message": "Email found in data breach(es) (via EmailRep)",
                        "confidence": "medium",
                        "severity": "high",
                    }
                )
        else:
            err = emailrep.get("error", "")
            if "Rate limited" in str(err):
                print("[!] EmailRep: rate limited (free tier: ~3/day)")
            else:
                print(f"[!] EmailRep: {err}")

        # 7. HIBP Breaches (PAID)
        print("[*] Checking data breaches (HIBP)...")
        breach_info = self.check_hibp_breaches(email)
        results["breaches"] = breach_info
        if breach_info.get("success") and breach_info.get("count", 0) > 0:
            results["findings"].append(
                {
                    "type": "breach",
                    "status": "compromised",
                    "message": f"Found in {breach_info['count']} data breach(es)!",
                    "confidence": "high",
                    "severity": "high",
                    "details": breach_info,
                }
            )
        elif breach_info.get("success"):
            results["findings"].append(
                {
                    "type": "breach",
                    "status": "clean",
                    "message": "No known data breaches (HIBP)",
                    "confidence": "high",
                }
            )
        elif not self.hibp_api_key:
            results["findings"].append(
                {
                    "type": "breach",
                    "status": "skipped",
                    "message": "HIBP breach check skipped (no API key — $3.50/mo at haveibeenpwned.com/API/Key)",
                    "confidence": "low",
                }
            )

        # 8. HIBP Pastes (PAID)
        print("[*] Checking paste site exposures...")
        paste_info = self.check_paste_exposures(email)
        results["pastes"] = paste_info
        if paste_info.get("success") and paste_info.get("count", 0) > 0:
            results["findings"].append(
                {
                    "type": "paste",
                    "status": "exposed",
                    "message": f"Found in {paste_info['count']} paste(s)!",
                    "confidence": "high",
                    "severity": "medium",
                    "details": paste_info,
                }
            )

        # 9. Holehe — site registration check (FREE)
        print("[*] Checking site registrations (Holehe)...")
        holehe = self.check_holehe(email)
        results["holehe"] = holehe
        if holehe.get("success") and holehe.get("registered_count", 0) > 0:
            sites = holehe.get("registered_sites", [])
            site_names = [s["name"] for s in sites[:15]]
            msg = (
                f"Email registered on {holehe['registered_count']} site(s): {', '.join(site_names)}"
            )
            results["findings"].append(
                {
                    "type": "site_registration",
                    "status": "found",
                    "message": msg,
                    "confidence": "high",
                    "details": holehe,
                }
            )
            print(
                f"[✓] Holehe: registered on {holehe['registered_count']}/{holehe['checked_count']} sites"
            )
        elif holehe.get("success"):
            print(
                f"[*] Holehe: not registered on any of {holehe.get('checked_count', 0)} checked sites"
            )
        else:
            print(f"[!] Holehe: {holehe.get('error', 'failed')}")

        # 10. Local reputation
        print("[*] Analyzing email reputation...")
        reputation = self.check_email_reputation(email, domain)
        results["reputation"] = reputation
        results["findings"].append(
            {
                "type": "reputation",
                "status": reputation["risk_level"],
                "message": f"Reputation score: {reputation['score']}/100 ({reputation['risk_level']} risk)",
                "details": reputation,
            }
        )

        total = len(results["findings"])
        print(
            f"[✓] Email profiling complete! {total} findings from {self._count_sources(results)} sources"
        )

        self.session.close()
        return results

    def _count_sources(self, results: Dict) -> int:
        sources = 0
        if results.get("mx_records", {}).get("valid"):
            sources += 1
        if results.get("whois", {}).get("success"):
            sources += 1
        if results.get("gravatar", {}).get("found"):
            sources += 1
        if results.get("github_commits", {}).get("found"):
            sources += 1
        if results.get("emailrep", {}).get("success"):
            sources += 1
        if results.get("breaches", {}).get("success"):
            sources += 1
        if results.get("holehe", {}).get("success"):
            sources += 1
        sources += 1  # reputation always runs
        return sources
