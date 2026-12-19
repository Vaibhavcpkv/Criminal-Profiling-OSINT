# modules/phone_profiler.py

"""
Enhanced Phone OSINT Profiler v2.0
Phases: phonenumbers parsing → Numverify → IPQualityScore → social verification
        → CallerID aggregation → HLR lookup → web mentions
"""

import re

import phonenumbers
import requests
from phonenumbers import carrier, geocoder, timezone

from utils.web_search import search_web_mentions

try:
    from config.settings import IPQS_API_KEY, NUMVERIFY_API_KEY, REQUEST_TIMEOUT
except ImportError:
    REQUEST_TIMEOUT = 30
    NUMVERIFY_API_KEY = ""
    IPQS_API_KEY = ""


def reinit():
    """Re-read API keys after settings are saved (hot-reload)."""
    global NUMVERIFY_API_KEY, IPQS_API_KEY
    try:
        from config.settings import NUMVERIFY_API_KEY as _nv

        NUMVERIFY_API_KEY = _nv
    except ImportError:
        pass
    try:
        from config.settings import IPQS_API_KEY as _ipqs

        IPQS_API_KEY = _ipqs
    except ImportError:
        pass


def profile_phone(phone_number: str, progress_cb=None) -> list:
    """
    Enhanced phone OSINT profiler.

    Returns a list[dict] of individual findings (consistent with module pattern).
    Each dict has: type, value, source_name, source_url, confidence, extra_json.

    Also returns auth error sentinels as single-item dicts if API auth fails.

    Args:
        phone_number: Raw phone number input
        progress_cb:  Optional callable(str) for progress logging to terminal
    """

    def _log(msg):
        if progress_cb:
            progress_cb(msg)

    findings = []

    try:
        # ── Phase 1: Parse & normalize ───────────────────────────────────
        _log("[+] Parsing phone number...")
        parsed = _smart_parse(phone_number)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        natl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
        cc = f"+{parsed.country_code}"
        local = str(parsed.national_number)
        region_code = phonenumbers.region_code_for_number(parsed)

        _log(f"    Parsed: {intl} (region={region_code})")

        # Normalization findings
        findings.append(_f("phone_international", intl, "Normalization", confidence="high"))
        findings.append(_f("phone_e164", e164, "Normalization", confidence="high"))
        findings.append(_f("phone_country_code", cc, "Normalization", confidence="high"))
        findings.append(_f("phone_local", local, "Normalization", confidence="high"))

        # ── Validity ─────────────────────────────────────────────────────
        _log("[+] Checking number validity...")
        ntype = phonenumbers.number_type(parsed)
        is_valid = phonenumbers.is_valid_number(parsed)
        is_possible = phonenumbers.is_possible_number(parsed)
        type_name = _type_name(ntype)

        validity_text = f"Valid: {is_valid} | Possible: {is_possible} | Type: {type_name}"
        findings.append(
            _f(
                "phone_validity",
                validity_text,
                "Phone Profiler",
                confidence="high",
                extra={
                    "is_valid": is_valid,
                    "is_possible": is_possible,
                    "number_type": ntype,
                    "type_name": type_name,
                },
            )
        )

        # ── Carrier (local phonenumbers lib) ─────────────────────────────
        _log("[+] Looking up carrier info...")
        carrier_name = carrier.name_for_number(parsed, "en") or "Unknown"
        findings.append(_f("phone_carrier", carrier_name, "Carrier Lookup", confidence="medium"))
        findings.append(_f("phone_type", type_name, "Number Type", confidence="medium"))

        # ── Location (local phonenumbers lib) ─────────────────────────────
        _log("[+] Resolving geolocation...")
        region = geocoder.description_for_number(parsed, "en") or "Unknown"
        findings.append(
            _f(
                "phone_region",
                region,
                "Geolocation",
                confidence="medium",
                extra={"country_code": region_code},
            )
        )
        findings.append(_f("phone_country", region_code, "Geolocation", confidence="high"))

        # ── Timezone ──────────────────────────────────────────────────────
        _log("[+] Resolving timezone...")
        tzs = list(timezone.time_zones_for_number(parsed))
        primary_tz = tzs[0] if tzs else "Unknown"
        findings.append(
            _f(
                "phone_timezone",
                primary_tz,
                "Timezone Lookup",
                confidence="medium",
                extra={"all_timezones": tzs},
            )
        )

        # ── Numverify API enrichment ──────────────────────────────────────
        if NUMVERIFY_API_KEY:
            _log("[+] Querying Numverify API (carrier + location enrichment)...")
            nv = _numverify_lookup(e164, NUMVERIFY_API_KEY)
            if nv.get("_auth_error"):
                _log("[!] Numverify: authentication failed (invalid API key)")
                findings.append({"_numverify_auth_error": True})
            elif nv:
                if nv.get("carrier"):
                    findings.append(
                        _f(
                            "phone_carrier",
                            f"{nv['carrier']} (Numverify)",
                            "Phone Intelligence",
                            confidence="high",
                        )
                    )
                if nv.get("line_type"):
                    findings.append(
                        _f(
                            "phone_type",
                            f"{nv['line_type']} (Numverify)",
                            "Phone Intelligence",
                            confidence="high",
                        )
                    )
                if nv.get("location"):
                    findings.append(
                        _f(
                            "phone_region",
                            f"{nv['location']} (Numverify)",
                            "Phone Intelligence",
                            confidence="high",
                        )
                    )
                _log(
                    f"    Numverify: carrier={nv.get('carrier', '?')}, type={nv.get('line_type', '?')}"
                )
            else:
                _log("    Numverify: no data returned")
        else:
            _log("[-] Numverify: skipped (no API key)")

        # ── IPQualityScore API (fraud scoring, VoIP, disposable, HLR) ────
        if IPQS_API_KEY:
            _log("[+] Querying IPQualityScore API (fraud score, VoIP, HLR)...")
            ipqs = _ipqs_lookup(e164, IPQS_API_KEY)
            if ipqs.get("_auth_error"):
                _log("[!] IPQS: authentication failed (invalid API key)")
                findings.append({"_ipqs_auth_error": True})
            elif ipqs:
                # Fraud score
                fraud_score = ipqs.get("fraud_score")
                if fraud_score is not None:
                    risk = (
                        "high" if fraud_score >= 75 else ("medium" if fraud_score >= 40 else "low")
                    )
                    findings.append(
                        _f(
                            "phone_fraud_score",
                            f"Fraud Score: {fraud_score}/100 ({risk} risk)",
                            "Phone Intelligence",
                            confidence="high",
                            extra={"fraud_score": fraud_score, "risk_level": risk},
                        )
                    )
                    _log(f"    IPQS fraud score: {fraud_score}/100 ({risk} risk)")

                # VoIP detection
                is_voip = ipqs.get("VOIP")
                if is_voip is not None:
                    findings.append(
                        _f(
                            "phone_voip",
                            f"VoIP: {'Yes' if is_voip else 'No'}",
                            "Phone Intelligence",
                            confidence="high",
                            extra={"is_voip": is_voip},
                        )
                    )
                    if is_voip:
                        _log("    IPQS: VoIP number detected")

                # Disposable / prepaid detection
                is_prepaid = ipqs.get("prepaid")
                if is_prepaid is not None:
                    findings.append(
                        _f(
                            "phone_prepaid",
                            f"Prepaid: {'Yes' if is_prepaid else 'No'}",
                            "Phone Intelligence",
                            confidence="high",
                            extra={"is_prepaid": is_prepaid},
                        )
                    )

                # Active status
                is_active = ipqs.get("active")
                if is_active is not None:
                    findings.append(
                        _f(
                            "phone_active",
                            f"Active: {'Yes' if is_active else 'No'}",
                            "Phone Intelligence",
                            confidence="high",
                            extra={"is_active": is_active},
                        )
                    )
                    _log(f"    IPQS active: {is_active}")

                # Carrier from IPQS (often more accurate)
                ipqs_carrier = ipqs.get("carrier")
                if ipqs_carrier:
                    findings.append(
                        _f(
                            "phone_carrier",
                            f"{ipqs_carrier} (IPQS)",
                            "Phone Intelligence",
                            confidence="high",
                        )
                    )

                # Name (if available — paid tier)
                ipqs_name = ipqs.get("name", "")
                if ipqs_name and ipqs_name.lower() not in ("n/a", "unknown", ""):
                    findings.append(
                        _f(
                            "phone_owner",
                            f"Owner: {ipqs_name} (IPQS)",
                            "Phone Intelligence",
                            confidence="medium",
                            extra={"source": "ipqs"},
                        )
                    )
                    _log(f"    IPQS owner name: {ipqs_name}")

                # Line type from IPQS
                ipqs_line = ipqs.get("line_type", "")
                if ipqs_line:
                    findings.append(
                        _f(
                            "phone_type",
                            f"{ipqs_line} (IPQS)",
                            "Phone Intelligence",
                            confidence="high",
                        )
                    )

                # Leaked / recent abuse
                leaked = ipqs.get("leaked")
                if leaked:
                    findings.append(
                        _f(
                            "phone_leaked",
                            "Number found in data leaks (IPQS)",
                            "Phone Intelligence",
                            confidence="high",
                            extra={"leaked": True},
                        )
                    )
                    _log("    IPQS: number found in data leaks!")

                # HLR lookup — active/reachable/ported/roaming
                is_risky = ipqs.get("risky")
                do_not_call = ipqs.get("do_not_call")
                spammer = ipqs.get("spammer")

                hlr_parts = []
                if is_risky is not None:
                    hlr_parts.append(f"Risky: {'Yes' if is_risky else 'No'}")
                if do_not_call is not None:
                    hlr_parts.append(f"Do-Not-Call: {'Yes' if do_not_call else 'No'}")
                if spammer is not None:
                    hlr_parts.append(f"Spammer: {'Yes' if spammer else 'No'}")

                if hlr_parts:
                    findings.append(
                        _f(
                            "phone_hlr",
                            " | ".join(hlr_parts),
                            "Phone Intelligence",
                            confidence="high",
                            extra={
                                "risky": is_risky,
                                "do_not_call": do_not_call,
                                "spammer": spammer,
                            },
                        )
                    )
                    _log(f"    IPQS HLR: {' | '.join(hlr_parts)}")

                # Country from IPQS
                ipqs_country = ipqs.get("country")
                if ipqs_country:
                    findings.append(
                        _f(
                            "phone_country",
                            f"{ipqs_country} (IPQS)",
                            "Phone Intelligence",
                            confidence="high",
                        )
                    )

                # Region / city from IPQS
                ipqs_region = ipqs.get("region", "")
                ipqs_city = ipqs.get("city", "")
                if ipqs_city or ipqs_region:
                    loc_str = ", ".join(filter(None, [ipqs_city, ipqs_region]))
                    findings.append(
                        _f(
                            "phone_region",
                            f"{loc_str} (IPQS)",
                            "Phone Intelligence",
                            confidence="high",
                        )
                    )

                # Timezone from IPQS
                ipqs_tz = ipqs.get("timezone", "")
                if ipqs_tz:
                    findings.append(
                        _f(
                            "phone_timezone",
                            f"{ipqs_tz} (IPQS)",
                            "Phone Intelligence",
                            confidence="high",
                        )
                    )

                _log(
                    f"    IPQS enrichment complete ({len([k for k in ipqs if ipqs[k]])} data points)"
                )
            else:
                _log("    IPQS: no data returned")
        else:
            _log("[-] IPQS: skipped (no API key)")

        # ── Social media verification ─────────────────────────────────────
        e164_raw = e164.replace("+", "")

        # WhatsApp existence check (wa.me redirect)
        _log("[+] Checking WhatsApp existence...")
        wa_result = _check_whatsapp(e164_raw)
        if wa_result:
            findings.append(
                _f(
                    "phone_social_hint",
                    f"WhatsApp: {wa_result['url']}",
                    "WhatsApp",
                    source_url=wa_result["url"],
                    confidence=wa_result.get("confidence", "medium"),
                    extra={"platform": "WhatsApp", "verified": wa_result.get("verified", False)},
                )
            )
            _log(f"    WhatsApp: {'verified' if wa_result.get('verified') else 'link generated'}")
        else:
            findings.append(
                _f(
                    "phone_social_hint",
                    f"WhatsApp: https://wa.me/{e164_raw}",
                    "WhatsApp",
                    source_url=f"https://wa.me/{e164_raw}",
                    confidence="low",
                    extra={"platform": "WhatsApp", "verified": False},
                )
            )

        # Telegram check
        _log("[+] Checking Telegram presence...")
        tg_result = _check_telegram(e164_raw)
        if tg_result:
            findings.append(
                _f(
                    "phone_social_hint",
                    f"Telegram: {tg_result['url']}",
                    "Telegram",
                    source_url=tg_result["url"],
                    confidence=tg_result.get("confidence", "medium"),
                    extra={"platform": "Telegram", "verified": tg_result.get("verified", False)},
                )
            )
            _log(f"    Telegram: {'verified' if tg_result.get('verified') else 'link generated'}")
        else:
            findings.append(
                _f(
                    "phone_social_hint",
                    f"Telegram: https://t.me/+{e164_raw}",
                    "Telegram",
                    source_url=f"https://t.me/+{e164_raw}",
                    confidence="low",
                    extra={"platform": "Telegram", "verified": False},
                )
            )

        # Truecaller link
        _log("[+] Generating Truecaller lookup link...")
        tc_region = region_code.lower() if region_code else "in"
        tc_url = f"https://www.truecaller.com/search/{tc_region}/{local}"
        findings.append(
            _f(
                "phone_social_hint",
                f"Truecaller: {tc_url}",
                "Truecaller",
                source_url=tc_url,
                confidence="medium",
                extra={"platform": "Truecaller"},
            )
        )

        # ── CallerID / owner name aggregation ─────────────────────────────
        _log("[+] Searching for owner name (CallerID aggregation)...")
        owner_name = _websearch_name(e164)
        if owner_name:
            findings.append(
                _f(
                    "phone_owner",
                    f"Owner: {owner_name} (Web CallerID)",
                    "Phone Profiler",
                    confidence="medium",
                    extra={"source": "web_callerid", "name": owner_name},
                )
            )
            _log(f"    Owner name found: {owner_name}")
        else:
            _log("    No owner name found via web search")

        # ── Comprehensive summary report ──────────────────────────────────
        _log("[+] Building phone intelligence summary...")
        summary = _build_summary(
            findings, intl, is_valid, type_name, carrier_name, region, primary_tz, owner_name
        )
        findings.append(_f("phone_summary", summary, "Phone Intelligence", confidence="high"))

        _log("[+] Phone profiling complete.")

    except phonenumbers.NumberParseException as e:
        _log(f"[X] Phone parse error: {e}")
        findings.append({"error": f"Could not parse phone number: {e}"})
    except Exception as e:
        _log(f"[X] Phone profiling error: {e}")
        findings.append({"error": f"Phone profiling error: {e}"})

    return findings


# ── Finding dict helper ──────────────────────────────────────────────────────


def _f(
    ftype: str,
    value: str,
    source_name: str,
    source_url: str = "",
    confidence: str = "low",
    extra: dict = None,
) -> dict:
    """Build a consistent finding dict."""
    return {
        "type": ftype,
        "value": value,
        "source_name": source_name,
        "source_url": source_url,
        "confidence": confidence,
        "extra_json": extra or {},
    }


# ── Smart phone number parsing ───────────────────────────────────────────────


def _smart_parse(phone_number: str):
    """Parse phone number with smart region detection.
    Supports: India (+91), US (+1), UK (+44), Australia (+61), Germany (+49)."""
    # First try parsing as-is (for international format like +91...)
    try:
        parsed = phonenumbers.parse(phone_number, None)
        if phonenumbers.is_possible_number(parsed):
            return parsed
    except phonenumbers.NumberParseException:
        pass

    # Strip to digits only
    clean = re.sub(r"\D", "", phone_number)

    # Indian 10-digit mobile (starts with 6-9)
    if len(clean) == 10 and clean[0] in "6789":
        return phonenumbers.parse(f"+91{clean}", "IN")

    # Indian 11-digit with leading 0
    if len(clean) == 11 and clean[0] == "0" and clean[1] in "6789":
        return phonenumbers.parse(f"+91{clean[1:]}", "IN")

    # Indian 12-digit starting with 91
    if len(clean) == 12 and clean[:2] == "91" and clean[2] in "6789":
        return phonenumbers.parse(f"+{clean}", "IN")

    # US/Canada 10-digit (starts with 2-9)
    if len(clean) == 10 and clean[0] in "23456789":
        try:
            parsed = phonenumbers.parse(f"+1{clean}", "US")
            if phonenumbers.is_valid_number(parsed):
                return parsed
        except phonenumbers.NumberParseException:
            pass

    # US 11-digit starting with 1
    if len(clean) == 11 and clean[0] == "1":
        try:
            parsed = phonenumbers.parse(f"+{clean}", "US")
            if phonenumbers.is_valid_number(parsed):
                return parsed
        except phonenumbers.NumberParseException:
            pass

    # UK 11-digit starting with 0
    if len(clean) == 11 and clean[0] == "0" and clean[1] in "1237":
        try:
            parsed = phonenumbers.parse(f"+44{clean[1:]}", "GB")
            if phonenumbers.is_possible_number(parsed):
                return parsed
        except phonenumbers.NumberParseException:
            pass

    # UK 12-digit starting with 44
    if len(clean) == 12 and clean[:2] == "44":
        try:
            parsed = phonenumbers.parse(f"+{clean}", "GB")
            if phonenumbers.is_possible_number(parsed):
                return parsed
        except phonenumbers.NumberParseException:
            pass

    # Australia 10-digit starting with 0
    if len(clean) == 10 and clean[0] == "0" and clean[1] == "4":
        try:
            parsed = phonenumbers.parse(f"+61{clean[1:]}", "AU")
            if phonenumbers.is_possible_number(parsed):
                return parsed
        except phonenumbers.NumberParseException:
            pass

    # Germany 11-12 digit starting with 0
    if len(clean) in (11, 12) and clean[0] == "0" and clean[1] == "1":
        try:
            parsed = phonenumbers.parse(f"+49{clean[1:]}", "DE")
            if phonenumbers.is_possible_number(parsed):
                return parsed
        except phonenumbers.NumberParseException:
            pass

    # Generic: try with IN as default region
    try:
        parsed = phonenumbers.parse(phone_number, "IN")
        if phonenumbers.is_possible_number(parsed):
            return parsed
    except phonenumbers.NumberParseException:
        pass

    # Try US
    try:
        parsed = phonenumbers.parse(phone_number, "US")
        if phonenumbers.is_possible_number(parsed):
            return parsed
    except phonenumbers.NumberParseException:
        pass

    # Try UK
    try:
        parsed = phonenumbers.parse(phone_number, "GB")
        if phonenumbers.is_possible_number(parsed):
            return parsed
    except phonenumbers.NumberParseException:
        pass

    # Final fallback — will raise if still invalid
    return phonenumbers.parse(f"+{clean}" if clean else phone_number, None)


# ── API lookup functions ─────────────────────────────────────────────────────


def _numverify_lookup(e164: str, api_key: str) -> dict:
    """
    Call Numverify free-tier API for live carrier + location enrichment.
    Free tier: HTTP only, 100 requests/month.
    Returns _auth_error sentinel on 401/403 or invalid key error codes.
    """
    number_clean = e164.lstrip("+")
    url = f"http://apilayer.net/api/validate?access_key={api_key}&number={number_clean}&format=1"
    try:
        r = requests.get(url, timeout=min(REQUEST_TIMEOUT, 8))  # nosec B113
        if r.status_code in (401, 403):
            return {"_auth_error": True}
        if r.status_code != 200:
            return {}
        data = r.json()
        # Numverify returns {"success": false, "error": {"code": 101}} for invalid key
        if not data.get("success", True) and data.get("error", {}).get("code") in (101, 102, 103):
            return {"_auth_error": True}
        if not data.get("valid"):
            return {}
        return {
            "carrier": data.get("carrier", ""),
            "line_type": data.get("line_type", ""),
            "location": data.get("location", ""),
        }
    except Exception:
        return {}


def _ipqs_lookup(e164: str, api_key: str) -> dict:
    """
    Call IPQualityScore Phone Reputation API.
    Free tier: ~200 requests/month, returns 20+ data points.
    Returns _auth_error sentinel on 401/403 or invalid key response.

    Docs: https://www.ipqualityscore.com/documentation/phone-number-validation-api/overview
    """
    number_clean = e164.lstrip("+")
    url = f"https://ipqualityscore.com/api/json/phone/{api_key}/{number_clean}"
    try:
        r = requests.get(url, timeout=min(REQUEST_TIMEOUT, 10))  # nosec B113
        if r.status_code in (401, 403):
            return {"_auth_error": True}
        if r.status_code != 200:
            return {}
        data = r.json()
        # IPQS returns {"success": false, "message": "..."} for invalid keys
        if not data.get("success", True):
            msg = (data.get("message") or "").lower()
            if "key" in msg or "auth" in msg or "invalid" in msg or "unauthorized" in msg:
                return {"_auth_error": True}
            return {}
        return data
    except Exception:
        return {}


# ── Social media verification ────────────────────────────────────────────────


def _check_whatsapp(e164_raw: str) -> dict:
    """
    Check WhatsApp existence via wa.me redirect probe.
    Returns dict with url/confidence/verified or None.
    """
    url = f"https://wa.me/{e164_raw}"
    try:
        r = requests.head(url, timeout=5, allow_redirects=True)
        # wa.me always redirects to web.whatsapp.com/send — if status is 200/302
        # the link is valid (doesn't mean account exists, but link works)
        if r.status_code in (200, 301, 302):
            return {"url": url, "confidence": "medium", "verified": False}
    except Exception:
        pass
    return {"url": url, "confidence": "low", "verified": False}


def _check_telegram(e164_raw: str) -> dict:
    """
    Check Telegram presence via t.me/+ redirect probe.
    Returns dict with url/confidence/verified or None.
    """
    url = f"https://t.me/+{e164_raw}"
    try:
        r = requests.get(
            url, timeout=5, allow_redirects=False, headers={"User-Agent": "Mozilla/5.0"}
        )
        # t.me returns 200 for valid pages, 302 for redirects
        if r.status_code == 200:
            body = r.text[:2000].lower()
            # If page contains "tgme_page_title" it's a real profile
            if "tgme_page" in body or "tg://resolve" in body:
                return {"url": url, "confidence": "medium", "verified": True}
        return {"url": url, "confidence": "low", "verified": False}
    except Exception:
        return {"url": url, "confidence": "low", "verified": False}


# ── CallerID / owner name search ─────────────────────────────────────────────


def _websearch_name(e164: str) -> str:
    """
    Search DuckDuckGo with caller-ID focused queries and extract an owner name
    from result snippets. Uses two targeted queries to maximise hit rate on
    caller-ID lookup sites (Truecaller, shouldianswer, callerinfo, sync.me).
    """
    try:
        _parsed = phonenumbers.parse(e164)
        intl_fmt = phonenumbers.format_number(_parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        natl_fmt = phonenumbers.format_number(_parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    except Exception:
        intl_fmt = e164
        natl_fmt = e164

    queries = [
        f'"{intl_fmt}" caller name',
        f'"{natl_fmt}" "registered to"',
    ]

    _name_patterns = [
        r"(?:registered to|caller(?:\s+is)?|owner|belongs to|identified as|name\s*[:\-])\s*([A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+)+)",
        r"^([A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+){1,3})\s*[-\u2013|•]",
        r"([A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+){1,3})(?:'s?\s+(?:phone|number|mobile|contact|cell))",
        r"(?:this number belongs to|this is|called by)\s+([A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+)+)",
    ]
    _skip = {
        "phone",
        "number",
        "mobile",
        "caller",
        "unknown",
        "private",
        "service",
        "support",
        "customer",
        "helpline",
        "missed",
    }

    for query in queries:
        try:
            results = search_web_mentions(query, max_pages=1)
        except Exception:
            continue
        for hit in results[:8]:
            text = ((hit.get("title") or "") + " " + (hit.get("snippet") or "")).strip()
            for pat in _name_patterns:
                m = re.search(pat, text, re.IGNORECASE)
                if m:
                    candidate = m.group(1).strip()
                    words = candidate.split()
                    if (
                        2 <= len(words) <= 4
                        and not any(c.isdigit() for c in candidate)
                        and all(re.match(r"^[A-Za-z'\-\.]+$", w) for w in words)
                        and not any(w.lower() in _skip for w in words)
                    ):
                        return candidate
    return ""


# ── Web mentions ─────────────────────────────────────────────────────────────

# ── Summary builder ──────────────────────────────────────────────────────────


def _build_summary(
    findings: list,
    intl: str,
    is_valid: bool,
    type_name: str,
    carrier_name: str,
    region: str,
    timezone_str: str,
    owner_name: str,
) -> str:
    """Build a comprehensive phone intelligence summary from all findings."""
    lines = []
    lines.append(f"Phone: {intl}")
    lines.append(f"Valid: {is_valid} | Type: {type_name}")
    lines.append(f"Carrier: {carrier_name}")
    lines.append(f"Region: {region}")
    lines.append(f"Timezone: {timezone_str}")
    if owner_name:
        lines.append(f"Owner: {owner_name}")

    # Extract IPQS findings for summary
    for f in findings:
        if f.get("type") == "phone_fraud_score":
            extra = f.get("extra_json", {})
            lines.append(
                f"Fraud Score: {extra.get('fraud_score', '?')}/100 ({extra.get('risk_level', '?')} risk)"
            )
        elif f.get("type") == "phone_voip" and f.get("extra_json", {}).get("is_voip"):
            lines.append("VoIP: Yes (virtual number)")
        elif f.get("type") == "phone_leaked" and f.get("extra_json", {}).get("leaked"):
            lines.append("LEAKED: Number found in data breaches!")
        elif f.get("type") == "phone_active":
            lines.append(f"Active: {f.get('extra_json', {}).get('is_active', '?')}")

    # Social verification
    social_count = sum(
        1
        for f in findings
        if f.get("type") == "phone_social_hint" and f.get("extra_json", {}).get("verified")
    )
    if social_count:
        lines.append(f"Verified Social Accounts: {social_count}")

    return "\n".join(lines)


# ── Helpers ──────────────────────────────────────────────────────────────────


def _type_name(ntype: int) -> str:
    names = {
        0: "Fixed line",
        1: "Mobile",
        2: "Fixed line or mobile",
        3: "Toll free",
        4: "Premium rate",
        5: "Shared cost",
        6: "VoIP",
        7: "Personal number",
        8: "Pager",
        9: "UAN",
        10: "Voicemail",
        27: "Unknown",
    }
    return names.get(ntype, "Unknown")
