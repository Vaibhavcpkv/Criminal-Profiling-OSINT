# core/worker.py

"""
Central scan orchestrator.
Triages identifier type, dispatches to scraper modules, writes findings to DB,
and optionally performs auto-discovery on found entities.
"""

import configparser
import importlib
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import unquote

from PyQt6.QtCore import QObject, pyqtSignal

from app.db import SessionLocal
from app.models import Finding, Suspect
from modules.dark_web_checker import check_dark_web_mentions
from modules.email_profiler import EmailProfiler
from modules.entity_extractor import extract_from_findings
from modules.github_scraper import scrape_github_user
from modules.phone_profiler import profile_phone as _profile_phone_raw
from modules.reddit_scraper import scrape_reddit_user
from modules.sherlock.sherlock_service import run_sherlock
from modules.twitter_scraper import scrape_twitter_profile
from utils.logger import (
    log_error,
    log_info,
    log_scan_complete,
    log_scan_start,
    log_warning,
)
from utils.web_search import search_web_mentions

try:
    from config import settings as _settings
except ImportError:
    _settings = None


def _cfg(name, default=None):
    """Read a setting from the config module at call time (supports hot reload)."""
    if _settings is None:
        return default
    return getattr(_settings, name, default)


# ── API Key Recovery System ──────────────────────────────────────────────────

# Callback set by main_window.py's _ApiKeyBridge.
# Signature: api_key_callback(info: dict) -> ("retry"|"skip", {(section,key): value})
api_key_callback = None

# Registry: module → list of (display_name, config_section, config_key, settings_attr)
API_KEY_REGISTRY = {
    "Reddit": [
        ("Reddit Client ID", "REDDIT_API", "client_id", "REDDIT_CLIENT_ID"),
        ("Reddit Client Secret", "REDDIT_API", "client_secret", "REDDIT_CLIENT_SECRET"),
    ],
    "GitHub": [
        ("GitHub Token", "GITHUB_API", "token", "GITHUB_TOKEN"),
    ],
    "HIBP": [
        ("HIBP API Key", "API_KEYS", "hibp_api_key", "HIBP_API_KEY"),
    ],
    "EmailRep": [
        ("EmailRep API Key", "API_KEYS", "emailrep_api_key", "EMAILREP_API_KEY"),
    ],
    "IntelX": [
        ("IntelX API Key", "API_KEYS", "intelx_api_key", "INTELX_API_KEY"),
    ],
    "Shodan": [
        ("Shodan API Key", "API_KEYS", "shodan_api_key", "SHODAN_API_KEY"),
    ],
    "ipinfo": [
        ("ipinfo.io Token", "API_KEYS", "ipinfo_token", "IPINFO_TOKEN"),
    ],
    "Bing": [
        ("Bing API Key", "API_KEYS", "bing_api_key", "BING_API_KEY"),
    ],
    "LinkedIn": [
        (
            "LinkedIn Session Cookie (li_at)",
            "LINKEDIN_API",
            "session_cookie",
            "LINKEDIN_SESSION_COOKIE",
        ),
    ],
    "Numverify": [
        ("Numverify API Key", "API_KEYS", "numverify_api_key", "NUMVERIFY_API_KEY"),
    ],
    "IPQS": [
        ("IPQualityScore API Key", "API_KEYS", "ipqs_api_key", "IPQS_API_KEY"),
    ],
    "AbuseIPDB": [
        ("AbuseIPDB API Key", "API_KEYS", "abuseipdb_api_key", "ABUSEIPDB_API_KEY"),
    ],
    "Brave Search": [
        ("Brave Search API Key", "API_KEYS", "brave_api_key", "BRAVE_API_KEY"),
    ],
    # Image Recon engines
    "Google Lens (SerpApi)": [
        ("SerpApi API Key", "IMAGE_RECON", "serpapi_api_key", "SERPAPI_API_KEY"),
    ],
    "TinEye": [
        ("TinEye API Key", "IMAGE_RECON", "tineye_api_key", "TINEYE_API_KEY"),
    ],
    "Google Vision": [
        (
            "Google Vision Credentials Path",
            "IMAGE_RECON",
            "google_vision_credentials_path",
            "GOOGLE_VISION_CREDENTIALS_PATH",
        ),
    ],
    "Yandex Images (SerpApi)": [
        ("SerpApi API Key", "IMAGE_RECON", "serpapi_api_key", "SERPAPI_API_KEY"),
    ],
}

_DETAIL_HINTS = {
    "Reddit": "Get free credentials at reddit.com/prefs/apps (create a 'script' app).",
    "GitHub": "Generate a free token at github.com → Settings → Developer Settings → Personal Access Tokens.",
    "HIBP": "Get a key at haveibeenpwned.com/API/Key ($3.50/month).",
    "EmailRep": "Request a free key at emailrep.io.",
    "IntelX": "Get a key at intelx.io (free tier available).",
    "Shodan": "Get a free key at account.shodan.io.",
    "ipinfo": "Get a free token at ipinfo.io/signup.",
    "Bing": "Create a free Bing Search resource at portal.azure.com.",
    "LinkedIn": "Log in to linkedin.com → open DevTools (F12) → Application → Cookies → copy the 'li_at' value.",
    "Numverify": "Get a free key at numverify.com/product — 100 lookups/month on free tier.",
    "IPQS": "Get a free key at ipqualityscore.com/create-account — ~200 lookups/month on free tier.",
    "AbuseIPDB": "Get a free key at abuseipdb.com — 1000 lookups/day on free tier.",
    "Brave Search": "Get a free API key at brave.com/search/api/ — 2000 queries/month on free tier.",
    "Google Lens (SerpApi)": "Get a free/paid key at serpapi.com — ~100 free calls/month on free tier.",
    "TinEye": "Get a key at services.tineye.com — paid subscription required.",
    "Google Vision": "Create a GCP service account at console.cloud.google.com, enable Vision API, download the JSON key.",
    "Yandex Images (SerpApi)": "Uses the same SerpApi key as Google Lens — get it at serpapi.com.",
}

# Module name → Python module path for reinit() after key recovery.
# Single source of truth — referenced by _try_api_recovery,
# _try_api_recovery_parallel, and _preflight_validate_keys.
_REINIT_MAP = {
    "Reddit": "modules.reddit_scraper",
    "GitHub": "modules.github_scraper",
    "HIBP": "modules.breach_aggregator",
    "IntelX": "modules.breach_aggregator",
    "Shodan": "modules.ip_profiler",
    "ipinfo": "modules.ip_profiler",
    "Bing": "modules.pastebin_scanner",
    "IntelX Paste": "modules.pastebin_scanner",
    "Numverify": "modules.phone_profiler",
    "IPQS": "modules.phone_profiler",
    "AbuseIPDB": "modules.ip_profiler",
    "Brave Search": "utils.web_search",
    "LinkedIn": "modules.linkedin_scraper",
    "EmailRep": "modules.email_profiler",
}


def _save_keys_to_config(keys: dict):
    """Write API keys to config.ini. keys = {(section, key): value, ...}"""
    config_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config.ini")
    cfg = configparser.ConfigParser()
    if os.path.exists(config_path):
        cfg.read(config_path, encoding="utf-8")
    for (section, key), value in keys.items():
        if not cfg.has_section(section):
            cfg.add_section(section)
        cfg.set(section, key, value)
    with open(config_path, "w", encoding="utf-8") as f:
        cfg.write(f)


def _request_api_key(module_name: str, reason: str, detail: str = "") -> str:
    """Request API key fix from the user via GUI popup.
    Returns 'retry' (keys saved + settings reloaded) or 'skip'."""
    if api_key_callback is None:
        return "skip"

    reg = API_KEY_REGISTRY.get(module_name, [])
    keys_info = []
    for display_name, section, key, settings_attr in reg:
        current = _cfg(settings_attr, "") or ""
        keys_info.append((display_name, section, key, current))

    if not keys_info:
        return "skip"

    info = {
        "module": module_name,
        "reason": reason,
        "detail": detail or _DETAIL_HINTS.get(module_name, ""),
        "keys": keys_info,
    }
    action, new_keys = api_key_callback(info)

    if action == "retry" and new_keys:
        _save_keys_to_config(new_keys)
        from config.settings import reload_settings

        reload_settings()
        return "retry"
    return "skip"


class Worker(QObject):
    progress = pyqtSignal(str)
    module_status = pyqtSignal(str, str, str)  # (module_name, status, msg)
    results_ready = pyqtSignal(dict)
    finished = pyqtSignal()

    def __init__(self, db_manager=None):
        super().__init__()
        self.db_manager = db_manager
        self._stop_flag = False
        # ── Parallel scan infrastructure ──────────────────────────────────────
        # Per-key recovery deduplication: first thread that hits an auth failure
        # for a given key shows the dialog; all others wait and auto-retry.
        self._key_recovery_events: dict = {}  # settings_attr → threading.Event
        self._key_recovery_outcomes: dict = {}  # settings_attr → "retry"/"skip"
        self._key_event_lock = threading.Lock()
        # Limit concurrent Selenium/Chrome instances to avoid excessive RAM usage
        self._selenium_semaphore = threading.Semaphore(2)
        # Serialise the check-then-insert in _add_finding to prevent duplicate
        # findings when multiple module threads write concurrently
        self._db_write_lock = threading.Lock()
        # Per-scan module execution audit (status, detail, duration_s)
        self._module_audit: dict[str, dict] = {}
        self._module_audit_lock = threading.Lock()

    def _should_stop(self) -> bool:
        return self._stop_flag

    # ──────────────────────────── DB helpers ────────────────────────────────── #

    def _create_suspect(
        self,
        input_type: str,
        input_value: str,
        discovered_from: int = None,
        depth: int = 0,
        batch_id: int | None = None,
    ) -> int:
        db = SessionLocal()
        try:
            s = Suspect(
                input_type=input_type,
                input_value=input_value,
                created_at=datetime.now(),
                scan_date=datetime.now(),
                discovered_from=discovered_from,
                depth=depth,
                batch_id=batch_id,
            )
            db.add(s)
            db.commit()
            db.refresh(s)
            return s.id
        except Exception as e:
            db.rollback()
            self.progress.emit(f"[X] DB error creating suspect: {e}")
            raise
        finally:
            db.close()

    def _add_finding(
        self,
        suspect_id: int,
        ftype: str,
        value: str,
        source_url: str = "",
        source_name: str = "",
        confidence: str = "low",
        extra: dict = None,
        custom_timestamp: datetime = None,
    ):
        # _db_write_lock serialises the exists-check + insert pair so that two
        # parallel module threads cannot both pass the duplicate check and then
        # both insert the same finding.
        with self._db_write_lock:
            db = SessionLocal()
            try:
                # Skip duplicates
                exists = (
                    db.query(Finding.id)
                    .filter(
                        Finding.suspect_id == suspect_id,
                        Finding.type == ftype,
                        Finding.value == (value or ""),
                    )
                    .first()
                )
                if exists:
                    return

                f = Finding(
                    suspect_id=suspect_id,
                    type=ftype,
                    value=(value or "")[:2000],
                    source_url=source_url or "",
                    source_name=source_name or "",
                    confidence=confidence,
                    captured_at=custom_timestamp or datetime.now(),
                    extra_json=extra or {},
                )
                db.add(f)
                db.commit()
            except Exception as e:
                db.rollback()
                self.progress.emit(f"[X] DB error adding finding ({ftype}): {e}")
            finally:
                db.close()

    def _rate_limit(self):
        time.sleep(_cfg("SCAN_RATE_LIMIT_DELAY", 0.5))

    # ── Extended key-free intelligence (modules/extended_osint.py) ─────────────

    def _run_extended_intel(self, sid: int, identifier: str, kind: str, ts) -> list:
        """Run the extended collector set for `kind` and store findings honestly."""
        if self._should_stop():
            return []
        try:
            from modules import extended_osint as X
        except Exception as e:
            self.progress.emit(f"[!] Extended intel unavailable: {e}")
            return []
        sources = {
            "username": X.USERNAME_SOURCES,
            "email": X.EMAIL_SOURCES,
            "ip": X.IP_SOURCES,
            "domain": X.DOMAIN_SOURCES,
        }.get(kind)
        if not sources:
            return []
        for name in sources:
            self._emit_module(name, "running", f"[+] {name} …")

        def _status(name, st, detail):
            label = {"done": "found", "not_found": "no hit", "skipped": "skipped"}.get(st, st)
            self._emit_module(name, st, f"{name}: {label} — {detail}")

        findings = X.run_sources(sources, identifier, _status)
        for f in findings:
            self._add_finding(
                sid,
                f["type"],
                f["value"],
                source_url=f.get("source_url", ""),
                source_name=f.get("source_name", ""),
                confidence=f.get("confidence", "medium"),
                extra=f.get("extra") or {},
                custom_timestamp=ts,
            )
        return findings

    def _run_extended_username_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        scraped["extended"] = self._run_extended_intel(sid, identifier, "username", ts)

    # ── Pastebin helper methods ───────────────────────────────────────────────

    def _paste_findings(self, sid: int, paste_result: dict, ts) -> None:
        """Write paste result items as findings."""
        for p in paste_result.get("results", []):
            snippet = (p.get("snippet") or "").strip()
            title = (p.get("title") or "").strip()
            url = p.get("url", "")
            source = p.get("source", "Paste site")
            if not snippet and title.lower().replace(".", "") in (
                "pasteee",
                "pastebincom",
                "pasteecom",
                "ghostbin",
                "hastebin",
                source.lower().replace(".", ""),
            ):
                continue
            value = snippet[:200] if snippet else f"{title} — {url}"
            self._add_finding(
                sid,
                "paste_mention",
                value,
                source_url=url,
                source_name=source,
                confidence=p.get("confidence", "low"),
                extra=p,
                custom_timestamp=ts,
            )

    def _paste_recovery(self, paste_result: dict, identifier: str, scan_fn) -> dict:
        """Show popup for any auth failures in sources_failed, retry if user accepts."""
        for src, reason in list(paste_result.get("sources_failed", {}).items()):
            reason_l = reason.lower()
            if any(kw in reason_l for kw in ("auth", "401", "403", "payment", "rejected", "key")):
                popup_name = "HIBP" if src == "HIBP Pastes" else src
                if self._try_api_recovery(popup_name, reason) == "retry":
                    import importlib

                    importlib.import_module("modules.pastebin_scanner").reinit()
                    return scan_fn(identifier)
                break  # only prompt once even if multiple sources failed auth
        return paste_result

    def _emit_paste_status(self, paste_result: dict) -> None:
        """Emit the correct tile state based on sources_ok / sources_failed."""
        ok = paste_result.get("sources_ok", [])
        failed = paste_result.get("sources_failed", {})
        skipped = paste_result.get("sources_skipped", [])
        n = len(paste_result.get("results", []))
        if failed and not ok:
            parts = [f"{k}: {v}" for k, v in failed.items()]
            self._emit_module("Pastebin Scanner", "failed", " | ".join(parts))
        elif failed:
            parts = [f"{k}: {v}" for k, v in failed.items()]
            self._emit_module("Pastebin Scanner", "api_error", " | ".join(parts))
        elif ok:
            self._emit_module(
                "Pastebin Scanner",
                "done",
                f"[+] {n} result{'s' if n != 1 else ''} — {', '.join(ok)}",
            )
        else:
            self._emit_module("Pastebin Scanner", "skipped", "No API keys configured")

    def _run_breach_aggregator(
        self, sid: int, identifier: str, scraped: dict, ts, skip_hibp_findings: bool = False
    ) -> None:
        """Run breach aggregator and emit tile status. Used by both email and username scans."""
        if self._should_stop():
            return
        self._emit_module("Breach Aggregator", "running", "[+] Breach aggregator …")
        try:
            from modules.breach_aggregator import check_breaches

            ba = check_breaches(identifier)
            if ba.get("_hibp_auth_error"):
                if (
                    self._try_api_recovery("HIBP", "Authentication failed (key rejected)")
                    == "retry"
                ):
                    ba = check_breaches(identifier)
            if ba.get("_intelx_auth_error"):
                _msg = (
                    "Payment Required — free tier no longer available"
                    if ba.get("_intelx_auth_error") == "payment_required"
                    else "Authentication failed (key rejected)"
                )
                if self._try_api_recovery("IntelX", _msg) == "retry":
                    ba = check_breaches(identifier)
            scraped["breach_aggregator"] = ba
            for b in ba.get("breaches", []):
                if skip_hibp_findings and b.get("source") == "HIBP":
                    continue
                self._add_finding(
                    sid,
                    "data_breach",
                    b.get("breach_name", "Unknown breach"),
                    source_name=b.get("source", "Breach DB"),
                    confidence=b.get("confidence", "medium"),
                    extra=b,
                    custom_timestamp=ts,
                )
            _ba_has_auth_err = ba.get("_hibp_auth_error") or ba.get("_intelx_auth_error")
            if ba.get("sources_checked"):
                if _ba_has_auth_err:
                    _err_parts = []
                    if ba.get("_hibp_auth_error"):
                        _err_parts.append("HIBP: auth failed")
                    if ba.get("_intelx_auth_error"):
                        _ix = ba["_intelx_auth_error"]
                        _err_parts.append(
                            f"IntelX: {'payment required' if _ix == 'payment_required' else 'auth failed'}"
                        )
                    self._emit_module("Breach Aggregator", "api_error", " | ".join(_err_parts))
                else:
                    n = ba.get("total_breaches", 0)
                    self._emit_module(
                        "Breach Aggregator",
                        "done",
                        f"[+] {n} breach{'es' if n != 1 else ''} — {', '.join(ba['sources_checked'])}",
                    )
            elif _ba_has_auth_err:
                _err_parts = []
                if ba.get("_hibp_auth_error"):
                    _err_parts.append("HIBP: auth failed")
                if ba.get("_intelx_auth_error"):
                    _ix = ba["_intelx_auth_error"]
                    _err_parts.append(
                        f"IntelX: {'payment required' if _ix == 'payment_required' else 'auth failed'}"
                    )
                self._emit_module("Breach Aggregator", "failed", " | ".join(_err_parts))
            else:
                self._emit_module("Breach Aggregator", "skipped", "No API keys configured")
        except Exception as e:
            self._emit_module("Breach Aggregator", "failed", f"[X] {e}")

    def _run_pastebin_scan(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        """Run pastebin scanner and emit tile status. Used by both email and username scans."""
        if not _cfg("ENABLE_PASTEBIN_SCAN", True) or self._should_stop():
            return
        self._emit_module("Pastebin Scanner", "running", "[+] Pastebin scan …")
        try:
            from modules.pastebin_scanner import _BingAuthError, scan_pastebin

            paste_result = scan_pastebin(identifier)
            scraped["pastebin"] = paste_result
            self._paste_findings(sid, paste_result, ts)
            paste_result = self._paste_recovery(paste_result, identifier, scan_pastebin)
            self._emit_paste_status(paste_result)
        except _BingAuthError:
            if self._try_api_recovery("Bing", "Authentication failed (key rejected)") == "retry":
                try:
                    from modules.pastebin_scanner import scan_pastebin

                    paste_result = scan_pastebin(identifier)
                    scraped["pastebin"] = paste_result
                    self._paste_findings(sid, paste_result, ts)
                    self._emit_paste_status(paste_result)
                except Exception as e2:
                    self._emit_module("Pastebin Scanner", "failed", f"[X] {e2}")
            else:
                self._emit_module("Pastebin Scanner", "api_error", "Bing: key rejected")
        except Exception as e:
            self._emit_module("Pastebin Scanner", "failed", f"[X] {e}")

    # ─────────────────────────────────────────────────────────────────────────

    @staticmethod
    def _normalize_location(loc: str) -> str:
        """Lowercase, strip whitespace and punctuation for fuzzy location matching."""
        return re.sub(r"[^\w\s]", "", loc.lower()).strip()

    def _upgrade_corroborated_confidence(self, suspect_id: int) -> None:
        """
        Post-scan corroboration pass.
        For Location and Name findings: if the same (normalised) value appears in
        2 or more DIFFERENT source_names → upgrade all matching findings to 'high'.
        This runs once after all scrapers finish, before results_ready is emitted.
        """
        _CORROBORATE_TYPES = {"location", "name", "full_name"}
        try:
            with SessionLocal() as db:
                findings = (
                    db.query(Finding)
                    .filter(
                        Finding.suspect_id == suspect_id,
                        Finding.type.in_(_CORROBORATE_TYPES),
                    )
                    .all()
                )

                # Group by (type, normalised_value) → set of source_names
                groups: dict[tuple, set] = {}
                id_map: dict[tuple, list[int]] = {}
                for f in findings:
                    key = (f.type, self._normalize_location(f.value or ""))
                    groups.setdefault(key, set()).add(f.source_name or "")
                    id_map.setdefault(key, []).append(f.id)

                # Upgrade those confirmed by 2+ distinct sources
                upgrade_ids = []
                for key, sources in groups.items():
                    real_sources = {s for s in sources if s}  # ignore empty source_name
                    if len(real_sources) >= 2:
                        upgrade_ids.extend(id_map[key])

                if upgrade_ids:
                    db.query(Finding).filter(
                        Finding.id.in_(upgrade_ids),
                        Finding.confidence != "high",
                    ).update({"confidence": "high"}, synchronize_session=False)
                    db.commit()
        except Exception as e:
            self.progress.emit(f"[!] Corroboration upgrade skipped: {e}")

    def _synthesize_cross_source_identity(self, suspect_id: int, identifier: str = "") -> None:
        """
        Cross-source identity synthesis across ALL saved findings for a target
        (GitHub, Twitter, Reddit, LinkedIn, Instagram, Keybase, GitLab, Dev.to,
        Bluesky, Mastodon, Docker Hub, Gravatar, Sherlock, etc.).

        Emits high-confidence summary findings when 2+ independent platforms agree
        on a real name or location, or when verified cross-linked accounts / emails
        are discovered across profiles.
        """
        try:
            with SessionLocal() as db:
                rows = db.query(Finding).filter(Finding.suspect_id == suspect_id).all()
            if not rows:
                return

            names: dict[str, tuple[str, set[str]]] = {}  # norm -> (display, {sources})
            locs: dict[str, tuple[str, set[str]]] = {}
            emails: dict[str, set[str]] = {}
            linked: dict[str, set[str]] = {}
            id_lower = (identifier or "").strip().lower()

            _EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
            _IGNORE_NAME = {"none", "n/a", "unknown", "private", "null", "not set"}

            def _record(bucket: dict, raw_val: str, src: str):
                val = (raw_val or "").strip()
                if not val or len(val) < 2 or val.lower() in _IGNORE_NAME:
                    return
                norm = self._normalize_location(val)
                if len(norm) < 2:
                    return
                if norm not in bucket:
                    bucket[norm] = (val, set())
                bucket[norm][1].add(src)

            for r in rows:
                src = (r.source_name or "").strip()
                if not src or src == "Identity Correlation":
                    continue
                val = r.value or ""
                extra = {}
                if isinstance(r.extra_json, dict):
                    extra = r.extra_json
                elif isinstance(r.extra_json, str) and r.extra_json:
                    try:
                        parsed = json.loads(r.extra_json)
                        if isinstance(parsed, dict):
                            extra = parsed
                    except Exception:
                        extra = {}

                # Structured extra fields (from extended_osint & scrapers)
                for k in ("full_name", "display_name", "name"):
                    if isinstance(extra.get(k), str):
                        _record(names, extra[k], src)
                if isinstance(extra.get("location"), str):
                    _record(locs, extra["location"], src)
                if isinstance(extra.get("email"), str):
                    em = extra["email"].strip().lower()
                    if em and em != id_lower and "noreply" not in em:
                        emails.setdefault(em, set()).add(src)
                for p in extra.get("proofs") or []:
                    if isinstance(p, str) and p.strip():
                        linked.setdefault(p.strip(), set()).add(src)
                for acc in extra.get("linked_accounts") or []:
                    if isinstance(acc, str) and acc.strip():
                        linked.setdefault(acc.strip(), set()).add(src)

                # Explicit finding types
                if r.type in ("name", "full_name"):
                    _record(names, val, src)
                elif r.type == "location":
                    _record(locs, val, src)
                elif r.type in ("email", "email_address") and "@" in val:
                    em = val.strip().lower()
                    if em != id_lower and "noreply" not in em:
                        emails.setdefault(em, set()).add(src)

                # Line-based extraction from formatted profile cards ("Name: ...", "Location: ...")
                for line in val.splitlines():
                    m_name = re.match(
                        r"^\s*(?:Name|Full Name|Display Name)\s*:\s*(.+)$", line, re.I
                    )
                    if m_name:
                        _record(names, m_name.group(1), src)
                    m_loc = re.match(r"^\s*Location\s*:\s*(.+)$", line, re.I)
                    if m_loc:
                        _record(locs, m_loc.group(1), src)
                    for em in _EMAIL_RE.findall(line):
                        em_l = em.lower()
                        if (
                            em_l != id_lower
                            and "noreply" not in em_l
                            and not em_l.endswith((".png", ".jpg", ".svg"))
                        ):
                            emails.setdefault(em_l, set()).add(src)

            created = 0
            ts = datetime.now()
            for _norm, (disp, srcs) in sorted(names.items(), key=lambda kv: -len(kv[1][1])):
                if len(srcs) >= 2:
                    s_list = sorted(srcs)
                    self._add_finding(
                        suspect_id,
                        "identity_corroborated_name",
                        f"Real name '{disp}' corroborated across {len(s_list)} sources: {', '.join(s_list)}",
                        source_name="Identity Correlation",
                        confidence="high",
                        extra={"name": disp, "sources": s_list},
                        custom_timestamp=ts,
                    )
                    created += 1

            for _norm, (disp, srcs) in sorted(locs.items(), key=lambda kv: -len(kv[1][1])):
                if len(srcs) >= 2:
                    s_list = sorted(srcs)
                    self._add_finding(
                        suspect_id,
                        "identity_corroborated_location",
                        f"Location '{disp}' corroborated across {len(s_list)} sources: {', '.join(s_list)}",
                        source_name="Identity Correlation",
                        confidence="high",
                        extra={"location": disp, "sources": s_list},
                        custom_timestamp=ts,
                    )
                    created += 1

            if emails:
                top_emails = sorted(emails.items(), key=lambda kv: -len(kv[1]))[:6]
                summary = ", ".join(f"{em} ({'/'.join(sorted(srcs))})" for em, srcs in top_emails)
                self._add_finding(
                    suspect_id,
                    "identity_discovered_email",
                    f"Associated email(s) discovered: {summary}",
                    source_name="Identity Correlation",
                    confidence="high" if any(len(s) >= 2 for _, s in top_emails) else "medium",
                    extra={"emails": [em for em, _ in top_emails]},
                    custom_timestamp=ts,
                )
                created += 1

            if linked:
                items = sorted(linked.keys())[:12]
                self._add_finding(
                    suspect_id,
                    "identity_linked_accounts",
                    f"Cross-linked accounts / verified proofs ({len(linked)}): {', '.join(items)}",
                    source_name="Identity Correlation",
                    confidence="high",
                    extra={"linked": items},
                    custom_timestamp=ts,
                )
                created += 1

            if created:
                self._emit_module(
                    "Identity Correlation",
                    "done",
                    f"[+] {created} cross-source identity match{'es' if created != 1 else ''}",
                )
        except Exception as e:
            self.progress.emit(f"[!] Identity synthesis skipped: {e}")

    # ─────────────────────────────────────────────────────────────────────────

    def _emit_module(self, name: str, status: str, msg: str = ""):
        now = time.perf_counter()
        with self._module_audit_lock:
            entry = self._module_audit.get(name, {})
            if status == "running":
                entry = {"status": "running", "detail": msg, "_started": now, "duration_s": None}
            else:
                started = entry.get("_started")
                dur = round(now - started, 2) if started is not None else None
                entry = {"status": status, "detail": msg, "duration_s": dur}
            self._module_audit[name] = entry

        if status == "failed":
            log_error(f"Module[{name}]", msg or "failed")
        elif status == "skipped":
            log_warning(f"Module[{name}] skipped: {msg}")
        elif status in ("done", "not_found"):
            dur_txt = f" ({entry['duration_s']}s)" if entry.get("duration_s") is not None else ""
            log_info(f"Module[{name}] {status}{dur_txt}: {msg}")

        self.module_status.emit(name, status, msg)
        if msg:
            self.progress.emit(msg)

    def _run_web_search(self, identifier: str, max_pages: int = 3) -> list:
        """Run web search with Brave API auth recovery.
        Returns list of mention dicts (sentinel removed). Retries once after key fix."""
        results = search_web_mentions(identifier, max_pages=max_pages)

        # Check for auth error sentinel from Brave API
        if results and isinstance(results[0], dict) and results[0].get("_brave_auth_error"):
            results.pop(0)  # remove sentinel
            if (
                self._try_api_recovery(
                    "Brave Search", "Brave Search API key rejected (HTTP 401/403)"
                )
                == "retry"
            ):
                # Retry with new key
                retry = search_web_mentions(identifier, max_pages=max_pages)
                # If still auth error, just strip sentinel and return scrape results
                if retry and isinstance(retry[0], dict) and retry[0].get("_brave_auth_error"):
                    retry.pop(0)
                return retry

        return results

    def _try_api_recovery(self, module_name: str, reason: str, detail: str = "") -> str:
        """Prompt user to fix an API key via popup. Returns 'retry' or 'skip'.
        On 'retry', the relevant module's reinit() is called automatically.
        Each calling module shows its own popup independently."""
        action = _request_api_key(module_name, reason, detail)
        if action == "retry":
            mod_path = _REINIT_MAP.get(module_name)
            if mod_path:
                try:
                    mod = importlib.import_module(mod_path)
                    if hasattr(mod, "reinit"):
                        mod.reinit()
                except Exception as _reinit_exc:
                    self.progress.emit(f"[!] reinit failed for {module_name}: {_reinit_exc}")
            return "retry"
        return "skip"

    def _try_api_recovery_parallel(self, module_name: str, reason: str, detail: str = "") -> str:
        """Thread-safe recovery for use inside the parallel executor.

        Guarantees exactly ONE dialog per unique API key across all concurrent threads:
        - First thread to hit an auth failure for key K: creates an Event, shows the
          dialog (via _request_api_key → BlockingQueuedConnection), calls reinit(),
          stores the outcome, and sets the Event to wake up any waiters.
        - Every subsequent thread that also needs key K: waits on the Event (blocking
          only that thread, not the dialog), then reads the stored outcome and retries
          automatically — no extra dialog, no re-scan needed.

        For modules not in API_KEY_REGISTRY (e.g. Twitter, which uses Selenium), the
        call falls through to the regular _try_api_recovery() which returns 'skip'
        immediately if no registry entry exists.
        """
        reg = API_KEY_REGISTRY.get(module_name, [])
        if not reg:
            # No registered keys for this module — use sequential path (returns skip)
            return self._try_api_recovery(module_name, reason, detail)

        primary_attr = reg[0][3]  # settings_attr of the first key in registry

        with self._key_event_lock:
            if primary_attr in self._key_recovery_events:
                event = self._key_recovery_events[primary_attr]
                is_first = False
            else:
                event = threading.Event()
                self._key_recovery_events[primary_attr] = event
                is_first = True

        if is_first:
            # This thread owns the recovery dialog for key K
            action = _request_api_key(module_name, reason, detail)
            if action == "retry":
                mod_path = _REINIT_MAP.get(module_name)
                if mod_path:
                    try:
                        mod = importlib.import_module(mod_path)
                        if hasattr(mod, "reinit"):
                            mod.reinit()
                    except Exception as _reinit_exc:
                        self.progress.emit(f"[!] reinit failed for {module_name}: {_reinit_exc}")
                        action = "skip"  # treat as skip so callers don't retry with broken state
            try:
                self._key_recovery_outcomes[primary_attr] = action
            finally:
                event.set()  # MUST always fire — waiting threads hang for 5 min otherwise
            return action
        else:
            # Another thread is already handling recovery for key K — wait for it
            event.wait(timeout=300)  # 5-minute safety timeout
            return self._key_recovery_outcomes.get(primary_attr, "skip")

    def _preflight_validate_keys(self) -> None:
        """Sequential pre-flight key check run before the parallel executor starts.

        For the three modules most likely to fail auth in a username scan (Reddit,
        GitHub, LinkedIn), if the key/cookie is completely unconfigured and the module
        is enabled, prompt the user to enter it now — before any parallel threads start.
        This eliminates the most common cause of mid-scan auth failures with zero
        impact on scan speed (runs sequentially before the executor is created).
        """
        _CHECK = [
            # (module_name,  feature_flag_attr,  key_settings_attr)
            ("Reddit", "ENABLE_REDDIT", "REDDIT_CLIENT_ID"),
            ("GitHub", "ENABLE_GITHUB", "GITHUB_TOKEN"),
            ("LinkedIn", "ENABLE_LINKEDIN", "LINKEDIN_SESSION_COOKIE"),
        ]
        for module_name, flag_attr, key_attr in _CHECK:
            if self._should_stop():
                return
            if not _cfg(flag_attr, True):
                continue  # module disabled in settings
            if _cfg(key_attr, ""):
                continue  # key already configured
            # Key missing for an enabled module — recover now, sequentially
            self.progress.emit(
                f"[!] Pre-flight: {module_name} credentials not configured — prompting."
            )
            action = _request_api_key(
                module_name,
                f"No credentials found for {module_name}. Configure now to include it in this scan, or Skip to run without it.",
            )
            # _request_api_key saves keys + calls reload_settings(), but the module's
            # client instance (e.g. PRAW reddit object) was created at import time with
            # empty credentials and is still None. reinit() must be called to rebuild it.
            if action == "retry":
                mod_path = _REINIT_MAP.get(module_name)
                if mod_path:
                    try:
                        mod = importlib.import_module(mod_path)
                        if hasattr(mod, "reinit"):
                            mod.reinit()
                    except Exception as _e:
                        self.progress.emit(f"[!] Pre-flight reinit failed for {module_name}: {_e}")

    # ──────────────────────────── Identifier triage ──────────────────────────── #

    @staticmethod
    def _detect_type(identifier: str) -> str:
        clean = identifier.strip()
        # IP address — valid octets (0-255)
        if re.match(
            r"^(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)(\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)){3}$",
            clean,
        ):
            return "ip"
        # IP-like pattern with invalid octets (e.g. 256.0.0.0, 999.1.1.1) —
        # user almost certainly meant an IP, let the IP profiler report the error.
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", clean):
            return "ip"
        # Phone: mostly digits (allow +, spaces, dashes)
        digits = re.sub(r"\D", "", clean)
        if len(digits) >= 10 and not ("@" in clean or clean.count(".") >= 2):
            return "phone"
        if "@" in clean:
            return "email"
        # Domain: has a dot, no spaces, no @, and a recognised TLD suffix.
        # Using a known-TLD check prevents IP-like strings (256.0.0.0) and
        # dotted name-style usernames (john.doe, test.user-name) from being
        # misclassified as domains.
        _KNOWN_TLDS = {
            "com",
            "net",
            "org",
            "edu",
            "gov",
            "mil",
            "int",
            "io",
            "co",
            "ai",
            "app",
            "dev",
            "tech",
            "cloud",
            "online",
            "uk",
            "us",
            "ca",
            "de",
            "fr",
            "au",
            "in",
            "jp",
            "cn",
            "ru",
            "br",
            "me",
            "tv",
            "info",
            "biz",
            "pro",
            "name",
            "mobi",
            "ac",
            "ad",
            "ae",
            "al",
            "am",
            "ar",
            "at",
            "be",
            "bg",
            "ch",
            "cz",
            "dk",
            "es",
            "fi",
            "gr",
            "hr",
            "hu",
            "id",
            "ie",
            "il",
            "ir",
            "is",
            "it",
            "kz",
            "lt",
            "lv",
            "mx",
            "my",
            "nl",
            "no",
            "nz",
            "ph",
            "pl",
            "pt",
            "ro",
            "rs",
            "se",
            "sg",
            "sk",
            "th",
            "tr",
            "tw",
            "ua",
            "vn",
            "za",
        }
        if "." in clean and " " not in clean and "@" not in clean:
            tld = clean.rsplit(".", 1)[-1].lower()
            if tld in _KNOWN_TLDS:
                return "domain"
        return "username"

    # ──────────────────────────── Main scan entry ────────────────────────────── #

    def run_scans(
        self, identifier: str, allowed_platforms: set | None = None, batch_id: int | None = None
    ):
        all_scraped: dict = {}
        suspect_id = None  # guard: _create_suspect may raise before assigning
        scan_started = time.perf_counter()
        with self._module_audit_lock:
            self._module_audit = {}
        try:
            id_type = self._detect_type(identifier)
            log_scan_start(identifier, id_type)
            self.progress.emit(f"[*] '{identifier}' → type: {id_type}")

            suspect_id = self._create_suspect(id_type, identifier, batch_id=batch_id)
            all_scraped["_suspect_id"] = suspect_id
            all_scraped["_id_type"] = id_type
            self.progress.emit(f"[+] Suspect ID: {suspect_id}")

            if id_type == "phone":
                self._scan_phone(suspect_id, identifier, all_scraped)

            elif id_type == "email":
                self._scan_email(suspect_id, identifier, all_scraped)

            elif id_type == "domain":
                self._scan_domain(suspect_id, identifier, all_scraped)

            elif id_type == "ip":
                self._scan_ip(suspect_id, identifier, all_scraped)

            elif id_type == "username":
                self._scan_username(suspect_id, identifier, all_scraped, allowed_platforms)

        except Exception as e:
            log_error("WorkerFatal", f"Scan failed for '{identifier}': {e}", exception=e)
            self.progress.emit(f"[X] Worker fatal error: {e}")
        finally:
            elapsed = round(time.perf_counter() - scan_started, 2)
            with self._module_audit_lock:
                audit_snapshot = {
                    k: {
                        "status": v.get("status", "unknown"),
                        "detail": v.get("detail", ""),
                        "duration_s": v.get("duration_s"),
                    }
                    for k, v in self._module_audit.items()
                }
            all_scraped["_module_audit"] = audit_snapshot
            all_scraped["_scan_duration_s"] = elapsed
            self.progress.emit(f"\n--- ALL SCANS COMPLETE ({elapsed}s) ---")
            findings_count = 0
            if suspect_id is not None:
                self._upgrade_corroborated_confidence(suspect_id)
                self._synthesize_cross_source_identity(suspect_id, identifier)
                try:
                    with SessionLocal() as _db:
                        findings_count = (
                            _db.query(Finding).filter(Finding.suspect_id == suspect_id).count()
                        )
                except Exception:
                    pass
            log_scan_complete(identifier, findings_count)
            if audit_snapshot:
                summary_parts = [
                    f"{m}={info['status']}" for m, info in sorted(audit_snapshot.items())
                ]
                log_info(f"Module audit ({elapsed}s): {', '.join(summary_parts)}")
            self.results_ready.emit(all_scraped)
            self.finished.emit()

    # ──────────────────────────── Phone scan ─────────────────────────────────── #

    def _scan_phone(self, sid: int, identifier: str, scraped: dict):
        if not _cfg("ENABLE_PHONE_LOOKUP", True):
            return
        ts = datetime.now()
        self._emit_module("Phone Profiler", "running", "[+] Phone profile ...")

        def _progress(msg):
            self.progress.emit(msg)

        try:
            results = _profile_phone_raw(identifier, progress_cb=_progress)

            # Check for top-level errors
            errors = [r for r in results if r.get("error")]
            if errors:
                self.progress.emit(f"[X] Phone parse error: {errors[0]['error']}")
                self._emit_module("Phone Profiler", "failed", f"[X] {errors[0]['error']}")
                return

            # ── Handle auth error sentinels ──
            numverify_auth = any(r.get("_numverify_auth_error") for r in results)
            ipqs_auth = any(r.get("_ipqs_auth_error") for r in results)

            if numverify_auth:
                if (
                    self._try_api_recovery("Numverify", "Authentication failed (invalid API key)")
                    == "retry"
                ):
                    results = _profile_phone_raw(identifier, progress_cb=_progress)
                else:
                    self.progress.emit("[!] Numverify: skipped (invalid API key)")

            if ipqs_auth:
                if (
                    self._try_api_recovery("IPQS", "Authentication failed (invalid API key)")
                    == "retry"
                ):
                    results = _profile_phone_raw(identifier, progress_cb=_progress)
                else:
                    self.progress.emit("[!] IPQS: skipped (invalid API key)")

            # ── Persist all findings ──
            finding_count = 0
            for r in results:
                # Skip sentinel dicts and error dicts
                if r.get("_numverify_auth_error") or r.get("_ipqs_auth_error") or r.get("error"):
                    continue
                ftype = r.get("type", "")
                if not ftype:
                    continue
                self._add_finding(
                    sid,
                    ftype,
                    r.get("value", ""),
                    source_url=r.get("source_url", ""),
                    source_name=r.get("source_name", "Phone Profiler"),
                    confidence=r.get("confidence", "low"),
                    extra=r.get("extra_json"),
                    custom_timestamp=ts,
                )
                finding_count += 1

            scraped["phone"] = results

            if numverify_auth or ipqs_auth:
                self._emit_module(
                    "Phone Profiler", "api_error", "Phone profile done (some APIs had auth errors)"
                )
            elif finding_count == 0:
                self._emit_module("Phone Profiler", "not_found", "[!] No phone findings")
            else:
                self._emit_module(
                    "Phone Profiler",
                    "done",
                    f"[+] Phone profile complete ({finding_count} findings)",
                )
        except Exception as e:
            self._emit_module("Phone Profiler", "failed", f"[X] {e}")

        # ── Web mentions ──
        if not self._should_stop():
            for mention in self._run_web_search(identifier):
                self._add_finding(
                    sid,
                    "phone_web_mention",
                    mention.get("title", "Phone number found online"),
                    source_url=mention.get("url", ""),
                    source_name="Web Search",
                    confidence=mention.get("confidence", "medium"),
                    extra={"snippet": mention.get("snippet", "")},
                    custom_timestamp=ts,
                )

        self._rate_limit()

        # ── Breach aggregator (IntelX can find phone numbers in leak databases) ──
        self._run_breach_aggregator(sid, identifier, scraped, ts)
        self._rate_limit()

        # ── Pastebin scanner (phone numbers appear in paste dumps) ──
        self._run_pastebin_scan(sid, identifier, scraped, ts)
        self._rate_limit()

        # ── Dark web (phone numbers sold on dark web forums) ──
        if _cfg("ENABLE_DARK_WEB", True):
            self._run_dark_web_module(sid, identifier, scraped, ts)

    # ──────────────────────────── Email scan ─────────────────────────────────── #

    def _scan_email(self, sid: int, identifier: str, scraped: dict):
        if not _cfg("ENABLE_EMAIL_LOOKUP", True):
            return
        ts = datetime.now()

        # ── Core email profiler ──────────────────────────────────────────────
        self._emit_module("Email Profiler", "running", "[+] Email profile …")
        try:
            profiler = EmailProfiler(
                hibp_api_key=_cfg("HIBP_API_KEY", "") or None,
                emailrep_key=_cfg("EMAILREP_API_KEY", "") or None,
            )
            em = profiler.profile_email(identifier)
            scraped["email"] = em

            for finding in em.get("findings", []):
                if finding.get("status") == "skipped":
                    continue
                self._add_finding(
                    sid,
                    f"email_{finding.get('type', 'info')}",
                    finding.get("message", ""),
                    source_name=finding.get("type", "Email").upper(),
                    confidence=finding.get("confidence", "medium"),
                    extra=finding.get("details", {}),
                    custom_timestamp=ts,
                )

            # HIBP breaches
            breaches = em.get("breaches", {})
            if breaches.get("success") and breaches.get("count", 0) > 0:
                self.progress.emit(f"[⚠] BREACH ALERT: {breaches['count']} breach(es)!")
                for b in breaches.get("breaches", [])[:10]:
                    self._add_finding(
                        sid,
                        "data_breach",
                        f"{b.get('name')} – {b.get('title', 'N/A')}",
                        source_name="HIBP",
                        source_url=f"https://haveibeenpwned.com/account/{identifier}",
                        confidence="high",
                        extra=b,
                        custom_timestamp=ts,
                    )

            # Pastes
            for paste in em.get("pastes", {}).get("pastes", [])[:5]:
                self._add_finding(
                    sid,
                    "paste_exposure",
                    f"{paste.get('source')} – {paste.get('title', 'No title')}",
                    source_name="HIBP Pastes",
                    confidence="high",
                    extra=paste,
                    custom_timestamp=ts,
                )

            # MX records
            for mx in em.get("mx_records", {}).get("mx_servers", [])[:5]:
                self._add_finding(
                    sid,
                    "mail_server",
                    mx,
                    source_name="DNS",
                    confidence="high",
                    custom_timestamp=ts,
                )

            # WHOIS
            whois_data = em.get("whois", {})
            if whois_data.get("success"):
                for k, ft in [
                    ("registrar", "domain_registrar"),
                    ("creation_date", "domain_created"),
                    ("org", "domain_org"),
                ]:
                    raw = whois_data.get(k)
                    if not raw or str(raw) in ("Unknown", "None"):
                        continue
                    # Format datetime objects cleanly
                    if isinstance(raw, list):
                        raw = raw[0] if raw else None
                    if raw is None:
                        continue
                    if hasattr(raw, "strftime"):
                        val = raw.strftime("%Y-%m-%d")
                    else:
                        val = str(raw)
                    self._add_finding(
                        sid, ft, val, source_name="WHOIS", confidence="high", custom_timestamp=ts
                    )

            # Gravatar
            grav = em.get("gravatar", {})
            if grav.get("found"):
                name = grav.get("display_name") or grav.get("username", "")
                self._add_finding(
                    sid,
                    "gravatar_profile",
                    f"{name}",
                    source_name="Gravatar",
                    source_url=grav.get("profile_url", ""),
                    confidence="high",
                    extra=grav,
                    custom_timestamp=ts,
                )
                if grav.get("location"):
                    self._add_finding(
                        sid,
                        "gravatar_location",
                        grav["location"],
                        source_name="Gravatar",
                        confidence="medium",
                        custom_timestamp=ts,
                    )
                for acc in grav.get("linked_accounts", [])[:10]:
                    self._add_finding(
                        sid,
                        "gravatar_linked_account",
                        f"{acc.get('shortname', acc.get('domain', ''))} – {acc.get('display', '')}",
                        source_name="Gravatar",
                        source_url=acc.get("url", ""),
                        confidence="high",
                        extra=acc,
                        custom_timestamp=ts,
                    )

            # GitHub commits
            gh = em.get("github_commits", {})
            if gh.get("found"):
                for uname in gh.get("github_usernames", []):
                    self._add_finding(
                        sid,
                        "github_username",
                        uname,
                        source_name="GitHub",
                        source_url=f"https://github.com/{uname}",
                        confidence="high",
                        custom_timestamp=ts,
                    )
                for commit in gh.get("commits", [])[:5]:
                    self._add_finding(
                        sid,
                        "github_commit",
                        commit.get("message", "")[:200],
                        source_name="GitHub",
                        source_url=commit.get("url", ""),
                        confidence="high",
                        extra=commit,
                        custom_timestamp=ts,
                    )

            # EmailRep
            erep = em.get("emailrep", {})
            if erep.get("success"):
                profiles = erep.get("profiles", [])
                if profiles:
                    self._add_finding(
                        sid,
                        "emailrep_profiles",
                        ", ".join(profiles),
                        source_name="EmailRep",
                        confidence="medium",
                        custom_timestamp=ts,
                    )
                if erep.get("credentials_leaked"):
                    self._add_finding(
                        sid,
                        "credentials_leaked",
                        "Credentials found in leak databases",
                        source_name="EmailRep",
                        confidence="medium",
                        custom_timestamp=ts,
                    )

            # Holehe — site registrations
            holehe = em.get("holehe", {})
            if holehe.get("success"):
                for site in holehe.get("registered_sites", [])[:20]:
                    val = site.get("name", "Unknown")
                    extra = {}
                    if site.get("email_recovery"):
                        extra["email_recovery"] = site["email_recovery"]
                    if site.get("phone_recovery"):
                        extra["phone_recovery"] = site["phone_recovery"]
                    self._add_finding(
                        sid,
                        "site_registration",
                        val,
                        source_name="Holehe",
                        confidence="high",
                        extra=extra,
                        custom_timestamp=ts,
                    )

            # Detect auth errors from nested error strings (email_profiler returns
            # them as {"success": False, "error": "HIBP returned 401"} etc.)
            _email_api_errs = []
            _hibp_auth = em.get("breaches", {}).get("_hibp_auth_error", False)
            _erep_auth = em.get("emailrep", {}).get("_emailrep_auth_error", False)
            if _hibp_auth:
                _email_api_errs.append("HIBP: auth failed")
                if self._try_api_recovery("HIBP", "HIBP key rejected (HTTP 401/403)") == "retry":
                    _profiler2 = EmailProfiler(
                        hibp_api_key=_cfg("HIBP_API_KEY", "") or None,
                        emailrep_key=_cfg("EMAILREP_API_KEY", "") or None,
                    )
                    em = _profiler2.profile_email(identifier)
                    _email_api_errs = []
            if _erep_auth:
                _email_api_errs.append("EmailRep: auth failed")
                if self._try_api_recovery("EmailRep", "EmailRep key rejected") == "retry":
                    _profiler2 = EmailProfiler(
                        hibp_api_key=_cfg("HIBP_API_KEY", "") or None,
                        emailrep_key=_cfg("EMAILREP_API_KEY", "") or None,
                    )
                    em = _profiler2.profile_email(identifier)
                    _email_api_errs = []
            if _email_api_errs:
                _hibp_cfg = bool(_cfg("HIBP_API_KEY", ""))
                _erep_cfg = bool(_cfg("EMAILREP_API_KEY", ""))
                _all_failed = (_hibp_cfg or _erep_cfg) and len(_email_api_errs) >= (
                    _hibp_cfg + _erep_cfg
                )
                _ep_status = "failed" if _all_failed else "api_error"
                self._emit_module("Email Profiler", _ep_status, " | ".join(_email_api_errs))
            else:
                self._emit_module("Email Profiler", "done", "[+] Email profile complete.")
        except Exception as e:
            self._emit_module("Email Profiler", "failed", f"[X] {e}")

        # ── Web mentions ──
        if not self._should_stop():
            for mention in self._run_web_search(identifier):
                self._add_finding(
                    sid,
                    "email_web_mention",
                    mention.get("title", "Email found online"),
                    source_url=mention.get("url", ""),
                    source_name="Web Search",
                    confidence=mention.get("confidence", "medium"),
                    extra={"snippet": mention.get("snippet", "")},
                    custom_timestamp=ts,
                )

        self._rate_limit()

        # ── Breach aggregator ────────────────────────────────────────────────
        self._run_breach_aggregator(sid, identifier, scraped, ts, skip_hibp_findings=True)
        self._rate_limit()

        # ── Pastebin scanner ─────────────────────────────────────────────────
        self._run_pastebin_scan(sid, identifier, scraped, ts)
        self._rate_limit()

        # ── Dark web (emails appear in credential dumps, doxxing, marketplaces) ──
        if _cfg("ENABLE_DARK_WEB", True):
            self._run_dark_web_module(sid, identifier, scraped, ts)

        # ── Extended key-free email intelligence (Gravatar, Disposable, SPF/DMARC, RDAP) ──
        if _cfg("ENABLE_EXTENDED_INTEL", True):
            scraped["extended"] = self._run_extended_intel(sid, identifier, "email", ts)

    # ──────────────────────────── Domain scan ────────────────────────────────── #

    def _scan_domain(self, sid: int, identifier: str, scraped: dict):
        if not _cfg("ENABLE_DOMAIN_PROFILER", True):
            return
        ts = datetime.now()
        self._emit_module("Domain Profiler", "running", "[+] Domain profiler …")
        try:
            from modules.domain_profiler import profile_domain

            dp = profile_domain(identifier)
            scraped["domain"] = dp

            dns = dp.get("dns", {})
            for rtype, values in dns.items():
                for v in values[:5]:
                    self._add_finding(
                        sid,
                        f"dns_{rtype.lower()}",
                        v,
                        source_name="DNS",
                        confidence="high",
                        custom_timestamp=ts,
                    )

            whois = dp.get("whois", {})
            for k, ft in [
                ("registrar", "domain_registrar"),
                ("creation_date", "domain_created"),
                ("expiration_date", "domain_expiry"),
                ("org", "domain_org"),
                ("country", "domain_country"),
            ]:
                if whois.get(k):
                    self._add_finding(
                        sid,
                        ft,
                        str(whois[k]),
                        source_name="WHOIS",
                        confidence="high",
                        custom_timestamp=ts,
                    )
            for email in whois.get("emails", [])[:5]:
                self._add_finding(
                    sid,
                    "registrant_email",
                    email,
                    source_name="WHOIS",
                    confidence="high",
                    custom_timestamp=ts,
                )

            for sub in dp.get("subdomains", [])[:20]:
                self._add_finding(
                    sid,
                    "subdomain",
                    sub,
                    source_name="crt.sh",
                    confidence="high",
                    custom_timestamp=ts,
                )

            for cert in dp.get("ssl_certs", [])[:5]:
                self._add_finding(
                    sid,
                    "ssl_cert",
                    f"{cert.get('issuer', '?')} | {cert.get('not_before', '?')} – {cert.get('not_after', '?')}",
                    source_name="crt.sh",
                    confidence="high",
                    extra=cert,
                    custom_timestamp=ts,
                )

            self._emit_module("Domain Profiler", "done", "[+] Domain profile complete.")

            # ── Resolve domain → IP → Shodan/AbuseIPDB ──
            a_records = dp.get("dns", {}).get("A", [])
            if a_records and _cfg("ENABLE_IP_PROFILER", True):
                resolved_ip = a_records[0]
                self.progress.emit(
                    f"[+] Resolved {identifier} → {resolved_ip}, running IP enrichment..."
                )
                self._add_finding(
                    sid,
                    "resolved_ip",
                    resolved_ip,
                    source_name="DNS",
                    confidence="high",
                    custom_timestamp=ts,
                )
                try:
                    from modules.ip_profiler import profile_ip

                    ip = profile_ip(resolved_ip, progress_cb=lambda m: self.progress.emit(m))

                    if ip.get("_ipinfo_auth_error"):
                        if (
                            self._try_api_recovery(
                                "ipinfo", "Authentication failed (token rejected)"
                            )
                            == "retry"
                        ):
                            ip = profile_ip(
                                resolved_ip, progress_cb=lambda m: self.progress.emit(m)
                            )
                    if ip.get("_shodan_auth_error"):
                        if (
                            self._try_api_recovery("Shodan", "Authentication failed (key rejected)")
                            == "retry"
                        ):
                            ip = profile_ip(
                                resolved_ip, progress_cb=lambda m: self.progress.emit(m)
                            )
                    if ip.get("_abuseipdb_auth_error"):
                        if (
                            self._try_api_recovery(
                                "AbuseIPDB", "Authentication failed (key rejected)"
                            )
                            == "retry"
                        ):
                            ip = profile_ip(
                                resolved_ip, progress_cb=lambda m: self.progress.emit(m)
                            )

                    scraped["domain_ip"] = ip

                    # Geo/ISP from ipinfo
                    for key, ftype in [
                        ("org", "ip_org"),
                        ("city", "ip_city"),
                        ("country", "ip_country"),
                    ]:
                        v = ip.get(key)
                        if v is not None:
                            self._add_finding(
                                sid,
                                ftype,
                                str(v),
                                source_name="ipinfo.io",
                                confidence="high",
                                custom_timestamp=ts,
                            )

                    # Shodan ports/vulns
                    for port in ip.get("open_ports", [])[:20]:
                        self._add_finding(
                            sid,
                            "open_port",
                            str(port),
                            source_name="Shodan",
                            confidence="high",
                            custom_timestamp=ts,
                        )
                    for vuln in ip.get("vulns", [])[:10]:
                        self._add_finding(
                            sid,
                            "vulnerability",
                            vuln,
                            source_name="Shodan",
                            confidence="medium",
                            custom_timestamp=ts,
                        )

                    # AbuseIPDB
                    for key, ftype in [
                        ("abuse_confidence", "ip_abuse_score"),
                        ("total_reports", "ip_total_reports"),
                    ]:
                        v = ip.get(key)
                        if v is not None:
                            self._add_finding(
                                sid,
                                ftype,
                                str(v),
                                source_name="AbuseIPDB",
                                confidence="high",
                                custom_timestamp=ts,
                            )

                    self.progress.emit(f"[+] IP enrichment done for {resolved_ip}")
                except Exception as e:
                    self.progress.emit(f"[X] IP enrichment failed for {resolved_ip}: {e}")

        except Exception as e:
            self._emit_module("Domain Profiler", "failed", f"[X] Domain profiler: {e}")

        # ── Web mentions ──
        if not self._should_stop():
            for mention in self._run_web_search(identifier):
                self._add_finding(
                    sid,
                    "domain_web_mention",
                    mention.get("title", "Domain found online"),
                    source_url=mention.get("url", ""),
                    source_name="Web Search",
                    confidence=mention.get("confidence", "medium"),
                    extra={"snippet": mention.get("snippet", "")},
                    custom_timestamp=ts,
                )

        self._rate_limit()

        # ── Breach aggregator (IntelX can find domains in leak databases) ──
        self._run_breach_aggregator(sid, identifier, scraped, ts)
        self._rate_limit()

        # ── Pastebin scanner (domains appear in paste configs/dumps) ──
        self._run_pastebin_scan(sid, identifier, scraped, ts)
        self._rate_limit()

        # ── Dark web (domains appear on dark web markets, phishing kits) ──
        if _cfg("ENABLE_DARK_WEB", True):
            self._run_dark_web_module(sid, identifier, scraped, ts)

        # ── Extended key-free domain intelligence (RDAP, Subdomains, Web Security, Exposure) ──
        if _cfg("ENABLE_EXTENDED_INTEL", True):
            scraped["extended"] = self._run_extended_intel(sid, identifier, "domain", ts)

    # ──────────────────────────── IP scan ────────────────────────────────────── #

    def _scan_ip(self, sid: int, identifier: str, scraped: dict):
        if not _cfg("ENABLE_IP_PROFILER", True):
            return
        ts = datetime.now()
        self._emit_module("IP Profiler", "running", "[+] IP profiler …")

        def _progress(msg):
            self.progress.emit(msg)

        try:
            from modules.ip_profiler import profile_ip

            ip = profile_ip(identifier, progress_cb=_progress)

            # ── Post-call auth error recovery ──
            if ip.get("_ipinfo_auth_error"):
                if (
                    self._try_api_recovery("ipinfo", "Authentication failed (token rejected)")
                    == "retry"
                ):
                    ip = profile_ip(identifier, progress_cb=_progress)
            if ip.get("_shodan_auth_error"):
                if (
                    self._try_api_recovery("Shodan", "Authentication failed (key rejected)")
                    == "retry"
                ):
                    ip = profile_ip(identifier, progress_cb=_progress)
            if ip.get("_abuseipdb_auth_error"):
                if (
                    self._try_api_recovery("AbuseIPDB", "Authentication failed (key rejected)")
                    == "retry"
                ):
                    ip = profile_ip(identifier, progress_cb=_progress)

            scraped["ip"] = ip

            # ── ipinfo.io findings (geo, ISP) ──
            for key, ftype in [
                ("hostname", "ip_hostname"),
                ("city", "ip_city"),
                ("region", "ip_region"),
                ("country", "ip_country"),
                ("org", "ip_org"),
                ("timezone", "ip_timezone"),
            ]:
                v = ip.get(key)
                if v is not None:
                    self._add_finding(
                        sid,
                        ftype,
                        str(v),
                        source_name="ipinfo.io",
                        confidence="high",
                        custom_timestamp=ts,
                    )

            # ── Privacy flags (only present on paid ipinfo.io plans) ──
            for key, ftype in [("is_vpn", "ip_vpn_flag"), ("is_tor", "ip_tor_flag")]:
                v = ip.get(key)
                if v is not None:
                    self._add_finding(
                        sid,
                        ftype,
                        str(v),
                        source_name="ipinfo.io",
                        confidence="high",
                        custom_timestamp=ts,
                    )

            # ── AbuseIPDB findings (correct source attribution) ──
            for key, ftype in [
                ("abuse_confidence", "ip_abuse_score"),
                ("total_reports", "ip_total_reports"),
                ("last_reported", "ip_last_reported"),
            ]:
                v = ip.get(key)
                if v is not None:
                    self._add_finding(
                        sid,
                        ftype,
                        str(v),
                        source_name="AbuseIPDB",
                        confidence="high",
                        custom_timestamp=ts,
                    )

            # ── Shodan findings ──
            for port in ip.get("open_ports", [])[:20]:
                self._add_finding(
                    sid,
                    "open_port",
                    str(port),
                    source_name="Shodan",
                    confidence="high",
                    custom_timestamp=ts,
                )
            for vuln in ip.get("vulns", [])[:10]:
                self._add_finding(
                    sid,
                    "vulnerability",
                    vuln,
                    source_name="Shodan",
                    confidence="medium",
                    custom_timestamp=ts,
                )

            has_auth_err = ip.get("_shodan_auth_error") or ip.get("_abuseipdb_auth_error")
            if has_auth_err:
                self._emit_module(
                    "IP Profiler", "api_error", "IP profile done (some APIs had auth errors)"
                )
            else:
                self._emit_module("IP Profiler", "done", "[+] IP profile complete.")
        except Exception as e:
            self._emit_module("IP Profiler", "failed", f"[X] {e}")

        # ── Web mentions ──
        if not self._should_stop():
            for mention in self._run_web_search(identifier):
                self._add_finding(
                    sid,
                    "ip_web_mention",
                    mention.get("title", "IP address found online"),
                    source_url=mention.get("url", ""),
                    source_name="Web Search",
                    confidence=mention.get("confidence", "medium"),
                    extra={"snippet": mention.get("snippet", "")},
                    custom_timestamp=ts,
                )

        self._rate_limit()

        # ── Breach aggregator (IntelX can find IPs in leak databases) ──
        self._run_breach_aggregator(sid, identifier, scraped, ts)
        self._rate_limit()

        # ── Pastebin scanner (IPs appear in paste dumps) ──
        self._run_pastebin_scan(sid, identifier, scraped, ts)
        self._rate_limit()

        # ── Dark web (IPs appear on dark web forums) ──
        if _cfg("ENABLE_DARK_WEB", True):
            self._run_dark_web_module(sid, identifier, scraped, ts)

        # ── Extended key-free IP intelligence (Shodan InternetDB, GreyNoise, RDAP, Connection) ──
        if _cfg("ENABLE_EXTENDED_INTEL", True):
            scraped["extended"] = self._run_extended_intel(sid, identifier, "ip", ts)

    # ──────────────────────────── Username scan ───────────────────────────────── #

    @staticmethod
    def _platform_allowed(name: str, allowed: set | None) -> bool:
        """Return True if the platform should run. None means all platforms allowed."""
        return allowed is None or name in allowed

    # ── Parallel module runners ───────────────────────────────────────────────
    # Each method encapsulates exactly one platform's scraping + finding logic.
    # They are designed to run concurrently inside a ThreadPoolExecutor.
    # All use _try_api_recovery_parallel() for thread-safe key recovery and
    # _selenium_semaphore to cap concurrent Chrome/WebDriver instances at 2.

    def _run_twitter_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Twitter", "running", "[+] Twitter scan …")
        try:
            with self._selenium_semaphore:
                tw = scrape_twitter_profile(identifier)
            scraped["twitter"] = tw
            profile_url = f"https://twitter.com/{identifier}"
            if tw and tw.get("_skipped"):
                self._emit_module(
                    "Twitter",
                    "skipped",
                    f"[!] Twitter skipped: {tw.get('_reason', 'login wall — could not verify')}",
                )
            elif tw and any(tw.get(k) for k in ("display_name", "followers", "joined")):
                lines = [f"Account found: @{identifier}"]
                if tw.get("display_name"):
                    lines.append(f"Name: {tw['display_name']}")
                if tw.get("bio"):
                    lines.append(f"Bio: {tw['bio']}")
                else:
                    lines.append("No bio set")
                for key, label in [
                    ("followers", "Followers"),
                    ("following", "Following"),
                    ("location", "Location"),
                    ("joined", "Joined"),
                ]:
                    if tw.get(key) is not None:
                        lines.append(f"{label}: {tw[key]}")
                self._add_finding(
                    sid,
                    "twitter_profile",
                    "\n".join(lines),
                    source_url=profile_url,
                    source_name="Twitter",
                    confidence="high",
                    custom_timestamp=ts,
                )
                for tweet in tw.get("tweets", [])[:5]:
                    self._add_finding(
                        sid,
                        "twitter_tweet",
                        tweet[:200],
                        source_url=profile_url,
                        source_name="Twitter",
                        confidence="medium",
                        custom_timestamp=ts,
                    )
                self._emit_module("Twitter", "done", "[+] Twitter done.")
            else:
                self._emit_module("Twitter", "not_found", "[+] Twitter: no profile found.")
        except Exception as e:
            _err = str(e).lower()
            if any(
                k in _err
                for k in ("401", "403", "unauthorized", "forbidden", "bearer", "invalid token")
            ):
                if self._try_api_recovery_parallel("Twitter", f"Auth failed: {e}") == "retry":
                    try:
                        with self._selenium_semaphore:
                            tw = scrape_twitter_profile(identifier)
                        scraped["twitter"] = tw
                        profile_url = f"https://twitter.com/{identifier}"
                        if tw and tw.get("_skipped"):
                            self._emit_module(
                                "Twitter",
                                "skipped",
                                f"[!] Twitter skipped: {tw.get('_reason', 'login wall — could not verify')}",
                            )
                        elif tw and any(tw.get(k) for k in ("display_name", "followers", "joined")):
                            lines = [f"Account found: @{identifier}"]
                            if tw.get("display_name"):
                                lines.append(f"Name: {tw['display_name']}")
                            if tw.get("bio"):
                                lines.append(f"Bio: {tw['bio']}")
                            else:
                                lines.append("No bio set")
                            for key, label in [
                                ("followers", "Followers"),
                                ("following", "Following"),
                                ("location", "Location"),
                                ("joined", "Joined"),
                            ]:
                                if tw.get(key) is not None:
                                    lines.append(f"{label}: {tw[key]}")
                            self._add_finding(
                                sid,
                                "twitter_profile",
                                "\n".join(lines),
                                source_url=profile_url,
                                source_name="Twitter",
                                confidence="high",
                                custom_timestamp=ts,
                            )
                            for tweet in tw.get("tweets", [])[:5]:
                                self._add_finding(
                                    sid,
                                    "twitter_tweet",
                                    tweet[:200],
                                    source_url=profile_url,
                                    source_name="Twitter",
                                    confidence="medium",
                                    custom_timestamp=ts,
                                )
                            self._emit_module("Twitter", "done", "[+] Twitter done.")
                        else:
                            self._emit_module(
                                "Twitter", "not_found", "[+] Twitter: no profile found."
                            )
                    except Exception as e2:
                        self._emit_module("Twitter", "failed", f"[X] {e2}")
                else:
                    self._emit_module("Twitter", "failed", f"[X] Auth failed: {e}")
            else:
                self._emit_module("Twitter", "failed", f"[X] {e}")

    def _run_reddit_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Reddit", "running", "[+] Reddit scan …")
        rd = None
        _rd_exception = False
        for _attempt in range(2):
            try:
                rd = scrape_reddit_user(identifier)
                if rd and rd.get("_auth_error") and _attempt == 0:
                    if (
                        self._try_api_recovery_parallel(
                            "Reddit", "Authentication failed (403 Forbidden)"
                        )
                        == "retry"
                    ):
                        continue
                break
            except Exception as e:
                if _attempt == 0:
                    err_str = str(e).lower()
                    if any(
                        k in err_str
                        for k in (
                            "oauth",
                            "unauthorized",
                            "forbidden",
                            "invalid_grant",
                            "401",
                            "403",
                        )
                    ):
                        if (
                            self._try_api_recovery_parallel(
                                "Reddit", "Authentication failed", str(e)
                            )
                            == "retry"
                        ):
                            continue
                rd = {"error": str(e)}
                _rd_exception = True
                break
        scraped["reddit"] = rd
        if rd and not rd.get("error"):
            try:
                profile_url = f"https://reddit.com/u/{identifier}"
                lines = [f"Account found: u/{identifier}"]
                if rd.get("total_karma") is not None:
                    lines.append(f"Karma: {rd['total_karma']}")
                if rd.get("creation_date"):
                    lines.append(f"Account Created: {rd['creation_date']}")
                if rd.get("top_subreddits"):
                    subs = ", ".join(f"r/{s} ({c})" for s, c in rd["top_subreddits"][:5])
                    lines.append(f"Most Active In: {subs}")
                lines.append(
                    f"Posts: {len(rd.get('posts', []))} | Comments: {len(rd.get('comments', []))}"
                )
                self._add_finding(
                    sid,
                    "reddit_profile",
                    "\n".join(lines),
                    source_url=profile_url,
                    source_name="Reddit",
                    confidence="high",
                    custom_timestamp=ts,
                )
                for post in rd.get("posts", [])[:15]:
                    if isinstance(post, dict):
                        plines = [f"r/{post.get('subreddit', '?')} — {post.get('title', '')}"]
                        if post.get("body"):
                            plines.append(post["body"][:500])
                        meta = []
                        if post.get("score") is not None:
                            meta.append(f"Score: {post['score']}")
                        if post.get("comments") is not None:
                            meta.append(f"Comments: {post['comments']}")
                        if post.get("created"):
                            meta.append(f"Date: {post['created']}")
                        if meta:
                            plines.append(" | ".join(meta))
                        if post.get("is_link") and post.get("link_url"):
                            plines.append(f"Link: {post['link_url']}")
                        self._add_finding(
                            sid,
                            "reddit_post",
                            "\n".join(plines),
                            source_url=post.get("url", profile_url),
                            source_name="Reddit",
                            confidence="low",
                            custom_timestamp=ts,
                        )
                for comment in rd.get("comments", [])[:10]:
                    if isinstance(comment, dict):
                        clines = [
                            f"r/{comment.get('subreddit', '?')} — {comment.get('text', '')[:500]}"
                        ]
                        meta = []
                        if comment.get("score") is not None:
                            meta.append(f"Score: {comment['score']}")
                        if comment.get("created"):
                            meta.append(f"Date: {comment['created']}")
                        if meta:
                            clines.append(" | ".join(meta))
                        self._add_finding(
                            sid,
                            "reddit_comment",
                            "\n".join(clines),
                            source_url=comment.get("url", profile_url),
                            source_name="Reddit",
                            confidence="low",
                            custom_timestamp=ts,
                        )
                self._emit_module("Reddit", "done", "[+] Reddit done.")
            except Exception as e:
                self._emit_module("Reddit", "failed", f"[X] Reddit: {e}")
        elif rd and rd.get("error"):
            _err_lower = rd["error"].lower()
            if "not configured" in _err_lower:
                self._emit_module("Reddit", "skipped", f"[!] Reddit skipped: {rd['error']}")
            elif any(
                k in _err_lower for k in ("not found", "suspended", "deleted", "does not exist")
            ):
                self._emit_module("Reddit", "not_found", f"[!] Reddit: {rd['error']}")
            elif _rd_exception:
                self._emit_module("Reddit", "failed", f"[X] Reddit: {rd['error']}")
            else:
                self._emit_module("Reddit", "api_error", f"[!] Reddit: {rd['error']}")
        else:
            self._emit_module("Reddit", "not_found", "[+] Reddit: no profile found.")

    def _run_github_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("GitHub", "running", "[+] GitHub scan …")
        gh = None
        _gh_exception = False
        for _attempt in range(2):
            try:
                gh = scrape_github_user(identifier)
                if gh.get("_auth_error") and _attempt == 0:
                    if (
                        self._try_api_recovery_parallel(
                            "GitHub", "Authentication failed (HTTP 401/403)"
                        )
                        == "retry"
                    ):
                        continue
                break
            except Exception as e:
                if _attempt == 0:
                    err_str = str(e).lower()
                    if any(
                        k in err_str for k in ("unauthorized", "forbidden", "401", "403", "rate")
                    ):
                        if (
                            self._try_api_recovery_parallel(
                                "GitHub", "Authentication failed", str(e)
                            )
                            == "retry"
                        ):
                            continue
                gh = {"error": str(e)}
                _gh_exception = True
                break
        scraped["github"] = gh
        if gh and gh.get("_skipped"):
            self._emit_module(
                "GitHub",
                "skipped",
                f"[!] GitHub skipped: {gh.get('_reason', 'API rate limit or invalid token')}",
            )
        elif gh and not gh.get("error") and gh.get("profile"):
            try:
                profile_url = f"https://github.com/{identifier}"
                p = gh.get("profile", {})
                lines = [f"Account found: {identifier}"]
                if p.get("name"):
                    lines.append(f"Name: {p['name']}")
                if p.get("bio"):
                    lines.append(f"Bio: {p['bio']}")
                else:
                    lines.append("No bio set")
                for key, label in [
                    ("followers", "Followers"),
                    ("following", "Following"),
                    ("public_repos", "Public Repos"),
                    ("company", "Company"),
                    ("location", "Location"),
                    ("created_at", "Joined"),
                ]:
                    if p.get(key) is not None:
                        lines.append(f"{label}: {p[key]}")
                self._add_finding(
                    sid,
                    "github_profile",
                    "\n".join(lines),
                    source_url=profile_url,
                    source_name="GitHub",
                    confidence="high",
                    custom_timestamp=ts,
                )
                for repo in gh.get("repos", [])[:5]:
                    rlines = [repo.get("name", "")]
                    if repo.get("description"):
                        rlines.append(repo["description"])
                    meta = []
                    if repo.get("language"):
                        meta.append(f"Lang: {repo['language']}")
                    if repo.get("stars") is not None:
                        meta.append(f"Stars: {repo['stars']}")
                    if repo.get("forks") is not None:
                        meta.append(f"Forks: {repo['forks']}")
                    if meta:
                        rlines.append(" | ".join(meta))
                    self._add_finding(
                        sid,
                        "github_repo",
                        "\n".join(rlines),
                        source_url=repo.get("html_url", ""),
                        source_name="GitHub",
                        confidence="medium",
                        extra=repo,
                        custom_timestamp=ts,
                    )
                note = (
                    " (anonymous fallback — configured token expired)"
                    if gh.get("_token_invalid")
                    else ""
                )
                self._emit_module("GitHub", "done", f"[+] GitHub done{note}.")
            except Exception as e:
                self._emit_module("GitHub", "failed", f"[X] GitHub: {e}")
        elif gh and gh.get("_token_invalid") and not gh.get("profile"):
            self._emit_module(
                "GitHub",
                "not_found",
                "[+] GitHub: no profile found (checked anonymously — configured token expired).",
            )
        elif gh and gh.get("error"):
            if _gh_exception:
                self._emit_module("GitHub", "failed", f"[X] GitHub: {gh['error']}")
            else:
                self._emit_module("GitHub", "api_error", f"[!] GitHub: {gh['error']}")
        else:
            self._emit_module("GitHub", "not_found", "[+] GitHub: no profile found.")

    def _run_sherlock_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Sherlock", "running", "[+] Sherlock …")
        try:
            sh = run_sherlock(identifier)
            scraped["sherlock"] = sh
            _DIRECTLY_SCRAPED_LOWER = {
                "github",
                "twitter",
                "reddit",
                "instagram",
                "snapchat",
                "telegram",
                "discord",
                "twitch",
                "linkedin",
                "pinterest",
            }
            filtered = [
                a for a in sh if a.get("platform", "").lower() not in _DIRECTLY_SCRAPED_LOWER
            ]
            if filtered:
                verified = [
                    a for a in filtered if a.get("verification_status", "verified") == "verified"
                ]
                unverified = [
                    a for a in filtered if a.get("verification_status", "verified") != "verified"
                ]
                summary_lines = [
                    f'Username "{identifier}" claimed on {len(filtered)} platform(s) '
                    f"({len(verified)} verified, {len(unverified)} unverified/blocked):"
                ]
                if verified:
                    summary_lines.append(
                        "Verified (HTTP 200): "
                        + ", ".join(a.get("platform", "") for a in verified[:30])
                    )
                if unverified:
                    uv_parts = []
                    for a in unverified[:20]:
                        code = a.get("http_status")
                        tag = f"HTTP {code}" if code else "unverified"
                        uv_parts.append(f"{a.get('platform', '')} ({tag})")
                    summary_lines.append(
                        "Needs manual check (blocked/rate-limited): " + ", ".join(uv_parts)
                    )
                summary_conf = "high" if verified else "low"
                self._add_finding(
                    sid,
                    "sherlock_summary",
                    "\n".join(summary_lines),
                    source_name="Sherlock",
                    confidence=summary_conf,
                    extra={
                        "verified_count": len(verified),
                        "unverified_count": len(unverified),
                        "total_claimed": len(filtered),
                    },
                    custom_timestamp=ts,
                )
            for acc in filtered:
                platform = acc.get("platform", "")
                conf_level = acc.get("confidence_level") or "high"
                ver_status = acc.get("verification_status") or "verified"
                http_code = acc.get("http_status")
                extra_data = {
                    "username": acc.get("username"),
                    "verification_status": ver_status,
                }
                if http_code is not None and str(http_code).strip() != "":
                    extra_data["http_status"] = http_code
                if acc.get("response_time_s") is not None:
                    extra_data["response_time_s"] = acc.get("response_time_s")
                if acc.get("status_note"):
                    extra_data["status_note"] = acc.get("status_note")
                self._add_finding(
                    sid,
                    "username_presence",
                    platform,
                    source_url=acc.get("profile_url", ""),
                    source_name="Sherlock",
                    confidence=conf_level,
                    extra=extra_data,
                    custom_timestamp=ts,
                )
            if filtered:
                self._emit_module(
                    "Sherlock",
                    "done",
                    f"Sherlock: {len(filtered)} platform(s) ({sum(1 for a in filtered if a.get('verification_status', 'verified') == 'verified')} verified).",
                )
            else:
                self._emit_module("Sherlock", "not_found", "[+] Sherlock: no accounts found.")
        except Exception as e:
            self._emit_module("Sherlock", "failed", f"[X] Sherlock: {e}")

    def _run_instagram_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Instagram", "running", "[+] Instagram …")
        try:
            from modules.instagram_scraper import scrape_instagram_user

            with self._selenium_semaphore:
                ig = scrape_instagram_user(identifier)
            scraped["instagram"] = ig
            if ig and ig.get("_skipped"):
                self._emit_module(
                    "Instagram",
                    "skipped",
                    f"[!] Instagram skipped: {ig.get('_reason', 'login expired — could not verify')}",
                )
            elif ig:
                pu = ig.get("profile_url", "")
                lines = [f"Account found: @{identifier}"]
                if ig.get("full_name"):
                    lines.append(f"Name: {ig['full_name']}")
                if ig.get("bio"):
                    lines.append(f"Bio: {ig['bio']}")
                else:
                    lines.append("No bio set")
                for key, label in [
                    ("followers", "Followers"),
                    ("following", "Following"),
                    ("post_count", "Posts"),
                    ("external_url", "Website"),
                ]:
                    if ig.get(key) is not None:
                        lines.append(f"{label}: {ig[key]}")
                if ig.get("is_private"):
                    lines.append("Account: Private")
                if ig.get("is_verified"):
                    lines.append("Verified: Yes")
                if ig.get("is_business") or ig.get("is_professional"):
                    lines.append(
                        f"Account type: {'Business' if ig.get('is_business') else 'Professional'}"
                    )
                if ig.get("category"):
                    lines.append(f"Category: {ig['category']}")
                if ig.get("pronouns"):
                    lines.append(f"Pronouns: {', '.join(ig['pronouns'])}")
                if ig.get("highlight_count"):
                    lines.append(f"Story Highlights: {ig['highlight_count']}")
                if ig.get("business_email"):
                    lines.append(f"Business Email: {ig['business_email']}")
                if ig.get("business_phone"):
                    lines.append(f"Business Phone: {ig['business_phone']}")
                if ig.get("business_location"):
                    lines.append(f"Location: {ig['business_location']}")
                if ig.get("mutual_followers"):
                    lines.append(f"Mutual Followers: {ig['mutual_followers']}")
                if ig.get("avg_likes") is not None:
                    lines.append(f"Avg Likes/Post: {ig['avg_likes']}")
                if ig.get("avg_comments") is not None:
                    lines.append(f"Avg Comments/Post: {ig['avg_comments']}")
                if ig.get("tagged_users"):
                    lines.append(f"Tagged Users: {', '.join(ig['tagged_users'][:10])}")
                if ig.get("hashtags"):
                    lines.append(f"Hashtags: {', '.join('#' + h for h in ig['hashtags'][:15])}")
                self._add_finding(
                    sid,
                    "instagram_profile",
                    "\n".join(lines),
                    source_url=pu,
                    source_name="Instagram",
                    confidence="high",
                    custom_timestamp=ts,
                )
                for post in ig.get("posts", [])[:5]:
                    post_lines = []
                    if post.get("caption"):
                        post_lines.append(post["caption"][:200])
                    meta = []
                    if post.get("likes") is not None:
                        meta.append(f"{post['likes']} likes")
                    if post.get("comments") is not None:
                        meta.append(f"{post['comments']} comments")
                    if post.get("video_views"):
                        meta.append(f"{post['video_views']} views")
                    if post.get("date"):
                        meta.append(post["date"])
                    if meta:
                        post_lines.append(" | ".join(meta))
                    if post.get("tagged_users"):
                        post_lines.append(f"Tagged: {', '.join(post['tagged_users'])}")
                    if post_lines:
                        self._add_finding(
                            sid,
                            "instagram_post",
                            "\n".join(post_lines),
                            source_url=post.get("url", pu),
                            source_name="Instagram",
                            confidence="medium",
                            custom_timestamp=ts,
                        )
                if not ig.get("posts"):
                    for cap in ig.get("recent_captions", [])[:3]:
                        self._add_finding(
                            sid,
                            "instagram_post",
                            cap[:200],
                            source_url=pu,
                            source_name="Instagram",
                            confidence="medium",
                            custom_timestamp=ts,
                        )
                self._emit_module("Instagram", "done", "[+] Instagram done.")
            else:
                self._emit_module("Instagram", "not_found", "[+] Instagram: no profile found.")
        except Exception as e:
            self._emit_module("Instagram", "failed", f"[X] Instagram: {e}")

    def _run_snapchat_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Snapchat", "running", "[+] Snapchat …")
        try:
            from modules.snapchat_scraper import scrape_snapchat_user

            tt = scrape_snapchat_user(identifier)
            scraped["snapchat"] = tt
            if tt:
                pu = tt.get("profile_url", f"https://www.snapchat.com/add/{identifier}")
                lines = [f"Account found: @{identifier}"]
                if tt.get("display_name"):
                    lines.append(f"Name: {tt['display_name']}")
                if tt.get("bio"):
                    lines.append(f"Bio: {tt['bio']}")
                if tt.get("subscribers") is not None:
                    lines.append(f"Subscribers: {tt['subscribers']}")
                if tt.get("is_private"):
                    lines.append("Account: Private")
                self._add_finding(
                    sid,
                    "snapchat_profile",
                    "\n".join(lines),
                    source_url=pu,
                    source_name="Snapchat",
                    confidence="high",
                    custom_timestamp=ts,
                )
                self._emit_module("Snapchat", "done", "[+] Snapchat done.")
            else:
                self._emit_module("Snapchat", "not_found", "[+] Snapchat: no profile found.")
        except Exception as e:
            self._emit_module("Snapchat", "failed", f"[X] Snapchat: {e}")

    def _run_telegram_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Telegram", "running", "[+] Telegram …")
        try:
            from modules.telegram_checker import check_telegram_username

            tg = check_telegram_username(identifier)
            scraped["telegram"] = tg
            if tg and tg.get("exists"):
                pu = tg.get("profile_url", "")
                lines = [f"Account found: @{tg.get('username', identifier)}"]
                if tg.get("display_name"):
                    lines.append(f"Name: {tg['display_name']}")
                if tg.get("description"):
                    lines.append(f"Bio: {tg['description']}")
                if tg.get("subscriber_count") is not None:
                    lines.append(f"Subscribers: {tg['subscriber_count']}")
                if not tg.get("description") and not tg.get("subscriber_count"):
                    lines.append("No bio set")
                self._add_finding(
                    sid,
                    "telegram_profile",
                    "\n".join(lines),
                    source_url=pu,
                    source_name="Telegram",
                    confidence="high",
                    custom_timestamp=ts,
                    extra={"web_url": tg.get("web_url", "")},
                )
                self._emit_module("Telegram", "done", "[+] Telegram done.")
            else:
                self._emit_module("Telegram", "not_found", "[+] Telegram: no profile found.")
        except Exception as e:
            self._emit_module("Telegram", "failed", f"[X] Telegram: {e}")

    def _run_discord_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Discord", "running", "[+] Discord …")
        try:
            from modules.discord_checker import check_discord_username

            dc = check_discord_username(identifier)
            scraped["discord"] = dc
            if dc.get("exists"):
                lines = [f"Account found: {identifier}"]
                if dc.get("note"):
                    lines.append(f"Note: {dc['note']}")
                self._add_finding(
                    sid,
                    "discord_profile",
                    "\n".join(lines),
                    source_name="Discord",
                    confidence="medium",
                    custom_timestamp=ts,
                )
                self._emit_module("Discord", "done", "[+] Discord done.")
            else:
                self._emit_module("Discord", "not_found", "[+] Discord: username not registered.")
        except Exception as e:
            self._emit_module("Discord", "failed", f"[X] Discord: {e}")

    def _run_twitch_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Twitch", "running", "[+] Twitch …")
        try:
            from modules.twitch_scraper import scrape_twitch_user

            tw2 = scrape_twitch_user(identifier)
            scraped["twitch"] = tw2
            if tw2 and tw2.get("_skipped"):
                self._emit_module(
                    "Twitch",
                    "skipped",
                    f"[!] Twitch skipped: {tw2.get('_reason', 'network/SSL error')}",
                )
            elif tw2 and tw2.get("channel_id"):
                pu = tw2.get("profile_url", "")
                lines = [f"Account found: {identifier}"]
                if tw2.get("display_name"):
                    lines.append(f"Name: {tw2['display_name']}")
                if tw2.get("description"):
                    lines.append(f"Bio: {tw2['description']}")
                else:
                    lines.append("No bio set")
                if tw2.get("channel_id"):
                    lines.append(f"Channel ID: {tw2['channel_id']}")
                self._add_finding(
                    sid,
                    "twitch_profile",
                    "\n".join(lines),
                    source_url=pu,
                    source_name="Twitch",
                    confidence="high",
                    custom_timestamp=ts,
                )
                self._emit_module("Twitch", "done", "[+] Twitch done.")
            else:
                self._emit_module("Twitch", "not_found", "[+] Twitch: no profile found.")
        except Exception as e:
            self._emit_module("Twitch", "failed", f"[X] Twitch: {e}")

    def _run_linkedin_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("LinkedIn", "running", "[+] LinkedIn …")
        try:
            from modules.linkedin_scraper import scrape_linkedin_user

            with self._selenium_semaphore:
                li = scrape_linkedin_user(identifier)
            if li.get("_cookie_auth_error"):
                if (
                    self._try_api_recovery_parallel(
                        "LinkedIn", "Session cookie invalid or expired (authwall detected)"
                    )
                    == "retry"
                ):
                    with self._selenium_semaphore:
                        li = scrape_linkedin_user(identifier)
                if li.get("_cookie_auth_error"):
                    self._emit_module(
                        "LinkedIn",
                        "skipped",
                        "[!] LinkedIn skipped: session cookie expired — update li_at in Settings.",
                    )
                    scraped["linkedin"] = {
                        "_skipped": True,
                        "_reason": "li_at session cookie expired",
                    }
                    return
            scraped["linkedin"] = li
            if li and li.get("_skipped"):
                self._emit_module(
                    "LinkedIn",
                    "skipped",
                    f"[!] LinkedIn skipped: {li.get('_reason', 'authwall — could not verify')}",
                )
            elif li and (li.get("full_name") or li.get("headline")):
                pu = li.get("profile_url", f"https://www.linkedin.com/in/{identifier}/")
                lines = [f"Account found: {li.get('username', identifier)}"]
                if li.get("full_name"):
                    lines.append(f"Name: {li['full_name']}")
                if li.get("headline"):
                    lines.append(f"Headline: {li['headline']}")
                if li.get("location"):
                    lines.append(f"Location: {li['location']}")
                if li.get("connections"):
                    lines.append(f"Connections: {li['connections']}")
                if li.get("is_premium"):
                    lines.append("Premium: Yes")
                if li.get("experience"):
                    top = li["experience"][0]
                    if top.get("title") or top.get("company"):
                        lines.append(
                            f"Current Role: {top.get('title', '')} @ {top.get('company', '')}".strip(
                                " @"
                            )
                        )
                    if len(li["experience"]) > 1:
                        lines.append(f"Total Experience Entries: {len(li['experience'])}")
                if li.get("education"):
                    for edu in li["education"]:
                        parts = [edu.get("school", "")]
                        if edu.get("degree"):
                            parts.append(edu["degree"])
                        if edu.get("years"):
                            parts.append(edu["years"])
                        lines.append(f"Education: {' | '.join(p for p in parts if p)}")
                if li.get("certifications"):
                    for cert in li["certifications"]:
                        parts = [cert.get("name", "")]
                        if cert.get("issuer"):
                            parts.append(cert["issuer"])
                        if cert.get("date"):
                            parts.append(cert["date"])
                        lines.append(f"Certification: {' | '.join(p for p in parts if p)}")
                if li.get("skills"):
                    lines.append(f"Skills: {', '.join(li['skills'][:10])}")
                if li.get("summary"):
                    lines.append(f"Summary: {li['summary'][:200]}")
                if li.get("profile_pic_url"):
                    lines.append(f"Photo: {li['profile_pic_url']}")
                self._add_finding(
                    sid,
                    "linkedin_profile",
                    "\n".join(lines),
                    source_url=pu,
                    source_name="LinkedIn",
                    confidence="high",
                    custom_timestamp=ts,
                )
                for c in li.get("candidates", []):
                    clines = [f"Candidate profile: {c.get('username', '')}"]
                    if c.get("full_name"):
                        clines.append(f"Name: {c['full_name']}")
                    if c.get("headline"):
                        clines.append(f"Headline: {c['headline']}")
                    if c.get("location"):
                        clines.append(f"Location: {c['location']}")
                    if c.get("connections"):
                        clines.append(f"Connections: {c['connections']}")
                    if c.get("is_premium"):
                        clines.append("Premium: Yes")
                    if c.get("experience"):
                        top = c["experience"][0]
                        if top.get("title") or top.get("company"):
                            clines.append(
                                f"Current Role: {top.get('title', '')} @ {top.get('company', '')}".strip(
                                    " @"
                                )
                            )
                    if c.get("education"):
                        for edu in c["education"]:
                            parts = [edu.get("school", "")]
                            if edu.get("degree"):
                                parts.append(edu["degree"])
                            if edu.get("years"):
                                parts.append(edu["years"])
                            clines.append(f"Education: {' | '.join(p for p in parts if p)}")
                    if c.get("certifications"):
                        for cert in c["certifications"]:
                            parts = [cert.get("name", "")]
                            if cert.get("issuer"):
                                parts.append(cert["issuer"])
                            if cert.get("date"):
                                parts.append(cert["date"])
                            clines.append(f"Certification: {' | '.join(p for p in parts if p)}")
                    if c.get("skills"):
                        clines.append(f"Skills: {', '.join(c['skills'][:10])}")
                    if c.get("summary"):
                        clines.append(f"Summary: {c['summary'][:200]}")
                    if c.get("profile_pic_url"):
                        clines.append(f"Photo: {c['profile_pic_url']}")
                    self._add_finding(
                        sid,
                        "linkedin_profile",
                        "\n".join(clines),
                        source_url=c.get("profile_url", ""),
                        source_name="LinkedIn",
                        confidence="medium",
                        custom_timestamp=ts,
                    )
                n_found = 1 + len(li.get("candidates", []))
                suffix = f" ({n_found} profiles)" if n_found > 1 else ""
                self._emit_module("LinkedIn", "done", f"[+] LinkedIn done{suffix}.")
            else:
                self._emit_module("LinkedIn", "not_found", "[+] LinkedIn: no profile found.")
        except Exception as e:
            self._emit_module("LinkedIn", "failed", f"[X] LinkedIn: {e}")

    def _run_pinterest_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Pinterest", "running", "[+] Pinterest …")
        try:
            from modules.pinterest_scraper import scrape_pinterest_user

            pt = scrape_pinterest_user(identifier)
            scraped["pinterest"] = pt
            if pt:
                pu = pt.get("profile_url", "")
                lines = [f"Account found: {identifier}"]
                if pt.get("full_name"):
                    lines.append(f"Name: {pt['full_name']}")
                if pt.get("bio"):
                    lines.append(f"Bio: {pt['bio']}")
                else:
                    lines.append("No bio set")
                for key, label in [
                    ("followers", "Followers"),
                    ("following", "Following"),
                    ("board_count", "Boards"),
                    ("pin_count", "Pins"),
                ]:
                    if pt.get(key) is not None:
                        lines.append(f"{label}: {pt[key]}")
                if pt.get("is_verified"):
                    lines.append("Verified: Yes")
                self._add_finding(
                    sid,
                    "pinterest_profile",
                    "\n".join(lines),
                    source_url=pu,
                    source_name="Pinterest",
                    confidence="high",
                    custom_timestamp=ts,
                )
                self._emit_module("Pinterest", "done", "[+] Pinterest done.")
            else:
                self._emit_module("Pinterest", "not_found", "[+] Pinterest: no profile found.")
        except Exception as e:
            self._emit_module("Pinterest", "failed", f"[X] Pinterest: {e}")

    def _run_dark_web_module(self, sid: int, identifier: str, scraped: dict, ts) -> None:
        if self._should_stop():
            return
        self._emit_module("Dark Web", "running", "[+] Dark web scan …")
        try:
            dw = check_dark_web_mentions(identifier)
            scraped["dark_web"] = dw
            for mention in dw.get("mentions", []):
                self._add_finding(
                    sid,
                    "dark_web_mention",
                    mention.get("title") or mention.get("snippet", "")[:200],
                    source_url=mention.get("url"),
                    source_name=mention.get("source", "Dark Web"),
                    confidence=mention.get("confidence", "medium"),
                    extra=mention,
                    custom_timestamp=ts,
                )
            self._emit_module(
                "Dark Web", "done", f"[+] Dark web: {dw.get('mention_count', 0)} mentions."
            )
        except Exception as e:
            self._emit_module("Dark Web", "failed", f"[X] Dark web: {e}")

    def _scan_username(
        self, sid: int, identifier: str, scraped: dict, allowed_platforms: set | None = None
    ):
        ts = datetime.now()
        _valid_username = bool(re.match(r"^[a-zA-Z0-9._\-]+$", identifier))
        if not _valid_username:
            print(
                "[!] Input contains spaces or special characters — skipping social media scrapers, running general search modules only."
            )

        # ── Pre-flight: recover missing credentials before parallel work starts ──
        self._preflight_validate_keys()

        # ── Web mentions — sequential, fires first before Selenium/bulk modules ──
        if not self._should_stop():
            for mention in self._run_web_search(identifier):
                self._add_finding(
                    sid,
                    "username_web_mention",
                    mention.get("title", "Username found online"),
                    source_url=mention.get("url", ""),
                    source_name="Web Search",
                    confidence=mention.get("confidence", "medium"),
                    extra={"snippet": mention.get("snippet", "")},
                    custom_timestamp=ts,
                )

        # ── Build parallel task list ─────────────────────────────────────────
        _ap = allowed_platforms
        _module_tasks = []  # list of (display_name, bound_method)

        if not self._should_stop():
            if (
                _valid_username
                and _cfg("ENABLE_TWITTER", True)
                and self._platform_allowed("Twitter", _ap)
            ):
                _module_tasks.append(("Twitter", self._run_twitter_module))
            if (
                _valid_username
                and _cfg("ENABLE_REDDIT", True)
                and self._platform_allowed("Reddit", _ap)
            ):
                _module_tasks.append(("Reddit", self._run_reddit_module))
            if (
                _valid_username
                and _cfg("ENABLE_GITHUB", True)
                and self._platform_allowed("GitHub", _ap)
            ):
                _module_tasks.append(("GitHub", self._run_github_module))
            if (
                _valid_username
                and _cfg("ENABLE_SHERLOCK", True)
                and self._platform_allowed("Sherlock", _ap)
            ):
                _module_tasks.append(("Sherlock", self._run_sherlock_module))
            if (
                _valid_username
                and _cfg("ENABLE_INSTAGRAM", True)
                and self._platform_allowed("Instagram", _ap)
            ):
                _module_tasks.append(("Instagram", self._run_instagram_module))
            if (
                _valid_username
                and _cfg("ENABLE_SNAPCHAT", True)
                and self._platform_allowed("Snapchat", _ap)
            ):
                _module_tasks.append(("Snapchat", self._run_snapchat_module))
            if (
                _valid_username
                and _cfg("ENABLE_TELEGRAM", True)
                and self._platform_allowed("Telegram", _ap)
            ):
                _module_tasks.append(("Telegram", self._run_telegram_module))
            if (
                _valid_username
                and _cfg("ENABLE_DISCORD", True)
                and self._platform_allowed("Discord", _ap)
            ):
                _module_tasks.append(("Discord", self._run_discord_module))
            if (
                _valid_username
                and _cfg("ENABLE_TWITCH", True)
                and self._platform_allowed("Twitch", _ap)
            ):
                _module_tasks.append(("Twitch", self._run_twitch_module))
            # LinkedIn runs for both valid usernames AND name inputs (spaces)
            if _cfg("ENABLE_LINKEDIN", True) and self._platform_allowed("LinkedIn", _ap):
                _module_tasks.append(("LinkedIn", self._run_linkedin_module))
            if (
                _valid_username
                and _cfg("ENABLE_PINTEREST", True)
                and self._platform_allowed("Pinterest", _ap)
            ):
                _module_tasks.append(("Pinterest", self._run_pinterest_module))
            if _cfg("ENABLE_DARK_WEB", True) and self._platform_allowed("Dark Web", _ap):
                _module_tasks.append(("Dark Web", self._run_dark_web_module))
            if _valid_username and _cfg("ENABLE_EXTENDED_INTEL", True):
                _module_tasks.append(("Extended Intel", self._run_extended_username_module))

        # ── Execute all modules in parallel, collect results as they finish ──
        if _module_tasks:
            _n_workers = min(10, len(_module_tasks))
            with ThreadPoolExecutor(max_workers=_n_workers) as _exe:
                _futures = {
                    _exe.submit(fn, sid, identifier, scraped, ts): name
                    for name, fn in _module_tasks
                }
                for _future in as_completed(_futures):
                    _name = _futures[_future]
                    try:
                        _future.result()
                    except Exception as _exc:
                        # Safety net: individual module errors are caught inside each
                        # runner method; this handles any unforeseen exception that
                        # escapes the method's own try/except.
                        self._emit_module(_name, "failed", f"[X] Unhandled: {_exc}")

        # ── Post-parallel: breach aggregator + pastebin scanner (sequential) ──
        # These run after the executor to avoid HIBP key conflicts and to keep
        # their existing sequential auth-recovery logic unchanged.
        self._run_breach_aggregator(sid, identifier, scraped, ts)
        self._run_pastebin_scan(sid, identifier, scraped, ts)

    # ──────────────────────────── Auto-discovery ─────────────────────────────── #

    def run_scans_with_discovery(
        self, identifier: str, enable_auto_scan: bool = True, max_discovered: int = 3
    ):
        """Run main scan then optionally scan discovered child entities."""
        self.run_scans(identifier)

        if not enable_auto_scan:
            return

        db = SessionLocal()
        try:
            suspect = (
                db.query(Suspect)
                .filter(Suspect.input_value == identifier)
                .order_by(Suspect.id.desc())
                .first()
            )
            if not suspect:
                return

            findings = db.query(Finding).filter(Finding.suspect_id == suspect.id).all()
            entities = extract_from_findings(findings)

            candidates = []
            for email in entities.emails[:5]:
                if email.lower() != identifier.lower():
                    candidates.append(("email", email))
            for username in entities.usernames[:5]:
                if username.lower() != identifier.lower():
                    candidates.append(("username", username))
            for phone in entities.phones[:3]:
                if phone != identifier:
                    candidates.append(("phone", phone))

            to_scan = candidates[:max_discovered]
            if not to_scan:
                self.progress.emit("[*] No related entities discovered.")
                return

            self.progress.emit(f"[>] Auto-scanning {len(to_scan)} discovered entities …")
            for etype, evalue in to_scan:
                child_id = self._create_suspect(etype, evalue, discovered_from=suspect.id, depth=1)
                self.progress.emit(f"    [+] Auto-scan: {etype} = {evalue}")
                self._run_single_scan(child_id, etype, evalue)
                self._rate_limit()

        finally:
            db.close()

    def _run_single_scan(self, suspect_id: int, id_type: str, identifier: str):
        """Lightweight scan used by auto-discovery."""
        ts = datetime.now()
        try:
            if id_type == "username":
                try:
                    sh = run_sherlock(identifier)
                    for acc in sh[:20]:
                        extra_data = {
                            "username": acc.get("username", identifier),
                            "verification_status": acc.get("verification_status", "verified"),
                        }
                        if acc.get("http_status") is not None:
                            extra_data["http_status"] = acc.get("http_status")
                        if acc.get("status_note"):
                            extra_data["status_note"] = acc.get("status_note")
                        self._add_finding(
                            suspect_id,
                            "username_presence",
                            acc.get("platform", ""),
                            source_url=acc.get("profile_url", ""),
                            source_name="Sherlock",
                            confidence=acc.get("confidence_level", "high"),
                            extra=extra_data,
                            custom_timestamp=ts,
                        )
                except Exception as e:
                    self.progress.emit(f"    [!] Auto-scan Sherlock failed: {e}")

            elif id_type == "email":
                try:
                    profiler = EmailProfiler(
                        hibp_api_key=_cfg("HIBP_API_KEY", "") or None,
                        emailrep_key=_cfg("EMAILREP_API_KEY", "") or None,
                    )
                    em = profiler.profile_email(identifier)
                    for b in em.get("breaches", {}).get("breaches", [])[:5]:
                        self._add_finding(
                            suspect_id,
                            "data_breach",
                            f"{b.get('name')} – {b.get('title', 'N/A')}",
                            source_name="HIBP",
                            confidence="high",
                            extra=b,
                            custom_timestamp=ts,
                        )
                except Exception as e:
                    self.progress.emit(f"    [!] Auto-scan email failed: {e}")

            elif id_type == "phone":
                try:
                    ph = _profile_phone_raw(identifier)
                    norm = ph.get("normalized", {})
                    if norm.get("country_code"):
                        self._add_finding(
                            suspect_id,
                            "phone_country",
                            norm["country_code"],
                            source_name="Normalization",
                            confidence="high",
                            custom_timestamp=ts,
                        )
                    if norm.get("local"):
                        self._add_finding(
                            suspect_id,
                            "phone_local",
                            norm["local"],
                            source_name="Normalization",
                            confidence="high",
                            custom_timestamp=ts,
                        )
                except Exception as e:
                    self.progress.emit(f"    [!] Auto-scan phone failed: {e}")

        except Exception as e:
            self.progress.emit(f"    [!] Auto-scan error: {e}")
