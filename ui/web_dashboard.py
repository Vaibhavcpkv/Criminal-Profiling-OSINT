"""
Web-style Dynamic Intelligence Dashboard Window & QWebChannel Bridge.

Powers:
  1. Animated Web Login / First-Time Setup / TOTP 2FA / Password Recovery
  2. Live Multi-Platform OSINT Command & Scan + Batch Scan
  3. Intelligence Results + Inline Interactive D3 Graph & Timeline Modals + PDF/JSON
  4. Synthesized Intel Dossier
  5. Full 12-Engine Web Image Recon & Forensics Lab (via _ImageReconWorker)
  6. Live API & Session Health Diagnostics + Inline Hot-Reload Key Editor
  7. Investigation History, Reports Vault, Settings & Rotating Audit Logs

Note: Every native dialog / external viewer launch is scheduled via QTimer.singleShot(0, ...)
so QWebChannel slots ALWAYS return immediately without starving Chromium's IPC pump.
"""

from __future__ import annotations

import base64
import configparser
import json
import mimetypes
import os
from datetime import datetime
from pathlib import Path
from urllib.parse import quote_plus

from PyQt6.QtCore import QObject, Qt, QThread, QTimer, QUrl, pyqtSignal, pyqtSlot
from PyQt6.QtGui import QColor, QDesktopServices, QKeySequence, QShortcut
from PyQt6.QtWebChannel import QWebChannel
from PyQt6.QtWebEngineCore import QWebEnginePage, QWebEngineSettings
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QMainWindow,
    QVBoxLayout,
)

from app.auth import (
    authenticate,
    begin_password_recovery,
    clear_session,
    create_user,
    get_session,
    has_any_users,
    is_admin,
    is_logged_in,
    reset_password,
    set_session,
    verify_recovery_answers,
    verify_totp,
)
from app.db import SessionLocal
from app.models import Finding, Suspect
from config import settings as _settings
from core.worker import Worker
from modules.api_health import get_static_health, run_live_health_check
from ui.main_window import (
    _compute_threat_score,
    _generate_conclusion,
    _init_api_key_bridge,
    _init_credential_bridge,
    _set_titlebar_color,
)
from ui.widgets.cyber_card import _friendly_type_label, _parse_extra_json
from utils.validators import sanitize_input


def _jdump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)


def _categorize_finding(f_type: str, source: str, ver_status: str) -> str:
    t = (f_type or "").lower()
    s = (source or "").lower()
    if ver_status in ("rate_limited", "blocked_waf", "unverified_challenge"):
        return "needs_check"
    if any(k in t for k in ("breach", "paste", "dark_web", "leaked")):
        return "breach"
    if any(
        k in t
        for k in (
            "ip_",
            "dns",
            "whois",
            "open_port",
            "vulnerability",
            "subdomain",
            "ssl_",
            "domain_registration",
            "web_security",
            "web_technology",
            "email_spf",
            "email_dmarc",
        )
    ):
        return "network"
    if any(
        k in s
        for k in (
            "sherlock",
            "github",
            "reddit",
            "twitter",
            "instagram",
            "linkedin",
            "telegram",
            "discord",
            "twitch",
            "pinterest",
            "snapchat",
            "keybase",
            "gitlab",
            "hacker news",
            "dev.to",
            "bluesky",
            "mastodon",
            "npm",
            "docker hub",
            "pypi",
            "gravatar",
        )
    ):
        return "profile"
    return "intel"


def _serialize_finding(f: Finding) -> dict:
    extra = _parse_extra_json(getattr(f, "extra_json", None))
    ver = extra.get("verification_status") or (
        "verified" if (f.confidence or "").lower() == "high" else "unverified"
    )
    return {
        "id": f.id,
        "suspect_id": f.suspect_id,
        "type": f.type or "unknown",
        "friendly_type": _friendly_type_label(f.type),
        "value": f.value or "",
        "source_name": f.source_name or "Unknown",
        "source_url": f.source_url or "",
        "confidence": (f.confidence or "low").lower(),
        "captured_at": str(f.captured_at or ""),
        "verification_status": ver,
        "http_status": extra.get("http_status"),
        "response_time_s": extra.get("response_time_s"),
        "status_note": extra.get("status_note", ""),
        "snippet": extra.get("snippet", ""),
        "web_url": extra.get("web_url", ""),
        "extra": extra,
        "category": _categorize_finding(f.type or "", f.source_name or "", ver),
    }


def _build_suspect_payload(
    suspect_id: int, module_audit: dict | None = None, duration_s: float | None = None
) -> dict:
    with SessionLocal() as db:
        suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
        if not suspect:
            return {"error": f"Suspect #{suspect_id} not found"}
        findings = db.query(Finding).filter(Finding.suspect_id == suspect.id).all()
        for f in findings:
            db.expunge(f)
        s_info = {
            "id": suspect.id,
            "input_type": suspect.input_type,
            "input_value": suspect.input_value,
            "created_at": str(suspect.created_at or ""),
            "batch_id": suspect.batch_id,
        }

    _conf_rank = {"high": 0, "medium": 1, "low": 2}
    serialized = sorted(
        (_serialize_finding(f) for f in findings),
        key=lambda x: (
            0 if "summary" in x["type"] else (2 if x["category"] == "needs_check" else 1),
            _conf_rank.get(x["confidence"], 3),
            x["source_name"],
        ),
    )
    by_source: dict[str, list] = {}
    for f in findings:
        by_source.setdefault(f.source_name or "Unknown", []).append(f)

    conclusion_lines, _ = (
        _generate_conclusion(findings, s_info["input_value"], by_source=by_source)
        if findings
        else ([("No public findings returned for this target.", "neutral")], "#5E7A61")
    )
    score = _compute_threat_score(findings) if findings else 0

    brief = {}
    try:
        from modules.intelligence_summarizer import build_intel_brief

        brief = build_intel_brief(suspect_id) or {}
    except Exception:
        brief = {}

    verified_n = sum(
        1 for x in serialized if x["category"] != "needs_check" and x["type"] != "sherlock_summary"
    )
    needs_check_n = sum(1 for x in serialized if x["category"] == "needs_check")
    breach_n = sum(1 for x in serialized if x["category"] == "breach")

    return {
        "suspect": s_info,
        "findings": serialized,
        "threat_score": score,
        "conclusion": [{"text": t, "tone": c} for t, c in conclusion_lines],
        "counts": {
            "total": len(serialized),
            "verified": verified_n,
            "needs_check": needs_check_n,
            "breaches": breach_n,
            "sources": len([k for k in by_source if k != "Unknown"]),
        },
        "module_audit": module_audit or {},
        "duration_s": duration_s,
        "brief": brief,
    }


def _image_to_preview_meta(path_str: str) -> dict:
    p = Path(path_str)
    if not p.exists() or not p.is_file():
        return {"ok": False, "error": "File not found"}
    size_kb = round(p.stat().st_size / 1024, 1)
    dims = ""
    data_uri = ""
    try:
        import io

        from PIL import Image

        with Image.open(p) as im:
            dims = f"{im.width} × {im.height} ({im.format or p.suffix.upper().lstrip('.')})"
            thumb = im.copy()
            thumb.thumbnail((560, 560))
            if thumb.mode not in ("RGB", "RGBA"):
                thumb = thumb.convert("RGB")
            buf = io.BytesIO()
            thumb.save(buf, format="PNG")
            b64 = base64.b64encode(buf.getvalue()).decode("ascii")
            data_uri = f"data:image/png;base64,{b64}"
    except Exception:
        mime = mimetypes.guess_type(str(p))[0] or "image/jpeg"
        raw = p.read_bytes()[:2_500_000]
        data_uri = f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"

    return {
        "ok": True,
        "path": str(p),
        "name": p.name,
        "size_kb": size_kb,
        "dimensions": dims,
        "preview": data_uri,
    }


# ── Background worker threads ────────────────────────────────────────────────


class _ScanRunnerThread(QThread):
    progress = pyqtSignal(str)
    module_status = pyqtSignal(str, str, str)
    completed = pyqtSignal(dict)

    def __init__(self, targets: list[tuple[str, set | None]], parent=None):
        super().__init__(parent)
        self._targets = targets
        self._worker: Worker | None = None
        self._stopped = False

    def run(self):
        last_payload: dict = {}
        batch_id = int(datetime.now().timestamp()) if len(self._targets) > 1 else None
        for idx, (identifier, allowed) in enumerate(self._targets, 1):
            if self._stopped:
                break
            if len(self._targets) > 1:
                self.progress.emit(
                    f"\n=== Batch target {idx}/{len(self._targets)}: {identifier} ==="
                )
            self._worker = Worker()
            scraped_holder: list[dict] = []
            self._worker.progress.connect(self._on_prog)
            self._worker.module_status.connect(self._on_mod)
            self._worker.results_ready.connect(lambda d: scraped_holder.append(d))
            self._worker.run_scans(identifier, allowed, batch_id)
            if self._stopped:
                break
            scraped = scraped_holder[0] if scraped_holder else {}
            sid = scraped.get("_suspect_id")
            mod_audit = scraped.get("_module_audit") or {}
            dur = scraped.get("_scan_duration_s")
            if sid:
                last_payload = _build_suspect_payload(sid, module_audit=mod_audit, duration_s=dur)
        self.completed.emit(last_payload)

    def _on_prog(self, msg: str):
        if not self._stopped:
            self.progress.emit(msg)

    def _on_mod(self, name: str, status: str, msg: str):
        if not self._stopped:
            self.module_status.emit(name, status, msg)

    def stop(self):
        self._stopped = True
        if self._worker:
            self._worker._stop_flag = True


class _HealthProbeThread(QThread):
    item_done = pyqtSignal(dict)
    all_done = pyqtSignal(list)

    def run(self):
        res = run_live_health_check(on_item_done=lambda d: self.item_done.emit(d))
        self.all_done.emit(res)


# ── Custom WebEnginePage ─────────────────────────────────────────────────────


class _DashboardWebPage(QWebEnginePage):
    def acceptNavigationRequest(self, url: QUrl, nav_type, is_main_frame: bool) -> bool:
        scheme = (url.scheme() or "").lower()
        if is_main_frame and scheme in ("http", "https", "mailto"):
            QDesktopServices.openUrl(url)
            return False
        if not is_main_frame and scheme in ("http", "https"):
            # External link clicked inside iframe (e.g., D3 Graph / Timeline node link)
            if nav_type == QWebEnginePage.NavigationType.NavigationTypeLinkClicked:
                QDesktopServices.openUrl(url)
                return False
        return super().acceptNavigationRequest(url, nav_type, is_main_frame)


# ── QWebChannel Python Bridge ────────────────────────────────────────────────


class DashboardBridge(QObject):
    scanProgress = pyqtSignal(str)
    moduleStatus = pyqtSignal(str)
    scanFinished = pyqtSignal(str)
    apiHealthItem = pyqtSignal(str)
    apiHealthDone = pyqtSignal(str)
    toast = pyqtSignal(str)
    stateUpdated = pyqtSignal(str)

    # Image Recon signals
    imageFilePicked = pyqtSignal(str)
    imageEngineStatus = pyqtSignal(str)
    imageProgress = pyqtSignal(str)
    imageReconFinished = pyqtSignal(str)

    def __init__(self, window: "WebDashboardWindow"):
        super().__init__(window)
        self._win = window
        self._scan_thread: _ScanRunnerThread | None = None
        self._health_thread: _HealthProbeThread | None = None
        self._img_worker = None
        self._img_suspect_id: int | None = None
        self._current_suspect_id: int | None = None
        self._pending_totp_user = None
        self._recovery_user = None
        self._active_theme: str = "obsidian"

    def _emit_toast(self, kind: str, message: str):
        self.toast.emit(_jdump({"type": kind, "message": message}))

    # ── Web Authentication / Setup / 2FA / Recovery ──────────────────────────

    def _read_last_username(self) -> str:
        cp = configparser.ConfigParser()
        p = _settings.BASE_DIR / "config.ini"
        if p.exists():
            cp.read(p, encoding="utf-8")
            return cp.get("AUTH", "last_username", fallback="").strip()
        return ""

    def _save_last_username(self, username: str):
        try:
            p = _settings.BASE_DIR / "config.ini"
            cp = configparser.ConfigParser()
            if p.exists():
                cp.read(p, encoding="utf-8")
            if not cp.has_section("AUTH"):
                cp.add_section("AUTH")
            cp.set("AUTH", "last_username", username)
            with open(p, "w", encoding="utf-8") as f:
                cp.write(f)
        except Exception:
            pass

    @pyqtSlot(result=str)
    def getAuthStatus(self) -> str:
        has_u = has_any_users()
        logged = is_logged_in()
        return _jdump(
            {
                "has_users": has_u,
                "logged_in": logged,
                "last_username": self._read_last_username(),
                "session": get_session(),
            }
        )

    @pyqtSlot(str, str, bool, result=str)
    def authLogin(self, username: str, password: str, remember: bool = True) -> str:
        u = (username or "").strip()
        if not u or not password:
            return _jdump({"ok": False, "error": "Please enter both username and password."})
        res = authenticate(u, password)
        if not res.success:
            return _jdump({"ok": False, "error": res.error or "Invalid credentials."})
        if remember:
            self._save_last_username(u)
        else:
            self._save_last_username("")
        if res.needs_totp:
            self._pending_totp_user = res.user
            return _jdump({"ok": True, "needs_totp": True})
        self._pending_totp_user = None
        return _jdump(
            {"ok": True, "needs_totp": False, "state": json.loads(self.getInitialState())}
        )

    @pyqtSlot(str, result=str)
    def authVerifyTotp(self, code: str) -> str:
        if not self._pending_totp_user:
            return _jdump({"ok": False, "error": "Session expired — please enter password again."})
        if verify_totp(self._pending_totp_user, (code or "").strip()):
            self._pending_totp_user = None
            return _jdump({"ok": True, "state": json.loads(self.getInitialState())})
        return _jdump({"ok": False, "error": "Invalid 6-digit authenticator code."})

    @pyqtSlot(str, result=str)
    def authSetupAdmin(self, payload_json: str) -> str:
        try:
            d = json.loads(payload_json or "{}")
            user, err = create_user(
                username=d.get("username", ""),
                display_name=d.get("display_name", "") or d.get("username", ""),
                password=d.get("password", ""),
                role="admin",
                q1=d.get("q1", "What was the name of your first pet?"),
                a1=d.get("a1", "osint"),
                q2=d.get("q2", "In which city were you born?"),
                a2=d.get("a2", "india"),
            )
            if not user:
                return _jdump({"ok": False, "error": err or "Could not create account."})
            set_session(user)
            self._save_last_username(user.username)
            return _jdump({"ok": True, "state": json.loads(self.getInitialState())})
        except Exception as e:
            return _jdump({"ok": False, "error": str(e)})

    @pyqtSlot(str, result=str)
    def authBeginRecovery(self, username: str) -> str:
        user, err = begin_password_recovery((username or "").strip())
        if not user:
            return _jdump({"ok": False, "error": err})
        self._recovery_user = user
        return _jdump(
            {
                "ok": True,
                "q1": user.security_question_1,
                "q2": user.security_question_2,
            }
        )

    @pyqtSlot(str, str, str, result=str)
    def authCompleteRecovery(self, a1: str, a2: str, new_pw: str) -> str:
        if not self._recovery_user:
            return _jdump({"ok": False, "error": "Start recovery by entering your username first."})
        if len(new_pw or "") < 8:
            return _jdump({"ok": False, "error": "New password must be at least 8 characters."})
        ok, err = verify_recovery_answers(self._recovery_user, a1 or "", a2 or "")
        if not ok:
            return _jdump({"ok": False, "error": err or "Incorrect security answers."})
        if reset_password(self._recovery_user.id, new_pw):
            self._recovery_user = None
            return _jdump({"ok": True})
        return _jdump({"ok": False, "error": "Could not update password."})

    # ── State & Summary Helpers ──────────────────────────────────────────────

    def _collect_db_summary(self) -> dict:
        with SessionLocal() as db:
            suspects_cnt = db.query(Suspect).count()
            findings_cnt = db.query(Finding).count()
            recent_rows = db.query(Suspect).order_by(Suspect.id.desc()).limit(60).all()
            history = []
            for s in recent_rows:
                fc = db.query(Finding).filter(Finding.suspect_id == s.id).count()
                history.append(
                    {
                        "id": s.id,
                        "input_type": s.input_type or "unknown",
                        "input_value": s.input_value or "",
                        "created_at": s.created_at.strftime("%d %b %Y · %H:%M")
                        if s.created_at
                        else "",
                        "findings_count": fc,
                        "batch_id": s.batch_id,
                    }
                )
        return {
            "stats": {"suspects": suspects_cnt, "findings": findings_cnt},
            "history": history,
        }

    def _collect_settings(self) -> dict:
        _settings.reload_settings()
        cp = configparser.ConfigParser()
        cfg_path = _settings.BASE_DIR / "config.ini"
        if cfg_path.exists():
            cp.read(cfg_path, encoding="utf-8")

        def _b(sec: str, key: str, default: bool = True) -> bool:
            raw = cp.get(sec, key, fallback=str(default)).strip().lower()
            return raw in ("true", "1", "yes")

        toggles = {
            "ENABLE_SHERLOCK": _b("SETTINGS", "ENABLE_SHERLOCK", True),
            "ENABLE_GITHUB": _b("SETTINGS", "ENABLE_GITHUB", True),
            "ENABLE_REDDIT": _b("SETTINGS", "ENABLE_REDDIT", True),
            "ENABLE_INSTAGRAM": _b("SETTINGS", "ENABLE_INSTAGRAM", True),
            "ENABLE_LINKEDIN": _b("SETTINGS", "ENABLE_LINKEDIN", True),
            "ENABLE_TWITTER": _b("SETTINGS", "ENABLE_TWITTER", True),
            "ENABLE_TELEGRAM": _b("SETTINGS", "ENABLE_TELEGRAM", True),
            "ENABLE_DISCORD": _b("SETTINGS", "ENABLE_DISCORD", True),
            "ENABLE_TWITCH": _b("SETTINGS", "ENABLE_TWITCH", True),
            "ENABLE_PINTEREST": _b("SETTINGS", "ENABLE_PINTEREST", True),
            "ENABLE_SNAPCHAT": _b("SETTINGS", "ENABLE_SNAPCHAT", True),
            "ENABLE_DARK_WEB": _b("SETTINGS", "ENABLE_DARK_WEB", True),
            "ENABLE_PASTEBIN_SCAN": _b("SETTINGS", "ENABLE_PASTEBIN_SCAN", True),
            "ENABLE_EMAIL_LOOKUP": _b("SETTINGS", "ENABLE_EMAIL_LOOKUP", True),
            "ENABLE_PHONE_LOOKUP": _b("SETTINGS", "ENABLE_PHONE_LOOKUP", True),
            "ENABLE_IP_PROFILER": _b("SETTINGS", "ENABLE_IP_PROFILER", True),
            "ENABLE_DOMAIN_PROFILER": _b("SETTINGS", "ENABLE_DOMAIN_PROFILER", True),
        }
        general = {
            "REQUEST_TIMEOUT": cp.get("SETTINGS", "REQUEST_TIMEOUT", fallback="15"),
            "MAX_RETRIES": cp.get("SETTINGS", "MAX_RETRIES", fallback="3"),
            "SCAN_RATE_LIMIT_DELAY": cp.get("SETTINGS", "SCAN_RATE_LIMIT_DELAY", fallback="0.5"),
            "TOR_PROXY_HOST": cp.get("SETTINGS", "TOR_PROXY_HOST", fallback="127.0.0.1"),
            "TOR_PROXY_PORT": cp.get("SETTINGS", "TOR_PROXY_PORT", fallback="9150"),
        }
        return {"toggles": toggles, "general": general}

    @pyqtSlot(result=str)
    def getInitialState(self) -> str:
        sess = get_session() or {"username": "analyst", "display_name": "Analyst", "role": "admin"}
        db_sum = self._collect_db_summary()
        latest_scan = None
        if db_sum["history"]:
            latest_id = db_sum["history"][0]["id"]
            self._current_suspect_id = latest_id
            latest_scan = _build_suspect_payload(latest_id)
        return _jdump(
            {
                "auth": {
                    "has_users": has_any_users(),
                    "logged_in": is_logged_in(),
                    "last_username": self._read_last_username(),
                },
                "user": {
                    "username": sess.get("username", "analyst"),
                    "display_name": sess.get("display_name") or sess.get("username", "Analyst"),
                    "role": sess.get("role", "analyst"),
                    "is_admin": is_admin(),
                },
                "version": getattr(_settings, "VERSION", "2.1"),
                "stats": db_sum["stats"],
                "history": db_sum["history"],
                "api_health": get_static_health(),
                "settings": self._collect_settings(),
                "latest_scan": latest_scan,
            }
        )

    @pyqtSlot(str, result=str)
    def detectInputType(self, raw: str) -> str:
        clean = (raw or "").strip()
        if not clean:
            return "auto"
        try:
            return Worker()._detect_type(clean)
        except Exception:
            return "username"

    @pyqtSlot(str, str)
    def startScan(self, raw_target: str, platforms_json: str = "[]"):
        clean = sanitize_input((raw_target or "").strip())
        if not clean:
            self._emit_toast(
                "error", "Please enter a valid target (username, email, phone, IP, or domain)."
            )
            return

        if self._scan_thread and self._scan_thread.isRunning():
            self._emit_toast(
                "warn", "A scan is already running — stop it first or wait for completion."
            )
            return

        allowed = None
        try:
            arr = json.loads(platforms_json or "[]")
            if isinstance(arr, list) and arr:
                allowed = set(str(x) for x in arr)
        except Exception:
            allowed = None

        self._launch_scan_targets([(clean, allowed)])

    def _launch_scan_targets(self, targets: list[tuple[str, set | None]]):
        _init_credential_bridge()
        _init_api_key_bridge()

        self._scan_thread = _ScanRunnerThread(targets, self)
        self._scan_thread.progress.connect(lambda m: self.scanProgress.emit(m))
        self._scan_thread.module_status.connect(
            lambda n, s, d: self.moduleStatus.emit(_jdump({"name": n, "status": s, "detail": d}))
        )
        self._scan_thread.completed.connect(self._on_scan_completed)
        self._scan_thread.start()

    def _on_scan_completed(self, payload: dict):
        if payload and payload.get("suspect"):
            self._current_suspect_id = payload["suspect"]["id"]
        db_sum = self._collect_db_summary()
        payload = dict(payload or {})
        payload["stats"] = db_sum["stats"]
        payload["history"] = db_sum["history"]
        self.scanFinished.emit(_jdump(payload))

    @pyqtSlot()
    def stopScan(self):
        if self._scan_thread and self._scan_thread.isRunning():
            self._scan_thread.stop()
            self._emit_toast("info", "Stopping active scan…")

    @pyqtSlot(int, result=str)
    def loadSuspect(self, suspect_id: int) -> str:
        if not suspect_id:
            return _jdump({"error": "Invalid suspect ID"})
        self._current_suspect_id = suspect_id
        return _jdump(_build_suspect_payload(suspect_id))

    @pyqtSlot(int, result=str)
    def deleteSuspect(self, suspect_id: int) -> str:
        try:
            with SessionLocal() as db:
                db.query(Finding).filter(Finding.suspect_id == suspect_id).delete()
                db.query(Suspect).filter(Suspect.id == suspect_id).delete()
                db.commit()
            if self._current_suspect_id == suspect_id:
                self._current_suspect_id = None
            db_sum = self._collect_db_summary()
            self.stateUpdated.emit(_jdump(db_sum))
            self._emit_toast("success", f"Deleted scan #{suspect_id}.")
            return _jdump({"ok": True, **db_sum})
        except Exception as e:
            self._emit_toast("error", f"Delete failed: {e}")
            return _jdump({"ok": False, "error": str(e)})

    # ── Web Image Recon Lab Bridge ───────────────────────────────────────────

    @pyqtSlot(str)
    def browseImageFile(self, role: str = "primary"):
        def _pick():
            path, _ = QFileDialog.getOpenFileName(
                self._win,
                "Select Image for Forensic Analysis",
                str(Path.home()),
                "Images (*.png *.jpg *.jpeg *.webp *.bmp *.gif *.tiff *.heic *.heif);;All Files (*.*)",
            )
            if not path:
                return
            meta = _image_to_preview_meta(path)
            meta["role"] = role
            self.imageFilePicked.emit(_jdump(meta))

        QTimer.singleShot(0, _pick)

    @pyqtSlot(str)
    def startImageRecon(self, payload_json: str):
        if self._img_worker and self._img_worker.isRunning():
            self._emit_toast("warn", "Image analysis is already running.")
            return
        try:
            d = json.loads(payload_json or "{}")
            source = (d.get("source") or "").strip()
            is_url = bool(d.get("is_url"))
            ref_path = (d.get("reference_path") or "").strip()
            eng = d.get("engines") or {}
            if not source:
                self._emit_toast("warn", "Select a local image or enter an image URL first.")
                return
            if not is_url and not Path(source).exists():
                self._emit_toast("error", f"Image file not found: {source}")
                return

            _settings.reload_settings()
            _init_api_key_bridge()
            from ui.image_recon_page import _ImageReconWorker

            self._img_suspect_id = None
            self._img_worker = _ImageReconWorker(
                image_path=source,
                is_url=is_url,
                serpapi_key=_settings.SERPAPI_API_KEY or "",
                vision_creds=_settings.GOOGLE_VISION_CREDENTIALS_PATH or "",
                tineye_key=_settings.TINEYE_API_KEY or "",
                enable_face=bool(eng.get("face", True)),
                enable_ela=bool(eng.get("ela", True)),
                enable_ocr=bool(eng.get("ocr", True)),
                enable_ai_detection=bool(eng.get("ai", True)),
                enable_stegano=bool(eng.get("stegano", True)),
                enable_geo=bool(eng.get("geo", True)),
                enable_face_match=bool(eng.get("face_match", bool(ref_path))) and bool(ref_path),
                reference_image=ref_path,
                parent=self,
            )
            self._img_worker.suspect_created.connect(self._on_img_suspect_created)
            self._img_worker.engine_status.connect(
                lambda n, s, m: self.imageEngineStatus.emit(
                    _jdump({"name": n, "status": s, "detail": m})
                )
            )
            self._img_worker.progress.connect(lambda m: self.imageProgress.emit(m))
            self._img_worker.finished.connect(self._on_img_finished)
            self._img_worker.start()
        except Exception as e:
            self._emit_toast("error", f"Could not start Image Recon: {e}")

    def _on_img_suspect_created(self, sid: int):
        self._img_suspect_id = sid
        self._current_suspect_id = sid

    def _on_img_finished(self, msg: str):
        sid = self._img_suspect_id
        payload = _build_suspect_payload(sid) if sid else {}
        db_sum = self._collect_db_summary()
        payload = dict(payload or {})
        payload["message"] = msg
        payload["stats"] = db_sum["stats"]
        payload["history"] = db_sum["history"]
        self.imageReconFinished.emit(_jdump(payload))

    @pyqtSlot()
    def stopImageRecon(self):
        if self._img_worker and self._img_worker.isRunning():
            self._img_worker._stop_flag = True
            self._emit_toast("info", "Stopping image forensic engines…")

    @pyqtSlot(str, str)
    def openReverseImageBrowser(self, engine: str, url_or_path: str):
        val = (url_or_path or "").strip()
        is_http = val.startswith("http://") or val.startswith("https://")
        enc = quote_plus(val) if is_http else ""
        urls = {
            "lens": f"https://lens.google.com/uploadbyurl?url={enc}"
            if is_http
            else "https://images.google.com/",
            "yandex": f"https://yandex.com/images/search?rpt=imageview&url={enc}"
            if is_http
            else "https://yandex.com/images/",
            "tineye": f"https://tineye.com/search?url={enc}" if is_http else "https://tineye.com/",
            "bing": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{enc}"
            if is_http
            else "https://www.bing.com/visualsearch",
        }
        target = urls.get(engine, "https://images.google.com/")
        QDesktopServices.openUrl(QUrl(target))

    # ── API Health & Settings ────────────────────────────────────────────────

    @pyqtSlot()
    def runApiHealthCheck(self):
        if self._health_thread and self._health_thread.isRunning():
            return
        self._health_thread = _HealthProbeThread(self)
        self._health_thread.item_done.connect(lambda d: self.apiHealthItem.emit(_jdump(d)))
        self._health_thread.all_done.connect(self._on_health_done)
        self._health_thread.start()

    def _on_health_done(self, items: list[dict]):
        self.apiHealthDone.emit(_jdump(items))
        ok_n = sum(1 for x in items if x.get("status") == "ok")
        exp_n = sum(1 for x in items if x.get("status") == "expired")
        tone = "warn" if exp_n else "success"
        self._emit_toast(tone, f"Health check complete: {ok_n} active, {exp_n} expired/rejected.")

    @pyqtSlot(str, str, str, result=str)
    def loginInstagram(self, username: str, password: str, totp_code: str = "") -> str:
        from modules.api_health import login_instagram_session

        res = login_instagram_session(username, password, totp_code)
        if res.get("ok"):
            self._emit_toast("success", res.get("message", "Instagram session saved."))
            res["api_health"] = get_static_health()
        else:
            self._emit_toast(
                "error" if not res.get("needs_2fa") else "warn", res.get("error", "Login failed.")
            )
        return _jdump(res)

    @pyqtSlot(str, str, str, result=str)
    def saveConfigValue(self, section: str, key: str, value: str) -> str:
        try:
            cfg_path = _settings.BASE_DIR / "config.ini"
            cp = configparser.ConfigParser()
            if cfg_path.exists():
                cp.read(cfg_path, encoding="utf-8")
            if not cp.has_section(section):
                cp.add_section(section)
            cp.set(section, key, (value or "").strip())
            with open(cfg_path, "w", encoding="utf-8") as f:
                cp.write(f)
            _settings.reload_settings()
            for mod_name in (
                "modules.github_scraper",
                "modules.reddit_scraper",
                "modules.linkedin_scraper",
            ):
                try:
                    mod = __import__(mod_name, fromlist=["reinit"])
                    if hasattr(mod, "reinit"):
                        mod.reinit()
                except Exception:
                    pass
            self._emit_toast("success", f"Saved [{section}] {key} and hot-reloaded configuration.")
            return _jdump(
                {
                    "ok": True,
                    "api_health": get_static_health(),
                    "settings": self._collect_settings(),
                }
            )
        except Exception as e:
            self._emit_toast("error", f"Failed to save setting: {e}")
            return _jdump({"ok": False, "error": str(e)})

    @pyqtSlot(str, result=str)
    def saveSettingsBatch(self, payload_json: str) -> str:
        try:
            data = json.loads(payload_json or "{}")
            cfg_path = _settings.BASE_DIR / "config.ini"
            cp = configparser.ConfigParser()
            if cfg_path.exists():
                cp.read(cfg_path, encoding="utf-8")
            if not cp.has_section("SETTINGS"):
                cp.add_section("SETTINGS")
            for k, v in (data.get("toggles") or {}).items():
                cp.set("SETTINGS", k, "true" if v else "false")
            for k, v in (data.get("general") or {}).items():
                cp.set("SETTINGS", k, str(v).strip())
            with open(cfg_path, "w", encoding="utf-8") as f:
                cp.write(f)
            _settings.reload_settings()
            self._emit_toast("success", "Settings saved and applied immediately.")
            return _jdump({"ok": True, "settings": self._collect_settings()})
        except Exception as e:
            self._emit_toast("error", f"Settings save failed: {e}")
            return _jdump({"ok": False, "error": str(e)})

    @pyqtSlot(result=str)
    def getReportsList(self) -> str:
        files_out = []
        for folder_name in ("reports", "exports", "json_exports"):
            folder = _settings.BASE_DIR / folder_name
            if not folder.exists():
                continue
            for p in folder.rglob("*"):
                if "_viz_cache" in p.parts:
                    continue
                if p.is_file() and p.suffix.lower() in (
                    ".pdf",
                    ".json",
                    ".html",
                    ".htm",
                    ".csv",
                    ".txt",
                ):
                    st = p.stat()
                    files_out.append(
                        {
                            "name": p.name,
                            "folder": folder_name,
                            "path": str(p),
                            "ext": p.suffix.lower().lstrip("."),
                            "size_kb": round(st.st_size / 1024, 1),
                            "modified": datetime.fromtimestamp(st.st_mtime).strftime(
                                "%d %b %Y · %H:%M"
                            ),
                            "mtime": st.st_mtime,
                        }
                    )
        files_out.sort(key=lambda x: -x["mtime"])
        return _jdump(files_out[:100])

    @pyqtSlot(result=str)
    def getLogsTail(self) -> str:
        log_dir = _settings.BASE_DIR / "logs"
        if not log_dir.exists():
            return _jdump({"file": "", "lines": []})
        logs = sorted(log_dir.glob("osint_*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not logs:
            return _jdump({"file": "", "lines": []})
        latest = logs[0]
        try:
            lines = latest.read_text(encoding="utf-8", errors="replace").splitlines()[-250:]
        except Exception:
            lines = []
        return _jdump({"file": latest.name, "lines": lines})

    @pyqtSlot(str)
    def openExternalUrl(self, url: str):
        if url and (url.startswith("http://") or url.startswith("https://")):
            QDesktopServices.openUrl(QUrl(url))

    @pyqtSlot(str)
    def openLocalFile(self, path_str: str):
        def _open():
            try:
                p = Path(path_str)
                if not p.is_absolute():
                    p = _settings.BASE_DIR / p
                if not p.exists():
                    p.mkdir(parents=True, exist_ok=True)
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(p.resolve())))
            except Exception as e:
                self._emit_toast("error", f"Could not open: {e}")

        QTimer.singleShot(0, _open)

    @pyqtSlot(str)
    def copyText(self, text: str):
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(text or "")
            self._emit_toast("success", "Copied to clipboard.")

    @pyqtSlot(str)
    def setWindowTheme(self, theme: str):
        # "obsidian" (default Dark Heather Obsidian) -> #161324 deep plum-obsidian
        # "sage" (Softened Sage & Heather Silk) -> #6F5D9E muted heather purple
        self._active_theme = "sage" if theme == "sage" else "obsidian"
        color = "#6F5D9E" if self._active_theme == "sage" else "#161324"
        _set_titlebar_color(self._win, color)
        self._win._page.setBackgroundColor(
            QColor("#DCD7CB" if self._active_theme == "sage" else "#13111C")
        )

    def _inject_viz_theme(self, html_path: Path, kind: str) -> None:
        """Inject matching Obsidian or Soft Sage theme CSS into generated Graph / Timeline HTML."""
        try:
            txt = html_path.read_text(encoding="utf-8", errors="replace")
            if self._active_theme == "sage":
                if kind == "graph":
                    override = """
<style id="osint-theme-override">
  body { background: #dcd7cb !important; color: #24212b !important; }
  #header { background: linear-gradient(90deg, #3a2f59, #574880) !important; }
  #sidebar { background: #e8e4da !important; border-right: 1px solid #bfb8a8 !important; }
  .stat-box, .detail-panel, .controls { background: #f0ede5 !important; border-color: #bfb8a8 !important; color: #24212b !important; }
  .sec-title { color: #5b5568 !important; }
</style>
"""
                else:
                    override = """
<style id="osint-theme-override">
  body { background: #dcd7cb !important; color: #24212b !important; }
  .container { background: #eae6dc !important; border: 1px solid #bfb8a8 !important; box-shadow: 0 18px 46px rgba(32,26,48,0.16) !important; }
  h1 { color: #5e4b90 !important; }
  .subtitle { color: #5b5568 !important; }
  .event-card, .timeline-card, .stats-bar, .filter-bar { background: #f2efe8 !important; border-color: #c7c0b0 !important; color: #24212b !important; }
  input, select { background: #f7f5f0 !important; color: #24212b !important; border-color: #bfb8a8 !important; }
</style>
"""
            else:
                if kind == "graph":
                    override = """
<style id="osint-theme-override">
  body { background: #13111c !important; color: #f1eef8 !important; }
  #header { background: linear-gradient(90deg, #1f1933, #31274f) !important; border-bottom: 1px solid #3c335c !important; }
  #sidebar { background: #191626 !important; border-right: 1px solid #2e2845 !important; color: #e8e4f3 !important; }
  .stat-chip, .stat-box, .stat-card, .detail-box, .det-val, .panel, #legend, #node-info, #node-count, .ctrl-btn, .zoom-btn {
    background: #211d32 !important; border-color: #352e52 !important; color: #f1eef8 !important;
  }
  .stat-chip .sn, .stat-chip .num { color: #f3effc !important; }
  .stat-chip.rc .sn { color: #f26f80 !important; }
  .stat-chip.ac .sn { color: #e3a268 !important; }
  .stat-chip .sl, .stat-chip .lbl, .sec-title, .stat-lbl, .label, .plat-name, .pb-name, .conf-row { color: #b5add0 !important; }
  #controls .ctrl-btn:hover, .ctrl-btn:hover { background: #312950 !important; border-color: #a491df !important; }
  svg { background: radial-gradient(circle at 50% 45%, #1d1830 0%, #110f19 100%) !important; }
  text { fill: #ece8f7 !important; }
</style>
"""
                else:
                    override = """
<style id="osint-theme-override">
  body { background: radial-gradient(circle at 20% 10%, rgba(123,104,174,0.18), transparent 45%), #13111c !important; color: #f1eef8 !important; }
  .container { background: #191626 !important; border: 1px solid #312b4a !important; box-shadow: 0 24px 64px rgba(0,0,0,0.58) !important; }
  h1 { color: #b5a3eb !important; text-shadow: none !important; }
  .subtitle { color: #9c93b8 !important; }
  .stats-bar { background: linear-gradient(135deg, #3f3366, #2c3e32) !important; border: 1px solid #453a6e !important; }
  input, select, .search-input, .filter-select {
    background: #120f1c !important; color: #f1eef8 !important; border: 1px solid #352e52 !important;
  }
  .event, .event-card, .timeline-card, .timeline-item, .event-content {
    background: #211d32 !important; color: #ebe7f5 !important; border: 1px solid #342d50 !important;
    box-shadow: 0 8px 24px rgba(0,0,0,0.36) !important;
  }
  .event::before { background: #191626 !important; border-color: #a491df !important; }
  .event-type { color: #f3effc !important; }
  .event-time { color: #a89ec7 !important; }
  .event-desc, .event-value, p, span { color: #dcd6ec; }
  .event-extra, .meta-box { background: #171424 !important; color: #b5add0 !important; border-color: #2f2848 !important; }
  .event-url a { color: #a491df !important; }
  .timeline-line, .timeline::before { background: #5a4b85 !important; }
</style>
"""
            if "</head>" in txt:
                txt = txt.replace("</head>", override + "\n</head>", 1)
            else:
                txt = override + txt
            html_path.write_text(txt, encoding="utf-8")
        except Exception:
            pass

    def _apply_native_dialog_theme(self, dlg: QDialog) -> None:
        """Recursively strip hardcoded child stylesheets and apply unified Obsidian or Soft Sage QSS with 3D depth & hover."""
        from PyQt6.QtWidgets import (
            QFrame,
            QGraphicsDropShadowEffect,
            QPushButton,
            QScrollArea,
            QTableWidget,
            QWidget,
        )

        # Clear inline cream/light stylesheets hardcoded inside legacy Qt dialogs
        for child in dlg.findChildren(QWidget):
            if child.styleSheet():
                child.setStyleSheet("")

        bg_hex = "#13111c" if self._active_theme == "obsidian" else "#dcd7cb"
        for sa in dlg.findChildren(QScrollArea):
            sa.setFrameShape(QScrollArea.Shape.NoFrame)
            if sa.viewport():
                sa.viewport().setObjectName("osintScrollViewport")
                sa.viewport().setStyleSheet(
                    f"#osintScrollViewport {{ background-color: {bg_hex}; border: none; }}"
                )
            if sa.widget():
                sa.widget().setObjectName("osintScrollBody")
                sa.widget().setStyleSheet(
                    f"#osintScrollBody {{ background-color: {bg_hex}; border: none; }}"
                )

        # Add tactile 3D drop shadows to cards, tables, and buttons
        shadow_alpha = 145 if self._active_theme == "obsidian" else 72
        for w in dlg.findChildren(QFrame):
            if w.objectName() == "userRowCard" and w.graphicsEffect() is None:
                sh = QGraphicsDropShadowEffect(w)
                sh.setBlurRadius(22)
                sh.setOffset(0, 5)
                sh.setColor(QColor(0, 0, 0, shadow_alpha))
                w.setGraphicsEffect(sh)
        for tbl in dlg.findChildren(QTableWidget):
            tbl.setMouseTracking(True)
            if tbl.viewport():
                tbl.viewport().setMouseTracking(True)
            if tbl.graphicsEffect() is None:
                sh = QGraphicsDropShadowEffect(tbl)
                sh.setBlurRadius(24)
                sh.setOffset(0, 6)
                sh.setColor(QColor(0, 0, 0, shadow_alpha))
                tbl.setGraphicsEffect(sh)
        for btn in dlg.findChildren(QPushButton):
            btn.setCursor(Qt.CursorShape.PointingHandCursor)

        if self._active_theme == "obsidian":
            dlg.setStyleSheet("""
                QDialog { background-color: #13111c; color: #f1eef8; font-family: 'Segoe UI'; }
                QWidget { color: #f1eef8; font-family: 'Segoe UI'; }
                QFrame {
                    background-color: #1b1829;
                    border-top: 2px solid #3c345e; border-left: 2px solid #352e54;
                    border-bottom: 3px solid #0b0914; border-right: 2px solid #120e21;
                    border-radius: 10px;
                }
                QGroupBox {
                    background-color: #1b1829; color: #c7b8f0;
                    border-top: 2px solid #3f3666; border-left: 2px solid #372f59;
                    border-bottom: 3px solid #0b0914; border-right: 2px solid #120e21;
                    border-radius: 10px; margin-top: 12px; padding: 14px 12px 12px 12px; font-weight: 700;
                }
                QGroupBox::title {
                    subcontrol-origin: margin; subcontrol-position: top left;
                    left: 12px; padding: 0 6px; background-color: #1b1829; color: #c7b8f0;
                }
                QLabel { background: transparent; border: none; color: #e6e1f4; }
                QLabel#panelTitle { font-size: 16px; font-weight: 900; letter-spacing: 1px; color: #f5f2fc; }
                QLabel#panelSubtitle { font-size: 12px; color: #9c93b8; }
                QLabel#userRowHandle { font-family: Consolas; font-weight: 900; color: #c7b8f0; }
                QLabel#userRowMeta { font-family: Consolas; font-size: 12px; color: #9c93b8; }
                QLabel#badgeRoleAdmin {
                    background-color: rgba(164, 145, 223, 0.20); color: #d0c2ff;
                    border: 1px solid rgba(164, 145, 223, 0.45); border-radius: 10px;
                    padding: 3px 10px; font-size: 11px; font-weight: 800;
                }
                QLabel#badgeRoleAnalyst {
                    background-color: rgba(108, 192, 216, 0.18); color: #8ad8ee;
                    border: 1px solid rgba(108, 192, 216, 0.40); border-radius: 10px;
                    padding: 3px 10px; font-size: 11px; font-weight: 800;
                }
                QLabel#badgeStatusActive {
                    background-color: rgba(134, 188, 142, 0.20); color: #98d4a0;
                    border: 1px solid rgba(134, 188, 142, 0.48); border-radius: 10px;
                    padding: 3px 10px; font-size: 11px; font-weight: 800;
                }
                QLabel#badgeStatusInactive {
                    background-color: rgba(242, 111, 128, 0.20); color: #ff94a2;
                    border: 1px solid rgba(242, 111, 128, 0.48); border-radius: 10px;
                    padding: 3px 10px; font-size: 11px; font-weight: 800;
                }
                QFrame#userRowCard {
                    background-color: #1c182c;
                    border-top: 2px solid #493f73; border-left: 2px solid #3f3666;
                    border-bottom: 4px solid #090712; border-right: 2px solid #120e21;
                    border-radius: 12px;
                }
                QFrame#userRowCard:hover {
                    background-color: #26213d;
                    border-top: 2px solid #8c78cf; border-left: 2px solid #6e5ca8;
                    border-bottom: 4px solid #110c21; border-right: 2px solid #2b2347;
                }
                QFrame#panelDivider { background-color: #2d2745; max-height: 1px; border: none; }
                QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QListWidget, QTableWidget {
                    background-color: #100d1a; color: #f3f1fa;
                    border-top: 2px solid #07050e; border-left: 2px solid #090712;
                    border-bottom: 2px solid #3f3666; border-right: 2px solid #352e54;
                    border-radius: 10px; padding: 6px 8px; selection-background-color: #7b68ae;
                }
                QTableWidget { alternate-background-color: #171426; gridline-color: #2a2442; }
                QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus {
                    border-color: #a491df;
                }
                QComboBox QAbstractItemView {
                    background-color: #191626; color: #f3f1fa; selection-background-color: #5d4d8e;
                    border: 1px solid #3b335c;
                }
                QHeaderView::section {
                    background-color: #241f38; color: #d8cff2;
                    border-top: 2px solid #4b4175; border-left: 1px solid #3f3666;
                    border-bottom: 3px solid #100d1c; border-right: 1px solid #161226;
                    padding: 8px 6px; font-weight: 800;
                }
                QTableCornerButton::section { background-color: #241f38; border: none; }
                QTableWidget::item { padding: 6px; }
                QTableWidget::item:hover { background-color: #2c2647; color: #ffffff; }
                QTableWidget::item:selected { background-color: #4c3e78; color: #ffffff; }
                QPushButton {
                    background-color: #2c2547; color: #f3f1fa;
                    border-top: 2px solid #655799; border-left: 2px solid #554982;
                    border-bottom: 4px solid #0e0b1a; border-right: 2px solid #161226;
                    border-radius: 9px; padding: 7px 16px; font-weight: 800;
                }
                QPushButton:hover {
                    background-color: #3f3566;
                    border-top: 2px solid #9d8be0; border-left: 2px solid #8270c2;
                    border-bottom: 4px solid #140f26; border-right: 2px solid #1c1633;
                }
                QPushButton#primaryActionBtn {
                    background-color: #6c59a0; color: #ffffff;
                    border-top: 2px solid #a895de; border-left: 2px solid #927fc9;
                    border-bottom: 4px solid #312652; border-right: 2px solid #3d3063;
                }
                QPushButton#primaryActionBtn:hover {
                    background-color: #7d69b5; border-top-color: #c6b7f5;
                }
                QPushButton:pressed {
                    background-color: #221d36;
                    border-top: 2px solid #120e21; border-left: 2px solid #171329;
                    border-bottom: 2px solid #594d85; border-right: 2px solid #4c4173;
                }
                QPushButton:disabled { background-color: #1a1626; color: #696082; border: 1px solid #2b2540; }
                QTableWidget QPushButton {
                    padding: 2px 10px; border-width: 1px; border-bottom-width: 2px; font-size: 12px;
                }
                QScrollArea { background-color: #13111c; border: none; }
                QScrollBar:vertical { background: #13111c; width: 10px; border: none; }
                QScrollBar::handle:vertical { background: #3b335c; border-radius: 5px; min-height: 24px; }
                QScrollBar::handle:vertical:hover { background: #7b68ae; }
                QTabWidget::pane { border: 1px solid #312b4a; background: #191626; border-radius: 8px; }
                QTabBar::tab { background: #211d32; color: #9c93b8; padding: 7px 14px; border: 1px solid #312b4a; }
                QTabBar::tab:selected { background: #463a70; color: #ffffff; }
            """)
            _set_titlebar_color(dlg, "#161324")
        else:
            dlg.setStyleSheet("""
                QDialog { background-color: #dcd7cb; color: #24212b; font-family: 'Segoe UI'; }
                QWidget { color: #24212b; font-family: 'Segoe UI'; }
                QFrame {
                    background-color: #e8e4da;
                    border-top: 2px solid #f7f4ed; border-left: 2px solid #f0ece3;
                    border-bottom: 3px solid #a8a08e; border-right: 2px solid #b5ad9c;
                    border-radius: 10px;
                }
                QGroupBox {
                    background-color: #e8e4da; color: #4e3f78;
                    border-top: 2px solid #f7f4ed; border-left: 2px solid #f0ece3;
                    border-bottom: 3px solid #a8a08e; border-right: 2px solid #b5ad9c;
                    border-radius: 10px; margin-top: 12px; padding: 14px 12px 12px 12px; font-weight: 700;
                }
                QGroupBox::title {
                    subcontrol-origin: margin; subcontrol-position: top left;
                    left: 12px; padding: 0 6px; background-color: #e8e4da; color: #4e3f78;
                }
                QLabel { background: transparent; border: none; color: #262230; }
                QLabel#panelTitle { font-size: 16px; font-weight: 900; letter-spacing: 1px; color: #241f33; }
                QLabel#panelSubtitle { font-size: 12px; color: #5f596b; }
                QLabel#userRowHandle { font-family: Consolas; font-weight: 900; color: #544385; }
                QLabel#userRowMeta { font-family: Consolas; font-size: 12px; color: #635d6e; }
                QLabel#badgeRoleAdmin {
                    background-color: rgba(108, 89, 160, 0.16); color: #544385;
                    border: 1px solid rgba(108, 89, 160, 0.42); border-radius: 10px;
                    padding: 3px 10px; font-size: 11px; font-weight: 800;
                }
                QLabel#badgeRoleAnalyst {
                    background-color: rgba(53, 117, 135, 0.15); color: #2a5f6e;
                    border: 1px solid rgba(53, 117, 135, 0.40); border-radius: 10px;
                    padding: 3px 10px; font-size: 11px; font-weight: 800;
                }
                QLabel#badgeStatusActive {
                    background-color: rgba(68, 107, 74, 0.16); color: #2f5735;
                    border: 1px solid rgba(68, 107, 74, 0.42); border-radius: 10px;
                    padding: 3px 10px; font-size: 11px; font-weight: 800;
                }
                QLabel#badgeStatusInactive {
                    background-color: rgba(165, 61, 76, 0.16); color: #8c2d3b;
                    border: 1px solid rgba(165, 61, 76, 0.42); border-radius: 10px;
                    padding: 3px 10px; font-size: 11px; font-weight: 800;
                }
                QFrame#userRowCard {
                    background-color: #ece8df;
                    border-top: 2px solid #ffffff; border-left: 2px solid #f7f4ed;
                    border-bottom: 4px solid #a69e8c; border-right: 2px solid #b5ad9c;
                    border-radius: 12px;
                }
                QFrame#userRowCard:hover {
                    background-color: #f5f2eb;
                    border-top: 2px solid #ffffff; border-left: 2px solid #dfd7f2;
                    border-bottom: 4px solid #6c59a0; border-right: 2px solid #8a78bd;
                }
                QFrame#panelDivider { background-color: #bfb8a6; max-height: 1px; border: none; }
                QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QListWidget, QTableWidget {
                    background-color: #f3f0e9; color: #24212b;
                    border-top: 2px solid #b8b09e; border-left: 2px solid #c2bba9;
                    border-bottom: 2px solid #ffffff; border-right: 2px solid #f5f2eb;
                    border-radius: 10px; padding: 6px 8px; selection-background-color: #7b68ae; selection-color: #ffffff;
                }
                QTableWidget { alternate-background-color: #eae6dc; gridline-color: #cdc7b8; }
                QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus {
                    border-color: #6c59a0;
                }
                QComboBox QAbstractItemView {
                    background-color: #f3f0e9; color: #24212b; selection-background-color: #6c59a0;
                    selection-color: #ffffff; border: 1px solid #bfb8a6;
                }
                QHeaderView::section {
                    background-color: #d4cfc1; color: #2c2836;
                    border-top: 2px solid #f2eee6; border-left: 1px solid #e6e1d5;
                    border-bottom: 3px solid #9e9685; border-right: 1px solid #aba392;
                    padding: 8px 6px; font-weight: 800;
                }
                QTableCornerButton::section { background-color: #d4cfc1; border: none; }
                QTableWidget::item { padding: 6px; }
                QTableWidget::item:hover { background-color: #dfd8ee; color: #221c33; }
                QTableWidget::item:selected { background-color: #6c59a0; color: #ffffff; }
                QPushButton {
                    background-color: #6c59a0; color: #ffffff;
                    border-top: 2px solid #a290d6; border-left: 2px solid #8e7cc2;
                    border-bottom: 4px solid #3a2e5c; border-right: 2px solid #483b70;
                    border-radius: 9px; padding: 7px 16px; font-weight: 800;
                }
                QPushButton:hover {
                    background-color: #7d69b5;
                    border-top: 2px solid #c0b0ed; border-left: 2px solid #a896db;
                    border-bottom: 4px solid #312652; border-right: 2px solid #3d3063;
                }
                QPushButton:pressed {
                    background-color: #5b498c;
                    border-top: 2px solid #3f3363; border-left: 2px solid #483b70;
                    border-bottom: 2px solid #9684c9; border-right: 2px solid #8a78bd;
                }
                QPushButton:disabled { background-color: #c7c1b3; color: #7a7468; border: 1px solid #b5afa0; }
                QTableWidget QPushButton {
                    padding: 2px 10px; border-width: 1px; border-bottom-width: 2px; font-size: 12px;
                }
                QScrollArea { background-color: #dcd7cb; border: none; }
                QScrollBar:vertical { background: #dcd7cb; width: 10px; border: none; }
                QScrollBar::handle:vertical { background: #b2ab9a; border-radius: 5px; min-height: 24px; }
                QScrollBar::handle:vertical:hover { background: #6c59a0; }
                QTabWidget::pane { border: 1px solid #beb7a5; background: #e8e4da; border-radius: 8px; }
                QTabBar::tab { background: #d4cfc1; color: #4a4556; padding: 7px 14px; border: 1px solid #beb7a5; }
                QTabBar::tab:selected { background: #6c59a0; color: #ffffff; }
            """)
            _set_titlebar_color(dlg, "#6F5D9E")

    # ── Inline Interactive Graph & Timeline + PDF/JSON Exports ───────────────

    def _resolve_sid(self, sid: int) -> int | None:
        if sid and sid > 0:
            return sid
        if self._current_suspect_id:
            return self._current_suspect_id
        with SessionLocal() as db:
            s = db.query(Suspect).order_by(Suspect.id.desc()).first()
            return s.id if s else None

    @pyqtSlot(int, result=str)
    def exportPdf(self, suspect_id: int) -> str:
        sid = self._resolve_sid(suspect_id)
        if not sid:
            self._emit_toast("warn", "Run or select a scan first.")
            return _jdump({"ok": False})
        try:
            from modules.pdf_report import generate_pdf_report

            path = generate_pdf_report(sid)
            self._emit_toast("success", f"PDF Report saved & opening: {Path(path).name}")
            QTimer.singleShot(
                50,
                lambda p=path: QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(p).resolve()))),
            )
            return _jdump({"ok": True, "path": str(path), "name": Path(path).name})
        except Exception as e:
            self._emit_toast("error", f"PDF generation failed: {e}")
            return _jdump({"ok": False, "error": str(e)})

    @pyqtSlot(int, result=str)
    def exportJson(self, suspect_id: int) -> str:
        sid = self._resolve_sid(suspect_id)
        if not sid:
            self._emit_toast("warn", "Run or select a scan first.")
            return _jdump({"ok": False})
        try:
            from modules.json_exporter import JSONExporter

            path = JSONExporter().export_suspect(sid)
            raw = Path(path).read_text(encoding="utf-8", errors="replace")
            self._emit_toast("success", f"Exported JSON: {Path(path).name}")
            return _jdump(
                {"ok": True, "path": str(path), "name": Path(path).name, "content": raw[:40000]}
            )
        except Exception as e:
            self._emit_toast("error", f"JSON export failed: {e}")
            return _jdump({"ok": False, "error": str(e)})

    @pyqtSlot(int, result=str)
    def buildGraphView(self, suspect_id: int) -> str:
        sid = self._resolve_sid(suspect_id)
        if not sid:
            self._emit_toast("warn", "Run or select a scan first.")
            return _jdump({"ok": False})
        try:
            from modules.graph_generator import generate_graph

            cache_dir = _settings.BASE_DIR / "reports" / "_viz_cache"
            cache_dir.mkdir(parents=True, exist_ok=True)
            out_file = cache_dir / f"graph_suspect_{sid}.html"
            generate_graph(sid, output_path=str(out_file))
            self._inject_viz_theme(out_file, "graph")
            url = QUrl.fromLocalFile(str(out_file.resolve())).toString()
            return _jdump(
                {
                    "ok": True,
                    "title": f"Interactive Relationship Graph — Suspect #{sid}",
                    "url": url,
                    "path": str(out_file.resolve()),
                }
            )
        except Exception as e:
            self._emit_toast("error", f"Graph generation failed: {e}")
            return _jdump({"ok": False, "error": str(e)})

    @pyqtSlot(int, result=str)
    def buildTimelineView(self, suspect_id: int) -> str:
        sid = self._resolve_sid(suspect_id)
        if not sid:
            self._emit_toast("warn", "Run or select a scan first.")
            return _jdump({"ok": False})
        try:
            from modules.timeline_generator import format_timeline_html

            cache_dir = _settings.BASE_DIR / "reports" / "_viz_cache"
            cache_dir.mkdir(parents=True, exist_ok=True)
            out_file = cache_dir / f"timeline_suspect_{sid}.html"
            format_timeline_html(sid, output_path=str(out_file))
            self._inject_viz_theme(out_file, "timeline")
            url = QUrl.fromLocalFile(str(out_file.resolve())).toString()
            return _jdump(
                {
                    "ok": True,
                    "title": f"Interactive Activity Timeline — Suspect #{sid}",
                    "url": url,
                    "path": str(out_file.resolve()),
                }
            )
        except Exception as e:
            self._emit_toast("error", f"Timeline generation failed: {e}")
            return _jdump({"ok": False, "error": str(e)})

    # ── Async Native Helper Dialogs (never block QWebChannel IPC!) ───────────

    @pyqtSlot()
    def openBatchDialog(self):
        def _show():
            try:
                from ui.batch_input_dialog import BatchInputDialog

                dlg = BatchInputDialog(self._win)
                self._apply_native_dialog_theme(dlg)
                if dlg.exec() and dlg.identifiers:
                    targets = []
                    for item in dlg.identifiers:
                        if isinstance(item, tuple) and len(item) >= 2:
                            if len(item) == 3:
                                targets.append((item[1], item[2]))
                            else:
                                targets.append((item[0], item[1]))
                        else:
                            targets.append((str(item), None))
                    if targets:
                        self._emit_toast(
                            "info", f"Starting batch scan across {len(targets)} target(s)…"
                        )
                        self._launch_scan_targets(targets)
            except Exception as e:
                self._emit_toast("error", f"Batch dialog error: {e}")

        QTimer.singleShot(0, _show)

    @pyqtSlot()
    def openCompareDialog(self):
        def _show():
            try:
                from ui.profile_comparison_dialog import ProfileComparisonDialog

                dlg = ProfileComparisonDialog(self._win)
                self._apply_native_dialog_theme(dlg)
                dlg.exec()
            except Exception as e:
                self._emit_toast("error", f"Compare dialog error: {e}")

        QTimer.singleShot(0, _show)

    @pyqtSlot()
    def openDbViewer(self):
        def _show():
            try:
                from ui.database_viewer import DatabaseViewerDialog

                dlg = DatabaseViewerDialog(self._win)
                self._apply_native_dialog_theme(dlg)
                dlg.exec()
            except Exception as e:
                self._emit_toast("error", f"Database viewer error: {e}")

        QTimer.singleShot(0, _show)

    @pyqtSlot()
    def openAccountDialog(self):
        def _show():
            try:
                from ui.account_dialog import AccountDialog

                dlg = AccountDialog(self._win)
                self._apply_native_dialog_theme(dlg)
                dlg.exec()
            except Exception as e:
                self._emit_toast("error", f"Account dialog error: {e}")

        QTimer.singleShot(0, _show)

    @pyqtSlot()
    def openUserManagement(self):
        if not is_admin():
            self._emit_toast("warn", "Admin role required to manage users.")
            return

        def _show():
            try:
                from ui.user_management_panel import UserManagementPanel

                dlg = QDialog(self._win)
                dlg.setWindowTitle("User Management — OSINT Profiler")
                dlg.resize(860, 560)
                lay = QVBoxLayout(dlg)
                lay.setContentsMargins(0, 0, 0, 0)
                lay.addWidget(UserManagementPanel(dlg))
                self._apply_native_dialog_theme(dlg)
                dlg.exec()
            except Exception as e:
                self._emit_toast("error", f"User management error: {e}")

        QTimer.singleShot(0, _show)

    @pyqtSlot(result=str)
    def requestLogout(self) -> str:
        if self._scan_thread and self._scan_thread.isRunning():
            self._scan_thread.stop()
        if self._img_worker and self._img_worker.isRunning():
            self._img_worker._stop_flag = True
        clear_session()
        self._win.logout_confirmed.emit()
        return _jdump({"ok": True, "last_username": self._read_last_username()})


# ── Main Web Dashboard Window ────────────────────────────────────────────────


class WebDashboardWindow(QMainWindow):
    logout_confirmed = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.setWindowTitle("OSINT Profiler — Intelligence Suite")
        self.setMinimumSize(1180, 740)
        scr = QApplication.primaryScreen()
        if scr:
            geom = scr.availableGeometry()
            w = min(max(int(geom.width() * 0.90), 1260), 1700)
            h = min(max(int(geom.height() * 0.90), 790), 1040)
            self.resize(w, h)
            self.move(geom.x() + (geom.width() - w) // 2, geom.y() + (geom.height() - h) // 2)
        else:
            self.resize(1380, 860)

        self._view = QWebEngineView(self)
        self._page = _DashboardWebPage(self._view)
        self._page.setBackgroundColor(QColor("#13111C"))
        self._view.setPage(self._page)

        ws = self._view.settings()
        ws.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, True)
        ws.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, True)
        ws.setAttribute(QWebEngineSettings.WebAttribute.ScrollAnimatorEnabled, True)

        self._channel = QWebChannel(self._page)
        self._bridge = DashboardBridge(self)
        self._channel.registerObject("backend", self._bridge)
        self._page.setWebChannel(self._channel)

        self.setCentralWidget(self._view)

        web_index = Path(__file__).resolve().parent / "web" / "index.html"
        self._view.load(QUrl.fromLocalFile(str(web_index)))

        QShortcut(QKeySequence("F11"), self, activated=self._toggle_fullscreen)

    def showEvent(self, event):
        super().showEvent(event)
        _set_titlebar_color(self, "#161324")

    def _toggle_fullscreen(self):
        if self.isFullScreen():
            self.showNormal()
        else:
            self.showFullScreen()

    def closeEvent(self, event):
        try:
            self._page.setUrl(QUrl("about:blank"))
        except Exception:
            pass
        super().closeEvent(event)
