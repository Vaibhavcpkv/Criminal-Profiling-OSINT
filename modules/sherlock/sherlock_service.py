"""
Sherlock username scanner service.
Runs the sherlock CLI (installed into the same venv as this project) and parses the CSV output.
"""

import csv
import importlib.util
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from config import settings as _settings

# Derive paths relative to this file / executable so the tool works both from
# source (.venv) AND as a frozen PyInstaller .exe bundle.
_HERE = Path(__file__).resolve()
_PROJECT_ROOT = _settings.BASE_DIR
_VENV_SCRIPTS = Path(sys.executable).parent
SHERLOCK_EXE = str(_VENV_SCRIPTS / "sherlock.exe")  # Windows; falls back gracefully on POSIX
SHERLOCK_OUTPUT_DIR = _PROJECT_ROOT / "exports" / "sherlock"
_INPROCESS_LOCK = threading.Lock()


def is_sherlock_available() -> bool:
    """Return True if either the sherlock CLI binary or bundled sherlock_project package is available."""
    if os.path.exists(SHERLOCK_EXE) or os.path.exists(str(_VENV_SCRIPTS / "sherlock")):
        return True
    if shutil.which("sherlock"):
        return True
    try:
        return importlib.util.find_spec("sherlock_project") is not None
    except Exception:
        return False


def _run_sherlock_inprocess(username: str) -> bool:
    """Run bundled `sherlock_project.sherlock.main()` in-process (used inside frozen .exe)."""
    import sherlock_project.sherlock as _sp

    argv = [
        "sherlock",
        username,
        "--csv",
        "--folderoutput",
        str(SHERLOCK_OUTPUT_DIR),
        "--timeout",
        "5",
    ]
    with _INPROCESS_LOCK:
        old_argv = sys.argv
        try:
            sys.argv = argv
            _sp.main()
            return True
        except SystemExit as se:
            return se.code in (0, None)
        finally:
            sys.argv = old_argv


def _sherlock_cmd(username: str) -> list[str]:
    """Build the sherlock subprocess command, preferring the venv executable."""
    if os.path.exists(SHERLOCK_EXE):
        exe = SHERLOCK_EXE
    else:
        # POSIX venv or sherlock installed globally
        exe = str(_VENV_SCRIPTS / "sherlock")
    return [exe, username, "--csv", "--folderoutput", str(SHERLOCK_OUTPUT_DIR), "--timeout", "5"]


def classify_sherlock_http_status(http_status_raw) -> dict:
    """
    Classify a Sherlock CSV `http_status` value into structured verification metadata.

    Returns dict with:
      - http_status (int | None)
      - verification_status: 'verified' | 'unverified_challenge' | 'blocked_waf' | 'rate_limited' | 'unverified'
      - confidence_level: 'high' | 'medium' | 'low'
      - confidence: float (0.0 - 1.0)
      - status_note: short human-readable explanation
    """
    code = None
    if http_status_raw is not None and str(http_status_raw).strip() != "":
        try:
            code = int(float(str(http_status_raw).strip()))
        except (ValueError, TypeError):
            code = None

    if code == 200:
        return {
            "http_status": code,
            "verification_status": "verified",
            "confidence_level": "high",
            "confidence": 0.85,
            "status_note": "HTTP 200 OK — profile page confirmed reachable",
        }
    if code in (301, 302, 303, 307, 308):
        return {
            "http_status": code,
            "verification_status": "verified",
            "confidence_level": "medium",
            "confidence": 0.70,
            "status_note": f"HTTP {code} redirect — likely exists, verify destination",
        }
    if code == 202:
        return {
            "http_status": code,
            "verification_status": "unverified_challenge",
            "confidence_level": "low",
            "confidence": 0.35,
            "status_note": "HTTP 202 Accepted — possible bot/JS challenge, manual verification recommended",
        }
    if code == 403:
        return {
            "http_status": code,
            "verification_status": "blocked_waf",
            "confidence_level": "low",
            "confidence": 0.25,
            "status_note": "HTTP 403 Forbidden — blocked by site firewall/anti-bot, may be a false positive",
        }
    if code == 429:
        return {
            "http_status": code,
            "verification_status": "rate_limited",
            "confidence_level": "low",
            "confidence": 0.25,
            "status_note": "HTTP 429 Too Many Requests — rate-limited by site, manual verification required",
        }
    if code is None:
        return {
            "http_status": None,
            "verification_status": "unverified",
            "confidence_level": "medium",
            "confidence": 0.60,
            "status_note": "HTTP status unavailable — claimed by Sherlock",
        }
    return {
        "http_status": code,
        "verification_status": "unverified",
        "confidence_level": "low",
        "confidence": 0.30,
        "status_note": f"HTTP {code} — unverified response, manual check recommended",
    }


def run_sherlock(username: str, _retried: bool = False) -> list[dict]:
    """
    Run a Sherlock scan for *username* and return found accounts.

    Uses a 1-hour cache: if a fresh CSV already exists, it is re-used.
    Returns an empty list on any failure.
    """
    SHERLOCK_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = SHERLOCK_OUTPUT_DIR / f"{username}.csv"

    should_run = True
    if csv_path.exists():
        age = time.time() - csv_path.stat().st_mtime
        if age < 3600:
            print(f"[*] Using cached Sherlock CSV for '{username}' (age: {int(age)}s)")
            should_run = False

    if should_run:
        print(f"[>] Running Sherlock scan for '{username}' (this may take a few minutes)")
        _has_cli = (
            os.path.exists(SHERLOCK_EXE)
            or os.path.exists(str(_VENV_SCRIPTS / "sherlock"))
            or bool(shutil.which("sherlock"))
        )
        if not getattr(sys, "frozen", False) and _has_cli:
            try:
                result = subprocess.run(
                    _sherlock_cmd(username),
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
                if result.returncode == 0:
                    print("[+] Sherlock scan completed")
                else:
                    print(f"[!] Sherlock returned code {result.returncode}: {result.stderr[:200]}")
            except FileNotFoundError:
                print("[*] Sherlock CLI missing — falling back to bundled Python engine")
                try:
                    _run_sherlock_inprocess(username)
                except Exception as e2:
                    print(f"[X] Error running bundled Sherlock: {e2}")
                    return []
            except subprocess.TimeoutExpired:
                print("[X] Sherlock timed out after 5 minutes")
                return []
            except Exception as e:
                print(f"[X] Error running Sherlock: {e}")
                return []
        else:
            try:
                ok = _run_sherlock_inprocess(username)
                if ok:
                    print("[+] Sherlock scan completed (built-in engine)")
            except Exception as e:
                print(f"[X] Error running built-in Sherlock engine: {e}")
                return []

    if not csv_path.exists():
        print(f"[X] Sherlock CSV not found after scan: {csv_path}")
        return []

    # Filename-based validation: ensure the CSV file belongs to this username
    csv_stem = csv_path.stem.lower()
    if csv_stem != username.lower():
        print(f"[!] CSV filename mismatch ({csv_stem} != {username}) -- deleting")
        csv_path.unlink(missing_ok=True)
        if _retried:
            print("[X] Sherlock: CSV mismatch persists after retry — giving up")
            return []
        return run_sherlock(username, _retried=True)

    results = []
    _already_validated = False
    try:
        with open(csv_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                exists = row.get("exists", "").strip().lower()
                # Validate the CSV actually belongs to this username (stale-cache guard)
                # Check both 'username' column and the profile URL for the right user
                if not _already_validated:
                    csv_username = row.get("username", "").strip().lower()
                    if csv_username and csv_username != username.lower():
                        print(
                            f"[!] Sherlock CSV username mismatch ({csv_username} != {username}) -- deleting stale cache"
                        )
                        csv_path.unlink(missing_ok=True)
                        if _retried:
                            print(
                                "[X] Sherlock: username mismatch persists after retry — giving up"
                            )
                            return []
                        return run_sherlock(username, _retried=True)
                    _already_validated = True
                # Only keep rows where Sherlock confirmed the account exists ("claimed")
                if exists != "claimed":
                    continue
                platform = row.get("name", "").strip()
                profile_url = row.get("url_user", "").strip()
                if not platform or not profile_url:
                    continue
                status_meta = classify_sherlock_http_status(row.get("http_status", ""))
                resp_time_raw = row.get("response_time_s", "")
                resp_time_s = None
                if resp_time_raw is not None and str(resp_time_raw).strip() != "":
                    try:
                        resp_time_s = round(float(str(resp_time_raw).strip()), 2)
                    except (ValueError, TypeError):
                        resp_time_s = None
                results.append(
                    {
                        "username": username,
                        "platform": platform,
                        "profile_url": profile_url,
                        "confidence": status_meta["confidence"],
                        "confidence_level": status_meta["confidence_level"],
                        "verification_status": status_meta["verification_status"],
                        "status_note": status_meta["status_note"],
                        "source": "Sherlock",
                        "http_status": status_meta["http_status"],
                        "response_time": resp_time_raw,
                        "response_time_s": resp_time_s,
                    }
                )
        verified_cnt = sum(1 for r in results if r.get("verification_status") == "verified")
        unverified_cnt = len(results) - verified_cnt
        print(
            f"[+] Sherlock: {len(results)} claimed for '{username}' "
            f"({verified_cnt} verified HTTP 200, {unverified_cnt} unverified/blocked)"
        )
    except Exception as e:
        print(f"[X] Error reading Sherlock CSV: {e}")
        return []

    return results
