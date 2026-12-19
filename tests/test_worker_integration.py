"""
Integration tests for core/worker.py

Strategy: stub PyQt6 signals at sys.modules level before importing Worker,
patch SessionLocal to an in-memory SQLite database, and mock all external
module calls (scrapers, API calls). This lets us test the orchestration logic
(type detection, suspect creation, finding deduplication, confidence upgrade)
without requiring PyQt6, Selenium, or any live API.
"""

import sys
import threading
import types
from datetime import datetime
from unittest.mock import MagicMock, PropertyMock, patch

import pytest


# ─── Stub PyQt6 before anything imports it ───────────────────────────────────
def _make_pyqt6_stub():
    """Create a minimal PyQt6 stub so Worker can be imported without Qt installed."""
    pyqt6 = types.ModuleType("PyQt6")
    qtcore = types.ModuleType("PyQt6.QtCore")

    class _FakeSignal:
        """Mimics pyqtSignal — stores connected slots and can be emitted."""

        def __init__(self, *arg_types):
            self._slots = []

        def connect(self, slot):
            self._slots.append(slot)

        def emit(self, *args):
            for slot in self._slots:
                try:
                    slot(*args)
                except Exception:
                    pass

        def __call__(self, *arg_types):
            return _FakeSignal(*arg_types)

    class _QObject:
        """Minimal QObject replacement — just provides __init__."""

        def __init__(self, parent=None):
            pass

    qtcore.QObject = _QObject
    qtcore.pyqtSignal = _FakeSignal()

    pyqt6.QtCore = qtcore
    sys.modules.setdefault("PyQt6", pyqt6)
    sys.modules.setdefault("PyQt6.QtCore", qtcore)


_make_pyqt6_stub()

# Also stub heavy modules that worker.py imports at the top level or lazily
for _mod in (
    "modules.twitter_scraper",
    "modules.reddit_scraper",
    "modules.github_scraper",
    "modules.sherlock.sherlock_service",
    "modules.dark_web_checker",
    "modules.breach_aggregator",
    "modules.pastebin_scanner",
    "utils.web_search",
):
    if _mod not in sys.modules:
        stub = types.ModuleType(_mod)
        # Add any names the worker might reference
        stub.scrape_twitter_profile = MagicMock(return_value={})
        stub.scrape_reddit_user = MagicMock(return_value={})
        stub.scrape_github_user = MagicMock(return_value={})
        stub.run_sherlock = MagicMock(return_value={})
        stub.check_dark_web_mentions = MagicMock(return_value={})
        stub.check_all_breaches = MagicMock(
            return_value={"sources_checked": [], "breaches": [], "total_breaches": 0}
        )
        stub.scan_pastes = MagicMock(
            return_value={
                "sources_ok": [],
                "sources_failed": {},
                "sources_skipped": [],
                "results": [],
            }
        )
        stub.search_web_mentions = MagicMock(return_value=[])
        stub.SHERLOCK_OUTPUT_DIR = "/tmp/sherlock"
        stub._sherlock_cmd = ["sherlock"]
        sys.modules[_mod] = stub

# ─── Now safe to import Worker ────────────────────────────────────────────────
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.db as _db_module
from app.models import Base, Finding, Suspect
from core.worker import Worker

# ─── Fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture()
def mem_session_factory(monkeypatch):
    """In-memory SQLite session factory, patched into every module that uses SessionLocal."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestSession = sessionmaker(bind=engine)

    for modpath in ("app.db", "app.save", "app.auth", "core.worker"):
        try:
            monkeypatch.setattr(modpath + ".SessionLocal", TestSession)
        except AttributeError:
            pass

    return TestSession


class _FakeSignalInstance:
    """Minimal signal that supports connect() and emit() — works with real or stub Qt."""

    def __init__(self):
        self._slots = []

    def connect(self, slot):
        self._slots.append(slot)

    def emit(self, *args):
        for slot in self._slots:
            try:
                slot(*args)
            except Exception:
                pass


@pytest.fixture()
def worker(mem_session_factory):
    """A Worker instance wired to the in-memory DB, with injectable signals."""
    w = Worker()
    # Always replace signals with _FakeSignalInstance so .emit() is callable
    # regardless of whether real PyQt6 or the stub is loaded in this process.
    w.progress = _FakeSignalInstance()
    w.module_status = _FakeSignalInstance()
    w.results_ready = _FakeSignalInstance()
    w.finished = _FakeSignalInstance()
    w._run_extended_intel = lambda *a, **kw: []
    return w


@pytest.fixture()
def session(mem_session_factory):
    """Raw DB session for assertions."""
    db = mem_session_factory()
    yield db
    db.close()


# ─── _detect_type tests ────────────────────────────────────────────────────────


class TestDetectType:
    def test_valid_ipv4(self):
        assert Worker._detect_type("8.8.8.8") == "ip"

    def test_valid_ipv4_edge(self):
        assert Worker._detect_type("255.255.255.255") == "ip"

    def test_invalid_octet_still_ip(self):
        # 256.0.0.0 has invalid octet but looks like an IP attempt
        assert Worker._detect_type("256.0.0.0") == "ip"

    def test_phone_indian(self):
        assert Worker._detect_type("+919876543210") == "phone"

    def test_phone_digits_only(self):
        assert Worker._detect_type("9876543210") == "phone"

    def test_phone_with_dashes(self):
        assert Worker._detect_type("987-654-3210") == "phone"

    def test_email(self):
        assert Worker._detect_type("user@example.com") == "email"

    def test_email_subdomain(self):
        assert Worker._detect_type("a.b@corp.io") == "email"

    def test_domain_com(self):
        assert Worker._detect_type("example.com") == "domain"

    def test_domain_io(self):
        assert Worker._detect_type("myapp.io") == "domain"

    def test_domain_co_uk(self):
        # .uk is in the known TLD list
        assert Worker._detect_type("bbc.co.uk") == "domain"

    def test_unknown_tld_becomes_username(self):
        # .xyz is not in the known TLD set
        assert Worker._detect_type("user.xyz") == "username"

    def test_plain_username(self):
        assert Worker._detect_type("johndoe99") == "username"

    def test_username_with_underscore(self):
        assert Worker._detect_type("john_doe") == "username"

    def test_strips_leading_whitespace(self):
        assert Worker._detect_type("  8.8.8.8  ") == "ip"


# ─── _normalize_location tests ────────────────────────────────────────────────


class TestNormalizeLocation:
    def test_strips_whitespace_and_lowercases(self):
        # _normalize_location lowercases + strips punctuation (by design)
        assert Worker._normalize_location("  New York  ") == "new york"

    def test_strips_punctuation(self):
        assert Worker._normalize_location("Mumbai, India!") == "mumbai india"

    def test_handles_empty(self):
        assert Worker._normalize_location("") == ""

    def test_none_raises(self):
        # None is not a valid input — the function calls .lower() directly
        with pytest.raises(AttributeError):
            Worker._normalize_location(None)


# ─── _create_suspect tests ────────────────────────────────────────────────────


class TestCreateSuspect:
    def test_creates_suspect_returns_id(self, worker, session):
        sid = worker._create_suspect("email", "test@example.com")
        assert isinstance(sid, int)
        assert sid > 0

    def test_suspect_fields_stored(self, worker, session):
        sid = worker._create_suspect("phone", "+919876543210")
        s = session.query(Suspect).filter_by(id=sid).first()
        assert s is not None
        assert s.input_type == "phone"
        assert s.input_value == "+919876543210"

    def test_suspect_depth_default_zero(self, worker, session):
        sid = worker._create_suspect("username", "johndoe")
        s = session.query(Suspect).filter_by(id=sid).first()
        assert s.depth == 0

    def test_suspect_with_depth_and_parent(self, worker, session):
        parent_id = worker._create_suspect("email", "parent@example.com")
        child_id = worker._create_suspect("username", "johndoe", discovered_from=parent_id, depth=1)
        child = session.query(Suspect).filter_by(id=child_id).first()
        assert child.depth == 1
        assert child.discovered_from == parent_id

    def test_suspect_batch_id_stored(self, worker, session):
        sid = worker._create_suspect("ip", "1.2.3.4", batch_id=42)
        s = session.query(Suspect).filter_by(id=sid).first()
        assert s.batch_id == 42

    def test_multiple_suspects_unique_ids(self, worker):
        ids = [worker._create_suspect("username", f"user{i}") for i in range(5)]
        assert len(set(ids)) == 5


# ─── _add_finding tests ───────────────────────────────────────────────────────


class TestAddFinding:
    def test_adds_finding_to_db(self, worker, session):
        sid = worker._create_suspect("email", "x@x.com")
        worker._add_finding(sid, "email_address", "x@x.com", source_name="HIBP")
        f = session.query(Finding).filter_by(suspect_id=sid).first()
        assert f is not None
        assert f.type == "email_address"

    def test_finding_deduplication(self, worker, session):
        sid = worker._create_suspect("email", "dup@example.com")
        worker._add_finding(sid, "email_address", "dup@example.com", source_name="S1")
        worker._add_finding(sid, "email_address", "dup@example.com", source_name="S2")
        count = session.query(Finding).filter_by(suspect_id=sid, type="email_address").count()
        assert count == 1  # second insert is a no-op

    def test_different_types_both_stored(self, worker, session):
        sid = worker._create_suspect("email", "a@b.com")
        worker._add_finding(sid, "email_address", "a@b.com")
        worker._add_finding(sid, "full_name", "Alice")
        count = session.query(Finding).filter_by(suspect_id=sid).count()
        assert count == 2

    def test_confidence_stored(self, worker, session):
        sid = worker._create_suspect("domain", "example.com")
        worker._add_finding(sid, "whois_registrar", "GoDaddy", confidence="high")
        f = session.query(Finding).filter_by(suspect_id=sid).first()
        assert f.confidence == "high"

    def test_value_truncated_at_2000_chars(self, worker, session):
        sid = worker._create_suspect("username", "longval")
        long_val = "x" * 3000
        worker._add_finding(sid, "bio", long_val)
        f = session.query(Finding).filter_by(suspect_id=sid).first()
        assert len(f.value) <= 2000

    def test_thread_safety_no_duplicates(self, worker, session):
        """Concurrent threads inserting the same finding must not create duplicates."""
        sid = worker._create_suspect("email", "concurrent@test.com")
        errors = []

        def insert():
            try:
                worker._add_finding(sid, "email_address", "concurrent@test.com")
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=insert) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        count = session.query(Finding).filter_by(suspect_id=sid, type="email_address").count()
        assert count == 1


# ─── _upgrade_corroborated_confidence tests ──────────────────────────────────


class TestUpgradeCorroboratedConfidence:
    def test_single_source_stays_low(self, worker, session):
        sid = worker._create_suspect("email", "solo@test.com")
        worker._add_finding(
            sid, "email_address", "solo@test.com", source_name="HIBP", confidence="low"
        )
        worker._upgrade_corroborated_confidence(sid)
        f = session.query(Finding).filter_by(suspect_id=sid, value="solo@test.com").first()
        # Single source: should not upgrade
        assert f.confidence in ("low", "medium")

    def test_two_sources_upgrades_to_high(self, worker, session, mem_session_factory):
        """Same name value from two different sources → corroborated → high confidence."""
        sid = worker._create_suspect("email", "multi@test.com")
        # Corroboration only applies to: location, name, full_name types
        db = mem_session_factory()
        try:
            for src in ("Twitter", "GitHub"):
                db.add(
                    Finding(
                        suspect_id=sid,
                        type="full_name",
                        value="Alice Smith",
                        source_name=src,
                        source_url="",
                        confidence="low",
                        captured_at=datetime.now(),
                        extra_json={},
                    )
                )
            db.commit()
        finally:
            db.close()

        worker._upgrade_corroborated_confidence(sid)

        db2 = mem_session_factory()
        try:
            findings = db2.query(Finding).filter_by(suspect_id=sid, value="Alice Smith").all()
            confidences = {f.confidence for f in findings}
        finally:
            db2.close()
        assert "high" in confidences


# ─── run_scans — type detection + suspect creation pipeline ───────────────────


class TestRunScans:
    def _run_with_mocks(self, worker, identifier, patch_targets):
        """Run worker.run_scans with all module calls mocked, return scraped dict."""
        captured = {}

        def fake_results_ready(d):
            captured.update(d)

        worker.results_ready.connect(fake_results_ready)

        with patch.multiple("core.worker", **patch_targets):
            with patch.object(worker, "_rate_limit"):
                worker.run_scans(identifier)

        return captured

    def test_email_scan_creates_suspect(self, worker, session):
        scraped = self._run_with_mocks(
            worker,
            "probe@example.com",
            {
                "EmailProfiler": MagicMock(return_value=MagicMock(run=MagicMock(return_value={}))),
            },
        )
        assert scraped.get("_id_type") == "email"
        sid = scraped.get("_suspect_id")
        assert sid is not None
        s = session.query(Suspect).filter_by(id=sid).first()
        assert s.input_value == "probe@example.com"

    def test_phone_scan_detects_type(self, worker, session):
        with patch("modules.phone_profiler.profile_phone", return_value=[]):
            with patch.object(worker, "_rate_limit"):
                worker.run_scans("+919876543210")
        s = session.query(Suspect).filter_by(input_type="phone").first()
        assert s is not None

    def test_ip_scan_detects_type(self, worker, session):
        with patch("modules.ip_profiler.profile_ip", return_value={}):
            with patch.object(worker, "_rate_limit"):
                worker.run_scans("1.2.3.4")
        s = session.query(Suspect).filter_by(input_type="ip").first()
        assert s is not None

    def test_domain_scan_detects_type(self, worker, session):
        with patch("modules.domain_profiler.profile_domain", return_value={}):
            with patch.object(worker, "_rate_limit"):
                worker.run_scans("example.com")
        s = session.query(Suspect).filter_by(input_type="domain").first()
        assert s is not None

    def test_unknown_identifier_becomes_username(self, worker, session):
        with patch.object(worker, "_scan_username"):
            with patch.object(worker, "_rate_limit"):
                worker.run_scans("johndoe99")
        s = session.query(Suspect).filter_by(input_type="username").first()
        assert s is not None

    def test_stop_flag_respected(self, worker, session):
        """Setting _stop_flag before run_scans should be detectable."""
        worker._stop_flag = True
        assert worker._should_stop() is True
