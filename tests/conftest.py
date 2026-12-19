"""
Shared pytest fixtures for OSINT Profiler v2.0 test suite.

All fixtures are isolated — the real production database at data/osint.db
is NEVER touched by any test. Tests use an in-memory SQLite database that
is rebuilt fresh for every test function.
"""

import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Make sure the project root is on sys.path so `app`, `modules`, `utils` import
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Register QtWebEngine BEFORE pytest-qt constructs QApplication;
# in headless CI environments where PyQt6 is not installed, install a minimal
# PyQt6.QtCore stub so `core.worker.Worker` can be imported cleanly.
try:
    import PyQt6.QtWebEngineWidgets  # noqa: F401
except Exception:
    if "PyQt6" not in sys.modules:
        try:
            import PyQt6.QtCore  # noqa: F401
        except ImportError:
            import types

            _pyqt6 = types.ModuleType("PyQt6")
            _qtcore = types.ModuleType("PyQt6.QtCore")

            class _FakeSignal:
                def __call__(self, *args, **kwargs):
                    return self

                def connect(self, *args, **kwargs):
                    pass

                def emit(self, *args, **kwargs):
                    pass

            class _QObject:
                def __init__(self, *args, **kwargs):
                    pass

            _qtcore.QObject = _QObject
            _qtcore.pyqtSignal = _FakeSignal()
            _pyqt6.QtCore = _qtcore
            sys.modules["PyQt6"] = _pyqt6
            sys.modules["PyQt6.QtCore"] = _qtcore


# ─── DB fixture ────────────────────────────────────────────────────────────
@pytest.fixture(scope="function")
def in_memory_db(monkeypatch):
    """
    Swap the production SessionLocal with an in-memory SQLite session.
    Yields the SessionLocal factory. All ORM models share this engine.
    """
    from app import db as db_module
    from app import models  # noqa: F401  — registers tables on Base

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    # Create schema
    db_module.Base.metadata.create_all(bind=engine)

    # Patch the module-level SessionLocal EVERYWHERE it is imported directly.
    # Because modules do `from app.db import SessionLocal`, each module has its
    # own binding that must be updated.
    monkeypatch.setattr(db_module, "SessionLocal", TestSession)
    for modpath in (
        "app.save",
        "app.auth",
        "modules.intelligence_summarizer",
        "modules.graph_generator",
        "modules.timeline_generator",
        "modules.correlation_engine",
        "core.worker",
        "ui.web_dashboard",
    ):
        try:
            monkeypatch.setattr(f"{modpath}.SessionLocal", TestSession)
        except (AttributeError, ImportError):
            pass

    yield TestSession

    engine.dispose()


@pytest.fixture
def db_session(in_memory_db):
    """Give tests a ready-to-use session and close it afterwards."""
    s = in_memory_db()
    try:
        yield s
    finally:
        s.close()


# ─── Sample data fixtures ──────────────────────────────────────────────────
@pytest.fixture
def sample_suspect(db_session):
    """Creates one Suspect row and returns its id."""
    from datetime import datetime

    from app.models import Suspect

    s = Suspect(
        input_type="email",
        input_value="testuser@example.com",
        created_at=datetime.now(),
        scan_date=datetime.now(),
        depth=0,
    )
    db_session.add(s)
    db_session.commit()
    db_session.refresh(s)
    return s.id


@pytest.fixture
def mock_requests_get(mocker):
    """Convenience wrapper — patch requests.get and return the mock."""
    return mocker.patch("requests.get")


# ─── Response helpers ─────────────────────────────────────────────────────
class FakeResponse:
    """Lightweight stand-in for requests.Response used throughout tests."""

    def __init__(self, status_code=200, json_data=None, text="", headers=None):
        self.status_code = status_code
        self._json = json_data if json_data is not None else {}
        self.text = text
        self.content = text.encode() if text else b""
        self.headers = headers or {}

    def json(self):
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            raise Exception(f"HTTP {self.status_code}")


@pytest.fixture
def fake_response():
    """Factory for FakeResponse objects."""

    def _make(status=200, json_data=None, text="", headers=None):
        return FakeResponse(status, json_data, text, headers)

    return _make
