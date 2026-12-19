"""
Unit tests for modules.search_history — recent scans list, cleanup.
"""

import pytest

from modules import search_history
from modules.search_history import (
    clear_old_scans,
    get_recent_scans,
    get_scan_by_id,
)


@pytest.fixture(autouse=True)
def _patch_session(in_memory_db, monkeypatch):
    monkeypatch.setattr("modules.search_history.SessionLocal", in_memory_db)


class TestGetRecentScans:
    def test_empty_db_returns_empty(self):
        assert get_recent_scans() == []

    def test_returns_inserted_scans(self):
        from app.save import add_finding, get_or_create_suspect

        sid1 = get_or_create_suspect("email", "a@test.com")
        sid2 = get_or_create_suspect("email", "b@test.com")
        add_finding(sid1, "breach", "v1", source_name="HIBP")
        add_finding(sid2, "breach", "v1", source_name="HIBP")
        add_finding(sid2, "breach", "v2", source_name="HIBP")

        scans = get_recent_scans()
        assert len(scans) == 2

        # Find each suspect and verify counts
        by_value = {s["input_value"]: s for s in scans}
        assert by_value["a@test.com"]["findings_count"] == 1
        assert by_value["b@test.com"]["findings_count"] == 2

    def test_limit_honoured(self):
        from app.save import get_or_create_suspect

        for i in range(5):
            get_or_create_suspect("username", f"user{i}")

        scans = get_recent_scans(limit=3)
        assert len(scans) == 3


class TestGetScanById:
    def test_missing_id_returns_none(self):
        assert get_scan_by_id(9999) is None

    def test_existing_id_returns_dict(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("email", "x@y.com")
        add_finding(sid, "breach", "Adobe", source_name="HIBP")

        result = get_scan_by_id(sid)
        assert result is not None
        assert result["id"] == sid
        assert result["input_value"] == "x@y.com"
        assert result["findings_count"] == 1


class TestClearOldScans:
    def test_nothing_to_delete_when_under_limit(self):
        from app.save import get_or_create_suspect

        get_or_create_suspect("email", "only@test.com")
        clear_old_scans(keep_recent=50)  # should be a no-op, just verify no crash
        assert len(get_recent_scans()) == 1
