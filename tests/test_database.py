"""
Unit tests for app.save and app.models — database CRUD operations.

Target modules: app/save.py, app/models.py
Tests use an in-memory SQLite DB (see conftest.py::in_memory_db).
"""

from datetime import datetime

import pytest

from app.models import Finding, Suspect
from app.save import (
    _normalise_confidence,
    add_finding,
    add_findings_batch,
    get_or_create_suspect,
)


class TestNormaliseConfidence:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("high", "high"),
            ("HIGH", "high"),
            ("medium", "medium"),
            ("low", "low"),
            ("unknown", "low"),
            (None, "low"),
            (0.85, "low"),  # float → not in valid set → default "low"
            ("", "low"),
        ],
    )
    def test_confidence_normalisation(self, raw, expected):
        assert _normalise_confidence(raw) == expected


class TestSuspectCreation:
    def test_creates_new_suspect(self, in_memory_db):
        sid = get_or_create_suspect("email", "alice@test.com")
        assert isinstance(sid, int)
        assert sid > 0

    def test_idempotent_get_or_create(self, in_memory_db):
        id1 = get_or_create_suspect("username", "alice")
        id2 = get_or_create_suspect("username", "alice")
        assert id1 == id2

    def test_different_types_are_separate(self, in_memory_db):
        id1 = get_or_create_suspect("email", "alice@test.com")
        id2 = get_or_create_suspect("username", "alice@test.com")
        assert id1 != id2

    def test_suspect_persists_in_db(self, in_memory_db):
        sid = get_or_create_suspect("phone", "+919876543210")
        session = in_memory_db()
        try:
            row = session.query(Suspect).filter(Suspect.id == sid).first()
            assert row is not None
            assert row.input_type == "phone"
            assert row.input_value == "+919876543210"
        finally:
            session.close()


class TestAddFinding:
    def test_inserts_finding(self, in_memory_db):
        sid = get_or_create_suspect("email", "bob@test.com")
        add_finding(
            suspect_id=sid,
            ftype="breach",
            value="Adobe 2013",
            source_name="HIBP",
            confidence="high",
        )
        session = in_memory_db()
        try:
            count = session.query(Finding).filter(Finding.suspect_id == sid).count()
            assert count == 1
        finally:
            session.close()

    def test_duplicate_finding_skipped(self, in_memory_db):
        sid = get_or_create_suspect("email", "carol@test.com")
        for _ in range(3):
            add_finding(sid, "email_found", "carol@test.com", source_name="HIBP")
        session = in_memory_db()
        try:
            count = session.query(Finding).filter(Finding.suspect_id == sid).count()
            assert count == 1
        finally:
            session.close()

    def test_finding_confidence_normalised(self, in_memory_db):
        sid = get_or_create_suspect("email", "dan@test.com")
        add_finding(sid, "breach", "xyz", confidence="INVALID")
        session = in_memory_db()
        try:
            f = session.query(Finding).filter(Finding.suspect_id == sid).first()
            assert f.confidence == "low"
        finally:
            session.close()

    def test_finding_stores_extra_json(self, in_memory_db):
        sid = get_or_create_suspect("email", "eve@test.com")
        add_finding(
            sid,
            "breach",
            "LinkedIn 2012",
            source_name="HIBP",
            extra_json={"pwn_count": 164_611_595},
        )
        session = in_memory_db()
        try:
            f = session.query(Finding).filter(Finding.suspect_id == sid).first()
            assert f.extra_json == {"pwn_count": 164_611_595}
        finally:
            session.close()


class TestBatchInsert:
    def test_batch_insert(self, in_memory_db):
        sid = get_or_create_suspect("username", "frank")
        items = [
            {"title": "GitHub profile found", "url": "https://github.com/frank"},
            {"title": "Twitter profile found", "url": "https://twitter.com/frank"},
            {"title": "Reddit profile found", "url": "https://reddit.com/u/frank"},
        ]
        add_findings_batch(sid, items, ftype="social_profile", source_name="Sherlock")

        session = in_memory_db()
        try:
            rows = session.query(Finding).filter(Finding.suspect_id == sid).all()
            assert len(rows) == 3
            assert all(r.source_name == "Sherlock" for r in rows)
        finally:
            session.close()

    def test_batch_dedupes(self, in_memory_db):
        sid = get_or_create_suspect("username", "grace")
        items = [
            {"title": "Profile A"},
            {"title": "Profile A"},  # duplicate in batch
            {"title": "Profile B"},
        ]
        add_findings_batch(sid, items, ftype="social_profile", source_name="Sherlock")
        session = in_memory_db()
        try:
            count = session.query(Finding).filter(Finding.suspect_id == sid).count()
            assert count == 2
        finally:
            session.close()


class TestCascadeDelete:
    def test_deleting_suspect_removes_findings(self, in_memory_db):
        sid = get_or_create_suspect("email", "hank@test.com")
        add_finding(sid, "breach", "Test1", source_name="HIBP")
        add_finding(sid, "breach", "Test2", source_name="HIBP")

        session = in_memory_db()
        try:
            s = session.query(Suspect).filter(Suspect.id == sid).first()
            session.delete(s)
            session.commit()

            leftover = session.query(Finding).filter(Finding.suspect_id == sid).count()
            assert leftover == 0
        finally:
            session.close()
