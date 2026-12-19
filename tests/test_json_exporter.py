"""
Unit tests for modules.json_exporter — JSON export of suspect data.
"""

import json
import os
from datetime import datetime

import pytest

from modules.json_exporter import (
    JSONExporter,
    _iso_timestamp,
    _safe_confidence,
    _safe_extra_json,
)


class TestSafeConfidence:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("high", "high"),
            ("MEDIUM", "medium"),
            ("LOW", "low"),
            ("bogus", "low"),
            (None, "low"),
            (0.9, "low"),
            ("", "low"),
        ],
    )
    def test_normalisation(self, raw, expected):
        assert _safe_confidence(raw) == expected


class TestSafeExtraJson:
    def test_dict_passes_through(self):
        assert _safe_extra_json({"a": 1}) == {"a": 1}

    def test_none_becomes_empty_dict(self):
        assert _safe_extra_json(None) == {}

    def test_other_types_become_empty(self):
        assert _safe_extra_json("string") == {}
        assert _safe_extra_json([1, 2]) == {}
        assert _safe_extra_json(42) == {}


class TestIsoTimestamp:
    def test_none_returns_empty(self):
        assert _iso_timestamp(None) == ""

    def test_datetime_formatted(self):
        dt = datetime(2024, 5, 15, 10, 30, 45)
        assert _iso_timestamp(dt) == "2024-05-15T10:30:45"


class TestJSONExporter:
    def test_export_missing_suspect_raises(self, in_memory_db, monkeypatch, tmp_path):
        monkeypatch.setattr("modules.json_exporter.SessionLocal", in_memory_db)
        exp = JSONExporter()
        with pytest.raises(ValueError, match="not found"):
            exp.export_suspect(9999, str(tmp_path / "out.json"))

    def test_export_creates_file_with_expected_structure(self, in_memory_db, monkeypatch, tmp_path):
        from app.save import add_finding, get_or_create_suspect

        monkeypatch.setattr("modules.json_exporter.SessionLocal", in_memory_db)

        sid = get_or_create_suspect("email", "export@test.com")
        add_finding(sid, "breach", "Adobe 2013", source_name="HIBP", confidence="high")

        out_file = tmp_path / "export.json"
        exp = JSONExporter()
        result_path = exp.export_suspect(sid, str(out_file))

        # File should exist
        assert os.path.exists(result_path)

        # And be valid JSON with the expected top-level keys
        with open(result_path, encoding="utf-8") as fh:
            data = json.load(fh)

        assert "metadata" in data
        assert "suspect" in data
        assert data["suspect"]["input_value"] == "export@test.com"
        assert data["suspect"]["total_findings"] >= 1
