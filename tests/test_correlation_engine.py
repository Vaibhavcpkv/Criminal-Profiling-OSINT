"""
Unit tests for modules.correlation_engine — cross-suspect correlation.
"""

import pytest

from modules.correlation_engine import CorrelationEngine, _text_similarity


class TestTextSimilarity:
    def test_identical_strings(self):
        assert _text_similarity("hello world", "hello world") == 1.0

    def test_completely_different(self):
        assert _text_similarity("abc def", "xyz uvw") == 0.0

    def test_partial_overlap(self):
        sim = _text_similarity("hello world test", "hello world demo")
        # 2 shared words, 4 unique → 2/4 = 0.5
        assert 0.4 <= sim <= 0.6

    def test_empty_strings(self):
        assert _text_similarity("", "anything") == 0.0
        assert _text_similarity("", "") == 0.0

    def test_case_insensitive(self):
        assert _text_similarity("Hello", "hello") == 1.0


class TestCorrelationEngine:
    def test_empty_suspect_list_returns_empty(self, in_memory_db, monkeypatch):
        # Patch the module-level SessionLocal
        monkeypatch.setattr("modules.correlation_engine.SessionLocal", in_memory_db)
        engine = CorrelationEngine()
        result = engine.analyze_batch([])
        assert result["correlations"] == []
        assert result["new_identifiers"]["emails"] == []

    def test_nonexistent_suspects_return_empty(self, in_memory_db, monkeypatch):
        monkeypatch.setattr("modules.correlation_engine.SessionLocal", in_memory_db)
        engine = CorrelationEngine()
        result = engine.analyze_batch([9999, 10000])
        assert result["correlations"] == []

    def test_extracts_emails_from_findings(self, in_memory_db, monkeypatch):
        from app.save import add_finding, get_or_create_suspect

        monkeypatch.setattr("modules.correlation_engine.SessionLocal", in_memory_db)

        sid = get_or_create_suspect("username", "alice")
        add_finding(sid, "bio", "Contact: alice.test@example.com for work", source_name="GitHub")

        engine = CorrelationEngine()
        result = engine.analyze_batch([sid])
        assert "alice.test@example.com" in result["new_identifiers"]["emails"]

    def test_statistics_populated(self, in_memory_db, monkeypatch):
        from app.save import add_finding, get_or_create_suspect

        monkeypatch.setattr("modules.correlation_engine.SessionLocal", in_memory_db)

        sid = get_or_create_suspect("username", "bob")
        add_finding(sid, "bio", "Hi I'm bob", source_name="Twitter")
        add_finding(sid, "bio", "Also here", source_name="Reddit")

        engine = CorrelationEngine()
        result = engine.analyze_batch([sid])
        stats = result["statistics"]
        assert stats["total_suspects"] == 1
        assert stats["total_findings"] == 2
