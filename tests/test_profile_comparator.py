"""
Unit tests for modules.profile_comparator — side-by-side suspect comparison.
"""

import pytest

from modules.profile_comparator import compare_profiles, get_comparison_summary


@pytest.fixture(autouse=True)
def _patch_session(in_memory_db, monkeypatch):
    monkeypatch.setattr("modules.profile_comparator.SessionLocal", in_memory_db)


class TestCompareProfiles:
    def test_missing_suspect_raises(self):
        with pytest.raises(ValueError, match="not found"):
            compare_profiles(9999, 10000)

    def test_returns_comparison_dict(self):
        from app.save import add_finding, get_or_create_suspect

        sid1 = get_or_create_suspect("username", "alice_dev")
        sid2 = get_or_create_suspect("username", "alice_coder")

        add_finding(sid1, "social_profile", "github.com/alice", source_name="GitHub")
        add_finding(sid2, "social_profile", "github.com/alice", source_name="GitHub")

        result = compare_profiles(sid1, sid2)

        assert "suspect1" in result
        assert "suspect2" in result
        assert "similarity_score" in result
        assert "common_sources" in result
        assert result["suspect1"]["id"] == sid1
        assert result["suspect2"]["id"] == sid2

    def test_common_sources_detected(self):
        from app.save import add_finding, get_or_create_suspect

        sid1 = get_or_create_suspect("username", "user1")
        sid2 = get_or_create_suspect("username", "user2")

        add_finding(sid1, "profile", "x", source_name="GitHub")
        add_finding(sid1, "profile", "y", source_name="Twitter")
        add_finding(sid2, "profile", "a", source_name="GitHub")
        add_finding(sid2, "profile", "b", source_name="Reddit")

        result = compare_profiles(sid1, sid2)
        assert "GitHub" in result["common_sources"]
        assert "Twitter" in result["unique_to_1"]
        assert "Reddit" in result["unique_to_2"]

    def test_score_in_range(self):
        from app.save import add_finding, get_or_create_suspect

        sid1 = get_or_create_suspect("email", "a@test.com")
        sid2 = get_or_create_suspect("phone", "+911234567890")
        add_finding(sid1, "breach", "v1", source_name="HIBP")
        add_finding(sid2, "location", "Delhi", source_name="Phone Profiler")

        result = compare_profiles(sid1, sid2)
        assert 0 <= result["similarity_score"] <= 100

    def test_same_input_type_gives_ten_points(self):
        from app.save import add_finding, get_or_create_suspect

        sid1 = get_or_create_suspect("email", "aa@t.com")
        sid2 = get_or_create_suspect("email", "bb@t.com")
        add_finding(sid1, "x", "v1")
        add_finding(sid2, "x", "v2")

        result = compare_profiles(sid1, sid2)
        # Same input type → at least 10 points
        assert result["similarity_score"] >= 10


class TestGetComparisonSummary:
    def test_low_similarity_label(self):
        fake = {
            "suspect1": {"input_value": "a", "findings_count": 1},
            "suspect2": {"input_value": "b", "findings_count": 1},
            "similarity_score": 5,
            "common_sources": [],
            "similarities": [],
            "differences": [],
        }
        s = get_comparison_summary(fake)
        assert "LOW" in s

    def test_high_similarity_label(self):
        fake = {
            "suspect1": {"input_value": "a", "findings_count": 5},
            "suspect2": {"input_value": "a2", "findings_count": 5},
            "similarity_score": 85,
            "common_sources": ["GitHub", "Twitter"],
            "similarities": [{"type": "X", "details": "y"}],
            "differences": [],
        }
        s = get_comparison_summary(fake)
        assert "HIGH" in s
        assert "85" in s
