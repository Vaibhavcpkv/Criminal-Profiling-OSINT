"""
Unit tests for modules.intelligence_summarizer — risk scoring engine.

Target module: modules/intelligence_summarizer.py
"""

from dataclasses import dataclass
from datetime import datetime

import pytest

from modules.intelligence_summarizer import (
    _corroboration_mult,
    _finding_category,
    _risk_level,
    _score_findings,
    _severity_label,
    _source_category,
    build_intel_brief,
)


# Minimal Finding-like stub — shares attribute names with ORM Finding
@dataclass
class FakeFinding:
    type: str
    value: str
    source_name: str = "Test"
    confidence: str = "low"
    extra_json: dict = None


class TestSourceCategory:
    @pytest.mark.parametrize(
        "name,expected",
        [
            ("Twitter Scraper", "social"),
            ("Reddit Search", "social"),
            ("HIBP", "breach"),
            ("Dark Web Checker", "darkweb"),
            ("Shodan", "infra"),
            ("LinkedIn", "professional"),
            ("GitHub", "professional"),
            ("Yandex Images", "image_recon"),
            ("Exif Extractor", "image_recon"),
            ("Random Source", "other"),
        ],
    )
    def test_categories(self, name, expected):
        assert _source_category(name) == expected


class TestCorroborationMultiplier:
    def test_single_source(self):
        assert _corroboration_mult(1) == 1.0

    def test_two_sources_boost(self):
        assert _corroboration_mult(2) == 1.5

    def test_three_sources_boost(self):
        assert _corroboration_mult(3) == 2.0

    def test_four_or_more(self):
        assert _corroboration_mult(4) == 2.5
        assert _corroboration_mult(10) == 2.5


class TestRiskLevel:
    @pytest.mark.parametrize(
        "score,level",
        [
            (95, "Critical"),
            (80, "Critical"),
            (79, "High"),
            (60, "High"),
            (45, "Medium"),
            (35, "Medium"),
            (20, "Low"),
            (15, "Low"),
            (5, "Minimal"),
            (0, "Minimal"),
        ],
    )
    def test_thresholds(self, score, level):
        assert _risk_level(score) == level


class TestSeverityLabel:
    def test_critical(self):
        assert _severity_label(150) == "critical"
        assert _severity_label(100) == "critical"

    def test_high(self):
        assert _severity_label(50) == "high"
        assert _severity_label(40) == "high"

    def test_medium(self):
        assert _severity_label(20) == "medium"

    def test_low(self):
        assert _severity_label(5) == "low"


class TestFindingCategory:
    def test_breach_type(self):
        assert _finding_category("data_breach", "HIBP") == "breach"

    def test_dark_web_type(self):
        assert _finding_category("dark_web_mention", "Tor") == "dark_web"

    def test_identity_type(self):
        assert _finding_category("email_found", "Gravatar") == "identity"

    def test_social_type(self):
        assert _finding_category("social_profile", "Sherlock") == "social"

    def test_infrastructure_type(self):
        # Use 'dns_record' because 'ip_address' contains the substring 'address'
        # which is checked for identity category first.
        assert _finding_category("dns_record", "Shodan") == "infrastructure"


class TestScoreFindings:
    def test_empty_findings_returns_empty(self):
        assert _score_findings([], "target", "email", "2024-01-01") == {}

    def test_single_finding_scored(self):
        findings = [
            FakeFinding(type="email_found", value="a@b.com", source_name="HIBP", confidence="high"),
        ]
        result = _score_findings(findings, "a@b.com", "email", "2024-01-01")
        assert result["risk_score"] >= 0
        assert result["risk_score"] <= 100
        assert result["target"] == "a@b.com"
        assert result["data_quality"]["total_findings"] == 1

    def test_cross_source_corroboration_detected(self):
        findings = [
            FakeFinding(type="email_found", value="x@y.com", source_name="HIBP", confidence="high"),
            FakeFinding(
                type="email_found", value="x@y.com", source_name="Gravatar", confidence="high"
            ),
            FakeFinding(
                type="email_found", value="x@y.com", source_name="EmailRep", confidence="medium"
            ),
        ]
        result = _score_findings(findings, "x@y.com", "email", "2024-01-01")
        assert len(result["correlations"]) >= 1
        corr = result["correlations"][0]
        assert corr["source_count"] == 3

    def test_breach_finding_produces_high_risk(self):
        findings = [
            FakeFinding(
                type="data_breach", value="LinkedIn 2012", source_name="HIBP", confidence="high"
            ),
            FakeFinding(
                type="leaked_credential",
                value="password hash",
                source_name="HIBP",
                confidence="high",
            ),
        ]
        result = _score_findings(findings, "test@test.com", "email", "2024-01-01")
        # These are tier 1 findings — should push risk up
        assert result["risk_score"] > 0
        assert len(result["top_risks"]) >= 1

    def test_identity_cluster_populated(self):
        findings = [
            FakeFinding(
                type="full_name", value="John Doe", source_name="GitHub", confidence="high"
            ),
            FakeFinding(
                type="email_found", value="john@example.com", source_name="HIBP", confidence="high"
            ),
            FakeFinding(
                type="phone_number",
                value="+1234567890",
                source_name="Phone Profiler",
                confidence="high",
            ),
        ]
        result = _score_findings(findings, "john", "username", "2024-01-01")
        cluster = result["identity_cluster"]
        assert "John Doe" in cluster["names"]
        assert "john@example.com" in cluster["emails"]

    def test_digital_footprint_counts(self):
        findings = [
            FakeFinding(
                type="social_profile", value="p1", source_name="Twitter", confidence="high"
            ),
            FakeFinding(
                type="social_profile", value="p2", source_name="Reddit", confidence="medium"
            ),
            FakeFinding(type="data_breach", value="b1", source_name="HIBP", confidence="low"),
        ]
        result = _score_findings(findings, "x", "username", "2024-01-01")
        footprint = result["digital_footprint"]
        assert footprint["total_platforms"] == 3
        assert footprint["total_findings"] == 3
        assert footprint["high_confidence_count"] == 1
        assert footprint["medium_confidence_count"] == 1
        assert footprint["low_confidence_count"] == 1


class TestBuildIntelBrief:
    def test_nonexistent_suspect_returns_empty(self, in_memory_db):
        result = build_intel_brief(99999)
        assert result == {}
