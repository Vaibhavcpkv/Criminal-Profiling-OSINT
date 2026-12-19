"""
Performance benchmarks using pytest-benchmark.

These establish baselines for hot paths so regressions are caught automatically.
Run with: pytest tests/test_benchmarks.py -v --benchmark-columns=mean,stddev,rounds

What we benchmark:
  1. Input type detection (called on every scan)
  2. Input validation + sanitization (called on all user input)
  3. Entity extraction from text (runs after every scraper)
  4. Risk scoring engine (runs after each scan, scales with findings)
  5. DB batch insert (throughput test)
  6. Confidence normalization (called per-finding)
  7. Correlation engine (cross-suspect analysis)
  8. Timeline helper functions (report generation path)

Each benchmark tells pytest-benchmark to run the function N times and report
mean, min, max, stddev. Results are saved to .benchmarks/ folder.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models import Base, Finding, Suspect

# ── Shared in-memory DB for DB benchmarks ────────────────────────────────────


@pytest.fixture(scope="module")
def bench_session():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    import app.db as db_mod
    import app.save as save_mod

    original_sl = db_mod.SessionLocal
    db_mod.SessionLocal = Session
    save_mod.SessionLocal = Session

    yield Session

    db_mod.SessionLocal = original_sl
    save_mod.SessionLocal = original_sl


@pytest.fixture(scope="module")
def bench_suspect_id(bench_session):
    """One suspect used across all DB benchmarks."""
    db = bench_session()
    s = Suspect(
        input_type="email",
        input_value="bench@example.com",
        created_at=datetime.now(),
        scan_date=datetime.now(),
    )
    db.add(s)
    db.commit()
    db.refresh(s)
    sid = s.id
    db.close()
    return sid


# ── Fake Finding dataclass for pure-logic benchmarks ─────────────────────────


@dataclass
class _FakeFinding:
    type: str = "email_found"
    value: str = "test@example.com"
    source_name: str = "HIBP"
    confidence: str = "high"
    captured_at: datetime = field(default_factory=datetime.now)
    extra_json: dict = field(default_factory=dict)


def _make_findings(n: int, vary: bool = True) -> list:
    types = [
        "email_found",
        "full_name",
        "location",
        "data_breach",
        "dark_web_mention",
        "social_profile",
        "ip_address",
        "phone_number",
        "username_found",
        "web_mention",
    ]
    sources = [
        "Twitter",
        "HIBP",
        "GitHub",
        "Shodan",
        "Reddit",
        "AbuseIPDB",
        "IntelX",
        "Gravatar",
        "EmailRep",
        "Sherlock",
    ]
    confs = ["high", "medium", "low"]
    findings = []
    for i in range(n):
        findings.append(
            _FakeFinding(
                type=types[i % len(types)] if vary else "email_found",
                value=f"value_{i}@example.com" if vary else "same@example.com",
                source_name=sources[i % len(sources)] if vary else "HIBP",
                confidence=confs[i % len(confs)] if vary else "high",
                extra_json={"idx": i},
            )
        )
    return findings


# ─── 1. Input type detection ──────────────────────────────────────────────────


class TestDetectTypeBenchmarks:
    """_detect_type is called on EVERY scan input — must stay fast."""

    def test_detect_email(self, benchmark):
        from core.worker import Worker

        benchmark(Worker._detect_type, "target@example.com")

    def test_detect_phone(self, benchmark):
        from core.worker import Worker

        benchmark(Worker._detect_type, "+919876543210")

    def test_detect_ip(self, benchmark):
        from core.worker import Worker

        benchmark(Worker._detect_type, "192.168.1.100")

    def test_detect_domain(self, benchmark):
        from core.worker import Worker

        benchmark(Worker._detect_type, "malicious.example.com")

    def test_detect_username(self, benchmark):
        from core.worker import Worker

        benchmark(Worker._detect_type, "darkphoenix99")


# ─── 2. Input validation ──────────────────────────────────────────────────────


class TestValidatorBenchmarks:
    """sanitize_input and validate_input guard every user-facing entry point."""

    def test_sanitize_clean_input(self, benchmark):
        from utils.validators import sanitize_input

        benchmark(sanitize_input, "john.doe@example.com")

    def test_sanitize_malicious_input(self, benchmark):
        from utils.validators import sanitize_input

        # SQL injection + XSS attempt — sanitizer should strip these
        benchmark(sanitize_input, "'; DROP TABLE suspects; --<script>alert(1)</script>")

    def test_validate_input_email(self, benchmark):
        from utils.validators import validate_input

        benchmark(validate_input, "target@example.com")

    def test_validate_input_phone(self, benchmark):
        from utils.validators import validate_input

        benchmark(validate_input, "+919876543210")

    def test_validate_input_ip(self, benchmark):
        from utils.validators import validate_input

        benchmark(validate_input, "8.8.8.8")

    def test_validate_input_domain(self, benchmark):
        from utils.validators import validate_input

        benchmark(validate_input, "suspicious.example.com")


# ─── 3. Entity extraction ─────────────────────────────────────────────────────


class TestEntityExtractorBenchmarks:
    """Entity extractor runs on EVERY finding text after each scraper finishes."""

    SAMPLE_TEXT = """
    Contact us at admin@example.com or support@corp.io for help.
    You can also reach John Doe on +919876543210 or at his IP 203.0.113.42.
    Visit our site at https://example.com/profile/johndoe or darkweb.onion.
    Secondary email: john.doe@gmail.com | Backup: +44 7911 123456
    Server located at 192.168.1.1, mirror at api.example.com
    """

    def test_extract_from_short_text(self, benchmark):
        from modules.entity_extractor import extract

        short = "email: test@x.com, phone: +919876543210"
        benchmark(extract, short)

    def test_extract_from_medium_text(self, benchmark):
        from modules.entity_extractor import extract

        benchmark(extract, self.SAMPLE_TEXT)

    def test_extract_from_long_text(self, benchmark):
        from modules.entity_extractor import extract

        # Simulate a full scraped page (repeat the sample 20x)
        long_text = self.SAMPLE_TEXT * 20
        benchmark(extract, long_text)


# ─── 4. Risk scoring engine ───────────────────────────────────────────────────


class TestRiskScoringBenchmarks:
    """
    _score_findings is the heaviest pure-Python function — runs once per scan.
    Critical to verify it stays linear as finding count grows.
    """

    def test_score_10_findings(self, benchmark):
        from modules.intelligence_summarizer import _score_findings

        findings = _make_findings(10)
        benchmark(_score_findings, findings, "target@example.com", "email", "2024-01-01 00:00:00")

    def test_score_50_findings(self, benchmark):
        from modules.intelligence_summarizer import _score_findings

        findings = _make_findings(50)
        benchmark(_score_findings, findings, "target@example.com", "email", "2024-01-01 00:00:00")

    def test_score_200_findings(self, benchmark):
        from modules.intelligence_summarizer import _score_findings

        findings = _make_findings(200)
        benchmark(_score_findings, findings, "target@example.com", "email", "2024-01-01 00:00:00")

    def test_score_500_findings(self, benchmark):
        from modules.intelligence_summarizer import _score_findings

        findings = _make_findings(500)
        benchmark(_score_findings, findings, "target@example.com", "email", "2024-01-01 00:00:00")

    def test_score_1000_findings(self, benchmark):
        from modules.intelligence_summarizer import _score_findings

        findings = _make_findings(1000)
        benchmark(_score_findings, findings, "target@example.com", "email", "2024-01-01 00:00:00")

    def test_corroboration_multiplier(self, benchmark):
        from modules.intelligence_summarizer import _corroboration_mult

        # Called once per finding — must be microsecond-level
        benchmark(_corroboration_mult, 3)

    def test_risk_level_lookup(self, benchmark):
        from modules.intelligence_summarizer import _risk_level

        benchmark(_risk_level, 75)


# ─── 5. DB batch insert throughput ───────────────────────────────────────────


class TestDBBenchmarks:
    """add_findings_batch throughput — critical for scans with many results."""

    def _make_items(self, n: int) -> list:
        return [
            {
                "title": f"Finding number {i}",
                "url": f"https://src.example.com/{i}",
                "confidence": "medium",
            }
            for i in range(n)
        ]

    def test_batch_insert_10(self, benchmark, bench_session, bench_suspect_id):
        from app.save import add_findings_batch

        items = self._make_items(10)

        def run():
            # Wipe findings first so each run is a fresh insert
            db = bench_session()
            db.query(Finding).filter_by(suspect_id=bench_suspect_id).delete()
            db.commit()
            db.close()
            add_findings_batch(bench_suspect_id, items, "web_mention", "WebSearch")

        benchmark(run)

    def test_batch_insert_50(self, benchmark, bench_session, bench_suspect_id):
        from app.save import add_findings_batch

        items = self._make_items(50)

        def run():
            db = bench_session()
            db.query(Finding).filter_by(suspect_id=bench_suspect_id).delete()
            db.commit()
            db.close()
            add_findings_batch(bench_suspect_id, items, "web_mention", "WebSearch")

        benchmark(run)

    def test_batch_insert_200(self, benchmark, bench_session, bench_suspect_id):
        from app.save import add_findings_batch

        items = self._make_items(200)

        def run():
            db = bench_session()
            db.query(Finding).filter_by(suspect_id=bench_suspect_id).delete()
            db.commit()
            db.close()
            add_findings_batch(bench_suspect_id, items, "web_mention", "WebSearch")

        benchmark(run)

    def test_confidence_normalisation(self, benchmark):
        from app.save import _normalise_confidence

        # Called per finding on every insert — must be trivially fast
        benchmark(_normalise_confidence, "HIGH")


# ─── 6. Correlation engine ────────────────────────────────────────────────────


class TestCorrelationBenchmarks:
    """Correlation engine scans cross-suspect relationships — runs at report time."""

    def test_source_category_lookup(self, benchmark):
        from modules.intelligence_summarizer import _source_category

        benchmark(_source_category, "Twitter Scraper")

    def test_finding_category_lookup(self, benchmark):
        from modules.intelligence_summarizer import _finding_category

        benchmark(_finding_category, "data_breach", "HIBP")

    def test_make_headline(self, benchmark):
        from modules.intelligence_summarizer import _make_headline

        f = _FakeFinding(type="data_breach", value="Adobe 2013", source_name="HIBP")
        benchmark(_make_headline, f)


# ─── 7. Timeline helpers ──────────────────────────────────────────────────────


class TestTimelineBenchmarks:
    """Timeline helper functions — on the report-output path."""

    def test_humanize_type(self, benchmark):
        from modules.timeline_generator import _humanize_type

        benchmark(_humanize_type, "data_breach_found")

    def test_safe_confidence(self, benchmark):
        from modules.timeline_generator import _safe_confidence

        benchmark(_safe_confidence, "HIGH")

    def test_format_finding_value(self, benchmark):
        from modules.timeline_generator import _format_finding_value

        benchmark(
            _format_finding_value, "Adobe breach 2013 — email+password exposed", "data_breach"
        )
