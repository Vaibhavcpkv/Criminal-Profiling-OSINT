"""
Regression tests for scan accuracy, false-positive prevention, Sherlock HTTP
verification scoring, and UI card/conclusion metadata handling.
"""

import csv
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from modules import github_scraper, instagram_scraper, twitter_scraper
from modules.linkedin_scraper import (
    _is_bogus_profile,
    _is_not_found_page,
    _layer1_direct,
    _normalize_match_text,
)
from modules.sherlock import sherlock_service
from modules.sherlock.sherlock_service import classify_sherlock_http_status


class TestLinkedInFalsePositiveGuards:
    def test_normalize_curly_apostrophe_and_entities(self):
        assert _normalize_match_text("This page doesn\u2019t exist") == "this page doesn't exist"
        assert _normalize_match_text("This page doesn&#8217;t exist") == "this page doesn't exist"

    def test_not_found_detects_curly_apostrophe_404(self):
        html = (
            "<html><body><h2>This page doesn\u2019t exist</h2>"
            "<p>Please check your URL or return to LinkedIn home.</p></body></html>"
        )
        assert _is_not_found_page(html, "https://www.linkedin.com/in/rnawdetv/") is True

    def test_not_found_detects_authwall_url(self):
        assert _is_not_found_page("<html></html>", "https://www.linkedin.com/authwall") is True

    def test_bogus_profile_rejects_error_heading(self):
        bad = {
            "full_name": "This page doesn\u2019t exist",
            "headline": "Please check your URL or return to LinkedIn home.",
        }
        assert _is_bogus_profile(bad) is True

    def test_bogus_profile_allows_real_person(self):
        good = {
            "full_name": "Ada Lovelace",
            "headline": "Senior Security Researcher at Example Corp",
        }
        assert _is_bogus_profile(good) is False

    def test_layer1_direct_rejects_http_999_antibot(self):
        session = MagicMock()
        resp = MagicMock(
            status_code=999, url="https://www.linkedin.com/in/rnawdetv/", text="<html></html>"
        )
        session.get.return_value = resp
        res = {"full_name": "", "headline": ""}
        assert _layer1_direct("rnawdetv", res, session) is None

    def test_layer1_direct_rejects_soft_404_curly_apostrophe(self):
        session = MagicMock()
        resp = MagicMock(
            status_code=200,
            url="https://www.linkedin.com/in/rnawdetv/",
            text="<html><title>This page doesn\u2019t exist | LinkedIn</title><body>Please check your URL or return to LinkedIn home.</body></html>",
        )
        session.get.return_value = resp
        res = {"full_name": "", "headline": ""}
        assert _layer1_direct("rnawdetv", res, session) is False


class TestSherlockVerificationClassification:
    def test_http_200_is_verified_high(self):
        meta = classify_sherlock_http_status("200")
        assert meta["verification_status"] == "verified"
        assert meta["confidence_level"] == "high"
        assert meta["http_status"] == 200

    def test_http_429_is_rate_limited_low(self):
        meta = classify_sherlock_http_status(429)
        assert meta["verification_status"] == "rate_limited"
        assert meta["confidence_level"] == "low"
        assert "429" in meta["status_note"]

    def test_http_403_is_blocked_waf_low(self):
        meta = classify_sherlock_http_status("403")
        assert meta["verification_status"] == "blocked_waf"
        assert meta["confidence_level"] == "low"

    def test_http_202_is_unverified_challenge_low(self):
        meta = classify_sherlock_http_status("202")
        assert meta["verification_status"] == "unverified_challenge"
        assert meta["confidence_level"] == "low"

    def test_run_sherlock_classifies_mixed_csv(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sherlock_service, "SHERLOCK_OUTPUT_DIR", tmp_path)
        csv_file = tmp_path / "rnawdetv.csv"
        with open(csv_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                [
                    "username",
                    "name",
                    "url_main",
                    "url_user",
                    "exists",
                    "http_status",
                    "response_time_s",
                ]
            )
            writer.writerow(
                [
                    "rnawdetv",
                    "Bandcamp",
                    "https://bandcamp.com/",
                    "https://www.bandcamp.com/rnawdetv",
                    "Claimed",
                    "200",
                    "1.95",
                ]
            )
            writer.writerow(
                [
                    "rnawdetv",
                    "7Cups",
                    "https://7cups.com/",
                    "https://www.7cups.com/@rnawdetv",
                    "Claimed",
                    "202",
                    "1.45",
                ]
            )
            writer.writerow(
                [
                    "rnawdetv",
                    "threads",
                    "https://threads.net/",
                    "https://www.threads.net/@rnawdetv",
                    "Claimed",
                    "429",
                    "32.2",
                ]
            )
            writer.writerow(
                [
                    "rnawdetv",
                    "BabyRu",
                    "https://baby.ru/",
                    "https://www.baby.ru/u/rnawdetv",
                    "Claimed",
                    "403",
                    "32.6",
                ]
            )

        rows = sherlock_service.run_sherlock("rnawdetv")
        by_plat = {r["platform"]: r for r in rows}
        assert len(rows) == 4
        assert by_plat["Bandcamp"]["verification_status"] == "verified"
        assert by_plat["Bandcamp"]["confidence_level"] == "high"
        assert by_plat["7Cups"]["verification_status"] == "unverified_challenge"
        assert by_plat["7Cups"]["confidence_level"] == "low"
        assert by_plat["threads"]["verification_status"] == "rate_limited"
        assert by_plat["threads"]["confidence_level"] == "low"
        assert by_plat["BabyRu"]["verification_status"] == "blocked_waf"
        assert by_plat["BabyRu"]["confidence_level"] == "low"


@pytest.mark.gui
class TestCardAndConclusionMetadata:
    def test_cybercard_parses_string_extra_json(self, qtbot):
        from ui.widgets.cyber_card import CyberCard

        finding = SimpleNamespace(
            source_name="Sherlock",
            type="username_presence",
            value="threads",
            source_url="https://www.threads.net/@rnawdetv",
            confidence="low",
            extra_json=json.dumps(
                {
                    "username": "rnawdetv",
                    "http_status": 429,
                    "verification_status": "rate_limited",
                    "status_note": "HTTP 429 Too Many Requests",
                    "response_time_s": 32.2,
                }
            ),
        )
        card = CyberCard(finding)
        qtbot.addWidget(card)
        assert card.verification_status == "rate_limited"
        assert card.confidence_level == "low"
        assert "threads" in card.search_text
        assert "429" in card.search_text

    def test_conclusion_distinguishes_verified_and_unverified_sherlock(self):
        from ui.main_window import _generate_conclusion

        findings = [
            SimpleNamespace(
                source_name="Sherlock",
                type="sherlock_summary",
                value="summary",
                confidence="high",
                extra_json="{}",
            ),
            SimpleNamespace(
                source_name="Sherlock",
                type="username_presence",
                value="Bandcamp",
                confidence="high",
                extra_json=json.dumps({"verification_status": "verified", "http_status": 200}),
            ),
            SimpleNamespace(
                source_name="Sherlock",
                type="username_presence",
                value="threads",
                confidence="low",
                extra_json=json.dumps({"verification_status": "rate_limited", "http_status": 429}),
            ),
        ]
        lines, _accent = _generate_conclusion(findings, "rnawdetv")
        joined = " ".join(text for text, _ in lines)
        assert "1 verified account" in joined
        assert "1 blocked/rate-limited hit" in joined


class TestHonestStatusesAndApiHealth:
    def test_github_falls_back_to_anonymous_on_401_token(self, monkeypatch):
        from modules import github_scraper

        monkeypatch.setattr(github_scraper, "GITHUB_TOKEN", "ghp_expired_token_123")
        calls = []

        def fake_get(url, headers=None, params=None, timeout=10):
            calls.append((url, dict(headers or {})))
            resp = MagicMock()
            if headers and "Authorization" in headers:
                resp.status_code = 401
                return resp
            if url.endswith("/users/torvalds"):
                resp.status_code = 200
                resp.json.return_value = {
                    "name": "Linus Torvalds",
                    "bio": "Linux",
                    "followers": 100,
                    "public_repos": 10,
                    "html_url": "https://github.com/torvalds",
                }
                return resp
            resp.status_code = 200
            resp.json.return_value = []
            return resp

        monkeypatch.setattr(github_scraper.requests, "get", fake_get)
        res = github_scraper.scrape_github_user("torvalds")
        assert res["profile"]["name"] == "Linus Torvalds"
        assert res.get("_token_invalid") is True
        assert len(calls) >= 2

    def test_instagram_returns_skipped_when_no_session(self, monkeypatch):
        from modules import instagram_scraper

        monkeypatch.setattr(instagram_scraper, "_get_session", lambda: (None, False))
        res = instagram_scraper.scrape_instagram_user("rnawdetv")
        assert res.get("_skipped") is True
        assert "login" in res.get("_reason", "").lower()

    def test_static_api_health_structure(self):
        from modules.api_health import get_static_health

        items = get_static_health()
        ids = {x["id"] for x in items}
        assert {"sherlock", "github", "reddit", "instagram", "linkedin", "google_vision"}.issubset(
            ids
        )
        gv = next(x for x in items if x["id"] == "google_vision")
        assert gv["status"] in ("warning", "missing")

    @pytest.mark.gui
    def test_dashboard_bridge_initial_state(self, qtbot, in_memory_db):
        from ui.web_dashboard import WebDashboardWindow

        win = WebDashboardWindow()
        qtbot.addWidget(win)
        raw = win._bridge.getInitialState()
        data = json.loads(raw)
        assert "stats" in data
        assert "api_health" in data
        assert "settings" in data
        assert win._bridge.detectInputType("rnawdetv") == "username"
        assert win._bridge.detectInputType("user@example.com") == "email"
        assert win._bridge.detectInputType("8.8.8.8") == "ip"


class TestTwitterFastApiAndVizBridges:
    def test_fxtwitter_returns_profile_on_200(self, monkeypatch):
        from modules import twitter_scraper

        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {"Content-Type": "application/json"}
        resp.text = '{"code":200}'
        resp.json.return_value = {
            "code": 200,
            "user": {
                "name": "Jack",
                "screen_name": "jack",
                "description": "founder",
                "followers": 12000,
                "following": 10,
                "joined": "Mar 2006",
            },
        }
        monkeypatch.setattr(twitter_scraper.requests, "get", lambda *a, **kw: resp)
        out = twitter_scraper._try_fxtwitter_api("jack")
        assert out is not None
        assert out["display_name"] == "Jack"
        assert out["followers"] == 12000

    def test_fxtwitter_returns_empty_fields_on_404(self, monkeypatch):
        from modules import twitter_scraper

        resp = MagicMock()
        resp.status_code = 404
        resp.headers = {"Content-Type": "application/json"}
        resp.text = '{"code":404}'
        resp.json.return_value = {"code": 404, "message": "User not found"}
        monkeypatch.setattr(twitter_scraper.requests, "get", lambda *a, **kw: resp)
        out = twitter_scraper._try_fxtwitter_api("rnawdetv")
        assert out is not None
        assert out["display_name"] is None

    @pytest.mark.gui
    def test_graph_and_timeline_bridges_produce_valid_local_urls(
        self, qtbot, db_session, sample_suspect
    ):
        from datetime import datetime

        from app.models import Finding
        from ui.web_dashboard import WebDashboardWindow

        db_session.add(
            Finding(
                suspect_id=sample_suspect,
                type="username_presence",
                value="Bandcamp",
                source_name="Sherlock",
                source_url="https://www.bandcamp.com/rnawdetv",
                confidence="high",
                captured_at=datetime.now(),
            )
        )
        db_session.commit()

        win = WebDashboardWindow()
        qtbot.addWidget(win)
        g_res = json.loads(win._bridge.buildGraphView(sample_suspect))
        t_res = json.loads(win._bridge.buildTimelineView(sample_suspect))
        a_res = json.loads(win._bridge.getAuthStatus())
        assert g_res.get("ok") is True and g_res.get("url", "").startswith("file:///")
        assert t_res.get("ok") is True and t_res.get("url", "").startswith("file:///")
        assert "has_users" in a_res


class TestExtendedOsintAndCorrelation:
    def test_pypi_fastly_challenge_is_skipped_not_false_positive(self, monkeypatch):
        from modules import extended_osint as X

        resp = MagicMock()
        resp.status_code = 200
        resp.text = (
            '<html><head><link href="/_fs-ch-1T1wmsGaOgGaSxcX/assets/styles.css"/></head></html>'
        )
        monkeypatch.setattr(X, "_get", lambda *a, **kw: resp)

        st, findings, detail = X._u_pypi("rnawdetv")
        assert st == X.SKIPPED
        assert findings == []
        assert "challenge" in detail.lower()

    def test_pypi_genuine_profile_is_found(self, monkeypatch):
        from modules import extended_osint as X

        resp = MagicMock()
        resp.status_code = 200
        resp.text = (
            '<div class="author-profile">'
            '<h3 class="package-snippet__title">requests</h3>'
            '<h3 class="package-snippet__title">records</h3>'
            "</div>"
        )
        monkeypatch.setattr(X, "_get", lambda *a, **kw: resp)

        st, findings, _ = X._u_pypi("kennethreitz")
        assert st == X.FOUND
        assert len(findings) == 1
        assert "requests" in findings[0]["value"]

    def test_internetdb_extracts_ports_and_cves(self, monkeypatch):
        from modules import extended_osint as X

        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "ports": [22, 80, 443],
            "vulns": ["CVE-2024-1234"],
            "hostnames": ["edge.example.com"],
            "tags": ["cloud"],
        }
        monkeypatch.setattr(X, "_get", lambda *a, **kw: resp)

        st, findings, _ = X._i_internetdb("8.8.8.8")
        assert st == X.FOUND
        types = {f["type"] for f in findings}
        assert "ip_open_ports" in types
        assert "vulnerability" in types

    def test_greynoise_classifies_benign_riot(self, monkeypatch):
        from modules import extended_osint as X

        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "riot": True,
            "noise": False,
            "classification": "benign",
            "name": "Google Public DNS",
            "message": "Success",
        }
        monkeypatch.setattr(X, "_get", lambda *a, **kw: resp)

        st, findings, _ = X._i_greynoise("8.8.8.8")
        assert st == X.FOUND
        assert "Google Public DNS" in findings[0]["value"]

    def test_gravatar_extracts_profile_and_linked_accounts(self, monkeypatch):
        from modules import extended_osint as X

        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "entry": [
                {
                    "displayName": "Beau Lebens",
                    "currentLocation": "San Francisco, CA",
                    "profileUrl": "https://gravatar.com/beau",
                    "accounts": [{"shortname": "github", "url": "https://github.com/beau"}],
                }
            ]
        }
        monkeypatch.setattr(X, "_get", lambda *a, **kw: resp)

        st, findings, _ = X._e_gravatar("beau@dentedreality.com.au")
        assert st == X.FOUND
        assert any(f["type"] == "gravatar_profile" for f in findings)
        assert any(f["type"] == "gravatar_linked_account" for f in findings)

    def test_run_sources_reports_tls_interception_as_skipped(self):
        import requests

        from modules import extended_osint as X

        def _tls_fail(_target):
            raise requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED: Fortinet")

        statuses = {}
        findings = X.run_sources(
            {"BlockedSource": _tls_fail},
            "target",
            on_status=lambda n, st, d: statuses.update({n: (st, d)}),
        )
        assert findings == []
        assert statuses["BlockedSource"][0] == X.SKIPPED
        assert "firewall" in statuses["BlockedSource"][1].lower()

    def test_worker_cross_source_identity_synthesis(self, db_session, sample_suspect):
        from datetime import datetime

        from app.models import Finding
        from core.worker import Worker

        # Seed findings from 3 independent sources agreeing on Name + Location + Email
        now = datetime.now()
        db_session.add_all(
            [
                Finding(
                    suspect_id=sample_suspect,
                    type="github_profile",
                    value="Account found: torvalds\nName: Linus Torvalds\nLocation: Portland, OR\nEmail: torvalds@linux-foundation.org",
                    source_name="GitHub",
                    confidence="high",
                    captured_at=now,
                ),
                Finding(
                    suspect_id=sample_suspect,
                    type="twitter_profile",
                    value="Account found: @torvalds\nName: Linus Torvalds\nLocation: Portland, OR",
                    source_name="Twitter",
                    confidence="high",
                    captured_at=now,
                ),
                Finding(
                    suspect_id=sample_suspect,
                    type="keybase_profile",
                    value="Account found: torvalds\nName: Linus Torvalds",
                    source_name="Keybase",
                    confidence="high",
                    extra_json={"proofs": ["github:torvalds", "dns:kernel.org"]},
                    captured_at=now,
                ),
            ]
        )
        db_session.commit()

        w = Worker()
        w._synthesize_cross_source_identity(sample_suspect, "torvalds")

        corr = (
            db_session.query(Finding)
            .filter(
                Finding.suspect_id == sample_suspect, Finding.source_name == "Identity Correlation"
            )
            .all()
        )
        corr_types = {c.type for c in corr}
        assert "identity_corroborated_name" in corr_types
        assert "identity_corroborated_location" in corr_types
        assert "identity_discovered_email" in corr_types
        assert "identity_linked_accounts" in corr_types
        name_row = next(c for c in corr if c.type == "identity_corroborated_name")
        assert (
            "GitHub" in name_row.value
            and "Keybase" in name_row.value
            and "Twitter" in name_row.value
        )
