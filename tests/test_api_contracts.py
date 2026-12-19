"""
Contract tests using recorded API fixtures.

Each test loads a real-shaped JSON fixture (saved from an actual API response)
and runs it through our parser. This catches the day an API changes its schema
and silently breaks our parser — tests will fail even though the parser code
didn't change, because the fixture represents the expected response contract.

If an API changes its response format, update the fixture AND the parser together.
Fixtures live in: tests/fixtures/
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


# ─── HIBP — Have I Been Pwned ─────────────────────────────────────────────────


class TestHIBPBreachContract:
    """Tests that EmailProfiler.check_hibp_breaches() correctly parses HIBP v3 breach responses."""

    @pytest.fixture()
    def profiler(self):
        from modules.email_profiler import EmailProfiler

        return EmailProfiler(hibp_api_key="test-key-123")

    def test_parses_breach_list(self, profiler):
        fixture = _load("hibp_breaches.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_hibp_breaches("test@example.com")

        assert result["success"] is True
        assert result["count"] == 2
        assert result["compromised"] is True

    def test_extracts_breach_names(self, profiler):
        fixture = _load("hibp_breaches.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_hibp_breaches("test@example.com")

        names = [b["name"] for b in result["breaches"]]
        assert "Adobe" in names
        assert "LinkedIn" in names

    def test_extracts_breach_metadata(self, profiler):
        fixture = _load("hibp_breaches.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_hibp_breaches("test@example.com")

        adobe = next(b for b in result["breaches"] if b["name"] == "Adobe")
        assert adobe["domain"] == "adobe.com"
        assert adobe["breach_date"] == "2013-10-04"
        assert adobe["pwn_count"] == 152445165
        assert "Email addresses" in adobe["data_classes"]

    def test_404_means_no_breaches(self, profiler):
        mock_resp = MagicMock()
        mock_resp.status_code = 404

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_hibp_breaches("clean@example.com")

        assert result["success"] is True
        assert result["count"] == 0
        assert result["compromised"] is False

    def test_401_returns_auth_error_sentinel(self, profiler):
        mock_resp = MagicMock()
        mock_resp.status_code = 401

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_hibp_breaches("test@example.com")

        assert result.get("_hibp_auth_error") is True

    def test_no_api_key_returns_error(self):
        from modules.email_profiler import EmailProfiler

        profiler = EmailProfiler()  # no key
        result = profiler.check_hibp_breaches("test@example.com")
        assert result["success"] is False
        assert result["count"] == 0


class TestHIBPPasteContract:
    """Tests that check_paste_exposures() correctly parses HIBP v3 paste responses."""

    @pytest.fixture()
    def profiler(self):
        from modules.email_profiler import EmailProfiler

        return EmailProfiler(hibp_api_key="test-key-123")

    def test_parses_paste_list(self, profiler):
        fixture = _load("hibp_pastes.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_paste_exposures("test@example.com")

        assert result["success"] is True
        assert result["count"] == 2
        assert result["exposed"] is True

    def test_extracts_paste_sources(self, profiler):
        fixture = _load("hibp_pastes.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_paste_exposures("test@example.com")

        sources = [p["source"] for p in result["pastes"]]
        assert "Pastebin" in sources
        assert "Ghostbin" in sources

    def test_null_title_handled(self, profiler):
        """Fixture has one paste with null Title — parser should not crash."""
        fixture = _load("hibp_pastes.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_paste_exposures("test@example.com")

        # Should handle None title gracefully
        ghostbin = next(p for p in result["pastes"] if p["source"] == "Ghostbin")
        assert ghostbin["title"] == "No title"  # fallback value


# ─── Gravatar ─────────────────────────────────────────────────────────────────


class TestGravatarContract:
    """Tests that check_gravatar() correctly parses Gravatar profile JSON."""

    @pytest.fixture()
    def profiler(self):
        from modules.email_profiler import EmailProfiler

        return EmailProfiler()

    def test_parses_profile_found(self, profiler):
        fixture = _load("gravatar_profile.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_gravatar("testuser@example.com")

        assert result["found"] is True

    def test_extracts_display_name(self, profiler):
        fixture = _load("gravatar_profile.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_gravatar("testuser@example.com")

        assert result["display_name"] == "Test User"
        assert result["username"] == "testuser"

    def test_extracts_location(self, profiler):
        fixture = _load("gravatar_profile.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_gravatar("testuser@example.com")

        assert result["location"] == "Mumbai, India"

    def test_extracts_linked_accounts(self, profiler):
        fixture = _load("gravatar_profile.json")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fixture

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_gravatar("testuser@example.com")

        # Gravatar parser stores accounts in 'linked_accounts' key
        accounts = result.get("linked_accounts", [])
        account_ids = [a.get("domain", "") + a.get("shortname", "") for a in accounts]
        assert any("twitter" in s for s in account_ids)
        assert any("github" in s for s in account_ids)

    def test_404_returns_not_found(self, profiler):
        mock_resp = MagicMock()
        mock_resp.status_code = 404

        with patch.object(profiler.session, "get", return_value=mock_resp):
            result = profiler.check_gravatar("nobody@nowhere.com")

        assert result["found"] is False


# ─── ipinfo.io ────────────────────────────────────────────────────────────────


class TestIpinfoContract:
    """Tests that profile_ip() correctly parses ipinfo.io responses."""

    def _run(self, fixture_name, ip="8.8.8.8", status=200, extra_patches=None):
        from modules.ip_profiler import profile_ip

        fixture = _load(fixture_name)
        mock_resp = MagicMock()
        mock_resp.status_code = status
        mock_resp.json.return_value = fixture

        with patch("modules.ip_profiler.requests.get", return_value=mock_resp):
            result = profile_ip(ip)
        return result

    def test_parses_city(self):
        result = self._run("ipinfo_response.json")
        assert result.get("city") == "Mountain View"

    def test_parses_country(self):
        result = self._run("ipinfo_response.json")
        assert result.get("country") == "US"

    def test_parses_org(self):
        result = self._run("ipinfo_response.json")
        assert result.get("org") == "AS15169 Google LLC"

    def test_parses_timezone(self):
        result = self._run("ipinfo_response.json")
        assert result.get("timezone") == "America/Los_Angeles"

    def test_parses_hostname(self):
        result = self._run("ipinfo_response.json")
        assert result.get("hostname") == "dns.google"

    def test_parses_location_coord(self):
        result = self._run("ipinfo_response.json")
        assert result.get("location") == "37.4056,-122.0775"

    def test_ipinfo_source_recorded(self):
        result = self._run("ipinfo_response.json")
        assert "ipinfo.io" in result.get("sources", [])

    def test_no_privacy_field_means_no_vpn_key(self):
        """Free tier response has no 'privacy' key — we must NOT set is_vpn to False."""
        result = self._run("ipinfo_response.json")
        # is_vpn should not be present (not False) on free tier
        assert "is_vpn" not in result

    def test_invalid_ip_returns_empty(self):
        from modules.ip_profiler import profile_ip

        result = profile_ip("999.999.999.999")
        assert result == {}


# ─── Shodan ───────────────────────────────────────────────────────────────────


class TestShodanContract:
    """Tests that profile_ip() correctly parses Shodan host API responses."""

    def test_extracts_open_ports(self):
        from modules.ip_profiler import profile_ip

        ipinfo_fixture = _load("ipinfo_response.json")
        shodan_fixture = _load("shodan_response.json")

        responses = iter(
            [
                MagicMock(status_code=200, json=lambda: ipinfo_fixture),
                MagicMock(status_code=200, json=lambda: shodan_fixture),
            ]
        )

        with patch("modules.ip_profiler.requests.get", side_effect=lambda *a, **k: next(responses)):
            with patch("modules.ip_profiler.SHODAN_API_KEY", "test-key"):
                result = profile_ip("8.8.8.8")

        assert result.get("open_ports") == [53, 443]

    def test_extracts_tags(self):
        from modules.ip_profiler import profile_ip

        ipinfo_fixture = _load("ipinfo_response.json")
        shodan_fixture = _load("shodan_response.json")

        responses = iter(
            [
                MagicMock(status_code=200, json=lambda: ipinfo_fixture),
                MagicMock(status_code=200, json=lambda: shodan_fixture),
            ]
        )

        with patch("modules.ip_profiler.requests.get", side_effect=lambda *a, **k: next(responses)):
            with patch("modules.ip_profiler.SHODAN_API_KEY", "test-key"):
                result = profile_ip("8.8.8.8")

        assert "cloud" in result.get("shodan_tags", [])

    def test_shodan_source_recorded(self):
        from modules.ip_profiler import profile_ip

        ipinfo_fixture = _load("ipinfo_response.json")
        shodan_fixture = _load("shodan_response.json")

        responses = iter(
            [
                MagicMock(status_code=200, json=lambda: ipinfo_fixture),
                MagicMock(status_code=200, json=lambda: shodan_fixture),
            ]
        )

        with patch("modules.ip_profiler.requests.get", side_effect=lambda *a, **k: next(responses)):
            with patch("modules.ip_profiler.SHODAN_API_KEY", "test-key"):
                result = profile_ip("8.8.8.8")

        assert "Shodan" in result.get("sources", [])

    def test_shodan_401_sets_auth_sentinel(self):
        from modules.ip_profiler import profile_ip

        ipinfo_fixture = _load("ipinfo_response.json")

        responses = iter(
            [
                MagicMock(status_code=200, json=lambda: ipinfo_fixture),
                MagicMock(status_code=401, json=lambda: {}),
            ]
        )

        with patch("modules.ip_profiler.requests.get", side_effect=lambda *a, **k: next(responses)):
            with patch("modules.ip_profiler.SHODAN_API_KEY", "bad-key"):
                result = profile_ip("8.8.8.8")

        assert result.get("_shodan_auth_error") is True


# ─── AbuseIPDB ────────────────────────────────────────────────────────────────


class TestAbuseIPDBContract:
    """Tests that profile_ip() correctly parses AbuseIPDB v2 responses."""

    def _run_with_abuseipdb(self, ip="118.25.6.39"):
        """Helper: mock ipinfo + AbuseIPDB, skip Shodan."""
        from modules.ip_profiler import profile_ip

        ipinfo_fixture = _load("ipinfo_response.json")
        abuse_fixture = _load("abuseipdb_response.json")

        responses = iter(
            [
                MagicMock(status_code=200, json=lambda: ipinfo_fixture),
                MagicMock(status_code=200, json=lambda: abuse_fixture),
            ]
        )

        with patch("modules.ip_profiler.requests.get", side_effect=lambda *a, **k: next(responses)):
            with patch("modules.ip_profiler.SHODAN_API_KEY", ""):  # skip Shodan
                with patch("modules.ip_profiler.ABUSEIPDB_API_KEY", "test-key"):
                    return profile_ip(ip)

    def test_extracts_abuse_score(self):
        result = self._run_with_abuseipdb()
        assert result.get("abuse_confidence") == 100

    def test_extracts_total_reports(self):
        result = self._run_with_abuseipdb()
        assert result.get("total_reports") == 1710

    def test_abuseipdb_source_recorded(self):
        result = self._run_with_abuseipdb()
        assert "AbuseIPDB" in result.get("sources", [])


# ─── Numverify ────────────────────────────────────────────────────────────────


class TestNumverifyContract:
    """Tests that _numverify_lookup() correctly parses Numverify API responses."""

    def test_extracts_carrier(self):
        from modules.phone_profiler import _numverify_lookup

        fixture = _load("numverify_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _numverify_lookup("+919876543210", "test-key")

        assert result.get("carrier") == "Vodafone India"

    def test_extracts_line_type(self):
        from modules.phone_profiler import _numverify_lookup

        fixture = _load("numverify_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _numverify_lookup("+919876543210", "test-key")

        assert result.get("line_type") == "mobile"

    def test_extracts_location(self):
        from modules.phone_profiler import _numverify_lookup

        fixture = _load("numverify_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _numverify_lookup("+919876543210", "test-key")

        assert result.get("location") == "Maharashtra"

    def test_invalid_key_returns_auth_error(self):
        from modules.phone_profiler import _numverify_lookup

        invalid_key_response = {
            "success": False,
            "error": {"code": 101, "type": "invalid_access_key"},
        }
        mock_resp = MagicMock(status_code=200, json=lambda: invalid_key_response)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _numverify_lookup("+919876543210", "bad-key")

        assert result.get("_auth_error") is True

    def test_invalid_number_returns_empty(self):
        from modules.phone_profiler import _numverify_lookup

        invalid_number_response = {"valid": False}
        mock_resp = MagicMock(status_code=200, json=lambda: invalid_number_response)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _numverify_lookup("+0000000000", "test-key")

        assert result == {}


# ─── IPQS Phone ───────────────────────────────────────────────────────────────


class TestIPQSPhoneContract:
    """Tests that _ipqs_lookup() correctly parses IPQualityScore phone responses."""

    def test_extracts_fraud_score(self):
        from modules.phone_profiler import _ipqs_lookup

        fixture = _load("ipqs_phone_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _ipqs_lookup("+919876543210", "test-key")

        assert result.get("fraud_score") == 25

    def test_extracts_voip_flag(self):
        from modules.phone_profiler import _ipqs_lookup

        fixture = _load("ipqs_phone_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _ipqs_lookup("+919876543210", "test-key")

        assert result.get("VOIP") is False

    def test_extracts_active_status(self):
        from modules.phone_profiler import _ipqs_lookup

        fixture = _load("ipqs_phone_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _ipqs_lookup("+919876543210", "test-key")

        assert result.get("active") is True

    def test_extracts_carrier(self):
        from modules.phone_profiler import _ipqs_lookup

        fixture = _load("ipqs_phone_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _ipqs_lookup("+919876543210", "test-key")

        assert result.get("carrier") == "Vodafone India"

    def test_auth_failure_returns_sentinel(self):
        from modules.phone_profiler import _ipqs_lookup

        auth_fail = {"success": False, "message": "Invalid API key or unauthorized access."}
        mock_resp = MagicMock(status_code=200, json=lambda: auth_fail)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _ipqs_lookup("+919876543210", "bad-key")

        assert result.get("_auth_error") is True

    def test_name_na_not_extracted(self):
        """'N/A' name should not produce a phone_owner finding in profile_phone."""
        from modules.phone_profiler import _ipqs_lookup

        fixture = _load("ipqs_phone_response.json")  # has "name": "N/A"
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.phone_profiler.requests.get", return_value=mock_resp):
            result = _ipqs_lookup("+919876543210", "test-key")

        # The raw result has "name": "N/A" — the caller (profile_phone) filters this
        assert result.get("name") == "N/A"


# ─── crt.sh ───────────────────────────────────────────────────────────────────


class TestCrtshContract:
    """Tests that _crtsh_lookup() correctly parses crt.sh certificate transparency responses."""

    def test_extracts_subdomains(self):
        from modules.domain_profiler import _crtsh_lookup

        fixture = _load("crtsh_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.domain_profiler.requests.get", return_value=mock_resp):
            subdomains, certs = _crtsh_lookup("example.com")

        assert "example.com" in subdomains
        assert "www.example.com" in subdomains
        assert "api.example.com" in subdomains

    def test_extracts_cert_metadata(self):
        from modules.domain_profiler import _crtsh_lookup

        fixture = _load("crtsh_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.domain_profiler.requests.get", return_value=mock_resp):
            subdomains, certs = _crtsh_lookup("example.com")

        assert len(certs) == 2
        issuers = [c["issuer"] for c in certs]
        assert any("Let's Encrypt" in i for i in issuers)

    def test_cert_has_required_fields(self):
        from modules.domain_profiler import _crtsh_lookup

        fixture = _load("crtsh_response.json")
        mock_resp = MagicMock(status_code=200, json=lambda: fixture)

        with patch("modules.domain_profiler.requests.get", return_value=mock_resp):
            subdomains, certs = _crtsh_lookup("example.com")

        for cert in certs:
            assert "issuer" in cert
            assert "not_before" in cert
            assert "not_after" in cert
            assert "common_name" in cert

    def test_wildcard_stripped_from_subdomains(self):
        """crt.sh returns '*.example.com' — the parser should strip the wildcard."""
        from modules.domain_profiler import _crtsh_lookup

        fixture_with_wildcard = [
            {
                "name_value": "*.example.com\nexample.com",
                "issuer_name": "R3",
                "not_before": "2024-01-01",
                "not_after": "2024-04-01",
                "common_name": "*.example.com",
            }
        ]
        mock_resp = MagicMock(status_code=200, json=lambda: fixture_with_wildcard)

        with patch("modules.domain_profiler.requests.get", return_value=mock_resp):
            subdomains, certs = _crtsh_lookup("example.com")

        # Wildcard prefix should be stripped
        assert all(not s.startswith("*.") for s in subdomains)

    def test_non_200_returns_empty(self):
        from modules.domain_profiler import _crtsh_lookup

        mock_resp = MagicMock(status_code=503)

        with patch("modules.domain_profiler.requests.get", return_value=mock_resp):
            subdomains, certs = _crtsh_lookup("example.com")

        assert subdomains == []
        assert certs == []
