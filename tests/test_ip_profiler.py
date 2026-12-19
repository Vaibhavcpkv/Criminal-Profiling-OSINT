"""
Unit tests for modules.ip_profiler — IP geolocation, Shodan, AbuseIPDB.

All external HTTP calls are mocked.
"""

from unittest.mock import patch

import pytest

from modules import ip_profiler
from modules.ip_profiler import _IPV4_RE, profile_ip


class TestIPValidation:
    @pytest.mark.parametrize(
        "ip",
        [
            "8.8.8.8",
            "192.168.1.1",
            "255.255.255.255",
            "0.0.0.0",
        ],
    )
    def test_valid_ipv4(self, ip):
        assert _IPV4_RE.match(ip) is not None

    @pytest.mark.parametrize(
        "ip",
        [
            "256.0.0.1",
            "8.8.8",
            "abc.def.ghi.jkl",
            "8.8.8.8.8",
        ],
    )
    def test_invalid_ipv4(self, ip):
        assert _IPV4_RE.match(ip) is None


class TestProfileIP:
    def test_invalid_ip_returns_empty(self, monkeypatch):
        assert profile_ip("not-an-ip") == {}

    def test_ipinfo_data_parsed(self, monkeypatch, fake_response):
        monkeypatch.setattr(ip_profiler, "SHODAN_API_KEY", "")
        monkeypatch.setattr(ip_profiler, "ABUSEIPDB_API_KEY", "")

        ipinfo_data = {
            "ip": "8.8.8.8",
            "hostname": "dns.google",
            "city": "Mountain View",
            "region": "California",
            "country": "US",
            "loc": "37.4056,-122.0775",
            "org": "AS15169 Google LLC",
            "postal": "94043",
            "timezone": "America/Los_Angeles",
        }

        def fake_get(url, **kw):
            return fake_response(status=200, json_data=ipinfo_data)

        monkeypatch.setattr("requests.get", fake_get)

        result = profile_ip("8.8.8.8")
        assert result["city"] == "Mountain View"
        assert result["country"] == "US"
        assert result["org"] == "AS15169 Google LLC"
        assert "ipinfo.io" in result["sources"]

    def test_ipinfo_auth_error_flagged(self, monkeypatch, fake_response):
        monkeypatch.setattr(ip_profiler, "SHODAN_API_KEY", "")
        monkeypatch.setattr(ip_profiler, "ABUSEIPDB_API_KEY", "")
        monkeypatch.setattr(ip_profiler, "IPINFO_TOKEN", "BAD_KEY")

        def fake_get(url, **kw):
            return fake_response(status=401)

        monkeypatch.setattr("requests.get", fake_get)

        result = profile_ip("8.8.8.8")
        assert result.get("_ipinfo_auth_error") is True

    def test_shodan_data_parsed(self, monkeypatch, fake_response):
        monkeypatch.setattr(ip_profiler, "SHODAN_API_KEY", "FAKE_SHODAN")
        monkeypatch.setattr(ip_profiler, "ABUSEIPDB_API_KEY", "")

        shodan_data = {
            "ports": [80, 443, 22],
            "os": "Linux",
            "tags": ["cloud", "google"],
            "last_update": "2024-01-01T00:00:00",
            "vulns": {"CVE-2021-44228": {}, "CVE-2021-45046": {}},
        }

        def fake_get(url, **kw):
            if "shodan" in url:
                return fake_response(status=200, json_data=shodan_data)
            return fake_response(status=200, json_data={})

        monkeypatch.setattr("requests.get", fake_get)

        result = profile_ip("8.8.8.8")
        assert result["open_ports"] == [80, 443, 22]
        assert result["os"] == "Linux"
        assert "CVE-2021-44228" in result["vulns"]
        assert "Shodan" in result["sources"]

    def test_shodan_auth_error_flagged(self, monkeypatch, fake_response):
        monkeypatch.setattr(ip_profiler, "SHODAN_API_KEY", "FAKE_SHODAN")
        monkeypatch.setattr(ip_profiler, "ABUSEIPDB_API_KEY", "")

        def fake_get(url, **kw):
            if "shodan" in url:
                return fake_response(status=403)
            return fake_response(status=200, json_data={})

        monkeypatch.setattr("requests.get", fake_get)

        result = profile_ip("8.8.8.8")
        assert result.get("_shodan_auth_error") is True

    def test_abuseipdb_data_parsed(self, monkeypatch, fake_response):
        monkeypatch.setattr(ip_profiler, "SHODAN_API_KEY", "")
        monkeypatch.setattr(ip_profiler, "ABUSEIPDB_API_KEY", "FAKE_AIPDB")

        ab_data = {
            "data": {
                "abuseConfidenceScore": 95,
                "totalReports": 42,
                "lastReportedAt": "2024-01-15",
            }
        }

        def fake_get(url, **kw):
            if "abuseipdb" in url:
                return fake_response(status=200, json_data=ab_data)
            return fake_response(status=200, json_data={})

        monkeypatch.setattr("requests.get", fake_get)

        result = profile_ip("1.2.3.4")
        assert result["abuse_confidence"] == 95
        assert result["total_reports"] == 42
        assert "AbuseIPDB" in result["sources"]

    def test_no_keys_configured_still_tries_ipinfo(self, monkeypatch, fake_response):
        monkeypatch.setattr(ip_profiler, "SHODAN_API_KEY", "")
        monkeypatch.setattr(ip_profiler, "ABUSEIPDB_API_KEY", "")
        monkeypatch.setattr(ip_profiler, "IPINFO_TOKEN", "")

        call_count = {"n": 0}

        def fake_get(url, **kw):
            call_count["n"] += 1
            return fake_response(status=200, json_data={"ip": "8.8.8.8"})

        monkeypatch.setattr("requests.get", fake_get)

        profile_ip("8.8.8.8")
        # Should still have called ipinfo.io once
        assert call_count["n"] == 1
