"""
Unit tests for modules.domain_profiler — DNS, WHOIS, crt.sh.

External DNS/WHOIS calls are mocked — tests are fully offline.
"""

from unittest.mock import MagicMock, patch

import pytest

from modules import domain_profiler
from modules.domain_profiler import _crtsh_lookup, profile_domain


class TestCrtShLookup:
    def test_parses_subdomains_from_crtsh(self, monkeypatch, fake_response):
        crtsh_data = [
            {
                "name_value": "www.example.com\nmail.example.com",
                "issuer_name": "Let's Encrypt",
                "not_before": "2024-01-01",
                "not_after": "2024-04-01",
                "common_name": "example.com",
            },
            {
                "name_value": "api.example.com",
                "issuer_name": "Let's Encrypt",
                "not_before": "2024-01-02",
                "not_after": "2024-04-02",
                "common_name": "api.example.com",
            },
        ]

        def fake_get(url, **kw):
            return fake_response(status=200, json_data=crtsh_data)

        monkeypatch.setattr("requests.get", fake_get)

        subs, certs = _crtsh_lookup("example.com")
        assert "www.example.com" in subs
        assert "mail.example.com" in subs
        assert "api.example.com" in subs
        assert len(certs) == 2

    def test_crtsh_strips_wildcards(self, monkeypatch, fake_response):
        crtsh_data = [
            {
                "name_value": "*.example.com",
                "issuer_name": "X",
                "not_before": "",
                "not_after": "",
                "common_name": "",
            },
        ]

        def fake_get(url, **kw):
            return fake_response(status=200, json_data=crtsh_data)

        monkeypatch.setattr("requests.get", fake_get)

        subs, _ = _crtsh_lookup("example.com")
        # Wildcard prefix is stripped
        assert "example.com" in subs

    def test_crtsh_error_returns_empty(self, monkeypatch, fake_response):
        def fake_get(url, **kw):
            return fake_response(status=500)

        monkeypatch.setattr("requests.get", fake_get)

        subs, certs = _crtsh_lookup("example.com")
        assert subs == []
        assert certs == []


class TestProfileDomain:
    def test_returns_dict_structure(self, monkeypatch, fake_response):
        # Mock all external calls
        monkeypatch.setattr(domain_profiler, "_dns_lookup", lambda d: {"A": ["1.2.3.4"]})
        monkeypatch.setattr(domain_profiler, "_whois_lookup", lambda d: {"registrar": "Test Reg"})
        monkeypatch.setattr(
            domain_profiler, "_crtsh_lookup", lambda d: (["www.example.com"], [{"issuer": "X"}])
        )

        result = profile_domain("example.com")
        assert result["domain"] == "example.com"
        assert "dns" in result
        assert "whois" in result
        assert "subdomains" in result
        assert "ssl_certs" in result
        assert "sources" in result

    def test_dns_results_included(self, monkeypatch):
        monkeypatch.setattr(
            domain_profiler, "_dns_lookup", lambda d: {"A": ["1.2.3.4"], "MX": ["mail.example.com"]}
        )
        monkeypatch.setattr(domain_profiler, "_whois_lookup", lambda d: {})
        monkeypatch.setattr(domain_profiler, "_crtsh_lookup", lambda d: ([], []))

        result = profile_domain("example.com")
        assert result["dns"]["A"] == ["1.2.3.4"]
        assert "DNS" in result["sources"]

    def test_no_sources_when_all_fail(self, monkeypatch):
        monkeypatch.setattr(domain_profiler, "_dns_lookup", lambda d: {})
        monkeypatch.setattr(domain_profiler, "_whois_lookup", lambda d: {})
        monkeypatch.setattr(domain_profiler, "_crtsh_lookup", lambda d: ([], []))

        result = profile_domain("nonexistent.xyz")
        assert result["sources"] == []

    def test_subdomain_limit_50(self, monkeypatch):
        # Return 100 subdomains — should cap at 50
        monkeypatch.setattr(domain_profiler, "_dns_lookup", lambda d: {})
        monkeypatch.setattr(domain_profiler, "_whois_lookup", lambda d: {})
        monkeypatch.setattr(
            domain_profiler,
            "_crtsh_lookup",
            lambda d: ([f"sub{i}.example.com" for i in range(100)], []),
        )

        result = profile_domain("example.com")
        assert len(result["subdomains"]) == 50
