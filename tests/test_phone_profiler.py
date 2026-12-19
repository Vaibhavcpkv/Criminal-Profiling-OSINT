"""
Unit tests for modules.phone_profiler — phone normalization & enrichment.

Target module: modules/phone_profiler.py
External APIs (Numverify, IPQS) are fully mocked.
"""

from unittest.mock import patch

import phonenumbers
import pytest

from modules import phone_profiler
from modules.phone_profiler import _f, _smart_parse, _type_name, profile_phone


class TestSmartParse:
    def test_indian_10_digit_mobile(self):
        parsed = _smart_parse("9876543210")
        assert parsed.country_code == 91

    def test_indian_with_country_code(self):
        parsed = _smart_parse("+919876543210")
        assert parsed.country_code == 91

    def test_indian_11_digit_leading_zero(self):
        parsed = _smart_parse("09876543210")
        assert parsed.country_code == 91

    def test_us_10_digit(self):
        parsed = _smart_parse("2025551212")
        assert parsed.country_code == 1

    def test_us_with_plus_one(self):
        parsed = _smart_parse("+12025551212")
        assert parsed.country_code == 1

    def test_with_separators(self):
        parsed = _smart_parse("+91 98765-43210")
        assert parsed.country_code == 91

    def test_invalid_raises(self):
        with pytest.raises(phonenumbers.NumberParseException):
            _smart_parse("abc")


class TestTypeName:
    def test_mobile(self):
        assert _type_name(phonenumbers.PhoneNumberType.MOBILE) == "Mobile"

    def test_fixed_line(self):
        assert _type_name(phonenumbers.PhoneNumberType.FIXED_LINE) == "Fixed line"

    def test_unknown(self):
        # Any integer outside the known types → "Unknown"
        assert _type_name(999) == "Unknown"


class TestFindingHelper:
    def test_builds_finding_dict(self):
        f = _f("phone_e164", "+919876543210", "Normalization", confidence="high")
        assert f["type"] == "phone_e164"
        assert f["value"] == "+919876543210"
        assert f["source_name"] == "Normalization"
        assert f["confidence"] == "high"
        assert f["extra_json"] == {}

    def test_finding_with_extra(self):
        f = _f("phone_carrier", "Airtel", "IPQS", extra={"country": "IN"})
        assert f["extra_json"]["country"] == "IN"


class TestProfilePhone:
    def test_returns_list(self, monkeypatch):
        # Disable all API keys so only local phonenumbers data is used
        monkeypatch.setattr(phone_profiler, "NUMVERIFY_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "IPQS_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "search_web_mentions", lambda *a, **kw: [])

        result = profile_phone("+919876543210")
        assert isinstance(result, list)
        assert len(result) > 0

    def test_includes_e164_finding(self, monkeypatch):
        monkeypatch.setattr(phone_profiler, "NUMVERIFY_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "IPQS_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "search_web_mentions", lambda *a, **kw: [])

        result = profile_phone("+919876543210")
        e164_finds = [f for f in result if f.get("type") == "phone_e164"]
        assert len(e164_finds) >= 1
        assert e164_finds[0]["value"] == "+919876543210"

    def test_invalid_phone_returns_empty_or_error(self, monkeypatch):
        monkeypatch.setattr(phone_profiler, "NUMVERIFY_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "IPQS_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "search_web_mentions", lambda *a, **kw: [])

        # phone_profiler catches exceptions internally and logs them
        result = profile_phone("not-a-phone")
        # Should not crash — returns list (possibly empty or with just an error)
        assert isinstance(result, list)

    def test_numverify_auth_error_handled(self, monkeypatch, fake_response):
        monkeypatch.setattr(phone_profiler, "NUMVERIFY_API_KEY", "FAKE_KEY")
        monkeypatch.setattr(phone_profiler, "IPQS_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "search_web_mentions", lambda *a, **kw: [])

        def fake_get(url, **kw):
            return fake_response(status=401, json_data={})

        monkeypatch.setattr("requests.get", fake_get)

        result = profile_phone("+919876543210")
        auth_errs = [f for f in result if f.get("_numverify_auth_error")]
        assert len(auth_errs) == 1

    def test_ipqs_fraud_score_parsed(self, monkeypatch, fake_response):
        monkeypatch.setattr(phone_profiler, "NUMVERIFY_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "IPQS_API_KEY", "FAKE_KEY")
        monkeypatch.setattr(phone_profiler, "search_web_mentions", lambda *a, **kw: [])

        ipqs_resp = {
            "success": True,
            "fraud_score": 85,
            "VOIP": True,
            "prepaid": False,
            "active": True,
            "carrier": "TestCarrier",
            "line_type": "Mobile",
            "valid": True,
        }

        def fake_get(url, **kw):
            return fake_response(status=200, json_data=ipqs_resp)

        monkeypatch.setattr("requests.get", fake_get)

        result = profile_phone("+919876543210")
        fraud_finds = [f for f in result if f.get("type") == "phone_fraud_score"]
        assert len(fraud_finds) == 1
        assert "85" in fraud_finds[0]["value"]
        assert "high" in fraud_finds[0]["value"].lower()

    def test_ipqs_auth_error_handled(self, monkeypatch, fake_response):
        monkeypatch.setattr(phone_profiler, "NUMVERIFY_API_KEY", "")
        monkeypatch.setattr(phone_profiler, "IPQS_API_KEY", "FAKE_KEY")
        monkeypatch.setattr(phone_profiler, "search_web_mentions", lambda *a, **kw: [])

        def fake_get(url, **kw):
            return fake_response(status=401, json_data={})

        monkeypatch.setattr("requests.get", fake_get)

        result = profile_phone("+919876543210")
        auth_errs = [f for f in result if f.get("_ipqs_auth_error")]
        assert len(auth_errs) == 1
