"""
Unit tests for modules.email_profiler — email validation, HIBP, Gravatar, MX.

All external HTTP/DNS calls are mocked.
"""

from unittest.mock import MagicMock, patch

import pytest

from modules.email_profiler import EmailProfiler, _format_whois_date


class TestFormatWhoisDate:
    def test_none_returns_unknown(self):
        assert _format_whois_date(None) == "Unknown"

    def test_datetime_formatted(self):
        from datetime import datetime

        d = datetime(2024, 5, 15)
        assert _format_whois_date(d) == "2024-05-15"

    def test_list_takes_first(self):
        from datetime import datetime

        d1 = datetime(2020, 1, 1)
        d2 = datetime(2024, 12, 31)
        assert _format_whois_date([d1, d2]) == "2020-01-01"

    def test_empty_list_unknown(self):
        assert _format_whois_date([]) == "Unknown"


class TestEmailSyntaxValidation:
    def setup_method(self):
        self.p = EmailProfiler()

    @pytest.mark.parametrize(
        "email",
        [
            "test@example.com",
            "user.name+tag@sub.example.co.uk",
            "a_b-c@test.io",
        ],
    )
    def test_valid_syntax(self, email):
        assert self.p.validate_email_syntax(email) is True

    @pytest.mark.parametrize(
        "email",
        [
            "not-an-email",
            "@example.com",
            "user@",
            "",
        ],
    )
    def test_invalid_syntax(self, email):
        assert self.p.validate_email_syntax(email) is False


class TestHIBPBreaches:
    def test_no_api_key_returns_error(self):
        p = EmailProfiler(hibp_api_key=None)
        result = p.check_hibp_breaches("test@example.com")
        assert result["success"] is False
        assert result["count"] == 0

    def test_breaches_parsed_correctly(self, fake_response):
        p = EmailProfiler(hibp_api_key="FAKE_KEY")

        fake_hibp = [
            {
                "Name": "Adobe",
                "Title": "Adobe",
                "Domain": "adobe.com",
                "BreachDate": "2013-10-04",
                "AddedDate": "2013-12-04",
                "PwnCount": 152445165,
                "Description": "In October 2013, 153 million Adobe accounts were breached.",
                "DataClasses": ["Email addresses", "Password hints", "Passwords"],
            },
            {
                "Name": "LinkedIn",
                "Title": "LinkedIn",
                "Domain": "linkedin.com",
                "BreachDate": "2012-05-05",
                "AddedDate": "2016-05-21",
                "PwnCount": 164611595,
                "Description": "LinkedIn breach",
                "DataClasses": ["Email addresses", "Passwords"],
            },
        ]

        with patch.object(p.session, "get", return_value=fake_response(200, json_data=fake_hibp)):
            result = p.check_hibp_breaches("test@example.com")

        assert result["success"] is True
        assert result["count"] == 2
        assert result["compromised"] is True
        names = [b["name"] for b in result["breaches"]]
        assert "Adobe" in names
        assert "LinkedIn" in names

    def test_404_means_no_breaches(self, fake_response):
        p = EmailProfiler(hibp_api_key="FAKE_KEY")
        with patch.object(p.session, "get", return_value=fake_response(404)):
            result = p.check_hibp_breaches("clean@example.com")

        assert result["success"] is True
        assert result["count"] == 0
        assert result["compromised"] is False

    def test_401_sets_auth_error(self, fake_response):
        p = EmailProfiler(hibp_api_key="BAD_KEY")
        with patch.object(p.session, "get", return_value=fake_response(401)):
            result = p.check_hibp_breaches("test@example.com")

        assert result["success"] is False
        assert result.get("_hibp_auth_error") is True


class TestGravatar:
    def test_404_returns_not_found(self, fake_response):
        p = EmailProfiler()
        with patch.object(p.session, "get", return_value=fake_response(404)):
            result = p.check_gravatar("nobody@example.com")
        assert result["found"] is False

    def test_gravatar_profile_parsed(self, fake_response):
        p = EmailProfiler()

        grav_data = {
            "entry": [
                {
                    "displayName": "Jane Doe",
                    "preferredUsername": "janedoe",
                    "profileUrl": "https://gravatar.com/janedoe",
                    "aboutMe": "Engineer",
                    "currentLocation": "Seattle",
                    "thumbnailUrl": "https://gravatar.com/avatar/abc",
                    "accounts": [
                        {
                            "domain": "twitter.com",
                            "display": "@janedoe",
                            "url": "https://twitter.com/janedoe",
                            "shortname": "twitter",
                        },
                    ],
                    "urls": [{"title": "Blog", "value": "https://blog.test"}],
                    "name": {"givenName": "Jane", "familyName": "Doe"},
                }
            ]
        }

        with patch.object(p.session, "get", return_value=fake_response(200, json_data=grav_data)):
            result = p.check_gravatar("jane@example.com")

        assert result["found"] is True
        assert result["display_name"] == "Jane Doe"
        assert result["username"] == "janedoe"
        assert result["first_name"] == "Jane"
        assert len(result["linked_accounts"]) == 1
        assert result["linked_accounts"][0]["domain"] == "twitter.com"


class TestMXRecords:
    def test_mx_lookup_success(self):
        p = EmailProfiler()

        fake_mx1 = MagicMock()
        fake_mx1.exchange = "aspmx.l.google.com."
        fake_mx2 = MagicMock()
        fake_mx2.exchange = "alt1.aspmx.l.google.com."

        with patch("dns.resolver.resolve", return_value=[fake_mx1, fake_mx2]):
            result = p.check_mx_records("gmail.com")

        assert result["valid"] is True
        assert result["count"] == 2
        assert "aspmx.l.google.com." in result["mx_servers"]

    def test_mx_nxdomain_handled(self):
        import dns.resolver

        p = EmailProfiler()

        with patch("dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN()):
            result = p.check_mx_records("nonexistent.invalid")

        assert result["valid"] is False
        assert result["count"] == 0
