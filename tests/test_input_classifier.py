"""
Unit tests for utils.validators — input type classification & validation.

Target module: utils/validators.py
Functions under test:
    sanitize_input, validate_username, validate_email,
    validate_domain, validate_phone, validate_input, sanitize_filename
"""

import pytest

from utils.validators import (
    sanitize_filename,
    sanitize_input,
    validate_domain,
    validate_email,
    validate_input,
    validate_phone,
    validate_username,
)

# ────────────── sanitize_input ──────────────


class TestSanitizeInput:
    def test_strips_html_tags(self):
        result = sanitize_input("<script>alert('xss')</script>hello")
        assert "<script>" not in result
        assert "alert" in result  # text inside stays

    def test_strips_sql_injection_patterns(self):
        result = sanitize_input("admin'; DROP TABLE users--")
        assert "DROP TABLE" not in result.upper()

    def test_empty_input_returns_empty(self):
        assert sanitize_input("") == ""
        assert sanitize_input(None) == ""

    def test_plain_text_untouched(self):
        assert sanitize_input("elonmusk") == "elonmusk"

    def test_trims_whitespace(self):
        assert sanitize_input("  hello  ") == "hello"


# ────────────── validate_username ──────────────


class TestValidateUsername:
    def test_valid_username(self):
        ok, err = validate_username("elonmusk")
        assert ok is True and err == ""

    def test_valid_with_underscore_and_dot(self):
        ok, err = validate_username("elon.musk_42")
        assert ok is True

    def test_empty_rejected(self):
        ok, err = validate_username("")
        assert ok is False
        assert "empty" in err.lower()

    def test_too_short_rejected(self):
        ok, err = validate_username("a")
        assert ok is False
        assert "short" in err.lower()

    def test_too_long_rejected(self):
        ok, err = validate_username("a" * 60)
        assert ok is False
        assert "long" in err.lower()

    def test_invalid_chars_rejected(self):
        ok, err = validate_username("user name!")
        assert ok is False


# ────────────── validate_email ──────────────


class TestValidateEmail:
    @pytest.mark.parametrize(
        "email",
        [
            "test@example.com",
            "user.name+tag@sub.domain.org",
            "a_b-c@test.co.uk",
        ],
    )
    def test_valid_emails(self, email):
        ok, _ = validate_email(email)
        assert ok is True

    @pytest.mark.parametrize(
        "email",
        [
            "not-an-email",
            "@nothing.com",
            "missing@tld",
            "",
        ],
    )
    def test_invalid_emails(self, email):
        ok, err = validate_email(email)
        assert ok is False
        assert err


# ────────────── validate_domain ──────────────


class TestValidateDomain:
    @pytest.mark.parametrize(
        "domain",
        [
            "example.com",
            "sub.domain.co.uk",
            "my-site.io",
        ],
    )
    def test_valid_domains(self, domain):
        ok, _ = validate_domain(domain)
        assert ok is True

    @pytest.mark.parametrize(
        "domain",
        [
            "not a domain",
            "",
            "noTLD",
        ],
    )
    def test_invalid_domains(self, domain):
        ok, err = validate_domain(domain)
        assert ok is False
        assert err


# ────────────── validate_phone ──────────────


class TestValidatePhone:
    @pytest.mark.parametrize(
        "phone",
        [
            "+919876543210",
            "9876543210",
            "+1 (234) 567-8900",
            "+44 20 7946 0000",
        ],
    )
    def test_valid_phones(self, phone):
        ok, _ = validate_phone(phone)
        assert ok is True

    @pytest.mark.parametrize(
        "phone",
        [
            "123",  # too short
            "",  # empty
            "abcdefghij",  # letters
        ],
    )
    def test_invalid_phones(self, phone):
        ok, err = validate_phone(phone)
        assert ok is False
        assert err


# ────────────── validate_input (type detection) ──────────────


class TestValidateInputTypeDetection:
    def test_detects_email(self):
        ok, typ, _ = validate_input("test@example.com")
        assert ok is True and typ == "email"

    def test_detects_domain(self):
        ok, typ, _ = validate_input("example.com")
        assert ok is True and typ == "domain"

    def test_detects_phone(self):
        ok, typ, _ = validate_input("+919876543210")
        assert ok is True and typ == "phone"

    def test_detects_ip(self):
        ok, typ, _ = validate_input("8.8.8.8")
        assert typ == "ip"

    def test_detects_username(self):
        ok, typ, _ = validate_input("elonmusk")
        assert ok is True and typ == "username"

    def test_unknown_tld_becomes_username(self):
        ok, typ, _ = validate_input("random.qwerty")
        assert typ == "username"

    def test_empty_rejected(self):
        ok, _, err = validate_input("")
        assert ok is False
        assert err


# ────────────── sanitize_filename ──────────────


class TestSanitizeFilename:
    def test_removes_path_separators(self):
        assert "/" not in sanitize_filename("a/b/c.txt")
        assert "\\" not in sanitize_filename("a\\b\\c.txt")

    def test_removes_dangerous_chars(self):
        result = sanitize_filename('file<>:"|?*.txt')
        for ch in '<>:"|?*':
            assert ch not in result

    def test_removes_directory_traversal(self):
        assert ".." not in sanitize_filename("../../etc/passwd")

    def test_empty_returns_untitled(self):
        assert sanitize_filename("") == "untitled"

    def test_normal_filename_preserved(self):
        assert sanitize_filename("report.pdf") == "report.pdf"
