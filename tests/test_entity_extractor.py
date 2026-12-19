"""
Unit tests for modules.entity_extractor — regex-based entity extraction.

Target module: modules/entity_extractor.py
"""

import pytest

from modules.entity_extractor import (
    ExtractedEntities,
    _clean_phone,
    _is_plausible_ip,
    extract,
    find_emails,
    find_usernames,
)


class TestExtractEmails:
    def test_extracts_single_email(self):
        r = extract("Contact me at john.doe@example.com please")
        assert "john.doe@example.com" in r.emails

    def test_extracts_multiple_emails_deduped(self):
        text = "a@test.com and b@test.com and a@test.com"
        r = extract(text)
        assert len(r.emails) == 2

    def test_no_false_positive_on_plain_text(self):
        r = extract("just normal text no email here")
        assert r.emails == []


class TestExtractPhones:
    def test_extracts_phone_number(self):
        r = extract("call me at +91 98765 43210 today")
        # Phone is cleaned (spaces removed)
        assert any("9876543210" in p for p in r.phones)

    def test_short_digits_ignored(self):
        r = extract("year 2024")
        assert r.phones == []


class TestExtractUsernames:
    def test_extracts_at_usernames(self):
        r = extract("follow @elonmusk and @sundarpichai online")
        assert "elonmusk" in r.usernames
        assert "sundarpichai" in r.usernames

    def test_ignores_emails_as_usernames(self):
        r = extract("email is foo@bar.com only")
        # @bar should NOT be extracted as username because 'bar' is followed by dot
        assert "bar" not in r.usernames


class TestExtractIPs:
    def test_extracts_valid_ipv4(self):
        r = extract("server at 192.168.1.1 responded")
        assert "192.168.1.1" in r.ips

    def test_rejects_invalid_octets(self):
        r = extract("bad ip 999.999.999.999 here")
        assert "999.999.999.999" not in r.ips


class TestExtractDomains:
    def test_extracts_known_tld(self):
        r = extract("visit example.com for details")
        assert "example.com" in r.domains

    def test_extracts_onion_address(self):
        # .onion regex requires base32 chars only: a-z, 2-7 (16-56 chars long)
        r = extract("hidden: abcdefghijklmnopqrstuvwxyz234567.onion found")
        assert len(r.onion_addresses) == 1


class TestHelpers:
    def test_is_plausible_ip_valid(self):
        assert _is_plausible_ip("8.8.8.8") is True
        assert _is_plausible_ip("192.168.1.1") is True

    def test_is_plausible_ip_invalid(self):
        assert _is_plausible_ip("8.8.8") is False
        assert _is_plausible_ip("256.1.1.1") is False
        assert _is_plausible_ip("abc.def.ghi.jkl") is False

    def test_clean_phone_strips_separators(self):
        assert _clean_phone("+91 98765-43210") == "+919876543210"
        assert _clean_phone("(123) 456-7890") == "1234567890"


class TestExtractedEntitiesDataclass:
    def test_any_returns_true_when_populated(self):
        e = ExtractedEntities(emails=["a@b.com"])
        assert e.any() is True

    def test_any_returns_false_when_empty(self):
        e = ExtractedEntities()
        assert e.any() is False

    def test_to_dict_has_all_keys(self):
        d = ExtractedEntities().to_dict()
        assert set(d.keys()) == {
            "emails",
            "phones",
            "usernames",
            "ips",
            "domains",
            "onion_addresses",
        }


class TestBackwardsCompat:
    def test_find_emails_shim(self):
        assert "x@y.com" in find_emails("hello x@y.com world")

    def test_find_usernames_shim(self):
        assert "alice" in find_usernames("hey @alice hi")
