"""
Comprehensive final audit test suite for OSINT Profiler.
Tests validators, database layer, entity extraction, dark web utils,
conclusion generator, search history, and edge cases.
"""

import os
import sys
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock

# Ensure project root is on path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)


# ═══════════════════════════════════════════════════════════════════════════════
# 1. VALIDATORS
# ═══════════════════════════════════════════════════════════════════════════════
from utils.validators import (
    sanitize_filename,
    sanitize_input,
    validate_domain,
    validate_email,
    validate_input,
    validate_phone,
    validate_username,
)


class TestSanitizeInput(unittest.TestCase):
    def test_empty_string(self):
        self.assertEqual(sanitize_input(""), "")

    def test_none_input(self):
        self.assertEqual(sanitize_input(None), "")

    def test_normal_text(self):
        self.assertEqual(sanitize_input("john_doe"), "john_doe")

    def test_strips_html_tags(self):
        result = sanitize_input("<script>alert('xss')</script>hello")
        self.assertNotIn("<script>", result)
        self.assertIn("hello", result)

    def test_strips_sql_injection(self):
        result = sanitize_input("'; DROP TABLE users--")
        self.assertNotIn("DROP", result)
        self.assertNotIn("--", result)

    def test_strips_nested_html(self):
        result = sanitize_input("<div><b>bold</b></div>")
        self.assertNotIn("<", result)

    def test_whitespace_trimmed(self):
        self.assertEqual(sanitize_input("  hello  "), "hello")

    def test_unicode_preserved(self):
        result = sanitize_input("user_name")
        self.assertEqual(result, "user_name")

    def test_null_bytes(self):
        result = sanitize_input("hello\x00world")
        # Should not crash
        self.assertIsInstance(result, str)


class TestValidateUsername(unittest.TestCase):
    def test_valid_username(self):
        ok, msg = validate_username("john_doe")
        self.assertTrue(ok)
        self.assertEqual(msg, "")

    def test_valid_with_dots_hyphens(self):
        ok, _ = validate_username("john.doe-123")
        self.assertTrue(ok)

    def test_empty_string(self):
        ok, msg = validate_username("")
        self.assertFalse(ok)

    def test_whitespace_only(self):
        ok, msg = validate_username("   ")
        self.assertFalse(ok)

    def test_too_short(self):
        ok, msg = validate_username("a")
        self.assertFalse(ok)
        self.assertIn("short", msg.lower())

    def test_too_long(self):
        ok, msg = validate_username("a" * 51)
        self.assertFalse(ok)
        self.assertIn("long", msg.lower())

    def test_exactly_50_chars(self):
        ok, _ = validate_username("a" * 50)
        self.assertTrue(ok)

    def test_exactly_2_chars(self):
        ok, _ = validate_username("ab")
        self.assertTrue(ok)

    def test_special_chars_rejected(self):
        ok, _ = validate_username("user@name")
        self.assertFalse(ok)

    def test_spaces_rejected(self):
        ok, _ = validate_username("user name")
        self.assertFalse(ok)

    def test_unicode_rejected(self):
        ok, _ = validate_username("usernäme")
        self.assertFalse(ok)

    def test_sql_injection_rejected(self):
        ok, _ = validate_username("' OR 1=1")
        self.assertFalse(ok)


class TestValidateEmail(unittest.TestCase):
    def test_valid_email(self):
        ok, _ = validate_email("test@example.com")
        self.assertTrue(ok)

    def test_valid_plus_addressing(self):
        ok, _ = validate_email("user+tag@example.com")
        self.assertTrue(ok)

    def test_valid_dots_in_local(self):
        ok, _ = validate_email("first.last@example.com")
        self.assertTrue(ok)

    def test_valid_subdomain(self):
        ok, _ = validate_email("user@mail.example.co.uk")
        self.assertTrue(ok)

    def test_empty(self):
        ok, msg = validate_email("")
        self.assertFalse(ok)

    def test_no_at_sign(self):
        ok, _ = validate_email("userexample.com")
        self.assertFalse(ok)

    def test_no_domain(self):
        ok, _ = validate_email("user@")
        self.assertFalse(ok)

    def test_no_tld(self):
        ok, _ = validate_email("user@example")
        self.assertFalse(ok)

    def test_too_long(self):
        ok, _ = validate_email("a" * 250 + "@b.com")
        self.assertFalse(ok)

    def test_whitespace_stripped(self):
        ok, _ = validate_email("  test@example.com  ")
        self.assertTrue(ok)

    def test_double_at(self):
        ok, _ = validate_email("user@@example.com")
        self.assertFalse(ok)


class TestValidateDomain(unittest.TestCase):
    def test_valid_domain(self):
        ok, _ = validate_domain("example.com")
        self.assertTrue(ok)

    def test_valid_subdomain(self):
        ok, _ = validate_domain("sub.example.com")
        self.assertTrue(ok)

    def test_empty(self):
        ok, _ = validate_domain("")
        self.assertFalse(ok)

    def test_no_tld(self):
        ok, _ = validate_domain("example")
        self.assertFalse(ok)

    def test_too_long(self):
        ok, _ = validate_domain("a" * 250 + ".com")
        self.assertFalse(ok)

    def test_leading_hyphen(self):
        ok, _ = validate_domain("-example.com")
        self.assertFalse(ok)

    def test_valid_hyphen_middle(self):
        ok, _ = validate_domain("my-example.com")
        self.assertTrue(ok)

    def test_ip_rejected(self):
        ok, _ = validate_domain("192.168.1.1")
        self.assertFalse(ok)


class TestValidatePhone(unittest.TestCase):
    def test_valid_us_phone(self):
        ok, _ = validate_phone("+1-234-567-8900")
        self.assertTrue(ok)

    def test_valid_intl_phone(self):
        ok, _ = validate_phone("+91 12345 67890")
        self.assertTrue(ok)

    def test_empty(self):
        ok, _ = validate_phone("")
        self.assertFalse(ok)

    def test_too_short(self):
        ok, _ = validate_phone("12345")
        self.assertFalse(ok)

    def test_too_long(self):
        ok, _ = validate_phone("1" * 20)
        self.assertFalse(ok)

    def test_with_parentheses(self):
        ok, _ = validate_phone("(123) 456-7890")
        self.assertTrue(ok)

    def test_only_digits(self):
        ok, _ = validate_phone("1234567890")
        self.assertTrue(ok)

    def test_letters_mixed_still_counts_digits(self):
        ok, _ = validate_phone("123abc4567890")
        self.assertTrue(ok)


class TestValidateInput(unittest.TestCase):
    def test_email_detection(self):
        ok, dtype, _ = validate_input("user@example.com")
        self.assertTrue(ok)
        self.assertEqual(dtype, "email")

    def test_phone_detection(self):
        ok, dtype, _ = validate_input("+1-234-567-8900")
        self.assertEqual(dtype, "phone")

    def test_domain_detection(self):
        ok, dtype, _ = validate_input("example.com")
        self.assertTrue(ok)
        self.assertEqual(dtype, "domain")

    def test_username_detection(self):
        ok, dtype, _ = validate_input("john_doe")
        self.assertTrue(ok)
        self.assertEqual(dtype, "username")

    def test_empty_input(self):
        ok, dtype, msg = validate_input("")
        self.assertFalse(ok)
        self.assertIn("empty", msg.lower())

    def test_explicit_type_override(self):
        ok, dtype, _ = validate_input("john_doe", input_type="username")
        self.assertEqual(dtype, "username")

    def test_unknown_type_passes(self):
        ok, dtype, _ = validate_input("anything", input_type="custom_type")
        self.assertTrue(ok)
        self.assertEqual(dtype, "custom_type")


class TestSanitizeFilename(unittest.TestCase):
    def test_normal_filename(self):
        self.assertEqual(sanitize_filename("report.pdf"), "report.pdf")

    def test_path_traversal(self):
        result = sanitize_filename("../../etc/passwd")
        self.assertNotIn("/", result)
        self.assertNotIn("\\", result)
        self.assertNotIn("..", result)

    def test_windows_separators(self):
        result = sanitize_filename("C:\\Users\\test.txt")
        self.assertNotIn("\\", result)

    def test_dangerous_chars(self):
        result = sanitize_filename('file<>:"|?*.txt')
        self.assertNotIn("<", result)
        self.assertNotIn(">", result)

    def test_very_long_name(self):
        result = sanitize_filename("a" * 300 + ".txt")
        self.assertLessEqual(len(result), 200)

    def test_empty_becomes_untitled(self):
        self.assertEqual(sanitize_filename(""), "untitled")

    def test_only_dots(self):
        self.assertEqual(sanitize_filename("..."), "untitled")

    def test_only_spaces(self):
        self.assertEqual(sanitize_filename("   "), "untitled")


# ═══════════════════════════════════════════════════════════════════════════════
# 2. DATABASE LAYER
# ═══════════════════════════════════════════════════════════════════════════════
class TestDatabaseLayer(unittest.TestCase):
    """Tests using a temporary in-memory SQLite database."""

    @classmethod
    def setUpClass(cls):
        """Override the database to use in-memory SQLite."""
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        import app.db as db_mod

        cls._orig_engine = db_mod.engine
        cls._orig_session = db_mod.SessionLocal

        cls.engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
        db_mod.engine = cls.engine
        db_mod.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cls.engine)
        db_mod.Base.metadata.create_all(bind=cls.engine)

        # Also patch save.py and search_history to use the new SessionLocal
        import app.save as save_mod
        import modules.search_history as sh_mod

        save_mod.SessionLocal = db_mod.SessionLocal
        sh_mod.SessionLocal = db_mod.SessionLocal

    @classmethod
    def tearDownClass(cls):
        import app.db as db_mod

        db_mod.engine = cls._orig_engine
        db_mod.SessionLocal = cls._orig_session

    def setUp(self):
        """Clear all data before each test."""
        import app.db as db_mod
        from app.models import Finding, Suspect

        db = db_mod.SessionLocal()
        db.query(Finding).delete()
        db.query(Suspect).delete()
        db.commit()
        db.close()

    def test_create_suspect(self):
        from app.save import get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        self.assertIsInstance(sid, int)
        self.assertGreater(sid, 0)

    def test_suspect_idempotency(self):
        from app.save import get_or_create_suspect

        sid1 = get_or_create_suspect("email", "test@example.com")
        sid2 = get_or_create_suspect("email", "test@example.com")
        self.assertEqual(sid1, sid2)

    def test_different_suspects(self):
        from app.save import get_or_create_suspect

        sid1 = get_or_create_suspect("username", "user1")
        sid2 = get_or_create_suspect("username", "user2")
        self.assertNotEqual(sid1, sid2)

    def test_add_finding(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(
            sid, "social_profile", "GitHub account found", source_name="GitHub", confidence="high"
        )
        import app.db as db_mod
        from app.models import Finding

        db = db_mod.SessionLocal()
        count = db.query(Finding).filter(Finding.suspect_id == sid).count()
        db.close()
        self.assertEqual(count, 1)

    def test_finding_deduplication(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", "GitHub found", source_name="GitHub")
        add_finding(sid, "social_profile", "GitHub found", source_name="GitHub")
        import app.db as db_mod
        from app.models import Finding

        db = db_mod.SessionLocal()
        count = db.query(Finding).filter(Finding.suspect_id == sid).count()
        db.close()
        self.assertEqual(count, 1)  # dedup should prevent second insert

    def test_finding_empty_value(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", "", source_name="Test")
        # Should not crash

    def test_finding_none_value(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", None, source_name="Test")
        # Should not crash — value becomes ""

    def test_finding_very_long_value(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", "x" * 10000, source_name="Test")
        # Should not crash

    def test_finding_special_chars(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", "'; DROP TABLE findings--", source_name="Test")
        # Should not crash (parameterized queries)

    def test_finding_unicode(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(
            sid, "social_profile", "Emoji test: \U0001f600\U0001f525\U0001f4a9", source_name="Test"
        )
        # Should not crash

    def test_finding_with_extra_json(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", "test", extra_json={"key": "value", "nested": {"a": 1}})
        import app.db as db_mod
        from app.models import Finding

        db = db_mod.SessionLocal()
        f = db.query(Finding).filter(Finding.suspect_id == sid).first()
        db.close()
        self.assertEqual(f.extra_json["key"], "value")

    def test_finding_with_custom_timestamp(self):
        from app.save import add_finding, get_or_create_suspect

        ts = datetime(2024, 1, 15, 12, 0, 0)
        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", "test", custom_timestamp=ts)
        import app.db as db_mod
        from app.models import Finding

        db = db_mod.SessionLocal()
        f = db.query(Finding).filter(Finding.suspect_id == sid).first()
        db.close()
        self.assertEqual(f.captured_at, ts)

    def test_batch_findings(self):
        from app.save import add_findings_batch, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        items = [
            {"title": "Finding 1", "url": "http://example.com/1"},
            {"title": "Finding 2", "url": "http://example.com/2"},
            {"title": "Finding 3"},
        ]
        add_findings_batch(sid, items, "paste_mention", "Pastebin")
        import app.db as db_mod
        from app.models import Finding

        db = db_mod.SessionLocal()
        count = db.query(Finding).filter(Finding.suspect_id == sid).count()
        db.close()
        self.assertEqual(count, 3)

    def test_batch_findings_dedup(self):
        from app.save import add_findings_batch, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        items = [
            {"title": "Same Title"},
            {"title": "Same Title"},  # duplicate
        ]
        add_findings_batch(sid, items, "paste_mention", "Pastebin")
        import app.db as db_mod
        from app.models import Finding

        db = db_mod.SessionLocal()
        count = db.query(Finding).filter(Finding.suspect_id == sid).count()
        db.close()
        self.assertEqual(count, 1)

    def test_batch_findings_empty_list(self):
        from app.save import add_findings_batch, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_findings_batch(sid, [], "paste_mention", "Pastebin")
        # Should not crash

    def test_batch_findings_truncates_long_values(self):
        from app.save import add_findings_batch, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        items = [{"title": "x" * 5000}]
        add_findings_batch(sid, items, "paste_mention", "Pastebin")
        import app.db as db_mod
        from app.models import Finding

        db = db_mod.SessionLocal()
        f = db.query(Finding).filter(Finding.suspect_id == sid).first()
        db.close()
        self.assertLessEqual(len(f.value), 2000)

    def test_search_history_get_recent(self):
        from app.save import get_or_create_suspect
        from modules.search_history import get_recent_scans

        get_or_create_suspect("username", "user1")
        get_or_create_suspect("email", "test@test.com")
        scans = get_recent_scans(limit=10)
        self.assertEqual(len(scans), 2)

    def test_search_history_empty_db(self):
        from modules.search_history import get_recent_scans

        scans = get_recent_scans()
        self.assertEqual(len(scans), 0)

    def test_search_history_get_by_id(self):
        from app.save import get_or_create_suspect
        from modules.search_history import get_scan_by_id

        sid = get_or_create_suspect("username", "testuser")
        result = get_scan_by_id(sid)
        self.assertIsNotNone(result)
        self.assertEqual(result["input_value"], "testuser")

    def test_search_history_get_nonexistent(self):
        from modules.search_history import get_scan_by_id

        result = get_scan_by_id(999999)
        self.assertIsNone(result)


# ═══════════════════════════════════════════════════════════════════════════════
# 3. DARK WEB UTILS
# ═══════════════════════════════════════════════════════════════════════════════
from utils.dark_web_utils import extract_onion_address, is_dark_web_finding


class TestDarkWebUtils(unittest.TestCase):
    def _finding(self, source_name="", ftype=""):
        return SimpleNamespace(source_name=source_name, type=ftype)

    def test_ahmia_source(self):
        self.assertTrue(is_dark_web_finding(self._finding(source_name="ahmia.fi")))

    def test_dark_web_source(self):
        self.assertTrue(is_dark_web_finding(self._finding(source_name="dark web search")))

    def test_onion_source(self):
        self.assertTrue(is_dark_web_finding(self._finding(source_name="onion paste")))

    def test_darkweb_type(self):
        self.assertTrue(is_dark_web_finding(self._finding(ftype="darkweb_mention")))

    def test_normal_source(self):
        self.assertFalse(is_dark_web_finding(self._finding(source_name="GitHub")))

    def test_none_source_name(self):
        self.assertFalse(is_dark_web_finding(self._finding(source_name=None, ftype=None)))

    def test_extract_onion_valid(self):
        result = extract_onion_address("visit http://abcdefghijklmnop.onion for info")
        self.assertEqual(result, "abcdefghijklmnop.onion")

    def test_extract_onion_56_char(self):
        addr = "a" * 56 + ".onion"
        result = extract_onion_address(f"check {addr}")
        self.assertEqual(result, addr)

    def test_extract_onion_none_input(self):
        self.assertIsNone(extract_onion_address(None))

    def test_extract_onion_empty_string(self):
        self.assertIsNone(extract_onion_address(""))

    def test_extract_onion_no_match(self):
        self.assertIsNone(extract_onion_address("just regular text"))

    def test_extract_onion_too_short(self):
        self.assertIsNone(extract_onion_address("abc.onion"))  # < 16 chars


# ═══════════════════════════════════════════════════════════════════════════════
# 4. ENTITY EXTRACTOR
# ═══════════════════════════════════════════════════════════════════════════════
from modules.entity_extractor import (
    ExtractedEntities,
    _is_plausible_ip,
    extract,
    extract_from_findings,
    find_emails,
    find_usernames,
)


class TestEntityExtractor(unittest.TestCase):
    def test_extract_email(self):
        result = extract("Contact us at info@example.com for details")
        self.assertIn("info@example.com", result.emails)

    def test_extract_multiple_emails(self):
        result = extract("a@test.com and b@test.com")
        self.assertEqual(len(result.emails), 2)

    def test_extract_email_dedup(self):
        result = extract("a@test.com and A@TEST.COM")
        self.assertEqual(len(result.emails), 1)  # case-insensitive dedup

    def test_extract_phone(self):
        result = extract("Call +1-555-123-4567 for info")
        self.assertTrue(len(result.phones) >= 1)

    def test_extract_username(self):
        result = extract("Follow @johndoe on Twitter")
        self.assertIn("johndoe", result.usernames)

    def test_extract_ip(self):
        result = extract("Server at 192.168.1.100")
        self.assertIn("192.168.1.100", result.ips)

    def test_extract_invalid_ip_rejected(self):
        result = extract("Not an IP: 999.999.999.999")
        self.assertNotIn("999.999.999.999", result.ips)

    def test_extract_domain(self):
        result = extract("Visit example.com for more")
        self.assertIn("example.com", result.domains)

    def test_extract_onion(self):
        addr = "a" * 16 + ".onion"
        result = extract(f"Found at {addr}")
        self.assertIn(addr, result.onion_addresses)

    def test_extract_empty_string(self):
        result = extract("")
        self.assertFalse(result.any())

    def test_extract_none(self):
        result = extract(None)
        self.assertFalse(result.any())

    def test_extract_no_entities(self):
        result = extract("Just plain text with no entities")
        self.assertEqual(len(result.emails), 0)
        self.assertEqual(len(result.usernames), 0)

    def test_extract_from_findings_orm(self):
        findings = [
            SimpleNamespace(value="user@test.com"),
            SimpleNamespace(value="Visit example.com"),
        ]
        result = extract_from_findings(findings)
        self.assertIn("user@test.com", result.emails)

    def test_extract_from_findings_none_values(self):
        findings = [
            SimpleNamespace(value=None),
            SimpleNamespace(value=""),
        ]
        result = extract_from_findings(findings)
        # Should not crash

    def test_extract_limits_results(self):
        # Generate 50 unique emails
        text = " ".join(f"user{i}@example.com" for i in range(50))
        result = extract(text)
        self.assertLessEqual(len(result.emails), 30)  # capped at 30

    def test_to_dict(self):
        result = extract("test@example.com")
        d = result.to_dict()
        self.assertIsInstance(d, dict)
        self.assertIn("emails", d)
        self.assertIn("phones", d)

    def test_backward_compat_find_emails(self):
        result = find_emails("contact info@test.com here")
        self.assertIn("info@test.com", result)

    def test_backward_compat_find_usernames(self):
        result = find_usernames("follow @testuser please")
        self.assertIn("testuser", result)

    def test_is_plausible_ip(self):
        self.assertTrue(_is_plausible_ip("192.168.1.1"))
        self.assertTrue(_is_plausible_ip("0.0.0.0"))
        self.assertTrue(_is_plausible_ip("255.255.255.255"))
        self.assertFalse(_is_plausible_ip("256.1.1.1"))
        self.assertFalse(_is_plausible_ip("1.2.3"))
        self.assertFalse(_is_plausible_ip("abc.def.ghi.jkl"))


# ═══════════════════════════════════════════════════════════════════════════════
# 5. CONCLUSION GENERATOR
# ═══════════════════════════════════════════════════════════════════════════════
# Import needs PyQt6 to be available; we mock what we need
try:
    # The _generate_conclusion function uses module-level color constants
    # We need to import from the module after PyQt6 is available
    from ui.main_window import _generate_conclusion

    HAS_PYQT = True
except ImportError:
    HAS_PYQT = False


@unittest.skipUnless(HAS_PYQT, "PyQt6 not available")
class TestConclusionGenerator(unittest.TestCase):
    def _finding(self, ftype="social_profile", source="GitHub", value="test", source_url=None):
        return SimpleNamespace(
            type=ftype,
            source_name=source,
            value=value,
            source_url=source_url or "",
            confidence="high",
            captured_at=datetime.now(),
            extra_json=None,
        )

    def test_empty_findings(self):
        lines, color = _generate_conclusion([], "testuser")
        self.assertIsInstance(lines, list)
        self.assertTrue(len(lines) > 0)

    def test_username_scan(self):
        findings = [
            self._finding("social_profile", "GitHub"),
            self._finding("social_profile", "Twitter"),
        ]
        lines, color = _generate_conclusion(findings, "testuser")
        text = " ".join(line for line, _ in lines)
        self.assertIn("testuser", text)

    def test_email_scan(self):
        findings = [
            self._finding("email_mx", "DNS"),
            self._finding("email_validation", "MX Check"),
        ]
        lines, color = _generate_conclusion(findings, "test@example.com")
        text = " ".join(line for line, _ in lines)
        self.assertIn("Email", text)

    def test_breach_detection(self):
        findings = [
            self._finding("data_breach", "HIBP"),
            self._finding("data_breach", "IntelX"),
        ]
        lines, _ = _generate_conclusion(findings, "user")
        breach_lines = [l for l, c in lines if "breach" in l.lower()]
        self.assertTrue(len(breach_lines) > 0)
        # Should have a red-colored breach line
        red_lines = [l for l, c in lines if c == "red"]
        self.assertTrue(len(red_lines) > 0)

    def test_no_breaches_green(self):
        findings = [self._finding("social_profile", "GitHub")]
        lines, _ = _generate_conclusion(findings, "user")
        green_lines = [(l, c) for l, c in lines if c == "green" and "breach" in l.lower()]
        self.assertTrue(len(green_lines) > 0)

    def test_dark_web_mentions(self):
        findings = [self._finding("dark_web_mention", "Ahmia")]
        lines, _ = _generate_conclusion(findings, "user")
        dw_lines = [l for l, c in lines if "dark web" in l.lower()]
        self.assertTrue(len(dw_lines) > 0)

    def test_paste_mentions(self):
        findings = [self._finding("paste_mention", "Pastebin")]
        lines, _ = _generate_conclusion(findings, "user")
        paste_lines = [l for l, c in lines if "paste" in l.lower()]
        self.assertTrue(len(paste_lines) > 0)

    def test_sherlock_count(self):
        findings = [
            self._finding("username_presence", "Sherlock"),
            self._finding("username_presence", "Sherlock"),
            self._finding("username_presence", "Sherlock"),
        ]
        lines, _ = _generate_conclusion(findings, "user")
        text = " ".join(line for line, _ in lines)
        self.assertIn("Sherlock", text)
        self.assertIn("3", text)

    def test_holehe_count(self):
        findings = [
            self._finding("email_registered", "Holehe"),
            self._finding("email_registered", "Holehe"),
        ]
        lines, _ = _generate_conclusion(findings, "user@test.com")
        text = " ".join(line for line, _ in lines)
        self.assertIn("Holehe", text)

    def test_phone_scan_type(self):
        findings = [self._finding("phone_carrier", "Normalization")]
        lines, _ = _generate_conclusion(findings, "+1234567890")
        text = " ".join(line for line, _ in lines)
        self.assertIn("Phone", text)

    def test_ip_scan_type(self):
        findings = [self._finding("ip_geo", "IPInfo")]
        lines, _ = _generate_conclusion(findings, "8.8.8.8")
        text = " ".join(line for line, _ in lines)
        self.assertIn("IP", text)

    def test_domain_scan_type(self):
        findings = [self._finding("dns_record", "DNS")]
        lines, _ = _generate_conclusion(findings, "example.com")
        text = " ".join(line for line, _ in lines)
        self.assertIn("Domain", text)

    def test_threat_level_always_present(self):
        lines, _ = _generate_conclusion([], "user")
        text = " ".join(line for line, _ in lines)
        self.assertTrue(any(lvl in text for lvl in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]))

    def test_high_threat_many_breaches(self):
        findings = [
            self._finding("data_breach", "HIBP", value=f"BreachSite{i}: credentials exposed")
            for i in range(5)
        ]
        findings += [
            self._finding("dark_web_mention", "Ahmia", value=f"darknet_forum_ref_{i}")
            for i in range(3)
        ]
        lines, _ = _generate_conclusion(findings, "user")
        text = " ".join(line for line, _ in lines)
        self.assertTrue("HIGH" in text or "CRITICAL" in text)

    def test_none_type_in_finding(self):
        f = SimpleNamespace(
            type=None,
            source_name=None,
            value="x",
            source_url="",
            confidence="low",
            captured_at=datetime.now(),
            extra_json=None,
        )
        lines, _ = _generate_conclusion([f], "user")
        # Should not crash


# ═══════════════════════════════════════════════════════════════════════════════
# 6. CORRELATION ENGINE (needs DB with real suspects, so test via DB layer)
# ═══════════════════════════════════════════════════════════════════════════════
from modules.correlation_engine import CorrelationEngine, analyze_correlations


class TestCorrelationEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Ensure in-memory DB is set up (relies on TestDatabaseLayer.setUpClass)."""
        import app.db as db_mod

        # Patch correlation engine's SessionLocal too
        import modules.correlation_engine as ce_mod

        ce_mod.SessionLocal = db_mod.SessionLocal

    def setUp(self):
        import app.db as db_mod
        from app.models import Finding, Suspect

        db = db_mod.SessionLocal()
        db.query(Finding).delete()
        db.query(Suspect).delete()
        db.commit()
        db.close()

    def test_analyze_empty_list(self):
        result = analyze_correlations([])
        self.assertIsInstance(result, dict)

    def test_analyze_nonexistent_suspect(self):
        result = analyze_correlations(999999)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["correlations"], [])

    def test_analyze_real_suspect(self):
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", "john@test.com found", source_name="GitHub")
        result = analyze_correlations(sid)
        self.assertIsInstance(result, dict)
        self.assertIn("new_identifiers", result)

    def test_analyze_with_findings_list(self):
        import app.db as db_mod
        from app.models import Finding
        from app.save import add_finding, get_or_create_suspect

        sid = get_or_create_suspect("username", "testuser")
        add_finding(sid, "social_profile", "test@example.com", source_name="GitHub")
        db = db_mod.SessionLocal()
        findings = db.query(Finding).all()
        db.close()
        result = analyze_correlations(findings)
        self.assertIsInstance(result, dict)


# ═══════════════════════════════════════════════════════════════════════════════
# 7. EDGE CASES & SECURITY
# ═══════════════════════════════════════════════════════════════════════════════
class TestEdgeCases(unittest.TestCase):
    def test_sanitize_xss_vector(self):
        vectors = [
            "<img src=x onerror=alert(1)>",
            '"><script>alert(document.cookie)</script>',
            "javascript:alert('XSS')",
            "<svg onload=alert(1)>",
        ]
        for v in vectors:
            result = sanitize_input(v)
            self.assertNotIn("<", result)

    def test_sanitize_sql_vectors(self):
        vectors = [
            "1; DROP TABLE users",
            "1 OR 1=1",
            "admin'--",
        ]
        for v in vectors:
            result = sanitize_input(v)
            self.assertNotIn("DROP", result)

    def test_sanitize_path_traversal(self):
        result = sanitize_filename("../../../etc/passwd")
        self.assertNotIn("..", result)

    def test_entity_extractor_unicode_resilience(self):
        text = "Email: \u00fcser@example.com Phone: +1 \U0001f4de 555-123-4567"
        result = extract(text)
        # Should not crash
        self.assertIsInstance(result, ExtractedEntities)

    def test_entity_extractor_huge_input(self):
        text = "test@example.com " * 5000
        result = extract(text)
        # Should not crash and should cap results
        self.assertLessEqual(len(result.emails), 30)

    def test_validator_null_bytes(self):
        ok, _ = validate_username("user\x00name")
        self.assertFalse(ok)  # contains invalid chars

    def test_validator_newlines(self):
        ok, _ = validate_username("user\nname")
        self.assertFalse(ok)

    def test_filename_null_bytes(self):
        result = sanitize_filename("file\x00name.txt")
        self.assertIsInstance(result, str)

    def test_dark_web_empty_source(self):
        f = SimpleNamespace(source_name="", type="")
        self.assertFalse(is_dark_web_finding(f))


# ═══════════════════════════════════════════════════════════════════════════════
# 8. PASTEBIN SCANNER (filter logic)
# ═══════════════════════════════════════════════════════════════════════════════
from modules.pastebin_scanner import _filter_results, _is_binary_content


class TestPastebinScanner(unittest.TestCase):
    def test_filter_empty(self):
        self.assertEqual(_filter_results([], "test"), [])

    def test_filter_removes_junk_urls(self):
        results = [{"url": "https://cdn-cgi/styles/main.css", "title": "test", "snippet": "test"}]
        self.assertEqual(_filter_results(results, "test"), [])

    def test_filter_removes_duplicates(self):
        results = [
            {"url": "https://pastebin.com/abc", "title": "test", "snippet": "test"},
            {"url": "https://pastebin.com/abc", "title": "test", "snippet": "test"},
        ]
        filtered = _filter_results(results, "test")
        self.assertEqual(len(filtered), 1)

    def test_filter_removes_no_identifier_match(self):
        results = [
            {"url": "https://pastebin.com/abc", "title": "something", "snippet": "unrelated"}
        ]
        self.assertEqual(_filter_results(results, "specific_user"), [])

    def test_filter_keeps_valid(self):
        results = [
            {
                "url": "https://pastebin.com/abc",
                "title": "specific_user paste",
                "snippet": "Found specific_user data",
            }
        ]
        filtered = _filter_results(results, "specific_user")
        self.assertEqual(len(filtered), 1)

    def test_is_binary_empty(self):
        self.assertFalse(_is_binary_content(""))

    def test_is_binary_none(self):
        self.assertFalse(_is_binary_content(None))

    def test_is_binary_normal_text(self):
        self.assertFalse(_is_binary_content("Hello, this is normal text!"))

    def test_is_binary_with_replacement_chars(self):
        text = "\ufffd" * 20 + "abc"
        self.assertTrue(_is_binary_content(text))

    def test_is_binary_with_control_chars(self):
        text = "\x01\x02\x03\x04\x05" * 10
        self.assertTrue(_is_binary_content(text))


# ═══════════════════════════════════════════════════════════════════════════════
# 9. SHERLOCK SERVICE (logic tests, no subprocess)
# ═══════════════════════════════════════════════════════════════════════════════
from modules.sherlock.sherlock_service import SHERLOCK_OUTPUT_DIR, _sherlock_cmd


class TestSherlockService(unittest.TestCase):
    def test_command_contains_username(self):
        cmd = _sherlock_cmd("testuser")
        self.assertIn("testuser", cmd)

    def test_command_has_csv_flag(self):
        cmd = _sherlock_cmd("testuser")
        self.assertIn("--csv", cmd)

    def test_command_has_timeout(self):
        cmd = _sherlock_cmd("testuser")
        self.assertIn("--timeout", cmd)

    def test_output_dir_path(self):
        self.assertTrue(str(SHERLOCK_OUTPUT_DIR).endswith("sherlock"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
