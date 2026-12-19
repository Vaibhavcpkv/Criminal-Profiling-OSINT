"""
Property-based tests using Hypothesis.

Unlike regular unit tests where WE choose the inputs, Hypothesis generates
hundreds of random inputs automatically — including Unicode edge cases,
empty strings, null bytes, 10,000-char strings, and patterns humans forget.

If any test fails, Hypothesis shrinks the input to the SMALLEST example
that still causes the failure, then reports it.

Properties we verify:
  1. No crashes — functions never raise on any string input
  2. Return type invariants — always returns the correct type
  3. Safety invariants — sanitized output is actually safe
  4. Idempotency — sanitize(sanitize(x)) == sanitize(x)
  5. Length constraints — truncation and limits work correctly
  6. Type detection completeness — _detect_type always returns one of 5 types
  7. Filename safety — sanitized filenames never contain path traversal
"""

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

# ── Shared strategies ─────────────────────────────────────────────────────────

# Any text including Unicode (but excluding Python's internal surrogates
# which can't round-trip through most text processing)
any_text = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",)),  # exclude surrogates
    max_size=500,
)

# Short text — for tests where we care about boundary conditions
short_text = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",)),
    max_size=50,
)

# Text with injection-style characters — more likely to hit sanitizer paths
injection_chars = st.text(
    alphabet=st.sampled_from(
        list("abcdefghijklmnopqrstuvwxyz0123456789@.+-_<>/\\\"'`;()[]{}|&%$#!~*?=,: \t\n")
    ),
    max_size=300,
)


# ─── sanitize_input ───────────────────────────────────────────────────────────


class TestSanitizeInputProperties:
    @given(any_text)
    def test_never_crashes(self, text):
        """sanitize_input must never raise on any string."""
        from utils.validators import sanitize_input

        result = sanitize_input(text)
        assert isinstance(result, str)

    @given(any_text)
    def test_always_returns_string(self, text):
        from utils.validators import sanitize_input

        assert isinstance(sanitize_input(text), str)

    @given(any_text)
    def test_idempotent(self, text):
        """sanitize(sanitize(x)) must equal sanitize(x) — double-sanitizing is safe."""
        from utils.validators import sanitize_input

        once = sanitize_input(text)
        twice = sanitize_input(once)
        assert once == twice

    @given(any_text)
    def test_no_html_tags_in_output(self, text):
        """Output must never contain raw HTML tags."""
        import re

        from utils.validators import sanitize_input

        result = sanitize_input(text)
        assert not re.search(r"<[^>]+>", result), f"HTML tag found in sanitized output: {result!r}"

    @given(injection_chars)
    def test_no_sql_drop_in_output(self, text):
        """Output must not contain '; DROP' pattern."""
        import re

        from utils.validators import sanitize_input

        result = sanitize_input(text)
        assert not re.search(r";\s*DROP", result, re.IGNORECASE), (
            f"SQL DROP still present after sanitize: {result!r}"
        )

    @given(any_text)
    def test_result_not_longer_than_input(self, text):
        """Sanitization should only remove/shorten, never add characters."""
        from utils.validators import sanitize_input

        result = sanitize_input(text)
        assert len(result) <= len(text)

    @given(st.just(""))
    def test_empty_input_returns_empty(self, text):
        from utils.validators import sanitize_input

        assert sanitize_input(text) == ""

    @given(st.text(max_size=0))
    def test_zero_length_returns_empty(self, text):
        from utils.validators import sanitize_input

        assert sanitize_input(text) == ""


# ─── sanitize_filename ────────────────────────────────────────────────────────


class TestSanitizeFilenameProperties:
    @given(any_text)
    def test_never_crashes(self, text):
        from utils.validators import sanitize_filename

        result = sanitize_filename(text)
        assert isinstance(result, str)

    @given(any_text)
    def test_never_empty(self, text):
        """sanitize_filename must always return a non-empty string (fallback: 'untitled')."""
        from utils.validators import sanitize_filename

        result = sanitize_filename(text)
        assert len(result) > 0

    @given(any_text)
    def test_no_path_separators(self, text):
        """Output must never contain / or \\ — no directory traversal."""
        from utils.validators import sanitize_filename

        result = sanitize_filename(text)
        assert "/" not in result, f"Forward slash in filename: {result!r}"
        assert "\\" not in result, f"Backslash in filename: {result!r}"

    @given(any_text)
    def test_no_directory_traversal(self, text):
        """Output must never contain '..' sequences."""
        from utils.validators import sanitize_filename

        result = sanitize_filename(text)
        assert ".." not in result, f"Directory traversal in filename: {result!r}"

    @given(any_text)
    def test_max_length_enforced(self, text):
        """Output must never exceed 200 characters."""
        from utils.validators import sanitize_filename

        result = sanitize_filename(text)
        assert len(result) <= 200, f"Filename too long: {len(result)}"

    @given(any_text)
    def test_no_dangerous_chars(self, text):
        """Output must not contain Windows-forbidden filename chars."""
        from utils.validators import sanitize_filename

        result = sanitize_filename(text)
        for ch in '<>:"|?*':
            assert ch not in result, f"Dangerous char {ch!r} in filename: {result!r}"


# ─── validate_username ────────────────────────────────────────────────────────


class TestValidateUsernameProperties:
    @given(any_text)
    def test_never_crashes(self, text):
        from utils.validators import validate_username

        valid, msg = validate_username(text)
        assert isinstance(valid, bool)
        assert isinstance(msg, str)

    @given(any_text)
    def test_invalid_always_has_message(self, text):
        """If validation fails, there must be an error message."""
        from utils.validators import validate_username

        valid, msg = validate_username(text)
        if not valid:
            assert len(msg) > 0, "Invalid username must have an error message"

    @given(any_text)
    def test_valid_always_has_empty_message(self, text):
        """If validation passes, error message must be empty."""
        from utils.validators import validate_username

        valid, msg = validate_username(text)
        if valid:
            assert msg == "", f"Valid username should have no error, got: {msg!r}"

    @given(
        st.text(
            alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-",
            min_size=2,
            max_size=50,
        )
    )
    def test_valid_chars_always_pass(self, text):
        """Usernames with only valid characters and correct length must pass."""
        from utils.validators import validate_username

        valid, msg = validate_username(text)
        assert valid, f"Valid username chars rejected: {text!r} — {msg}"

    @given(st.text(min_size=51))
    def test_too_long_always_fails(self, text):
        """Usernames over 50 chars must always fail."""
        assume(len(text.strip()) > 50)
        from utils.validators import validate_username

        valid, msg = validate_username(text)
        assert not valid

    def test_single_char_fails(self):
        from utils.validators import validate_username

        valid, _ = validate_username("a")
        assert not valid

    def test_empty_fails(self):
        from utils.validators import validate_username

        valid, _ = validate_username("")
        assert not valid


# ─── validate_email ───────────────────────────────────────────────────────────


class TestValidateEmailProperties:
    @given(any_text)
    def test_never_crashes(self, text):
        from utils.validators import validate_email

        valid, msg = validate_email(text)
        assert isinstance(valid, bool)
        assert isinstance(msg, str)

    @given(any_text)
    def test_invalid_always_has_message(self, text):
        from utils.validators import validate_email

        valid, msg = validate_email(text)
        if not valid:
            assert len(msg) > 0

    @given(st.text(min_size=255))
    def test_too_long_always_fails(self, text):
        """Emails over 254 chars must fail."""
        assume(len(text.strip()) > 254)
        from utils.validators import validate_email

        valid, msg = validate_email(text)
        assert not valid

    @given(any_text)
    def test_no_at_sign_always_fails(self, text):
        """Anything without @ can never be a valid email."""
        assume("@" not in text)
        from utils.validators import validate_email

        valid, _ = validate_email(text)
        assert not valid

    @given(
        st.from_regex(
            r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$",
            fullmatch=True,
        )
    )
    def test_regex_matching_emails_always_pass(self, email):
        """Emails that match our validator's own regex must always pass.
        Note: st.emails() is RFC 5321 (allows {, (, etc.) but our validator
        uses a stricter subset — so we generate against our actual pattern."""
        assume(len(email) <= 254)
        from utils.validators import validate_email

        valid, msg = validate_email(email)
        assert valid, f"Pattern-matching email rejected: {email!r} — {msg}"


# ─── validate_phone ───────────────────────────────────────────────────────────


class TestValidatePhoneProperties:
    @given(any_text)
    def test_never_crashes(self, text):
        from utils.validators import validate_phone

        valid, msg = validate_phone(text)
        assert isinstance(valid, bool)
        assert isinstance(msg, str)

    @given(any_text)
    def test_fewer_than_10_digits_always_fails(self, text):
        """Any input with fewer than 10 digit characters must fail."""
        import re

        digits = len(re.findall(r"\d", text))
        assume(digits < 10)
        from utils.validators import validate_phone

        valid, _ = validate_phone(text)
        assert not valid

    @given(st.from_regex(r"\+?[0-9]{10,15}", fullmatch=True))
    def test_digit_only_phones_pass(self, phone):
        """Strings of 10–15 digits (with optional +) must always be valid."""
        from utils.validators import validate_phone

        valid, msg = validate_phone(phone)
        assert valid, f"Digit-only phone rejected: {phone!r} — {msg}"


# ─── validate_domain ─────────────────────────────────────────────────────────


class TestValidateDomainProperties:
    @given(any_text)
    def test_never_crashes(self, text):
        from utils.validators import validate_domain

        valid, msg = validate_domain(text)
        assert isinstance(valid, bool)
        assert isinstance(msg, str)

    @given(any_text)
    def test_no_dot_always_fails(self, text):
        """Domains must have at least one dot — anything without fails."""
        assume("." not in text)
        from utils.validators import validate_domain

        valid, _ = validate_domain(text)
        assert not valid

    @given(st.text(min_size=254))
    def test_too_long_always_fails(self, text):
        assume(len(text.strip()) > 253)
        from utils.validators import validate_domain

        valid, _ = validate_domain(text)
        assert not valid

    @given(
        st.from_regex(
            # Matches our validator's actual regex: labels + alphabetic TLD (2+ chars)
            r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$",
            fullmatch=True,
        )
    )
    def test_valid_domain_format_passes(self, domain):
        """Strings that match the validator's own regex must always pass."""
        assume(len(domain) <= 253)
        from utils.validators import validate_domain

        valid, msg = validate_domain(domain)
        assert valid, f"Valid domain rejected: {domain!r} — {msg}"


# ─── validate_input (full auto-detect pipeline) ───────────────────────────────


class TestValidateInputProperties:
    @given(any_text)
    @settings(suppress_health_check=[HealthCheck.too_slow])
    def test_never_crashes(self, text):
        """validate_input must never raise on any string — it's the main entry point."""
        from utils.validators import validate_input

        valid, detected_type, msg = validate_input(text)
        assert isinstance(valid, bool)
        assert isinstance(detected_type, str)
        assert isinstance(msg, str)

    @given(any_text)
    @settings(suppress_health_check=[HealthCheck.too_slow])
    def test_detected_type_is_always_known(self, text):
        """Auto-detected type must always be one of the 5 known types or empty."""
        from utils.validators import validate_input

        _, detected_type, _ = validate_input(text)
        known = {"username", "email", "phone", "domain", "ip", ""}
        assert detected_type in known, (
            f"Unknown type detected: {detected_type!r} for input: {text!r}"
        )

    @given(any_text)
    @settings(suppress_health_check=[HealthCheck.too_slow])
    def test_invalid_always_has_message(self, text):
        from utils.validators import validate_input

        valid, _, msg = validate_input(text)
        if not valid:
            assert len(msg) > 0

    @given(any_text)
    @settings(suppress_health_check=[HealthCheck.too_slow])
    def test_valid_always_has_empty_message(self, text):
        from utils.validators import validate_input

        valid, _, msg = validate_input(text)
        if valid:
            assert msg == ""


# ─── _detect_type (core/worker.py) ───────────────────────────────────────────


class TestDetectTypeProperties:
    @given(any_text)
    @settings(deadline=None)  # first call imports modules (praw etc.) — cold-start
    def test_never_crashes(self, text):
        """_detect_type is called on every scan — must never raise."""
        from core.worker import Worker

        result = Worker._detect_type(text)
        assert isinstance(result, str)

    @given(any_text)
    def test_always_returns_known_type(self, text):
        """Every input must classify as one of the 5 known types."""
        from core.worker import Worker

        result = Worker._detect_type(text)
        assert result in {"email", "phone", "ip", "domain", "username"}, (
            f"Unknown type {result!r} for input {text!r}"
        )

    @given(st.emails())
    def test_emails_always_classified_as_email(self, email):
        """Valid emails must always be classified as 'email'."""
        from core.worker import Worker

        result = Worker._detect_type(email)
        assert result == "email", f"Email {email!r} classified as {result!r}"

    @given(
        st.from_regex(
            r"(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)"
            r"\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)"
            r"\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)"
            r"\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)",
            fullmatch=True,
        )
    )
    def test_valid_ipv4_always_classified_as_ip(self, ip):
        """Valid IPv4 addresses must always be classified as 'ip'."""
        from core.worker import Worker

        result = Worker._detect_type(ip)
        assert result == "ip", f"IP {ip!r} classified as {result!r}"

    @given(
        st.text(
            alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
            min_size=3,
            max_size=30,
        )
    )
    def test_pure_alphanumeric_no_at_classified_as_username(self, text):
        """Alphanumeric strings without dots/@ must be classified as username."""
        import re as _re

        assume("@" not in text and "." not in text)
        assume(not text.strip().isdigit())  # pure digits look like phone
        assume(len(_re.sub(r"\D", "", text)) < 10)  # 10+ digits → phone detection
        from core.worker import Worker

        result = Worker._detect_type(text)
        assert result == "username", f"Alphanumeric {text!r} classified as {result!r}"


# ─── _normalise_confidence (app/save.py) ─────────────────────────────────────


class TestNormaliseConfidenceProperties:
    @given(any_text)
    def test_never_crashes(self, text):
        from app.save import _normalise_confidence

        result = _normalise_confidence(text)
        assert isinstance(result, str)

    @given(any_text)
    def test_always_returns_valid_confidence(self, text):
        """Output must always be exactly one of the three valid confidence levels."""
        from app.save import _normalise_confidence

        result = _normalise_confidence(text)
        assert result in {"high", "medium", "low"}, (
            f"Invalid confidence: {result!r} for input {text!r}"
        )

    @given(
        st.sampled_from(["high", "HIGH", "High", "medium", "MEDIUM", "Medium", "low", "LOW", "Low"])
    )
    def test_case_insensitive_valid_values(self, conf):
        """All case variants of valid confidence strings must round-trip correctly."""
        from app.save import _normalise_confidence

        result = _normalise_confidence(conf)
        assert result == conf.lower()

    @given(
        st.one_of(
            st.integers(),
            st.floats(allow_nan=False),
            st.none(),
            st.booleans(),
            st.lists(st.text()),
        )
    )
    def test_non_string_defaults_to_low(self, value):
        """Any non-string input must default to 'low'."""
        from app.save import _normalise_confidence

        result = _normalise_confidence(value)
        assert result == "low"
