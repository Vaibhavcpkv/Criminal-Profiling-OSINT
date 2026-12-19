"""
Unit tests for app.auth — password hashing, authentication, 2FA, user mgmt.

Target module: app/auth.py
Uses in-memory DB so password reset & lockout don't pollute real data.
"""

from datetime import datetime, timedelta

import pyotp
import pytest

from app import auth
from app.models import User

SECQ1 = "What is your favourite colour?"
SECA1 = "blue"
SECQ2 = "Pet name?"
SECA2 = "fluffy"


def _make_user(username="alice", password="Password123!", role="analyst"):
    return auth.create_user(
        username=username,
        display_name="Alice Test",
        password=password,
        role=role,
        q1=SECQ1,
        a1=SECA1,
        q2=SECQ2,
        a2=SECA2,
    )


class TestPasswordHashing:
    def test_hash_not_plaintext(self):
        h = auth._hash_password("SuperSecret123!")
        assert h != "SuperSecret123!"
        assert h.startswith("$argon2")

    def test_verify_correct_password(self):
        h = auth._hash_password("SuperSecret123!")
        assert auth._verify_password("SuperSecret123!", h) is True

    def test_verify_wrong_password(self):
        h = auth._hash_password("SuperSecret123!")
        assert auth._verify_password("WrongPassword", h) is False

    def test_hashes_are_unique_per_call(self):
        """Argon2 uses a random salt each time."""
        h1 = auth._hash_password("same")
        h2 = auth._hash_password("same")
        assert h1 != h2


class TestUserCreation:
    def test_creates_valid_user(self, in_memory_db):
        user, err = _make_user()
        assert err == ""
        assert user is not None
        assert user.username == "alice"
        assert user.role == "analyst"

    def test_rejects_duplicate_username(self, in_memory_db):
        _make_user()
        user2, err = _make_user()
        assert user2 is None
        assert "taken" in err.lower()

    def test_rejects_short_password(self, in_memory_db):
        user, err = _make_user(password="abc")
        assert user is None
        assert "8 characters" in err

    def test_rejects_invalid_username(self, in_memory_db):
        user, err = auth.create_user(
            username="!!invalid!!",
            display_name="Test",
            password="GoodPassword123",
            role="analyst",
            q1=SECQ1,
            a1=SECA1,
            q2=SECQ2,
            a2=SECA2,
        )
        assert user is None
        assert "characters" in err.lower()


class TestAuthentication:
    def test_successful_login(self, in_memory_db):
        _make_user()
        result = auth.authenticate("alice", "Password123!")
        assert result.success is True
        assert result.user is not None
        assert result.needs_totp is False

    def test_wrong_password(self, in_memory_db):
        _make_user()
        result = auth.authenticate("alice", "WrongPass")
        assert result.success is False
        assert "Invalid" in result.error

    def test_unknown_user(self, in_memory_db):
        result = auth.authenticate("nobody", "any")
        assert result.success is False

    def test_account_lockout_after_5_failures(self, in_memory_db):
        _make_user()
        # Try wrong password 5 times
        for _ in range(5):
            auth.authenticate("alice", "WrongPass")
        # 6th attempt even with correct password should be locked
        result = auth.authenticate("alice", "Password123!")
        assert result.success is False
        assert "locked" in result.error.lower()


class TestTOTP:
    def test_generates_base32_secret(self):
        secret = auth.generate_totp_secret()
        assert len(secret) >= 16
        # All base32 chars
        assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in secret)

    def test_totp_uri_format(self):
        uri = auth.get_totp_uri("alice", "JBSWY3DPEHPK3PXP")
        assert uri.startswith("otpauth://totp/")
        assert "alice" in uri
        assert "OSINT" in uri

    def test_valid_totp_code_verifies(self, in_memory_db):
        user, _ = _make_user()
        secret = auth.generate_totp_secret()
        auth.enable_totp(user.id, secret)

        # Reload user from DB
        refreshed = auth.get_user_by_id(user.id)
        totp = pyotp.TOTP(secret)
        current_code = totp.now()

        assert auth.verify_totp(refreshed, current_code) is True

    def test_invalid_totp_code_rejected(self, in_memory_db):
        user, _ = _make_user()
        secret = auth.generate_totp_secret()
        auth.enable_totp(user.id, secret)
        refreshed = auth.get_user_by_id(user.id)

        assert auth.verify_totp(refreshed, "000000") is False


class TestSessionManagement:
    def test_session_set_and_get(self, in_memory_db):
        auth.clear_session()
        assert auth.get_session() is None
        assert auth.is_logged_in() is False

        user, _ = _make_user()
        auth.set_session(user)
        assert auth.is_logged_in() is True
        assert auth.get_session()["username"] == "alice"

        auth.clear_session()
        assert auth.is_logged_in() is False


class TestRecoveryAnswers:
    def test_correct_answers_succeed(self, in_memory_db):
        user, _ = _make_user()
        ok, _ = auth.verify_recovery_answers(user, SECA1, SECA2)
        assert ok is True

    def test_wrong_answers_fail(self, in_memory_db):
        user, _ = _make_user()
        ok, err = auth.verify_recovery_answers(user, "red", "doggy")
        assert ok is False
        assert "attempt" in err.lower()

    def test_case_insensitive_answers(self, in_memory_db):
        user, _ = _make_user()
        ok, _ = auth.verify_recovery_answers(user, SECA1.upper(), SECA2.upper())
        assert ok is True


class TestHasAnyUsers:
    def test_empty_db_returns_false(self, in_memory_db):
        assert auth.has_any_users() is False

    def test_with_user_returns_true(self, in_memory_db):
        _make_user()
        assert auth.has_any_users() is True
