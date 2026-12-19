"""
Authentication Backend — OSINT Profiler v2.0
Argon2id hashing, TOTP 2FA, in-memory session, role-based access.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

import argon2
import pyotp

from app.db import SessionLocal
from app.models import User

# ── In-memory session (process lifetime) ────────────────────────────────────

_session: dict | None = None


def set_session(user: User) -> None:
    global _session
    _session = {
        "user_id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
    }


def get_session() -> dict | None:
    return _session


def clear_session() -> None:
    global _session
    _session = None


def is_logged_in() -> bool:
    return _session is not None


def is_admin() -> bool:
    return _session is not None and _session["role"] == "admin"


# ── First-run check ─────────────────────────────────────────────────────────


def has_any_users() -> bool:
    db = SessionLocal()
    try:
        return db.query(User).count() > 0
    finally:
        db.close()


# ── Hashing (Argon2id — OWASP 2024) ─────────────────────────────────────────

_ph = argon2.PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def _hash_password(plain: str) -> str:
    return _ph.hash(plain)


def _verify_password(plain: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, plain)
    except argon2.exceptions.VerifyMismatchError:
        return False
    except Exception:
        return False


def _hash_answer(plain: str) -> str:
    return _ph.hash(plain.strip().lower())


def _verify_answer(plain: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, plain.strip().lower())
    except argon2.exceptions.VerifyMismatchError:
        return False
    except Exception:
        return False


# ── Authentication ───────────────────────────────────────────────────────────


@dataclass
class AuthResult:
    success: bool
    user: User | None = None
    error: str = ""
    needs_totp: bool = False


def authenticate(username: str, password: str) -> AuthResult:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == username.strip().lower()).first()

        # Step 1: user not found
        if user is None:
            return AuthResult(success=False, error="Invalid credentials")

        # Step 2: account disabled
        if not user.is_active:
            return AuthResult(success=False, error="Account disabled. Contact your administrator.")

        now = datetime.now()

        # Step 3: account locked and lock still active
        if user.locked_until is not None and user.locked_until > now:
            remaining = int((user.locked_until - now).total_seconds())
            mm, ss = divmod(remaining, 60)
            return AuthResult(
                success=False, error=f"Account locked. Try again in {mm:02d}:{ss:02d}."
            )

        # Step 4: lock expired — auto-unlock
        if user.locked_until is not None and user.locked_until <= now:
            user.failed_attempts = 0
            user.locked_until = None
            db.commit()

        # Step 5: wrong password
        if not _verify_password(password, user.password_hash):
            user.failed_attempts += 1
            if user.failed_attempts >= 5:
                user.locked_until = now + timedelta(minutes=30)
                db.commit()
                return AuthResult(
                    success=False, error="Account locked for 30 minutes. Too many failed attempts."
                )
            remaining_attempts = 5 - user.failed_attempts
            db.commit()
            return AuthResult(
                success=False,
                error=f"Invalid credentials. {remaining_attempts} attempt(s) remaining.",
            )

        # Step 6: password correct
        if user.totp_enabled:
            # Don't update last_login yet — 2FA not verified
            db.refresh(user)
            db.expunge(user)
            return AuthResult(success=True, user=user, needs_totp=True)
        else:
            user.failed_attempts = 0
            user.last_login = now
            db.commit()
            db.refresh(user)
            db.expunge(user)
            set_session(user)
            return AuthResult(success=True, user=user, needs_totp=False)
    except Exception as e:
        return AuthResult(success=False, error=f"Authentication error: {e}")
    finally:
        db.close()


# ── TOTP verification ────────────────────────────────────────────────────────


def verify_totp(user: User, code: str) -> bool:
    if not user.totp_secret:
        return False
    totp = pyotp.TOTP(user.totp_secret)
    if totp.verify(code, valid_window=1):
        db = SessionLocal()
        try:
            db_user = db.query(User).filter(User.id == user.id).first()
            if db_user:
                db_user.failed_attempts = 0
                db_user.last_login = datetime.now()
                db.commit()
                db.refresh(db_user)
                db.expunge(db_user)
                set_session(db_user)
        finally:
            db.close()
        return True
    return False


# ── User creation ────────────────────────────────────────────────────────────

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,32}$")


def create_user(
    username: str,
    display_name: str,
    password: str,
    role: str,
    q1: str,
    a1: str,
    q2: str,
    a2: str,
) -> tuple[User | None, str]:
    username = username.strip().lower()

    if not _USERNAME_RE.match(username):
        return None, "Username must be 3–32 characters (letters, numbers, underscores only)."

    if len(password) < 8:
        return None, "Password must be at least 8 characters."

    if not display_name.strip():
        return None, "Display name cannot be empty."

    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.username == username).first()
        if existing:
            return None, "Username already taken."

        user = User(
            username=username,
            display_name=display_name.strip(),
            role=role,
            password_hash=_hash_password(password),
            security_question_1=q1,
            security_answer_1=_hash_answer(a1),
            security_question_2=q2,
            security_answer_2=_hash_answer(a2),
            created_at=datetime.now(),
            is_active=True,
            totp_enabled=False,
            failed_attempts=0,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        db.expunge(user)
        return user, ""
    except Exception as e:
        db.rollback()
        return None, f"Failed to create user: {e}"
    finally:
        db.close()


# ── Password recovery ────────────────────────────────────────────────────────

_recovery_attempts: dict[int, int] = {}


def begin_password_recovery(username: str) -> tuple[User | None, str]:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == username.strip().lower()).first()
        if user is None:
            return None, "No account found with that username."

        if not user.is_active:
            return None, "Account disabled. Contact your administrator."

        now = datetime.now()
        if user.recovery_locked_until is not None and user.recovery_locked_until > now:
            remaining = int((user.recovery_locked_until - now).total_seconds())
            mm, ss = divmod(remaining, 60)
            return None, f"Recovery locked. Try again in {mm:02d}:{ss:02d}."

        # Auto-unlock expired recovery lock
        if user.recovery_locked_until is not None and user.recovery_locked_until <= now:
            user.recovery_locked_until = None
            _recovery_attempts.pop(user.id, None)
            db.commit()
            db.refresh(user)

        db.expunge(user)
        return user, ""
    finally:
        db.close()


def verify_recovery_answers(user: User, a1: str, a2: str) -> tuple[bool, str]:
    ok1 = _verify_answer(a1, user.security_answer_1)
    ok2 = _verify_answer(a2, user.security_answer_2)

    if ok1 and ok2:
        _recovery_attempts.pop(user.id, None)
        return True, ""

    # Increment attempts
    attempts = _recovery_attempts.get(user.id, 0) + 1
    _recovery_attempts[user.id] = attempts

    if attempts >= 3:
        db = SessionLocal()
        try:
            db_user = db.query(User).filter(User.id == user.id).first()
            if db_user:
                db_user.recovery_locked_until = datetime.now() + timedelta(minutes=15)
                db.commit()
        finally:
            db.close()
        _recovery_attempts.pop(user.id, None)
        return False, "Too many failed attempts. Recovery locked for 15 minutes."

    remaining = 3 - attempts
    return False, f"Answers incorrect. {remaining} attempt(s) remaining."


def reset_password(user_id: int, new_password: str) -> bool:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False
        user.password_hash = _hash_password(new_password)
        user.failed_attempts = 0
        user.locked_until = None
        user.recovery_locked_until = None
        db.commit()
        return True
    except Exception:
        db.rollback()
        return False
    finally:
        db.close()


# ── User management (admin) ─────────────────────────────────────────────────


def get_all_users() -> list[User]:
    db = SessionLocal()
    try:
        users = db.query(User).order_by(User.id).all()
        for u in users:
            db.expunge(u)
        return users
    finally:
        db.close()


def get_user_by_id(user_id: int) -> User | None:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            db.expunge(user)
        return user
    finally:
        db.close()


def set_active(user_id: int, active: bool) -> tuple[bool, str]:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "User not found."

        if not active:
            # Cannot deactivate yourself
            if _session and _session["user_id"] == user_id:
                return False, "Cannot deactivate your own account."
            # Cannot deactivate last active admin
            if user.role == "admin":
                active_admins = (
                    db.query(User)
                    .filter(
                        User.role == "admin",
                        User.is_active.is_(True),
                        User.id != user_id,
                    )
                    .count()
                )
                if active_admins == 0:
                    return False, "Cannot deactivate the only active administrator."

        user.is_active = active
        db.commit()
        return True, ""
    except Exception as e:
        db.rollback()
        return False, str(e)
    finally:
        db.close()


def change_role(user_id: int, new_role: str) -> tuple[bool, str]:
    if new_role not in ("admin", "analyst"):
        return False, "Invalid role."
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "User not found."

        # Guard: cannot demote last active admin
        if user.role == "admin" and new_role == "analyst":
            active_admins = (
                db.query(User)
                .filter(
                    User.role == "admin",
                    User.is_active.is_(True),
                    User.id != user_id,
                )
                .count()
            )
            if active_admins == 0:
                return False, "Cannot demote the only active administrator."

        user.role = new_role
        db.commit()
        return True, ""
    except Exception as e:
        db.rollback()
        return False, str(e)
    finally:
        db.close()


def admin_reset_password(user_id: int, new_password: str) -> bool:
    return reset_password(user_id, new_password)


def delete_user(user_id: int) -> tuple[bool, str]:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "User not found."

        if user.is_active:
            return False, "Can only delete inactive users. Deactivate first."

        # Cannot delete last admin
        if user.role == "admin":
            admin_count = db.query(User).filter(User.role == "admin").count()
            if admin_count <= 1:
                return False, "Cannot delete the last administrator."

        db.delete(user)
        db.commit()
        return True, ""
    except Exception as e:
        db.rollback()
        return False, str(e)
    finally:
        db.close()


def update_display_name(user_id: int, new_name: str) -> bool:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False
        user.display_name = new_name.strip()
        db.commit()
        # Update session if it's the current user
        if _session and _session["user_id"] == user_id:
            _session["display_name"] = new_name.strip()
        return True
    except Exception:
        db.rollback()
        return False
    finally:
        db.close()


def change_password(user_id: int, current_password: str, new_password: str) -> tuple[bool, str]:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False, "User not found."
        if not _verify_password(current_password, user.password_hash):
            return False, "Current password is incorrect."
        if len(new_password) < 8:
            return False, "New password must be at least 8 characters."
        user.password_hash = _hash_password(new_password)
        db.commit()
        return True, ""
    except Exception as e:
        db.rollback()
        return False, str(e)
    finally:
        db.close()


# ── TOTP utilities ───────────────────────────────────────────────────────────


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_uri(username: str, secret: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="OSINT Profiler")


def enable_totp(user_id: int, secret: str) -> bool:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False
        user.totp_secret = secret
        user.totp_enabled = True
        db.commit()
        return True
    except Exception:
        db.rollback()
        return False
    finally:
        db.close()


def disable_totp(user_id: int) -> bool:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False
        user.totp_secret = None
        user.totp_enabled = False
        db.commit()
        return True
    except Exception:
        db.rollback()
        return False
    finally:
        db.close()
