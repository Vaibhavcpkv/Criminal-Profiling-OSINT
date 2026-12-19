# app/models.py
from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.sqlite import JSON
from sqlalchemy.orm import relationship

from .db import Base


class Suspect(Base):
    __tablename__ = "suspects"
    id = Column(Integer, primary_key=True)
    input_type = Column(String(32), nullable=False)
    input_value = Column(String(256), nullable=False)
    created_at = Column(DateTime, default=datetime.now)

    # NEW FIELDS (for auto-discovery and batch tracking)
    scan_date = Column(DateTime, default=datetime.now)  # When scan happened
    discovered_from = Column(Integer, ForeignKey("suspects.id"), nullable=True)  # Parent suspect
    depth = Column(Integer, default=0)  # 0=root, 1=discovered, etc.
    batch_id = Column(
        Integer, nullable=True, index=True
    )  # Groups suspects from the same batch scan; NULL for single scans

    findings = relationship("Finding", back_populates="suspect", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    suspect_id = Column(Integer, ForeignKey("suspects.id"), index=True, nullable=False)
    type = Column(String(64), nullable=False)
    value = Column(Text, nullable=False)
    source_url = Column(Text)
    source_name = Column(String(128))
    captured_at = Column(DateTime, default=datetime.now)
    confidence = Column(String(16), default="low")
    extra_json = Column(JSON)
    suspect = relationship("Suspect", back_populates="findings")


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    display_name = Column(String(128), nullable=False)
    role = Column(String(16), nullable=False, default="analyst")
    password_hash = Column(Text, nullable=False)
    security_question_1 = Column(Text, nullable=False)
    security_answer_1 = Column(Text, nullable=False)
    security_question_2 = Column(Text, nullable=False)
    security_answer_2 = Column(Text, nullable=False)
    totp_secret = Column(String(64), nullable=True)
    totp_enabled = Column(Boolean, default=False)
    failed_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    recovery_locked_until = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, nullable=False)
    last_login = Column(DateTime, nullable=True)
