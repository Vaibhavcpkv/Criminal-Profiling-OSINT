# app/models.py
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.dialects.sqlite import JSON
from sqlalchemy.orm import relationship
from datetime import datetime
from .db import Base


class Suspect(Base):
    __tablename__ = "suspects"
    id = Column(Integer, primary_key=True)
    input_type = Column(String(32), nullable=False)
    input_value = Column(String(256), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # NEW FIELDS (for auto-discovery and batch tracking)
    scan_date = Column(DateTime, default=datetime.utcnow)  # When scan happened
    discovered_from = Column(Integer, ForeignKey("suspects.id"), nullable=True)  # Parent suspect
    depth = Column(Integer, default=0)  # 0=root, 1=discovered, etc.
    
    findings = relationship("Finding", back_populates="suspect", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    suspect_id = Column(Integer, ForeignKey("suspects.id"), index=True, nullable=False)
    type = Column(String(64), nullable=False)
    value = Column(Text, nullable=False)
    source_url = Column(Text)
    source_name = Column(String(128))
    captured_at = Column(DateTime, default=datetime.utcnow)
    confidence = Column(String(16), default="low")
    extra_json = Column(JSON)
    suspect = relationship("Suspect", back_populates="findings")
