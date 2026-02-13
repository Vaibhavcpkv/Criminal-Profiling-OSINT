# app/repo.py
from typing import List
from sqlalchemy import select
from app.db import SessionLocal
from app.models import Finding

def list_findings() -> List[Finding]:
    db = SessionLocal()
    try:
        return list(db.execute(select(Finding).order_by(Finding.captured_at.desc())).scalars())
    finally:
        db.close()
