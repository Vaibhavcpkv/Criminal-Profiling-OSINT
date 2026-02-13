# scripts/init_db.py
from app.db import engine
from app import models  # noqa: F401  (ensures models are imported)
from app.models import Base

Base.metadata.create_all(bind=engine)
print("DB initialized at osint_profiler.db")