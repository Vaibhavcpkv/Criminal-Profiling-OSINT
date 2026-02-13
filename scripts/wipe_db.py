# scripts/wipe_db.py
from app.db import engine
from app.models import Base

print("Dropping all tables …")
Base.metadata.drop_all(bind=engine)
print("Recreating tables …")
Base.metadata.create_all(bind=engine)
print("Done. DB is clean.")
