from app.db import SessionLocal
from app.models import Finding

db = SessionLocal()

rows = db.query(Finding).filter(Finding.source_name == "Sherlock").all()

print(f"Total Sherlock findings: {len(rows)}\n")

for r in rows[:10]:
    print(f"- {r.type} | {r.value} | {r.source_url}")

db.close()
