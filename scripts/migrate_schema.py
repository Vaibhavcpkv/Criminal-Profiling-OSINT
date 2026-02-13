"""Add discovery tracking fields to database"""
import sqlite3
import os

db_path = "data/osint.db"

if not os.path.exists(db_path):
    print("❌ Database not found!")
    exit(1)

conn = sqlite3.connect(db_path)
cursor = conn.cursor()

print("🔄 Adding new fields...")

# Check existing columns
cursor.execute("PRAGMA table_info(suspects)")
existing = [row[1] for row in cursor.fetchall()]

# Add scan_date
if 'scan_date' not in existing:
    cursor.execute("ALTER TABLE suspects ADD COLUMN scan_date DATETIME")
    cursor.execute("UPDATE suspects SET scan_date = created_at")
    print("✅ Added scan_date")
else:
    print("✓ scan_date exists")

# Add discovered_from
if 'discovered_from' not in existing:
    cursor.execute("ALTER TABLE suspects ADD COLUMN discovered_from INTEGER")
    print("✅ Added discovered_from")
else:
    print("✓ discovered_from exists")

# Add depth
if 'depth' not in existing:
    cursor.execute("ALTER TABLE suspects ADD COLUMN depth INTEGER DEFAULT 0")
    cursor.execute("UPDATE suspects SET depth = 0 WHERE depth IS NULL")
    print("✅ Added depth")
else:
    print("✓ depth exists")

conn.commit()
conn.close()

print("\n✅ Migration complete!")
