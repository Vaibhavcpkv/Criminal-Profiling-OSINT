"""
Migration: Update database schema for auto-discovery features
"""

import os
import sqlite3


def migrate():
    db_path = "osint.db"

    if not os.path.exists(db_path):
        print("❌ Database not found! Run init_db.py first.")
        return

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    print("🔄 Starting migration to new schema...")
    print("=" * 60)

    # Get current suspects table structure
    cursor.execute("PRAGMA table_info(suspects)")
    columns = {row[1]: row for row in cursor.fetchall()}

    # Add scan_date if missing
    if "scan_date" not in columns:
        try:
            cursor.execute("ALTER TABLE suspects ADD COLUMN scan_date DATETIME")
            # Update existing records with created_at value
            cursor.execute("UPDATE suspects SET scan_date = created_at WHERE scan_date IS NULL")
            print("✅ Added 'scan_date' column")
        except Exception as e:
            print(f"⚠️ scan_date: {e}")
    else:
        print("✓ 'scan_date' column already exists")

    # Add discovered_from if missing
    if "discovered_from" not in columns:
        try:
            cursor.execute("ALTER TABLE suspects ADD COLUMN discovered_from INTEGER")
            print("✅ Added 'discovered_from' column")
        except Exception as e:
            print(f"⚠️ discovered_from: {e}")
    else:
        print("✓ 'discovered_from' column already exists")

    # Add depth if missing
    if "depth" not in columns:
        try:
            cursor.execute("ALTER TABLE suspects ADD COLUMN depth INTEGER DEFAULT 0")
            cursor.execute("UPDATE suspects SET depth = 0 WHERE depth IS NULL")
            print("✅ Added 'depth' column")
        except Exception as e:
            print(f"⚠️ depth: {e}")
    else:
        print("✓ 'depth' column already exists")

    # Get current findings table structure
    cursor.execute("PRAGMA table_info(findings)")
    finding_columns = {row[1]: row for row in cursor.fetchall()}

    # Add source column if missing (some versions might have source_name instead)
    if "source" not in finding_columns:
        try:
            # Check if source_name exists
            if "source_name" in finding_columns:
                # Rename source_name to source
                print("🔄 Migrating 'source_name' to 'source'...")
                cursor.execute("ALTER TABLE findings RENAME COLUMN source_name TO source")
                print("✅ Renamed 'source_name' to 'source'")
            else:
                # Add new source column
                cursor.execute("ALTER TABLE findings ADD COLUMN source TEXT")
                print("✅ Added 'source' column")
        except Exception as e:
            print(f"⚠️ source migration: {e}")
    else:
        print("✓ 'source' column already exists")

    # Rename extra_json to extra_data if needed
    if "extra_json" in finding_columns and "extra_data" not in finding_columns:
        try:
            cursor.execute("ALTER TABLE findings RENAME COLUMN extra_json TO extra_data")
            print("✅ Renamed 'extra_json' to 'extra_data'")
        except Exception as e:
            print(f"⚠️ extra_data rename: {e}")
    elif "extra_data" in finding_columns:
        print("✓ 'extra_data' column already exists")
    else:
        try:
            cursor.execute("ALTER TABLE findings ADD COLUMN extra_data TEXT")
            print("✅ Added 'extra_data' column")
        except Exception as e:
            print(f"⚠️ extra_data: {e}")

    # Add batch_id if missing (groups suspects from the same batch scan)
    if "batch_id" not in columns:
        try:
            cursor.execute("ALTER TABLE suspects ADD COLUMN batch_id INTEGER")
            print("✅ Added 'batch_id' column")
        except Exception as e:
            print(f"⚠️ batch_id: {e}")
    else:
        print("✓ 'batch_id' column already exists")

    conn.commit()
    conn.close()

    print("=" * 60)
    print("✅ Migration complete!")
    print("\n📊 Updated schema includes:")
    print("   • scan_date - Track when scans were performed")
    print("   • discovered_from - Link child suspects to parent")
    print("   • depth - Track recursion depth")
    print("   • source - Standardized source field in findings")
    print("   • extra_data - Consistent JSON field naming")
    print("\n🚀 You can now use auto-discovery features!")


if __name__ == "__main__":
    migrate()
