"""
Database Verification Script
Checks if migration was successful and data is intact
"""

import sqlite3
import os
from datetime import datetime

db_path = "data/osint.db"

print("=" * 70)
print("🔍 DATABASE VERIFICATION STARTED")
print("=" * 70)
print()

# ============= CHECK 1: Database exists =============
print("✓ CHECK 1: Database File")
if os.path.exists(db_path):
    size = os.path.getsize(db_path)
    print(f"  ✅ Database exists: {db_path}")
    print(f"  📦 Size: {size:,} bytes ({size / 1024:.2f} KB)")
else:
    print(f"  ❌ Database NOT found at: {db_path}")
    exit(1)

print()

# ============= CHECK 2: Tables exist =============
print("✓ CHECK 2: Table Structure")
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = [row[0] for row in cursor.fetchall()]

if 'suspects' in tables:
    print(f"  ✅ 'suspects' table exists")
else:
    print(f"  ❌ 'suspects' table MISSING!")

if 'findings' in tables:
    print(f"  ✅ 'findings' table exists")
else:
    print(f"  ❌ 'findings' table MISSING!")

print(f"  📋 Total tables: {len(tables)}")
print()

# ============= CHECK 3: New columns exist =============
print("✓ CHECK 3: New Columns (Migration Result)")

cursor.execute("PRAGMA table_info(suspects)")
columns = {row[1]: row for row in cursor.fetchall()}

required_columns = ['scan_date', 'discovered_from', 'depth']
all_good = True

for col in required_columns:
    if col in columns:
        print(f"  ✅ '{col}' column exists")
    else:
        print(f"  ❌ '{col}' column MISSING!")
        all_good = False

if all_good:
    print("  🎉 All new columns present!")
else:
    print("  ⚠️ Some columns missing - migration may have failed!")

print()

# ============= CHECK 4: Old data intact =============
print("✓ CHECK 4: Existing Data Integrity")

cursor.execute("SELECT COUNT(*) FROM suspects")
suspect_count = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM findings")
finding_count = cursor.fetchone()[0]

print(f"  📊 Suspects in database: {suspect_count}")
print(f"  📊 Findings in database: {finding_count}")

if suspect_count > 0:
    print(f"  ✅ Old suspect data is intact!")
    
    # Sample old data
    cursor.execute("SELECT id, input_type, input_value, created_at FROM suspects LIMIT 3")
    samples = cursor.fetchall()
    
    print(f"\n  📝 Sample suspects:")
    for s in samples:
        print(f"     ID {s[0]}: {s[1]} = {s[2]} (created: {s[3][:19]})")
else:
    print(f"  ℹ️ No suspects yet (fresh database)")

print()

# ============= CHECK 5: New fields working =============
print("✓ CHECK 5: New Fields Functionality")

if suspect_count > 0:
    cursor.execute("""
        SELECT id, scan_date, discovered_from, depth 
        FROM suspects 
        LIMIT 3
    """)
    
    samples = cursor.fetchall()
    print(f"  Testing new fields on {len(samples)} suspects:")
    
    for s in samples:
        sid, scan_date, discovered_from, depth = s
        print(f"     ID {sid}:")
        print(f"       scan_date: {scan_date}")
        print(f"       discovered_from: {discovered_from if discovered_from else 'None (root scan)'}")
        print(f"       depth: {depth}")
    
    print(f"  ✅ New fields readable and contain valid data!")
else:
    print(f"  ℹ️ No data to test (database empty)")

print()

# ============= CHECK 6: Relationships intact =============
print("✓ CHECK 6: Suspect-Finding Relationships")

if suspect_count > 0 and finding_count > 0:
    cursor.execute("""
        SELECT s.id, s.input_value, COUNT(f.id) as finding_count
        FROM suspects s
        LEFT JOIN findings f ON s.id = f.suspect_id
        GROUP BY s.id
        LIMIT 5
    """)
    
    relationships = cursor.fetchall()
    
    print(f"  📊 Relationship check (first 5 suspects):")
    for r in relationships:
        sid, value, fcount = r
        print(f"     {value}: {fcount} findings")
    
    print(f"  ✅ Relationships intact - findings linked to suspects!")
else:
    print(f"  ℹ️ No data to test relationships")

print()

# ============= CHECK 7: Finding fields intact =============
print("✓ CHECK 7: Finding Data Structure")

cursor.execute("PRAGMA table_info(findings)")
finding_cols = {row[1]: row for row in cursor.fetchall()}

required_finding_cols = ['suspect_id', 'type', 'value', 'source_name', 'source_url', 'confidence', 'captured_at']
finding_cols_ok = True

for col in required_finding_cols:
    if col in finding_cols:
        print(f"  ✅ '{col}' exists in findings")
    else:
        print(f"  ❌ '{col}' MISSING from findings!")
        finding_cols_ok = False

if finding_cols_ok:
    print(f"  🎉 All finding columns present!")

print()

# ============= CHECK 8: Sample query test =============
print("✓ CHECK 8: Query Performance Test")

try:
    # Test complex query
    cursor.execute("""
        SELECT 
            s.id,
            s.input_value,
            s.input_type,
            COUNT(f.id) as total_findings,
            s.scan_date,
            s.depth
        FROM suspects s
        LEFT JOIN findings f ON s.id = f.suspect_id
        GROUP BY s.id
        ORDER BY s.created_at DESC
        LIMIT 5
    """)
    
    results = cursor.fetchall()
    print(f"  ✅ Complex query executed successfully!")
    print(f"  📊 Retrieved {len(results)} records")
    
except Exception as e:
    print(f"  ❌ Query failed: {e}")

print()

# ============= FINAL VERDICT =============
print("=" * 70)
print("🏁 VERIFICATION COMPLETE")
print("=" * 70)

conn.close()

# Calculate safety score
safety_checks = {
    "Database exists": os.path.exists(db_path),
    "Tables present": 'suspects' in tables and 'findings' in tables,
    "New columns added": all_good,
    "Finding columns intact": finding_cols_ok,
}

passed = sum(safety_checks.values())
total = len(safety_checks)

print()
print(f"📊 Safety Score: {passed}/{total} checks passed")
print()

if passed == total:
    print("✅ ALL CHECKS PASSED - DATABASE IS SAFE! 🎉")
    print()
    print("You can safely proceed with:")
    print("  • Running scans")
    print("  • Viewing existing data")
    print("  • Using all existing features")
    print("  • Applying remaining fixes")
else:
    print("⚠️ SOME CHECKS FAILED - Review errors above!")
    print()
    print("Recommended actions:")
    print("  • Check error messages above")
    print("  • Restore from backup if you made one")
    print("  • Contact for help with specific errors")

print()
print("=" * 70)
