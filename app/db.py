"""
Database Configuration
SQLAlchemy setup for OSINT Profiler
"""

import os
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# Get database path from config or use default
try:
    from config.settings import DATABASE_PATH, DATABASE_URL
except ImportError:
    # Fallback if config not available
    BASE_DIR = Path(__file__).resolve().parent.parent
    DATABASE_PATH = BASE_DIR / "data" / "osint.db"
    DATABASE_URL = f"sqlite:///{DATABASE_PATH}"

# Ensure data directory exists
os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)

# Create engine
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},  # Needed for SQLite
    pool_pre_ping=True,  # Drop stale connections automatically
    echo=False,  # Set to True for SQL query debugging
)


# Enable WAL journal mode for safe concurrent writes from parallel scan threads
@event.listens_for(engine, "connect")
def _set_wal_mode(dbapi_conn, connection_record):
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.close()


# Create session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Create declarative base
Base = declarative_base()


def init_db():
    """
    Initialize database - create all tables
    """
    try:
        # Import all models so they're registered with Base
        from app.models import Finding, Suspect, User

        # Create all tables
        Base.metadata.create_all(bind=engine)

        return True
    except Exception as e:
        print(f"❌ Database initialization failed: {e}")
        return False


def get_db():
    """
    Get database session (for dependency injection)
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_db_exists():
    """
    Check if database file exists
    """
    return os.path.exists(DATABASE_PATH)


def get_db_stats():
    """
    Get database statistics
    """
    try:
        from app.models import Finding, Suspect, User

        db = SessionLocal()
        try:
            total_suspects = db.query(Suspect).count()
            total_findings = db.query(Finding).count()

            return {
                "suspects": total_suspects,
                "findings": total_findings,
                "database_path": str(DATABASE_PATH),
                "database_size": os.path.getsize(DATABASE_PATH) if check_db_exists() else 0,
            }
        finally:
            db.close()
    except Exception as e:
        return {
            "suspects": 0,
            "findings": 0,
            "database_path": str(DATABASE_PATH),
            "database_size": 0,
            "error": str(e),
        }


if __name__ == "__main__":
    # Test database initialization
    print("Testing database initialization...")

    if init_db():
        print("✅ Database initialized successfully!")

        stats = get_db_stats()
        print("\n📊 Database Stats:")
        print(f"  Path: {stats['database_path']}")
        print(f"  Suspects: {stats['suspects']}")
        print(f"  Findings: {stats['findings']}")
        print(f"  Size: {stats['database_size']} bytes")
    else:
        print("❌ Database initialization failed!")
