from contextlib import contextmanager
from pathlib import Path
import sqlite3
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from app.core.config import DATABASE_URL


engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def migrate_sqlite_columns(database_url: str):
    if not database_url.startswith("sqlite"):
        return
    path = database_url.split("///", 1)[1] if "///" in database_url else database_url
    if path.startswith("./"):
        path = str(Path.cwd() / path[2:])
    if not path or path == ":memory:":
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    try:
        existing = {
            table: {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
            for table in ("monitoring_sessions", "network_events", "threat_detections")
        }
        additions = {
            "monitoring_sessions": [
                ("interface_name", "VARCHAR"),
                ("error", "TEXT"),
                ("capture_state", "VARCHAR DEFAULT 'STOPPED'"),
            ],
            "network_events": [
                ("detection_source", "VARCHAR DEFAULT 'DATASET_TEST'"),
            ],
            "threat_detections": [
                ("detection_source", "VARCHAR DEFAULT 'DATASET_TEST'"),
            ],
        }
        for table, columns in additions.items():
            if table not in existing:
                continue
            for name, definition in columns:
                if name not in existing[table]:
                    connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
        connection.commit()
    finally:
        connection.close()


migrate_sqlite_columns(DATABASE_URL)


@contextmanager
def session_scope():
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
