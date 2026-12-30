import sqlite3

from config import Config
from database.db import initialize_database


def test_fresh_database_has_evidence_kind_column(tmp_path, monkeypatch):
    database_path = tmp_path / "fresh.db"
    monkeypatch.setattr(Config, "DATABASE_PATH", str(database_path))

    initialize_database()

    with sqlite3.connect(database_path) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(scan_results)")}
    assert "evidence_kind" in columns


def test_existing_database_is_migrated_and_old_rows_are_unclassified(tmp_path, monkeypatch):
    database_path = tmp_path / "legacy.db"
    monkeypatch.setattr(Config, "DATABASE_PATH", str(database_path))

    with sqlite3.connect(database_path) as connection:
        connection.execute("CREATE TABLE projects (id INTEGER PRIMARY KEY AUTOINCREMENT, project_name TEXT NOT NULL, filename TEXT, upload_path TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
        connection.execute("INSERT INTO projects(project_name, filename) VALUES ('legacy', 'legacy.zip')")
        connection.execute("""CREATE TABLE scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            file_name TEXT,
            line_number INTEGER,
            algorithm TEXT,
            algorithm_type TEXT,
            detected_usage TEXT,
            severity TEXT,
            finding TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )""")
        connection.execute("INSERT INTO scan_results(project_id, file_name, algorithm) VALUES (1, 'legacy.py', 'RSA')")
        connection.commit()

    initialize_database()

    with sqlite3.connect(database_path) as connection:
        row = connection.execute("SELECT evidence_kind FROM scan_results WHERE id=1").fetchone()
    assert row == ("legacy_unclassified",)


def test_new_evidence_kinds_can_be_persisted(tmp_path, monkeypatch):
    database_path = tmp_path / "new.db"
    monkeypatch.setattr(Config, "DATABASE_PATH", str(database_path))
    initialize_database()

    with sqlite3.connect(database_path) as connection:
        connection.execute("INSERT INTO projects(project_name, filename) VALUES ('sample', 'sample.zip')")
        connection.execute("""INSERT INTO scan_results
            (project_id, file_name, line_number, algorithm, evidence_kind)
            VALUES (1, 'sample.js', 4, 'AES', 'api_argument')""")
        connection.commit()
        row = connection.execute("SELECT evidence_kind FROM scan_results").fetchone()
    assert row == ("api_argument",)
