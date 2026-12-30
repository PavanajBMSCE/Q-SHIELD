import sqlite3

from config import Config
from database.db import initialize_database


def test_fresh_inventory_schema_has_pqc_metadata_columns(tmp_path, monkeypatch):
    database_path = tmp_path / "fresh_inventory.db"
    monkeypatch.setattr(Config, "DATABASE_PATH", str(database_path))
    initialize_database()

    with sqlite3.connect(database_path) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(crypto_inventory)")}

    assert {"parameter_set", "evidence_kind", "evidence_count", "verification_level"}.issubset(columns)


def test_existing_inventory_schema_is_migrated_without_losing_records(tmp_path, monkeypatch):
    database_path = tmp_path / "legacy_inventory.db"
    monkeypatch.setattr(Config, "DATABASE_PATH", str(database_path))

    with sqlite3.connect(database_path) as connection:
        connection.executescript("""
            CREATE TABLE projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_name TEXT NOT NULL,
                filename TEXT,
                upload_path TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            INSERT INTO projects(project_name, filename) VALUES ('legacy', 'legacy.zip');
            CREATE TABLE crypto_inventory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                algorithm TEXT,
                algorithm_type TEXT,
                key_size TEXT,
                file_name TEXT,
                purpose TEXT,
                assessment TEXT,
                migration_priority TEXT
            );
            INSERT INTO crypto_inventory
                (project_id, algorithm, algorithm_type, key_size, file_name)
            VALUES (1, 'RSA', 'Asymmetric', '2048 bits', 'legacy.py');
        """)
        connection.commit()

    initialize_database()

    with sqlite3.connect(database_path) as connection:
        row = connection.execute(
            "SELECT algorithm, key_size, parameter_set, evidence_kind, evidence_count, verification_level "
            "FROM crypto_inventory WHERE id=1"
        ).fetchone()

    assert row[0] == "RSA"
    assert row[1] == "2048 bits"
    assert row[2] is None
    assert row[3] == "legacy_unclassified"
    assert row[4] == 0
    assert row[5] == "UNCLASSIFIED"
