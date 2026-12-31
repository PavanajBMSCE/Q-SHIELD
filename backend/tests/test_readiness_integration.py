"""Integration tests for readiness persistence and residual-risk classification."""
import json
import sqlite3

from assessment import readiness as readiness_module


def _database_factory(database_path):
    def connect():
        connection = sqlite3.connect(database_path)
        connection.row_factory = sqlite3.Row
        return connection
    return connect


def test_assessment_persists_effective_risk_level_and_score_band(tmp_path, monkeypatch):
    database_path = tmp_path / "readiness.sqlite3"
    connect = _database_factory(str(database_path))
    connection = connect()
    connection.executescript("""
        CREATE TABLE projects (
            id INTEGER PRIMARY KEY,
            project_name TEXT NOT NULL
        );
        CREATE TABLE crypto_inventory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            algorithm TEXT,
            file_name TEXT,
            migration_priority TEXT
        );
        CREATE TABLE scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            file_name TEXT,
            line_number INTEGER,
            algorithm TEXT,
            severity TEXT,
            finding TEXT
        );
        CREATE TABLE assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            readiness_score REAL,
            risk_level TEXT,
            summary TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO projects (id, project_name) VALUES (1, 'Residual RSA demo');
        INSERT INTO crypto_inventory (project_id, algorithm, file_name, migration_priority)
        VALUES (1, 'RSA', 'crypto.py', 'HIGH');
    """)
    connection.commit()
    connection.close()

    monkeypatch.setattr(readiness_module, "get_db_connection", connect)
    result, error = readiness_module.calculate_readiness(1)

    assert error is None
    assert result["readiness_score"] == 92.6
    assert result["risk_level"] == "HIGH"
    assert result["summary"]["score_band_risk_level"] == "LOW"
    assert result["summary"]["risk_floor"]["applied"] is True

    saved = connect().execute(
        "SELECT readiness_score, risk_level, summary FROM assessments WHERE project_id = 1"
    ).fetchone()
    assert saved["readiness_score"] == 92.6
    assert saved["risk_level"] == "HIGH"
    persisted_summary = json.loads(saved["summary"])
    assert persisted_summary["score_band_risk_level"] == "LOW"
    assert persisted_summary["quantum_risk_status"] == "RESIDUAL_EXPOSURE_DETECTED"

    latest, latest_error = readiness_module.get_latest_assessment(1)
    assert latest_error is None
    assert latest["risk_level"] == "HIGH"
    assert latest["summary"]["risk_floor"]["applied"] is True
