"""Signature reviews survive a restart, invalid decisions change nothing, and reduced analysis is reported."""
import io
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from app import app
from scanner import ir

SOURCE = "def f(private_key, m):\n    return private_key.sign(m)\n\ndef g(key, m):\n    return key.sign(m)\n"
URL = "/api/project-migration/signature"


@pytest.fixture
def client(tmp_path):
    old = app.config["UPLOAD_FOLDER"]; app.config["UPLOAD_FOLDER"] = str(tmp_path)
    yield app.test_client()
    app.config["UPLOAD_FOLDER"] = old


def review(client):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z: z.writestr("a.py", SOURCE)
    raw.seek(0); r = client.post(URL + "/analyze", data={"file": (raw, "p.zip")}); assert r.status_code == 200
    return r.get_json()


def test_review_is_stored_without_the_source(client, tmp_path):
    job = review(client); assert job["finding_count"] == 2
    r = client.post(f"{URL}/{job['job_id']}/decisions", json={"decisions": [{"finding_id": "F001", "decision": "defer"}]}); assert r.status_code == 200
    files = [p for p in Path(tmp_path).rglob("*") if p.is_file()]
    assert [p.name for p in files] == [job["job_id"] + ".json"] and "return private_key" not in files[0].read_text(encoding="utf-8")
    # nothing is held in memory, so a new process reads the same file
    assert app.test_client().get(f"{URL}/{job['job_id']}").get_json()["decisions"][0]["finding_id"] == "F001"


@pytest.mark.parametrize("second,code", [({"finding_id": "F999", "decision": "defer"}, 400), ({"finding_id": "F001", "decision": "defer"}, 409)])
def test_invalid_batch_records_nothing(client, second, code):
    job = review(client)
    r = client.post(f"{URL}/{job['job_id']}/decisions", json={"decisions": [{"finding_id": "F001", "decision": "defer"}, second]})
    assert r.status_code == code and client.get(f"{URL}/{job['job_id']}").get_json()["decisions"] == []


@pytest.mark.parametrize("bad", ["x", "..%2f..%2fapp", "0" * 36 + "a"])
def test_unknown_review(client, bad): assert client.get(f"{URL}/{bad}").status_code == 404


def test_health_reports_syntax_tree_languages(client):
    p = client.get("/api/health").get_json()["parsers"]
    assert p["complete"] and not p["text_search_only"] and {"python", "java", "go", "c"} <= set(p["syntax_tree"])


def test_blocked_grammars_are_reported_and_scanning_continues():
    """What happens when Windows application control blocks the compiled grammars."""
    code = """
import sys
sys.modules["tree_sitter"] = None
from scanner.ir import parser_status
from scanner.crypto_detector import scan_project
s = parser_status(); assert not s["complete"] and s["syntax_tree"] == ["python"] and "java" in s["text_search_only"], s
r = scan_project({"A.java": b'class A { void f() throws Exception { java.security.MessageDigest.getInstance("MD5"); } }'}); r = r if isinstance(r, list) else r["findings"]
assert any(f["algorithm"] == "MD5" for f in r), r
"""
    done = subprocess.run([sys.executable, "-c", code], cwd=Path(ir.__file__).parents[1], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[-800:]


def test_a_line_is_reported_once_and_by_the_rule_of_its_language(client):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        z.writestr("a.py", "x = key.sign(m)\n"); z.writestr("b.js", "const s = crypto.createSign('RSA-SHA256')\n")
    raw.seek(0); found = client.post(URL + "/analyze", data={"file": (raw, "p.zip")}).get_json()["findings"]
    assert [(f["file"], f["rule_id"]) for f in found] == [("a.py", "PY_RSA_SIGN"), ("b.js", "NODE_SIGN")]


def test_clear_all_removes_the_reviews(client, tmp_path, monkeypatch):
    import sqlite3
    import app as module

    def temporary():                                    # never the real database
        c = sqlite3.connect(":memory:"); c.row_factory = sqlite3.Row; c.execute("CREATE TABLE projects(id INTEGER)"); return c
    monkeypatch.setattr(module, "get_db_connection", temporary)
    job = review(client); assert list(Path(tmp_path).rglob("*.json"))
    assert client.post("/api/workspace/clear-all", json={}).status_code == 400 and list(Path(tmp_path).rglob("*.json"))
    assert client.post("/api/workspace/clear-all", json={"confirmation": "CLEAR_ALL_QSHIELD_DATA"}).status_code == 200
    assert not list(Path(tmp_path).rglob("*.json")) and client.get(f"{URL}/{job['job_id']}").status_code == 404
