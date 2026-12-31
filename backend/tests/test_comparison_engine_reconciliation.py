import json
from comparison.engine import _compare


def finding(file_name, usage, algorithm="RSA", description="Migration planning", line=1, severity="HIGH"):
    return {
        "file_name": file_name,
        "line_number": line,
        "algorithm": algorithm,
        "detected_usage": usage,
        "finding": description,
        "severity": severity,
        "recommendation": "Review cryptographic migration",
    }


def analysis(findings, files):
    import hashlib
    return {
        "findings": findings,
        "files": {
            name: {
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "bytes": len(text.encode("utf-8")),
                "lines": len(text.splitlines()),
            }
            for name, text in files.items()
        },
        "pqc_evidence": [],
    }


def test_compare_marks_identical_finding_in_renamed_file_as_remaining():
    old_source = "key = rsa.generate_private_key()\n"
    before_files = {"src/old.py": old_source}
    after_files = {"src/new.py": old_source}
    before = analysis([finding("src/old.py", "key = rsa.generate_private_key()")], before_files)
    after = analysis([finding("src/new.py", "key = rsa.generate_private_key()", description="Different wording")], after_files)

    result = _compare(before, after, before_files, after_files)

    assert result["findings"]["counts"]["resolved"] == 0
    assert result["findings"]["counts"]["remaining"] == 1
    assert result["findings"]["counts"]["review_required"] == 0


def test_compare_reports_ambiguous_same_algorithm_pair_for_review():
    before_files = {"src/old.py": "key = rsa.generate_private_key()\n"}
    after_files = {"src/new.py": "key = RSA.import_key(existing)\n"}
    before = analysis([finding("src/old.py", "key = rsa.generate_private_key()")], before_files)
    after = analysis([finding("src/new.py", "key = RSA.import_key(existing)")], after_files)

    result = _compare(before, after, before_files, after_files)

    assert result["findings"]["counts"]["resolved"] == 0
    assert result["findings"]["counts"]["remaining"] == 1
    assert result["findings"]["counts"]["new"] == 0
    assert result["findings"]["counts"]["review_required"] == 1


def test_compare_actual_algorithm_removal_is_source_level_resolution():
    before_files = {"src/crypto.py": "key = rsa.generate_private_key()\n"}
    after_files = {"src/crypto.py": "kem = MLKEM768PrivateKey.generate()\n"}
    before = analysis([finding("src/crypto.py", "key = rsa.generate_private_key()")], before_files)
    after = analysis([], after_files)

    result = _compare(before, after, before_files, after_files)

    assert result["findings"]["counts"]["resolved"] == 1
    assert result["findings"]["counts"]["remaining"] == 0
    assert result["findings"]["counts"]["new"] == 0
    assert result["migration_effectiveness_percent"] == 100.0


def test_empty_original_findings_has_no_remediation_percentage():
    before_files = {"src/main.py": "print('hello')\n"}
    after_files = {"src/main.py": "print('hello')\n"}
    before = analysis([], before_files)
    after = analysis([], after_files)

    result = _compare(before, after, before_files, after_files)

    assert result["migration_effectiveness_percent"] is None
    assert "Not applicable" in result["effectiveness_note"]


def test_comparison_report_includes_performance_metrics(tmp_path, monkeypatch):
    import io
    import json
    import zipfile
    from flask import Flask
    import comparison.engine as comparison_engine

    def make_zip(name, source):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(name, source)
        buffer.seek(0)
        return buffer

    monkeypatch.setattr(comparison_engine, "STORE_DIR", str(tmp_path))
    monkeypatch.setattr(comparison_engine, "_load_benchmarks", lambda: [])
    persisted_reports = []
    monkeypatch.setattr(comparison_engine, "_persist", lambda report, before, after: persisted_reports.append(report) or [])
    monkeypatch.setattr(comparison_engine, "_verify_pqc_source", lambda files, run_provider_self_test=False: {
        "verification_level": "NO_SOURCE_EVIDENCE", "source_checks": []
    })

    app = Flask(__name__)
    app.register_blueprint(comparison_engine.comparison_bp)
    before_zip = make_zip("src/app.py", "print('hello')\n")
    after_zip = make_zip("src/app.py", "print('hello')\n")

    with app.test_client() as client:
        response = client.post(
            "/api/comparison/analyze",
            data={
                "before_file": (before_zip, "before.zip"),
                "after_file": (after_zip, "after.zip"),
            },
            content_type="multipart/form-data",
        )

    assert response.status_code == 201, response.get_json()
    payload = response.get_json()
    assert payload["summary"]["execution_metrics"]["analysis_total_ms"] >= 0
    assert payload["summary"]["before_performance"]["scanner_detection_ms"] >= 0
    assert payload["summary"]["before_performance"]["inventory_generation_ms"] >= 0
    assert len(persisted_reports) == 1
    assert persisted_reports[0]["execution_metrics"]["analysis_total_ms"] >= 0
    assert persisted_reports[0]["before"]["analysis"]["performance"]["scanner_detection_ms"] >= 0


def test_persisted_comparison_json_and_pdf_include_analysis_cost(tmp_path, monkeypatch):
    import io
    import sqlite3
    import zipfile
    from flask import Flask
    import comparison.engine as comparison_engine
    import database.db as database_module

    database = sqlite3.connect(":memory:")
    database.execute("""
        CREATE TABLE comparison_jobs (
            comparison_id TEXT PRIMARY KEY,
            before_name TEXT,
            after_name TEXT,
            before_sha256 TEXT,
            after_sha256 TEXT,
            report_path TEXT,
            pdf_path TEXT,
            evidence_path TEXT
        )
    """)
    monkeypatch.setattr(database_module, "get_db_connection", lambda: database)
    monkeypatch.setattr(comparison_engine, "STORE_DIR", str(tmp_path))
    monkeypatch.setattr(comparison_engine, "_load_benchmarks", lambda: [])

    def make_zip(name, source):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(name, source)
        buffer.seek(0)
        return buffer

    app = Flask(__name__)
    app.register_blueprint(comparison_engine.comparison_bp)
    with app.test_client() as client:
        response = client.post(
            "/api/comparison/analyze",
            data={
                "before_file": (make_zip("src/main.py", "print('hello')\n"), "before.zip"),
                "after_file": (make_zip("src/main.py", "print('hello')\n"), "after.zip"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 201, response.get_json()
        comparison_id = response.get_json()["comparison_id"]
        detail = client.get(f"/api/comparison/{comparison_id}")
        assert detail.status_code == 200
        report = detail.get_json()
        assert report["execution_metrics"]["analysis_total_ms"] >= 0
        assert report["before"]["analysis"]["performance"]["scanner_detection_ms"] >= 0
        assert "algorithm_transition_ledger" in report["comparison"]
        assert report["before"]["analysis"]["performance"]["inventory_generation_ms"] >= 0
        pdf = client.get(f"/api/comparison/{comparison_id}/pdf")
        assert pdf.status_code == 200
        assert pdf.data.startswith(b"%PDF")
        evidence = client.get(f"/api/comparison/{comparison_id}/download")
        assert evidence.status_code == 200
        with zipfile.ZipFile(io.BytesIO(evidence.data)) as archive:
            saved = json.loads(archive.read("comparison_report.json"))
            assert saved["execution_metrics"]["analysis_total_ms"] >= 0
            assert "algorithm_transition_ledger" in saved["comparison"]
            assert "algorithm_transition_ledger.json" in archive.namelist()


def test_algorithm_replacement_reports_resolution_and_net_reduction_separately():
    """Replacing one vulnerable algorithm with another is not net remediation."""
    before_files = {"src/crypto.py": "key = rsa.generate_private_key()\n"}
    after_files = {"src/crypto.py": "key = ec.generate_private_key()\n"}
    before = analysis([finding("src/crypto.py", "key = rsa.generate_private_key()", algorithm="RSA")], before_files)
    after = analysis([finding("src/crypto.py", "key = ec.generate_private_key()", algorithm="ECC")], after_files)

    result = _compare(before, after, before_files, after_files)

    assert result["findings"]["counts"]["resolved"] == 1
    assert result["findings"]["counts"]["new"] == 1
    assert result["finding_resolution_rate_percent"] == 100.0
    assert result["net_actionable_finding_change"] == 0
    assert result["net_actionable_finding_reduction_percent"] == 0.0
    assert result["effectiveness_note"].find("static-analysis heuristic") >= 0


def test_project_analysis_uses_residual_quantum_risk_floor():
    from comparison.engine import _analyse

    source = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    result = _analyse({"crypto.py": source})

    assert result["readiness"]["readiness_score"] == 92.6
    assert result["readiness"]["score_band_risk_level"] == "LOW"
    assert result["readiness"]["risk_level"] == "HIGH"
    assert result["readiness"]["risk_floor"]["applied"] is True


def test_compare_deleted_source_file_requires_review_not_resolution():
    before_files = {"src/crypto.py": "key = rsa.generate_private_key()\n"}
    after_files = {"src/main.py": "print('moved or deleted source')\n"}
    before = analysis([finding("src/crypto.py", "key = rsa.generate_private_key()")], before_files)
    after = analysis([], after_files)

    result = _compare(before, after, before_files, after_files)

    assert result["findings"]["counts"]["resolved"] == 0
    assert result["findings"]["counts"]["remaining"] == 1
    assert result["findings"]["counts"]["review_required"] == 1
    assert result["findings"]["counts"]["source_file_removed_review"] == 1
    assert result["migration_effectiveness_percent"] == 0.0


def test_p14_classical_to_pqc_candidate_is_file_level_and_unverified():
    from comparison.engine import _build_algorithm_transition_ledger
    before = {"src/crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key()\n"}
    after = {"src/crypto.py": "from cryptography.hazmat.primitives.asymmetric.ml_kem import MLKEM768PrivateKey\nkey = MLKEM768PrivateKey.generate()\n"}
    before_meta = {"src/crypto.py": {"sha256": "before"}}
    after_meta = {"src/crypto.py": {"sha256": "after"}}
    ledger = _build_algorithm_transition_ledger(before, after, before_meta, after_meta)
    transition = ledger["entries"][0]["transitions"][0]
    assert transition["classification"] == "CLASSICAL_TO_PQC_CANDIDATE"
    assert transition["status"] == "CANDIDATE_REPLACEMENT_REQUIRES_REVIEW"
    assert "not proof" in transition["note"].lower()


def test_p14_classical_to_classical_is_not_pqc_migration():
    from comparison.engine import _build_algorithm_transition_ledger
    before = {"crypto.py": "key = rsa.generate_private_key()\n"}
    after = {"crypto.py": "key = ec.generate_private_key()\n"}
    ledger = _build_algorithm_transition_ledger(before, after, {"crypto.py": {"sha256": "a"}}, {"crypto.py": {"sha256": "b"}})
    assert ledger["entries"][0]["transitions"][0]["classification"] == "ALGORITHM_REPLACEMENT_NOT_PQC"


def test_p14_removed_algorithm_without_replacement_requires_review():
    from comparison.engine import _build_algorithm_transition_ledger
    before = {"crypto.py": "key = rsa.generate_private_key()\n"}
    after = {"crypto.py": "print('no crypto')\n"}
    ledger = _build_algorithm_transition_ledger(before, after, {"crypto.py": {"sha256": "a"}}, {"crypto.py": {"sha256": "b"}})
    transition = ledger["entries"][0]["transitions"][0]
    assert transition["classification"] == "ALGORITHM_REMOVED_WITHOUT_DETECTED_REPLACEMENT"
    assert transition["status"] == "MANUAL_REVIEW_REQUIRED"


def test_p14_conventional_aes_hardening_is_separate_from_pqc():
    from comparison.engine import _build_algorithm_transition_ledger
    before = {"crypto.py": "profile = 'AES-128-ECB'\ncipher = AES.new(key, AES.MODE_ECB)\n"}
    after = {"crypto.py": "cipher = AESGCM(key)\n"}
    ledger = _build_algorithm_transition_ledger(before, after, {"crypto.py": {"sha256": "a"}}, {"crypto.py": {"sha256": "b"}})
    assert ledger["entries"][0]["transitions"][0]["classification"] == "CONVENTIONAL_HARDENING_CANDIDATE"


def test_p14_comments_and_docstrings_do_not_create_algorithm_evidence():
    from comparison.engine import _build_algorithm_transition_ledger
    before = {"crypto.py": '"""RSA MD5 ML-KEM"""\n# RSA\nprint("hello")\n'}
    after = {"crypto.py": '"""ECC SHA-1"""\n# ECC\nprint("hello")\n'}
    ledger = _build_algorithm_transition_ledger(before, after, {"crypto.py": {"sha256": "a"}}, {"crypto.py": {"sha256": "b"}})
    assert ledger["entries"][0]["transitions"] == []
    assert ledger["entries"][0]["before_evidence"] == {}
    assert ledger["entries"][0]["after_evidence"] == {}


def test_p14_identical_content_rename_is_not_reported_as_migration():
    from comparison.engine import _build_algorithm_transition_ledger
    source = "key = rsa.generate_private_key()\n"
    ledger = _build_algorithm_transition_ledger(
        {"old.py": source}, {"new.py": source},
        {"old.py": {"sha256": "same"}}, {"new.py": {"sha256": "same"}}
    )
    assert len(ledger["entries"]) == 1
    assert ledger["entries"][0]["file_pairing"] == "IDENTICAL_CONTENT_RENAME"
    assert ledger["entries"][0]["transitions"] == []
    assert ledger["entries"][0]["retained_algorithms"] == ["RSA"]
