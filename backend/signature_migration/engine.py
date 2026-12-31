"""Module 7.5: ML-DSA signature migration assessment and human review.

This module performs static inspection only. It never executes uploaded code
and never rewrites cryptographic signing operations automatically.
"""
import io
import json
import os
import re
import stat
import zipfile
from pathlib import PurePosixPath
from uuid import uuid4
from datetime import datetime, timezone
from archive_validation import (
    MAX_ARCHIVE_BYTES, MAX_ARCHIVE_ENTRIES, MAX_EXPANDED_BYTES, open_validated_zip,
)

from flask import Blueprint, current_app, jsonify, request, send_file

signature_migration_bp = Blueprint(
    "signature_migration", __name__, url_prefix="/api/project-migration/signature"
)

MAX_UPLOAD = MAX_ARCHIVE_BYTES
MAX_FILES = MAX_ARCHIVE_ENTRIES
MAX_UNPACKED = MAX_EXPANDED_BYTES
SOURCE_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".c", ".h",
                     ".cpp", ".hpp", ".cs", ".go", ".php", ".rb"}
SKIP_PARTS = {".git", "venv", ".venv", "node_modules", "__pycache__", "dist", "build"}


def _store_dir():
    path = os.path.join(current_app.config["UPLOAD_FOLDER"], "signature_reviews")
    os.makedirs(path, exist_ok=True)
    return path


def _save_job(report):
    """Reviews are files, so that they survive a restart and are removed by Clear All.  The source is not kept."""
    path = os.path.join(_store_dir(), report["job_id"] + ".json")
    with open(path + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    os.replace(path + ".tmp", path)


def _load_job(job_id):
    if not re.fullmatch(r"[0-9a-f-]{36}", str(job_id)):
        return None
    path = os.path.join(_store_dir(), job_id + ".json")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as handle:
        return {"report": json.load(handle)}


RULES = [
    ("PY_RSA_SIGN", re.compile(r"\b(?:private_key|key)\.sign\s*\(", re.I),
     "RSA/EC signing call", "HIGH",
     "Determine the signature algorithm and protocol. For a post-quantum signature design, evaluate ML-DSA-65 (FIPS 204), including key distribution, signature format, verifier rollout and trust/certificate migration."),
    ("PY_ECDSA", re.compile(r"\b(?:ec\.ECDSA|ECDSA)\s*\(", re.I),
     "ECDSA signature operation", "HIGH",
     "Evaluate ML-DSA-65 (FIPS 204) as a post-quantum signature alternative. Do not replace ECDSA blindly: update key formats, signed-data formats, certificates, verifiers and interoperability."),
    ("JAVA_SIGNATURE", re.compile(r"Signature\.getInstance\s*\(", re.I),
     "Java Signature API", "HIGH",
     "Inspect the selected signature algorithm and its consumers. Plan an ML-DSA-65 migration with compatible provider, key encoding, signature encoding and verifier support."),
    ("NODE_SIGN", re.compile(r"\b(?:crypto\.)?(?:sign|createSign)\s*\(", re.I),
     "Node.js signing API", "HIGH",
     "Identify the key type and signature scheme. ML-DSA migration requires a compatible provider and coordinated signer/verifier/key-format changes."),
    ("OPENSSL_SIGN", re.compile(r"\b(?:EVP_DigestSignInit|EVP_PKEY_sign)\s*\(", re.I),
     "OpenSSL signing API", "HIGH",
     "Identify the EVP key type and provider support. Plan ML-DSA-65 provider, key encoding and verification interoperability before migration."),
    ("RSA_KEYGEN", re.compile(r"\b(?:rsa\.generate_private_key|generateKeyPairSync\s*\(\s*['\"]rsa)", re.I),
     "RSA key generation", "REVIEW",
     "RSA key generation alone does not prove signature usage. Establish whether the key signs, encrypts or transports keys before selecting ML-DSA or ML-KEM."),
]

_JS, _C = {".js", ".jsx", ".ts", ".tsx"}, {".c", ".h", ".cpp", ".hpp"}
RULE_EXTENSIONS = {"PY_RSA_SIGN": {".py"}, "PY_ECDSA": {".py"}, "JAVA_SIGNATURE": {".java"}, "NODE_SIGN": _JS,
                   "OPENSSL_SIGN": _C, "RSA_KEYGEN": {".py"} | _JS}


def _scan_zip(raw):
    """Inspect signature-related APIs after shared archive validation."""
    zf = open_validated_zip(raw)
    findings = []
    files_scanned = 0
    try:
        for info in zf.infolist():
            if info.is_dir():
                continue
            p = PurePosixPath(info.filename)
            if any(part.lower() in SKIP_PARTS for part in p.parts[:-1]):
                continue
            if p.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            content = zf.read(info).decode("utf-8", errors="replace")
            files_scanned += 1
            # Avoid comment-only matches for common line-comment syntaxes.
            for line_no, line in enumerate(content.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "*")):
                    continue
                for rule_id, pattern, title, severity, guidance in RULES:
                    if p.suffix.lower() in RULE_EXTENSIONS[rule_id] and pattern.search(line):
                        findings.append({
                            "finding_id": f"F{len(findings)+1:03d}",
                            "rule_id": rule_id, "file": info.filename,
                            "line": line_no, "title": title, "severity": severity,
                            "status": "REVIEW_REQUIRED",
                            "recommended_design": guidance,
                            "automatic_patch_available": False,
                            "reason": "Signature migration changes key formats and verifier interoperability; no generic source rewrite is safe."
                        })
        return files_scanned, findings
    finally:
        zf.close()

@signature_migration_bp.post("/analyze")
def analyze_signature_migration():
    upload = request.files.get("file")
    if not upload:
        return jsonify(error="ZIP file field 'file' is required"), 400
    try:
        raw = upload.read(MAX_UPLOAD + 1)
        if len(raw) > MAX_UPLOAD:
            raise ValueError(f"ZIP exceeds the {MAX_ARCHIVE_BYTES // 1048576} MiB compressed upload limit.")
        scanned, findings = _scan_zip(raw)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    job_id = str(uuid4())
    report = {
        "product": "Q-SHIELD", "module": "7.5",
        "workflow": "ML_DSA_SIGNATURE_MIGRATION_REVIEW",
        "job_id": job_id, "created_at": datetime.now(timezone.utc).isoformat(),
        "original_filename": upload.filename or "project.zip",
        "source_files_scanned": scanned, "finding_count": len(findings),
        "patchable_count": 0, "guidance_only_count": len(findings),
        "decisions": [], "findings": findings,
        "limitations": [
            "Uploaded source code is inspected but never executed.",
            "Static matches are candidate locations, not proof of runtime signature use.",
            "No RSA/ECDSA source is automatically rewritten.",
            "ML-DSA-65 migration requires coordinated signer, verifier, key-format, certificate and protocol changes.",
            "ML-DSA is for digital signatures; ML-KEM is for key establishment."
        ]
    }
    _save_job(report)
    return jsonify(report), 200

@signature_migration_bp.get("/<job_id>")
def get_signature_review(job_id):
    job = _load_job(job_id)
    if not job:
        return jsonify(error="Signature migration review not found"), 404
    return jsonify(job["report"]), 200

@signature_migration_bp.post("/<job_id>/decisions")
def record_signature_decisions(job_id):
    job = _load_job(job_id)
    if not job:
        return jsonify(error="Signature migration review not found"), 404
    data = request.get_json(silent=True) or {}
    decisions = data.get("decisions")
    if not isinstance(decisions, list) or not decisions:
        return jsonify(error="A non-empty decisions array is required"), 400
    valid_ids = {f["finding_id"] for f in job["report"]["findings"]}
    recorded, decided = [], {d["finding_id"] for d in job["report"]["decisions"]}
    for item in decisions:
        if not isinstance(item, dict):
            return jsonify(error="Each decision must be an object"), 400
        fid, decision = item.get("finding_id"), item.get("decision")
        if fid not in valid_ids or decision not in {"approve_migration_plan", "defer"}:
            return jsonify(error="Invalid finding_id or decision"), 400
        if fid in decided:
            return jsonify(error=f"Decision already recorded for {fid}"), 409
        entry = {"finding_id": fid, "decision": decision,
                 "recorded_at": datetime.now(timezone.utc).isoformat(),
                 "effect": "Human-approved migration planning only; no source patch applied."}
        decided.add(fid)
        recorded.append(entry)
    job["report"]["decisions"].extend(recorded)         # all or nothing: an invalid entry above records none
    _save_job(job["report"])
    return jsonify(job_id=job_id, decisions_recorded=recorded,
                   source_modified=False,
                   message="Human decisions recorded. No cryptographic source code was rewritten."), 200

@signature_migration_bp.get("/<job_id>/report")
def download_signature_report(job_id):
    job = _load_job(job_id)
    if not job:
        return jsonify(error="Signature migration review not found"), 404
    payload = json.dumps(job["report"], indent=2).encode("utf-8")
    return send_file(io.BytesIO(payload), mimetype="application/json",
                     as_attachment=True, download_name=f"QSHIELD_MLDSA_Review_{job_id}.json")
