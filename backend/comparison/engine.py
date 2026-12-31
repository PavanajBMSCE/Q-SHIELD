
import ast
import difflib
import hashlib
import io
import json
import os
import re
import time
import tracemalloc
import uuid
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import PurePosixPath

from flask import Blueprint, jsonify, request, send_file
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Preformatted, KeepTogether
)

from assessment.scoring import calculate_readiness_metrics
from archive_validation import (
    MAX_ARCHIVE_BYTES, MAX_EXPANDED_BYTES, MAX_ARCHIVE_ENTRIES, MAX_MEMBER_BYTES,
    open_validated_zip,
)
from comparison.finding_matcher import compare_findings
from comparison.remediation_verifier import verify as verify_remediation
from scanner.crypto_detector import (
    scan_detailed, SUPPORTED_EXTENSIONS,
    _remove_python_comments, _remove_other_comments, _mask_strings
)

comparison_bp = Blueprint("comparison", __name__)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORE_DIR = os.path.join(BASE_DIR, "uploads", "comparisons")
os.makedirs(STORE_DIR, exist_ok=True)

MAX_FILES = MAX_ARCHIVE_ENTRIES
MAX_SINGLE_FILE = MAX_MEMBER_BYTES

# Generated migration evidence describes algorithms; it is not application source.
GENERATED_ARTIFACT_NAMES = {
    "qshield_migration_report.json",
    "qshield_migration_readme.md",
    "qshield_comparison_report.json",
    "qshield_pqc_migration_report.json",
    "qshield_pqc_migration_readme.md",
    "qshield_module8_report.json",
    "qshield_module710_report.json",
    "qshield_audit_report.json",
    "qshield_assisted_patch_report.json",
    "assisted_patch_report.json",
    "migration_report.json",
    "comparison_report.json",
}
GENERATED_ARTIFACT_DIRS = {"__pycache__", ".git", "node_modules", "dist", "build", ".venv", "venv", "target", ".idea", ".vscode", ".qshield", "qshield_reports"}

PQC_PATTERNS = {
    # Standardized NIST PQC names only. Legacy Kyber/Dilithium/SPHINCS+ names
    # are retained separately below and are never relabelled as FIPS algorithms.
    "ML-KEM": re.compile(r"\bML[\s\-_]?KEM(?:[\s\-_]?(?:512|768|1024))?\b|\bMLKEM(?:512|768|1024)PrivateKey\b", re.I),
    "ML-DSA": re.compile(r"\bML[\s\-_]?DSA(?:[\s\-_]?(?:44|65|87))?\b|\bMLDSA(?:44|65|87)PrivateKey\b", re.I),
    "SLH-DSA": re.compile(r"\bSLH[\s\-_]?DSA(?:[\s\-_]?(?:SHA2|SHAKE)[\s\-_]?(?:128|192|256)[\s\-_]?[SF])?\b|\bSLHDSA_(?:SHA2|SHAKE)_(?:128|192|256)[SF]PrivateKey\b", re.I),
    "FALCON": re.compile(r"\bFalcon(?:[\-_]?\d+)?\b", re.I),
    "HQC": re.compile(r"\bHQC(?:[\-_]?\d+)?\b", re.I),
}
LEGACY_PQC_PATTERNS = {
    "Kyber (pre-standardization)": re.compile(r"\bKyber(?:[-_ ]?(?:512|768|1024))?\b", re.I),
    "Dilithium (pre-standardization)": re.compile(r"\bDilithium(?:[-_ ]?(?:2|3|5))?\b", re.I),
    "SPHINCS+ (pre-standardization)": re.compile(r"\bSPHINCS(?:[+_-]?PLUS)?\b", re.I),
}
CLASSICAL = {"RSA", "ECC", "MD5", "SHA-1", "DES"}
ALGO_RE = {
    "RSA": re.compile(r"\bRSA\b|rsa\.", re.I),
    "ECC": re.compile(r"\b(?:ECDH|ECDSA|ECC|X25519|X448|Ed25519|Ed448)\b|EllipticCurve|\bec\.", re.I),
    "AES": re.compile(r"\bAES(?:[-_ ]?\d+)?\b|AESGCM", re.I),
    "DES": re.compile(r"\bDES\b|3DES|TripleDES", re.I),
    "MD5": re.compile(r"\bMD5\b|md5", re.I),
    "SHA-1": re.compile(r"\bSHA[-_]?1\b|sha1", re.I),
    "SHA-256": re.compile(r"\bSHA[-_]?256\b|sha256", re.I),
    "SHA-384": re.compile(r"\bSHA[-_]?384\b|sha384", re.I),
    "SHA-512": re.compile(r"\bSHA[-_]?512\b|sha512", re.I),
}

def _process_memory_snapshot():
    """Best-effort process RSS snapshot across Windows and procfs systems."""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            psapi = ctypes.WinDLL("Psapi.dll")
            kernel32 = ctypes.WinDLL("kernel32.dll")
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            ok = psapi.GetProcessMemoryInfo(
                kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
            )
            if ok:
                return {
                    "method": "Windows GetProcessMemoryInfo",
                    "current_rss_bytes": int(counters.WorkingSetSize),
                    "peak_rss_bytes": int(counters.PeakWorkingSetSize),
                }
        except Exception:
            pass

    status_path = "/proc/self/status"
    if os.path.isfile(status_path):
        try:
            values = {}
            with open(status_path, "r", encoding="ascii") as handle:
                for line in handle:
                    if line.startswith(("VmRSS:", "VmHWM:")):
                        key, value = line.split(":", 1)
                        number = int(value.strip().split()[0])
                        values[key] = number * 1024
            if values:
                return {
                    "method": "Linux /proc/self/status",
                    "current_rss_bytes": values.get("VmRSS"),
                    "peak_rss_bytes": values.get("VmHWM"),
                }
        except (OSError, ValueError, IndexError):
            pass
    return {
        "method": "unavailable",
        "current_rss_bytes": None,
        "peak_rss_bytes": None,
    }


def _safe_read_zip(upload):
    """Validate one archive with the shared policy, then scan the same accepted entries."""
    raw = upload.read(MAX_ARCHIVE_BYTES + 1)
    if not raw or len(raw) > MAX_ARCHIVE_BYTES:
        raise ValueError(f"ZIP must be non-empty and no larger than {MAX_ARCHIVE_BYTES // 1048576} MiB.")
    archive = open_validated_zip(raw)
    try:
        files = {}
        for member in archive.infolist():
            if member.is_dir():
                continue
            path = PurePosixPath(member.filename)
            # Generated evidence/build content is retained but is not treated as source.
            if any(part.lower() in GENERATED_ARTIFACT_DIRS for part in path.parts[:-1]):
                continue
            if path.name.lower() in GENERATED_ARTIFACT_NAMES:
                continue
            if path.suffix.lower() in SUPPORTED_EXTENSIONS:
                data = archive.read(member)
                try:
                    source = data.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                files[path.as_posix()] = source
        if not files:
            raise ValueError("No supported UTF-8 source files were found in the ZIP.")
        return files, hashlib.sha256(raw).hexdigest(), len(raw)
    finally:
        archive.close()


def _analyse(files, scan=None):
    analysis_started = time.perf_counter_ns()
    findings = []
    algorithms = Counter()
    pqc = Counter()
    pqc_evidence = []
    legacy_pqc = Counter()
    legacy_pqc_evidence = []
    file_summaries = {}

    scan_started = time.perf_counter_ns()
    scan = scan or scan_detailed(files)
    for filename, source in sorted(files.items()):
        raw_findings = scan.results[filename][0] if filename in scan.results else []
        for item in raw_findings:
            finding = dict(item)
            finding["file_name"] = filename
            findings.append(finding)
            # Algorithm inventory is one record per algorithm per source file;
            # multiple scanner occurrences in the same file must not inflate inventory.

        # PQC evidence is collected from code/configuration rather than comments
        # or docstrings, preventing documentation text from inflating adoption.
        # A callable/class-like API expression is a stronger candidate, but still needs review.
        extension = PurePosixPath(filename).suffix.lower()
        if extension == ".py":
            evidence_source = _mask_strings(_remove_python_comments(source), True)
        else:
            evidence_source = _mask_strings(_remove_other_comments(source), False)
        for line_number, line in enumerate(evidence_source.splitlines(), start=1):
            for name, pattern in PQC_PATTERNS.items():
                for match in pattern.finditer(line):
                    token = match.group(0)
                    # Count a source-level API candidate only for recognizable callable
                    # API identifiers; comments/docstrings/reports are not implementation proof.
                    api_candidate = bool(re.search(
                        r"\b(?:MLKEM(?:512|768|1024)PrivateKey|MLDSA(?:44|65|87)PrivateKey)"
                        r"\s*(?:\.|\()|\b(?:encapsulate|decapsulate|keypair|generate_keypair)\s*\(|"
                        r"oqs\.(?:KeyEncapsulation|Signature)\s*\(|pqcrypto\.(?:kem|sign)\.",
                        line, re.I
                    ))
                    pqc[name] += 1
                    pqc_evidence.append({
                        "algorithm": name,
                        "token": token,
                        "file": filename,
                        "line": line_number,
                        "classification": "API_USAGE_CANDIDATE" if api_candidate else "TOKEN_REFERENCE",
                        "verification": "UNVERIFIED",
                        "note": "Static source evidence only; run the dedicated verifier for functional evidence."
                    })
            for legacy_name, pattern in LEGACY_PQC_PATTERNS.items():
                for match in pattern.finditer(line):
                    legacy_pqc[legacy_name] += 1
                    legacy_pqc_evidence.append({
                        "algorithm": legacy_name,
                        "token": match.group(0),
                        "file": filename,
                        "line": line_number,
                        "classification": "LEGACY_ALIAS_REFERENCE",
                        "verification": "NOT_A_STANDARDIZED_FIPS_IDENTIFIER",
                        "note": "Pre-standardization name; verify the actual implementation and parameter mapping. It is not relabelled as ML-KEM, ML-DSA or SLH-DSA."
                    })

        file_summaries[filename] = {
            "lines": len(source.splitlines()),
            "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "bytes": len(source.encode("utf-8"))
        }
    scan_time_ms = round((time.perf_counter_ns() - scan_started) / 1_000_000, 4)

    # Inventory distribution is unique per algorithm/source file, not raw occurrence count.
    inventory_started = time.perf_counter_ns()
    for filename, source in sorted(files.items()):
        extension = PurePosixPath(filename).suffix.lower()
        inventory_source = (_remove_python_comments(source) if extension == ".py"
                            else _remove_other_comments(source))
        for name, pattern in ALGO_RE.items():
            if pattern.search(inventory_source):
                algorithms[name] += 1

    inventory_generation_time_ms = round((time.perf_counter_ns() - inventory_started) / 1_000_000, 4)
    severity = Counter(str(x.get("severity", "INFO")).upper() for x in findings)
    inventory_records = [{"algorithm": algorithm} for algorithm, count in algorithms.items()
                         for _ in range(max(0, int(count)))]
    readiness_started = time.perf_counter_ns()
    readiness_metrics = calculate_readiness_metrics(inventory_records, findings)
    readiness_scoring_time_ms = round((time.perf_counter_ns() - readiness_started) / 1_000_000, 4)
    score = readiness_metrics["readiness_score"]
    level = readiness_metrics["risk_level"]
    return {
        "file_count": len(files), "total_findings": len(findings),
        "severity": {k: severity.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        "algorithms": dict(algorithms), "pqc_algorithms": dict(pqc),
        "pqc_evidence": pqc_evidence,
        "legacy_pqc_names": dict(legacy_pqc),
        "legacy_pqc_evidence": legacy_pqc_evidence,
        "pqc_verification_note": "Standardized algorithm identifiers and legacy aliases are reported separately. Static references are not proof of a correct implementation.",
        "classical_algorithm_findings": sum(algorithms.get(k, 0) for k in CLASSICAL),
        "readiness": {**readiness_metrics, "method": readiness_metrics["scoring_method"]},
        "findings": findings, "files": file_summaries,
        "source_bytes": sum(x["bytes"] for x in file_summaries.values()),
        "performance": {
            "scanner_detection_ms": scan_time_ms,
            "inventory_generation_ms": inventory_generation_time_ms,
            "readiness_scoring_ms": readiness_scoring_time_ms,
            "analysis_total_ms": round((time.perf_counter_ns() - analysis_started) / 1_000_000, 4),
            "files_processed": len(files),
            "source_bytes_processed": sum(x["bytes"] for x in file_summaries.values()),
        }
    }

def _severity_key(item):
    return (item.get("file_name", ""), str(item.get("algorithm", "")), str(item.get("finding", "")))


def _is_modern_algorithm_adoption(item):
    """Modern digest and AEAD profiles are adoption evidence, not vulnerabilities."""
    algorithm = str(item.get("algorithm", "")).upper()
    finding = str(item.get("finding", "")).lower()
    return (
        algorithm == "SHA-256" and finding in {"review", "modern algorithm detected", "modern digest adoption"}
    ) or (
        algorithm == "AES" and finding == "authenticated encryption adoption"
    )


def _is_informational_inventory(item):
    """API-presence notices are inventory context, not security findings."""
    return (
        str(item.get("algorithm", "")).lower() == "cryptographic api"
        and str(item.get("severity", "")).upper() == "INFO"
    )


# P1.4: source-backed, per-file cryptographic transition ledger.
# The ledger is descriptive static evidence; it never labels a source change as
# a verified security remediation or PQC implementation.
_TRANSITION_ALGORITHM_PATTERNS = {
    "RSA": re.compile(r"\bRSA\b|rsa\.", re.I),
    "ECC": re.compile(r"\b(?:ECDH|ECDSA|ECC|X25519|X448|Ed25519|Ed448)\b|EllipticCurve|\bec\.", re.I),
    "AES-128-ECB": re.compile(r"\bAES(?:[-_ ]?128)?[-_ ]?ECB\b", re.I),
    "AES-128-CBC": re.compile(r"\bAES[-_ ]?128[-_ ]?CBC\b", re.I),
    "AES-256-GCM": re.compile(r"\bAES[-_ ]?256[-_ ]?GCM\b|AESGCM", re.I),
    "AES-256-CBC": re.compile(r"\bAES[-_ ]?256[-_ ]?CBC\b", re.I),
    "AES (unspecified profile)": re.compile(r"\bAES(?:[-_ ]?(?:128|192|256))?\b", re.I),
    "DES/3DES": re.compile(r"\bDES\b|3DES|TripleDES", re.I),
    "MD5": re.compile(r"\bMD5\b|md5", re.I),
    "SHA-1": re.compile(r"\bSHA[-_ ]?1\b|sha1", re.I),
    "SHA-256": re.compile(r"\bSHA[-_ ]?256\b|sha256", re.I),
    "SHA-384": re.compile(r"\bSHA[-_ ]?384\b|sha384", re.I),
    "SHA-512": re.compile(r"\bSHA[-_ ]?512\b|sha512", re.I),
}


def _transition_source(filename, source):
    """Remove comments/docstrings while retaining algorithm identifiers in API strings."""
    extension = PurePosixPath(filename).suffix.lower()
    if extension == ".py":
        return _mask_python_docstrings(_remove_python_comments(source))
    return _remove_other_comments(source)


def _extract_transition_algorithms(files):
    by_file = {}
    for filename, source in sorted(files.items()):
        cleaned = _transition_source(filename, source)
        records = {}
        for algorithm, pattern in _TRANSITION_ALGORITHM_PATTERNS.items():
            matches = []
            for line_no, line in enumerate(cleaned.splitlines(), 1):
                if pattern.search(line):
                    matches.append({"line": line_no, "evidence": line.strip()[:240]})
            if matches:
                records[algorithm] = matches[:20]
        for algorithm, pattern in PQC_PATTERNS.items():
            matches = []
            for line_no, line in enumerate(cleaned.splitlines(), 1):
                for match in pattern.finditer(line):
                    matches.append({"line": line_no, "evidence": line.strip()[:240], "token": match.group(0)})
            if matches:
                records[algorithm] = matches[:20]
        for algorithm, pattern in LEGACY_PQC_PATTERNS.items():
            matches = []
            for line_no, line in enumerate(cleaned.splitlines(), 1):
                for match in pattern.finditer(line):
                    matches.append({"line": line_no, "evidence": line.strip()[:240], "token": match.group(0)})
            if matches:
                records[algorithm] = matches[:20]
        # A specific AES profile supersedes the generic family marker in the same file.
        if any(name.startswith("AES-") for name in records):
            records.pop("AES (unspecified profile)", None)
        by_file[filename] = records
    return by_file


def _is_pqc_transition_algorithm(name):
    return name in PQC_PATTERNS


def _classify_algorithm_transition(old_algorithm, new_algorithm):
    if _is_pqc_transition_algorithm(new_algorithm):
        return "CLASSICAL_TO_PQC_CANDIDATE" if old_algorithm in CLASSICAL or old_algorithm in {"RSA", "ECC"} else "ALGORITHM_TO_PQC_CANDIDATE"
    if old_algorithm.startswith("AES") and new_algorithm == "AES-256-GCM" and old_algorithm != "AES-256-GCM":
        return "CONVENTIONAL_HARDENING_CANDIDATE"
    return "ALGORITHM_REPLACEMENT_NOT_PQC"


def _build_algorithm_transition_ledger(before_files, after_files, before_file_meta, after_file_meta):
    before_algorithms = _extract_transition_algorithms(before_files)
    after_algorithms = _extract_transition_algorithms(after_files)
    before_names, after_names = set(before_files), set(after_files)
    pairs = [(name, name, "SAME_PATH") for name in sorted(before_names & after_names)]
    removed = set(before_names - after_names)
    added = set(after_names - before_names)
    # Pair only byte-identical renamed files. A rename is not treated as a migration.
    after_hashes = {}
    for name in sorted(added):
        after_hashes.setdefault(after_file_meta.get(name, {}).get("sha256"), []).append(name)
    for old in sorted(list(removed)):
        digest = before_file_meta.get(old, {}).get("sha256")
        candidates = after_hashes.get(digest, [])
        if digest and candidates:
            new = candidates.pop(0)
            pairs.append((old, new, "IDENTICAL_CONTENT_RENAME"))
            removed.discard(old)
            added.discard(new)

    entries = []
    for old_path, new_path, pair_type in pairs:
        old_records = before_algorithms.get(old_path, {})
        new_records = after_algorithms.get(new_path, {})
        old_set, new_set = set(old_records), set(new_records)
        retained = sorted(old_set & new_set)
        removed_algorithms = sorted(old_set - new_set)
        added_algorithms = sorted(new_set - old_set)
        transitions = []
        if removed_algorithms and added_algorithms:
            if len(removed_algorithms) == 1 and len(added_algorithms) == 1:
                old_alg, new_alg = removed_algorithms[0], added_algorithms[0]
                transitions.append({
                    "from": old_alg, "to": new_alg,
                    "classification": _classify_algorithm_transition(old_alg, new_alg),
                    "status": "CANDIDATE_REPLACEMENT_REQUIRES_REVIEW",
                    "before_evidence": old_records[old_alg], "after_evidence": new_records[new_alg],
                    "note": "Source-level co-occurrence in one file is a candidate transition, not proof of equivalent function, secure integration or successful remediation."
                })
            else:
                transitions.append({
                    "from": removed_algorithms, "to": added_algorithms,
                    "classification": "AMBIGUOUS_MULTI_ALGORITHM_CHANGE",
                    "status": "MANUAL_REVIEW_REQUIRED",
                    "before_evidence": {k: old_records[k] for k in removed_algorithms},
                    "after_evidence": {k: new_records[k] for k in added_algorithms},
                    "note": "Multiple algorithms changed in this file; Q-SHIELD does not infer one-to-one replacements."
                })
        elif removed_algorithms:
            transitions.append({
                "from": removed_algorithms, "to": [],
                "classification": "ALGORITHM_REMOVED_WITHOUT_DETECTED_REPLACEMENT",
                "status": "MANUAL_REVIEW_REQUIRED",
                "before_evidence": {k: old_records[k] for k in removed_algorithms},
                "after_evidence": {},
                "note": "No replacement algorithm was detected in the paired file. Absence of a detector match is not proof that cryptography was removed safely."
            })
        elif added_algorithms:
            transitions.append({
                "from": [], "to": added_algorithms,
                "classification": "NEW_ALGORITHM_DETECTED",
                "status": "REVIEW_NEW_ALGORITHM",
                "before_evidence": {},
                "after_evidence": {k: new_records[k] for k in added_algorithms},
                "note": "New source-level algorithm evidence; intended use and security properties require review."
            })
        entries.append({
            "before_file": old_path, "after_file": new_path, "file_pairing": pair_type,
            "file_status": "UNCHANGED_CONTENT_RENAMED" if pair_type == "IDENTICAL_CONTENT_RENAME" else ("MODIFIED" if before_files[old_path] != after_files[new_path] else "UNCHANGED"),
            "retained_algorithms": retained,
            "removed_algorithms": removed_algorithms,
            "added_algorithms": added_algorithms,
            "transitions": transitions,
            "before_evidence": {k: old_records[k] for k in old_set},
            "after_evidence": {k: new_records[k] for k in new_set},
        })
    for filename in sorted(removed):
        entries.append({"before_file": filename, "after_file": None, "file_pairing": "REMOVED_FILE",
                        "file_status": "FILE_REMOVED_REQUIRES_REVIEW", "retained_algorithms": [],
                        "removed_algorithms": sorted(before_algorithms.get(filename, {})), "added_algorithms": [],
                        "transitions": [{"from": sorted(before_algorithms.get(filename, {})), "to": [],
                                         "classification": "SOURCE_FILE_REMOVED", "status": "MANUAL_REVIEW_REQUIRED",
                                         "before_evidence": before_algorithms.get(filename, {}), "after_evidence": {},
                                         "note": "Cryptographic source file disappeared; no remediation is inferred."}]})
    for filename in sorted(added):
        entries.append({"before_file": None, "after_file": filename, "file_pairing": "ADDED_FILE",
                        "file_status": "NEW_FILE", "retained_algorithms": [], "removed_algorithms": [],
                        "added_algorithms": sorted(after_algorithms.get(filename, {})),
                        "transitions": [{"from": [], "to": sorted(after_algorithms.get(filename, {})),
                                         "classification": "NEW_SOURCE_FILE", "status": "REVIEW_NEW_SOURCE",
                                         "before_evidence": {}, "after_evidence": after_algorithms.get(filename, {}),
                                         "note": "New source file; algorithm evidence is not automatically linked to a removed file."}]})

    counts = Counter()
    for entry in entries:
        for transition in entry.get("transitions", []):
            counts[transition.get("classification", "UNKNOWN")] += 1
    return {
        "method": "PER_FILE_STATIC_SOURCE_EVIDENCE; comments and Python docstrings excluded; identical-content renames paired only as file identity hints",
        "entries": entries,
        "counts": dict(counts),
        "summary": {
            "files_with_algorithm_changes": sum(bool(x.get("transitions")) for x in entries),
            "retained_algorithm_file_pairs": sum(bool(x.get("retained_algorithms")) for x in entries),
            "transition_records": sum(len(x.get("transitions", [])) for x in entries),
            "classical_to_pqc_candidates": counts.get("CLASSICAL_TO_PQC_CANDIDATE", 0),
            "conventional_hardening_candidates": counts.get("CONVENTIONAL_HARDENING_CANDIDATE", 0),
            "ambiguous_changes": counts.get("AMBIGUOUS_MULTI_ALGORITHM_CHANGE", 0),
            "removed_without_replacement": counts.get("ALGORITHM_REMOVED_WITHOUT_DETECTED_REPLACEMENT", 0),
        },
        "limitations": [
            "Static lexical evidence does not establish runtime reachability, data flow, algorithm equivalence, secure parameter selection or application-level interoperability.",
            "A removed algorithm is not considered remediated solely because its source token disappeared.",
            "A PQC candidate is not a verified PQC implementation; consult the separate PQC verification results.",
            "Algorithms hidden behind wrappers, generated code, unsupported file types or dynamic loading may not be detected."
        ]
    }


def _compare(before, after, before_files, after_files, scans=(None, None)):
    comparison_started = time.perf_counter_ns()
    before_info = [x for x in before["findings"] if _is_informational_inventory(x)]
    after_info = [x for x in after["findings"] if _is_informational_inventory(x)]
    before_actionable = [
        x for x in before["findings"]
        if not _is_modern_algorithm_adoption(x) and not _is_informational_inventory(x)
    ]
    after_actionable = [
        x for x in after["findings"]
        if not _is_modern_algorithm_adoption(x) and not _is_informational_inventory(x)
    ]

    # Findings are reconciled using source evidence rather than treating a
    # filename/line/description tuple as the sole identity. Ambiguous cases are
    # retained for review and are not counted as remediation.
    finding_comparison = compare_findings(
        before_actionable,
        after_actionable,
        before_files=before_files,
        after_files=after_files,
    )
    resolved_items = finding_comparison["resolved"]
    remaining_items = finding_comparison["remaining"]
    new_items = finding_comparison["new"]
    review_items = finding_comparison["review_required"]

    modern_adoptions = []
    for filename, source in sorted(after_files.items()):
        for line_no, line in enumerate(source.splitlines(), 1):
            if re.search(r"(?:hashlib\.sha256|hashes\.SHA256)\s*\(", line, re.I) or re.search(r"(?:hash|hashAlgorithm)\s*=\s*['\"]SHA-256['\"]", line, re.I):
                context = "Password-storage context requires a password-hashing KDF review." if re.search(r"password|passwd|pwd", line, re.I) else "Modern digest configuration/API detected; confirm intended use and protocol compatibility."
                modern_adoptions.append({"file": filename, "line": line_no, "algorithm": "SHA-256", "classification": "MODERN_ALGORITHM_ADOPTED", "review_note": context})
            if re.search(r"AESGCM|AES[-_ ]?256[-_ ]?GCM", line, re.I):
                modern_adoptions.append({"file": filename, "line": line_no, "algorithm": "AES-256-GCM", "classification": "AUTHENTICATED_ENCRYPTION_ADOPTED", "review_note": "Verify unique nonce generation, authentication-tag handling, associated data and ciphertext format compatibility."})

    # Remediation is decided per cryptographic operation, not by whether a finding's
    # file name, description or signature disappeared (see remediation_verifier).
    remediation = verify_remediation(before_files, after_files, before_scan=scans[0], after_scan=scans[1])

    before_names, after_names = set(before_files), set(after_files)
    common = sorted(before_names & after_names)
    renamed = []
    removed = sorted(before_names - after_names)
    added = sorted(after_names - before_names)
    # Hash-based rename hints are informational only; finding reconciliation
    # separately uses the source-evidence matcher above.
    after_hash_map = {}
    for name in added:
        after_hash_map.setdefault(after["files"][name]["sha256"], []).append(name)
    for old in list(removed):
        candidates = after_hash_map.get(before["files"][old]["sha256"], [])
        if candidates:
            renamed.append({"from": old, "to": candidates.pop(0), "match": "identical SHA-256"})
            removed.remove(old)
            added.remove(renamed[-1]["to"])

    diffs = []
    for name in common:
        a, b = before_files[name], after_files[name]
        if a != b:
            udiff = list(difflib.unified_diff(a.splitlines(), b.splitlines(),
                       fromfile=f"before/{name}", tofile=f"after/{name}", lineterm=""))
            changed = sum(1 for line in udiff if line.startswith("+") and not line.startswith("+++"))
            deleted = sum(1 for line in udiff if line.startswith("-") and not line.startswith("---"))
            diffs.append({"file": name, "added_lines": changed, "removed_lines": deleted,
                          "diff": "\n".join(udiff)[:30000]})

    # An empty original finding set has no meaningful remediation denominator.
    before_total = len(before_actionable)
    after_total = len(after_actionable)
    resolved = len(resolved_items)
    effectiveness = round((resolved / before_total) * 100, 2) if before_total else None
    # A resolution rate alone can look favourable when an old algorithm is
    # replaced by another vulnerable algorithm. Report net count movement
    # separately; neither metric is a proof of remediation.
    net_finding_change = before_total - after_total
    net_finding_reduction = round((net_finding_change / before_total) * 100, 2) if before_total else None
    finding_counts = finding_comparison["counts"]
    finding_counts.update({
        "raw_scanner_before": len(before["findings"]),
        "raw_scanner_after": len(after["findings"]),
        "informational_before": len(before_info),
        "informational_after": len(after_info),
    })

    algorithm_transition_ledger = _build_algorithm_transition_ledger(
        before_files, after_files, before.get("files", {}), after.get("files", {})
    )

    return {
        "algorithm_transition_ledger": algorithm_transition_ledger,
        "findings": {
            "resolved": resolved_items,
            "remaining": remaining_items,
            "new": new_items,
            "review_required": review_items,
            "matched": finding_comparison["matched"],
            "informational": {"before": before_info, "after": after_info},
            "counts": finding_counts,
            "matching_method": finding_comparison["matching_method"],
            "matching_threshold": finding_comparison["matching_threshold"],
            "matching_limitations": finding_comparison["limitations"],
        },
        "files": {"common": len(common), "added": added, "removed": removed, "renamed_identical_hash": renamed},
        "code_diffs": diffs,
        "remediation_verification": remediation,
        "verified_remediation_rate_percent": (round(100 * remediation["remediated"] / remediation["actionable_before"], 2) if remediation["actionable_before"] else None),
        "migration_effectiveness_percent": effectiveness,
        "finding_resolution_rate_percent": effectiveness,
        "net_actionable_finding_change": net_finding_change,
        "net_actionable_finding_reduction_percent": net_finding_reduction,
        "modern_algorithm_adoptions": modern_adoptions,
        "conventional_hardening_count": len(modern_adoptions),
        "pqc_migration_status": (
            "PQC_API_CANDIDATE_UNVERIFIED" if any(x.get("classification") == "API_USAGE_CANDIDATE" for x in after.get("pqc_evidence", []))
            else "PQC_TOKEN_REFERENCE_ONLY" if after.get("pqc_evidence")
            else "LEGACY_PQC_ALIAS_REFERENCE_ONLY" if after.get("legacy_pqc_evidence")
            else "NO_PQC_EVIDENCE_DETECTED"
        ),
        "performance": {
            "comparison_total_ms": round((time.perf_counter_ns() - comparison_started) / 1_000_000, 4),
            "common_files_compared": len(common),
            "finding_pairs_considered": finding_comparison.get("candidate_pairs_evaluated", 0),
            "possible_finding_pairs": finding_comparison.get("possible_cross_product_pairs", 0),
        },
        "effectiveness_note": (
            "Findings no longer detected in retained source paths divided by original actionable findings. "
            "Exact and high-similarity source matches are retained; ambiguous same-algorithm cases and findings in removed or relocated source files require review and are not counted as resolved. "
            "This remains a static-analysis heuristic; a finding no longer detected by static analysis is not a verified vulnerability fix."
            if before_total else "Not applicable: the original project contained no actionable findings, so a remediation rate cannot be calculated."
        ),
    }

def _load_benchmarks():
    """
    Return historical benchmark observations from both supported storage models.

    Older Module 5 records are stored row-by-row in benchmark_results.
    The current comparative benchmark runner stores complete JSON reports in
    comparative_benchmark_runs. Normalize both formats for the comparison UI.
    """
    from database.db import get_db_connection

    conn = get_db_connection()
    try:
        benchmarks = []

        # Legacy Module 5 records (one row per algorithm/operation).
        legacy_rows = conn.execute("""
            SELECT algorithm, mode, operation, key_size, ciphertext_size,
                   execution_time, created_at
            FROM benchmark_results
            ORDER BY created_at DESC, id DESC
            LIMIT 200
        """).fetchall()

        for row in legacy_rows:
            item = dict(row)
            item.update({
                "source": "Module 5 historical record",
                "environment": None,
                "mean_ms": item.get("execution_time"),
                "median_ms": None,
                "p95_ms": None,
                "samples": None,
            })
            benchmarks.append(item)

        # Current comparative benchmark sessions (one JSON report per run).
        run_rows = conn.execute("""
            SELECT benchmark_id, repetitions, warmups, report_json, created_at
            FROM comparative_benchmark_runs
            ORDER BY created_at DESC, id DESC
            LIMIT 100
        """).fetchall()

        for row in run_rows:
            run = dict(row)
            try:
                report = json.loads(run["report_json"] or "{}")
            except (TypeError, json.JSONDecodeError):
                # Preserve the rest of the comparison if one historical report
                # is malformed, but do not fabricate measurements for it.
                continue

            for result in report.get("results", []):
                if not isinstance(result, dict):
                    continue
                sizes = result.get("sizes_bytes") or {}
                operations = result.get("operations") or {}
                for operation, stats in operations.items():
                    if not isinstance(stats, dict):
                        continue
                    benchmarks.append({
                        "algorithm": result.get("algorithm", "Unknown"),
                        "mode": result.get("family", "unspecified"),
                        "operation": operation,
                        "key_size": sizes.get("public_key"),
                        "ciphertext_size": sizes.get("ciphertext"),
                        "execution_time": stats.get("mean_ms"),
                        "mean_ms": stats.get("mean_ms"),
                        "median_ms": stats.get("median_ms"),
                        "p95_ms": stats.get("p95_ms"),
                        "samples": stats.get("samples", run.get("repetitions")),
                        "created_at": run.get("created_at"),
                        "benchmark_id": run.get("benchmark_id"),
                        "source": "Comparative benchmark session",
                        "standard": result.get("standard"),
                        "family": result.get("family"),
                        "environment": report.get("environment"),
                    })

        # Newest first. Keep all observations; do not collapse distinct runs
        # into one record because historical measurements are evidence.
        benchmarks.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        return benchmarks[:300]
    finally:
        conn.close()

def _build_pdf(report):
    from xml.sax.saxutils import escape
    output = io.BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm,
                            topMargin=16*mm, bottomMargin=16*mm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontSize=23,
                              leading=28, textColor=colors.HexColor("#12345A"), alignment=TA_CENTER))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], textColor=colors.HexColor("#176B87"),
                              spaceBefore=12, spaceAfter=7))
    styles.add(ParagraphStyle(name="SmallCode", fontName="Courier", fontSize=6.5, leading=8))
    styles.add(ParagraphStyle(name="SmallNote", parent=styles["BodyText"], fontSize=7.5, leading=9, textColor=colors.HexColor("#475569")))
    story = []
    story += [Spacer(1, 22*mm), Paragraph("Q-SHIELD", styles["CoverTitle"]),
              Paragraph("CLASSICAL vs POST-QUANTUM CRYPTOGRAPHY", styles["Heading2"]),
              Paragraph("Comparative Migration Audit Report", styles["Heading1"]),
              Spacer(1, 8*mm),
              Paragraph(f"Comparison ID: {escape(str(report['comparison_id']))}", styles["BodyText"]),
              Paragraph(f"Generated: {report['created_at']}", styles["BodyText"]),
              Paragraph(f"Original: {escape(str(report['before']['project_name']))}", styles["BodyText"]),
              Paragraph(f"Migrated: {escape(str(report['after']['project_name']))}", styles["BodyText"]),
              PageBreak()]
    story += [Paragraph("1. Executive Summary", styles["Section"])]
    f = report["comparison"]["findings"]["counts"]
    remediation = report["comparison"].get("remediation_verification", {})
    summary = [
        ["Metric", "Before", "After", "Change"],
        ["Source files", report["before"]["analysis"]["file_count"], report["after"]["analysis"]["file_count"],
         report["after"]["analysis"]["file_count"] - report["before"]["analysis"]["file_count"]],
        ["Scanner findings (raw occurrences)", f.get("raw_scanner_before", f["before"]), f.get("raw_scanner_after", f["after"]), f.get("raw_scanner_after", f["after"]) - f.get("raw_scanner_before", f["before"])],
        ["Unique actionable security finding signatures", f["before"], f["after"], f["after"] - f["before"]],
        ["Informational cryptographic API references", f.get("informational_before", 0), f.get("informational_after", 0), f.get("informational_after", 0) - f.get("informational_before", 0)],
        ["PQC readiness score", report["before"]["analysis"]["readiness"]["score"],
         report["after"]["analysis"]["readiness"]["score"],
         report["after"]["analysis"]["readiness"]["score"] - report["before"]["analysis"]["readiness"]["score"]],
        ["PQC algorithms detected", sum(report["before"]["analysis"]["pqc_algorithms"].values()),
         sum(report["after"]["analysis"]["pqc_algorithms"].values()), "—"],
        ["Not detected after migration (source-level)", f.get("before", 0), f.get("after", 0), f.get("resolved", 0)],
        ["Findings no longer detected (share)", "—", ("N/A" if report["comparison"].get("finding_resolution_rate_percent", report["comparison"]["migration_effectiveness_percent"]) is None else f"{report['comparison'].get('finding_resolution_rate_percent', report['comparison']['migration_effectiveness_percent'])}%"), "Source-level matching; not proof of a fix"],
        ["Verified remediation (per operation)", remediation.get("actionable_before", "—"), remediation.get("remediated", "—"), "N/A" if report["comparison"].get("verified_remediation_rate_percent") is None else f"{report['comparison']['verified_remediation_rate_percent']}%"],
        ["Net actionable finding reduction", f["before"], f["after"], f"{report['comparison'].get('net_actionable_finding_change', f['before'] - f['after']):+d} ({'N/A' if report['comparison'].get('net_actionable_finding_reduction_percent') is None else str(report['comparison']['net_actionable_finding_reduction_percent']) + '%'})"],
        ["Conventional hardening adoptions", "—", report["comparison"].get("conventional_hardening_count", 0), "Reported separately"],
        ["PQC migration evidence", "—", report["comparison"].get("pqc_migration_status", "NOT_ASSESSED"), "Not proof of implementation"],
    ]
    t = Table(summary, repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#12345A")),
        ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.HexColor("#CCD5E0")),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#F1F5F9")]),
        ("PADDING",(0,0),(-1,-1),7),("VALIGN",(0,0),(-1,-1),"MIDDLE")]))
    story += [t, Spacer(1,3*mm)]
    story += [Paragraph(
        "The finding resolution rate reports unmatched baseline findings only when their original source path remains present in the after-version archive. "
        "Findings associated with removed or relocated source paths are routed to manual review, not counted as resolved. "
        "Net actionable finding reduction is reported separately because a no-longer-detected finding may be accompanied by a newly introduced finding. "
        "Neither metric verifies a vulnerability fix or application-level security. Ambiguous matches remain subject to manual review.", styles["SmallNote"]
    ), Spacer(1,2*mm)]
    story += [Paragraph("1.1 Readiness Exposure Breakdown", styles["Section"])]
    before_ready = report["before"]["analysis"]["readiness"]
    after_ready = report["after"]["analysis"]["readiness"]
    readiness_rows = [["Category (weight)", "Before: operations / exposure", "After: operations / exposure"]]
    for key in dict.fromkeys([*before_ready.get("risk_breakdown", {}), *after_ready.get("risk_breakdown", {})]):
        old = before_ready.get("risk_breakdown", {}).get(key, {})
        new = after_ready.get("risk_breakdown", {}).get(key, {})
        readiness_rows.append([f"{(old or new).get('label', key)} ({(old or new).get('weight', '—')})",
                               f"{old.get('count', 0)} / {old.get('exposure', 0)}", f"{new.get('count', 0)} / {new.get('exposure', 0)}"])
    readiness_table = Table(readiness_rows, repeatRows=1)
    readiness_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#12345A")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), .3, colors.grey),
        ("FONTSIZE", (0,0), (-1,-1), 7),
        ("PADDING", (0,0), (-1,-1), 5),
    ]))
    story.append(readiness_table)
    story.append(Paragraph("The score decreases with every additional exposed operation and has no per-category cap, so a score change always reflects a change in counted operations.", styles["SmallNote"]))
    if remediation.get("operations"):
        story += [Paragraph("1.2 Remediation Verdict per Operation", styles["Section"])]
        verdict_rows = [["Verdict", "Operation before", "Explanation"]]
        for item in sorted(remediation["operations"], key=lambda x: (x["remediated"], x["verdict"]))[:60]:
            verdict_rows.append([Paragraph(escape(str(x)), styles["SmallNote"]) for x in (
                item["verdict"], f"{item['algorithm']} at {item['before']['file']}:{item['before']['line']}", item["explanation"])])
        verdict_table = Table(verdict_rows, repeatRows=1, colWidths=[32*mm, 72*mm, 74*mm])
        verdict_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#12345A")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("FONTSIZE",(0,0),(-1,0),7),("VALIGN",(0,0),(-1,-1),"TOP")]))
        story.append(verdict_table)
        if len(remediation["operations"]) > 60:
            story.append(Paragraph(f"{len(remediation['operations']) - 60} further operations are in the JSON evidence.", styles["SmallNote"]))
        story.append(Paragraph("Static evidence only: functional validation of the uploaded project was not run.", styles["SmallNote"]))
    for version_label, version_data in (("Before", report["before"]["analysis"]["readiness"]), ("After", report["after"]["analysis"]["readiness"])):
        if version_data.get("quantum_risk_warning"):
            story.append(Paragraph(f"<b>{version_label}:</b> {escape(str(version_data['quantum_risk_warning']))}", styles["BodyText"]))
    story += [Paragraph("2. Cryptographic Algorithm Inventory", styles["Section"])]
    keys = sorted(set(report["before"]["analysis"]["algorithms"]) | set(report["after"]["analysis"]["algorithms"]))
    rows = [["Algorithm","Before occurrences","After occurrences"]]
    for key in keys:
        rows.append([key, report["before"]["analysis"]["algorithms"].get(key,0),
                     report["after"]["analysis"]["algorithms"].get(key,0)])
    if len(rows) == 1: rows.append(["No algorithms detected",0,0])
    t = Table(rows, repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#176B87")),
        ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#F1F5F9")]),
        ("PADDING",(0,0),(-1,-1),6)]))
    story.append(t)
    story += [Paragraph("2.1 Post-Quantum Detection Evidence", styles["Section"])]
    pqc_evidence = report["after"]["analysis"].get("pqc_evidence", [])
    if pqc_evidence:
        evidence_rows = [["Algorithm", "File", "Line", "Evidence", "Status"]]
        for item in pqc_evidence[:60]:
            evidence_rows.append([str(item.get("algorithm", "—")), str(item.get("file", "—")),
                                  str(item.get("line", "—")), str(item.get("classification", "—")),
                                  str(item.get("verification", "UNVERIFIED"))])
        evidence_table = Table(evidence_rows, repeatRows=1)
        evidence_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#176B87")),
            ("TEXTCOLOR", (0,0), (-1,0), colors.white),
            ("GRID", (0,0), (-1,-1), .3, colors.grey),
            ("FONTSIZE", (0,0), (-1,-1), 7),
            ("PADDING", (0,0), (-1,-1), 5),
        ]))
        story.append(evidence_table)
    else:
        story.append(Paragraph("No PQC tokens were detected in supported application source/configuration files. Generated migration reports and README files are excluded from this analysis.", styles["BodyText"]))
    legacy_aliases = report["after"]["analysis"].get("legacy_pqc_evidence", [])
    if legacy_aliases:
        story.append(Paragraph("Legacy pre-standardization PQC names (not relabelled as current FIPS algorithms)", styles["Heading3"]))
        legacy_rows = [["Legacy name", "Token", "Source", "Line"]] + [
            [escape(str(x.get("algorithm"))), escape(str(x.get("token"))), escape(str(x.get("file"))), str(x.get("line"))]
            for x in legacy_aliases[:40]
        ]
        legacy_table = Table(legacy_rows, repeatRows=1)
        legacy_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#80613B")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("PADDING",(0,0),(-1,-1),5)]))
        story.append(legacy_table)
    story.append(Paragraph("Detection evidence is not proof of a correct PQC implementation. All standardized detections remain unverified pending review of API semantics, parameter sets, key handling, protocol integration and test evidence.", styles["BodyText"]))
    story += [Paragraph("2.2 Per-File Cryptographic Algorithm Transition Ledger", styles["Section"]) ]
    ledger = report["comparison"].get("algorithm_transition_ledger", {})
    ledger_rows = [["Before file", "After file", "Transition", "Classification / status"]]
    for entry in ledger.get("entries", []):
        transitions = entry.get("transitions", [])
        if not transitions and not entry.get("retained_algorithms"):
            continue
        if transitions:
            for transition in transitions:
                old_value = transition.get("from", [])
                new_value = transition.get("to", [])
                if isinstance(old_value, list): old_value = ", ".join(old_value)
                if isinstance(new_value, list): new_value = ", ".join(new_value)
                ledger_rows.append([
                    escape(str(entry.get("before_file") or "—")),
                    escape(str(entry.get("after_file") or "—")),
                    escape(f"{old_value or '—'} → {new_value or '—'}"),
                    escape(f"{transition.get('classification')} / {transition.get('status')}")
                ])
        else:
            ledger_rows.append([escape(str(entry.get("before_file") or "—")),
                                escape(str(entry.get("after_file") or "—")),
                                "Retained: " + escape(", ".join(entry.get("retained_algorithms", []))),
                                "RETAINED_ALGORITHM"])
    if len(ledger_rows) == 1:
        ledger_rows.append(["—", "—", "No source-level algorithm transition detected", "No transition"])
    ledger_table = Table(ledger_rows, repeatRows=1, colWidths=[42*mm, 42*mm, 48*mm, 48*mm])
    ledger_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#12345A")),
        ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),
        ("FONTSIZE",(0,0),(-1,-1),6.5),("PADDING",(0,0),(-1,-1),4),
        ("VALIGN",(0,0),(-1,-1),"TOP")]))
    story.append(ledger_table)
    story.append(Paragraph("Ledger summary: " + escape(json.dumps(ledger.get("summary", {}), sort_keys=True)), styles["SmallNote"]))
    story.append(Paragraph("Interpretation: transitions are static source candidates only. A classical-to-PQC candidate is not proof of correct PQC implementation. Removed algorithms, removed files, ambiguous multi-algorithm changes and new source files require review. Conventional hardening is reported separately and is not PQC migration.", styles["SmallNote"]))
    story += [Paragraph("2.3 Conventional Cryptographic Hardening", styles["Section"])]
    adoptions = report["comparison"].get("modern_algorithm_adoptions", [])
    if adoptions:
        adoption_rows = [["File", "Line", "Algorithm", "Review note"]]
        for item in adoptions[:50]:
            adoption_rows.append([str(item["file"]), str(item["line"]), item["algorithm"], item["review_note"]])
        adoption_table = Table(adoption_rows, repeatRows=1, colWidths=[42*mm, 12*mm, 25*mm, 95*mm])
        adoption_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#176B87")),
            ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),
            ("FONTSIZE",(0,0),(-1,-1),7),("PADDING",(0,0),(-1,-1),5),
            ("VALIGN",(0,0),(-1,-1),"TOP")]))
        story.append(adoption_table)
    else:
        story.append(Paragraph("No conventional hardening adoption was identified separately from security findings.", styles["BodyText"]))
    story.append(Paragraph("PQC migration status: " + escape(str(report["comparison"].get("pqc_migration_status", "NOT_ASSESSED"))) + ". A token or API-shaped reference is not proof of a correct PQC implementation.", styles["BodyText"]))
    verification = report.get("pqc_verification")
    if verification:
        story += [Paragraph("2.3 PQC Implementation Verification", styles["Section"])]
        story.append(Paragraph("Verification level: " + escape(str(verification.get("verification_level"))), styles["BodyText"]))
        checks = verification.get("source_checks", {})
        check_rows = [["Aggregate source indicator", "Detected in at least one file"]] + [[escape(k.replace("_", " ")), "PASS" if v else "NOT DETECTED"] for k, v in checks.items()]
        check_table = Table(check_rows, repeatRows=1)
        check_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#176B87")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("PADDING",(0,0),(-1,-1),5)]))
        story.append(check_table)
        story.append(Paragraph("Aggregate indicator results may be distributed across files; they are not proof of a coherent cryptographic workflow. Per-family workflow completeness is assessed within one source file.", styles["BodyText"]))
        family_results = verification.get("algorithm_verification", {})
        if family_results:
            family_rows = [["PQC family", "Static level", "Parameter sets", "Files matching required pattern set"]]
            for family, result in family_results.items():
                family_rows.append([
                    escape(str(family)),
                    escape(str(result.get("static_verification_level", "NOT_ASSESSED"))),
                    escape(", ".join(result.get("parameter_sets_detected", [])) or "Not identified"),
                    escape(", ".join(result.get("complete_workflow_files", [])) or "None"),
                ])
            family_table = Table(family_rows, repeatRows=1)
            family_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#176B87")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("PADDING",(0,0),(-1,-1),5)]))
            story.append(family_table)
        runtime = verification.get("runtime_self_test", {})
        story.append(Paragraph("Q-SHIELD provider self-test: " + escape(str(runtime.get("status", "NOT_RUN"))) + " — " + escape(str(runtime.get("detail", ""))), styles["BodyText"]))
        story.append(Paragraph(
            "Provider scope: " + escape(str(runtime.get("provider_scope", "NOT_RECORDED")))
            + "; cryptography version: " + escape(str(runtime.get("cryptography_version", "unknown")))
            + "; provider OpenSSL: " + escape(str(runtime.get("cryptography_openssl_version", "unknown")))
            + ". These results concern the Q-SHIELD server environment, not the uploaded application.",
            styles["BodyText"]
        ))
        provider_algorithms = runtime.get("algorithms", {})
        if provider_algorithms:
            provider_rows = [["Server provider algorithm", "Status", "Detail"]]
            for algorithm, result in provider_algorithms.items():
                provider_rows.append([escape(str(algorithm)), escape(str(result.get("status", "NOT_RUN"))), escape(str(result.get("detail", "")))])
            provider_table = Table(provider_rows, repeatRows=1, colWidths=[42*mm, 24*mm, 100*mm])
            provider_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#176B87")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("PADDING",(0,0),(-1,-1),5)]))
            story.append(provider_table)
        legacy_aliases = verification.get("legacy_aliases", [])
        if legacy_aliases:
            story.append(Paragraph("Legacy algorithm aliases (not treated as current FIPS names)", styles["Heading3"]))
            alias_rows = [["Legacy alias", "Token", "Source"]] + [
                [escape(str(x.get("alias"))), escape(str(x.get("token"))), escape(str(x.get("file")))]
                for x in legacy_aliases[:40]
            ]
            alias_table = Table(alias_rows, repeatRows=1)
            alias_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#80613B")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("PADDING",(0,0),(-1,-1),5)]))
            story.append(alias_table)
        story.append(Paragraph("Uploaded project source was statically inspected and never executed. Provider tests exercise Q-SHIELD's server cryptography installation only; they do not establish that the uploaded project uses these algorithms.", styles["BodyText"]))
    story += [Paragraph("3. Security Findings", styles["Section"])]
    rows = [["Finding status","Count"],["No longer detected (retained source path)",f["resolved"]],["Remaining",f["remaining"]],["Review required",f.get("review_required",0)],["New",f["new"]]]
    t=Table(rows, repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#12345A")),
        ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),
        ("PADDING",(0,0),(-1,-1),6)]))
    story.append(t)
    info_counts = f
    story.append(Paragraph(
        f"Informational cryptographic API references are reported separately and excluded from remediation effectiveness: "
        f"{info_counts.get('informational_before', 0)} before; {info_counts.get('informational_after', 0)} after. "
        "These entries indicate API presence for reviewer context and are not classified as vulnerabilities by themselves.",
        styles["BodyText"]
    ))
    for label, key in [("No longer detected in retained source path","resolved"),("Remaining","remaining"),("New","new")]:
        story.append(Paragraph(f"{label} findings (up to 40)", styles["Heading3"]))
        items=report["comparison"]["findings"][key][:40]
        if not items: story.append(Paragraph("None detected.", styles["BodyText"]))
        for item in items:
            detail = item.get("comparison_review_reason") or item.get("finding")
            story.append(Paragraph(
                f"{escape(str(item.get('file_name')))} : line {escape(str(item.get('line_number')))} — "
                f"{escape(str(item.get('algorithm')))} — {escape(str(detail))} ({escape(str(item.get('severity')))})",
                styles["BodyText"]))
    story.append(Paragraph("Review-required matches", styles["Heading3"]))
    review_items = report["comparison"]["findings"].get("review_required", [])[:40]
    if not review_items:
        story.append(Paragraph("None.", styles["BodyText"]))
    for pair in review_items:
        old = pair.get("before") or {}
        new = pair.get("after") or {}
        review_note = pair.get("review_reason") or pair.get("comparison_review_reason") or "Manual review is required before treating this finding as remediated."
        story.append(Paragraph(
            f"{escape(str(old.get('file_name')))} → {escape(str(new.get('file_name') or 'no matched after finding'))}: "
            f"{escape(str(pair.get('match_method')))}; {escape(str(review_note))}",
            styles["BodyText"]))
    story += [Paragraph("4. Source Code Changes", styles["Section"])]
    if not report["comparison"]["code_diffs"]:
        story.append(Paragraph("No common-path source changes were detected.", styles["BodyText"]))
    for diff in report["comparison"]["code_diffs"][:20]:
        story.append(Paragraph(f"{diff['file']} (+{diff['added_lines']} / -{diff['removed_lines']})", styles["Heading3"]))
        story.append(Preformatted(diff["diff"][:5000] or "No textual diff", styles["SmallCode"]))
    story += [Paragraph("5. Q-SHIELD Analysis Cost", styles["Section"])]
    execution = report.get("execution_metrics", {})
    before_perf = report.get("before", {}).get("analysis", {}).get("performance", {})
    after_perf = report.get("after", {}).get("analysis", {}).get("performance", {})
    comparison_perf = report.get("comparison", {}).get("performance", {})
    performance_rows = [
        ["Measurement", "Before", "After / comparison"],
        ["Project analysis total (ms)", before_perf.get("analysis_total_ms", "—"), after_perf.get("analysis_total_ms", "—")],
        ["Scanner detection (ms)", before_perf.get("scanner_detection_ms", "—"), after_perf.get("scanner_detection_ms", "—")],
        ["Inventory generation (ms)", before_perf.get("inventory_generation_ms", "—"), after_perf.get("inventory_generation_ms", "—")],
        ["Readiness scoring (ms)", before_perf.get("readiness_scoring_ms", "—"), after_perf.get("readiness_scoring_ms", "—")],
        ["Finding/file comparison (ms)", "—", comparison_perf.get("comparison_total_ms", "—")],
        ["ZIP validation (ms)", "—", execution.get("archive_validation_ms", "—")],
        ["Analysis total (ms)", "—", execution.get("analysis_total_ms", "—")],
        ["Peak traced Python heap (bytes)", "—", execution.get("python_heap_peak_bytes") or "not traced"],
        ["Process peak RSS (bytes)", "—", execution.get("process_peak_rss_bytes", "—")],
    ]
    perf_table = Table(performance_rows, repeatRows=1)
    perf_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#12345A")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("PADDING",(0,0),(-1,-1),5),("FONTSIZE",(0,0),(-1,-1),7)]))
    story.append(perf_table)
    story.append(Paragraph(escape(str(execution.get("memory_measurement_scope", "Memory scope not recorded."))), styles["BodyText"]))
    story += [Paragraph("6. Benchmark Evidence (Module 5)", styles["Section"])]
    benchmarks = report.get("benchmarks", [])
    if benchmarks:
        rows=[["Algorithm","Mode","Operation","Time (ms)","Samples","Environment"]]
        for b in benchmarks[:40]:
            env = b.get("environment") or {}
            env_label = " / ".join(str(env.get(key)) for key in ("processor", "operating_system", "cryptography_version") if env.get(key)) or "Not recorded"
            rows.append([str(b.get("algorithm") or "—"),str(b.get("mode") or "—"),
                         str(b.get("operation") or "—"),str(b.get("execution_time") or "—"),
                         str(b.get("samples") or "—"),env_label[:110]])
        t=Table(rows, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#176B87")),
            ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),
            ("FONTSIZE",(0,0),(-1,-1),7),("PADDING",(0,0),(-1,-1),4)]))
        story.append(t)
    else:
        story.append(Paragraph("No Module 5 benchmark records were available at report generation time. No benchmark values have been inferred.", styles["BodyText"]))
    story += [Paragraph("7. Methodology and Limitations", styles["Section"]),
        Paragraph("Both ZIP archives were independently scanned using the Q-SHIELD cryptographic scanner. Generated Q-SHIELD migration reports/readmes and common build/dependency output directories are excluded from source analysis, while remaining preserved in the uploaded evidence archives. PQC library identifiers are detected in supported source/configuration files and classified as token references or API-usage candidates; neither classification proves a correct implementation. File matching uses normalized relative paths; identical SHA-256 content can suggest a rename. Finding reconciliation uses normalized source-line evidence and high-similarity source matching without relying solely on filenames or finding descriptions. Ambiguous same-algorithm candidates are retained for manual review and are not counted as resolved. This remains a static-analysis heuristic and can be affected by scanner coverage and false positives.", styles["BodyText"]),
        Paragraph("The readiness values are comparative heuristic indicators, not NIST certification, formal compliance results or proof of quantum resistance. Algorithm presence does not establish correct implementation. PQC detections remain UNVERIFIED until a reviewer checks API semantics, parameter sets, key handling, protocol integration and test evidence. ML-KEM is a key-establishment mechanism; ML-DSA and SLH-DSA are signature schemes. AES remains symmetric cryptography. Benchmark records are historical Module 5 results and are not attributed to either uploaded ZIP unless independently linked.", styles["BodyText"])]
    doc.build(story)
    output.seek(0)
    return output

def _persist(report, before_bytes, after_bytes):
    """Persist comparison JSON/evidence first; PDF rendering is a non-blocking extra."""
    cid = report["comparison_id"]
    os.makedirs(STORE_DIR, exist_ok=True)
    report_path = os.path.join(STORE_DIR, cid + ".json")
    evidence_path = os.path.join(STORE_DIR, cid + "_evidence.zip")
    pdf_path = os.path.join(STORE_DIR, cid + ".pdf")

    # These two artifacts are the authoritative comparison record and uploaded evidence.
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)

    with zipfile.ZipFile(evidence_path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("comparison_report.json", json.dumps(report, indent=2, ensure_ascii=False))
        archive.writestr(
            "algorithm_transition_ledger.json",
            json.dumps(report.get("comparison", {}).get("algorithm_transition_ledger", {}), indent=2, ensure_ascii=False)
        )
        archive.writestr("original_project.zip", before_bytes)
        archive.writestr("migrated_project.zip", after_bytes)
        for index, diff in enumerate(report.get("comparison", {}).get("code_diffs", []), 1):
            safe_name = os.path.basename(str(diff.get("file", "source.diff")))
            archive.writestr(
                f"diffs/{index:03d}_{safe_name}.diff",
                str(diff.get("diff", ""))
            )

    artifact_warnings = []
    try:
        pdf = _build_pdf(report)
        with open(pdf_path, "wb") as handle:
            handle.write(pdf.getvalue())
    except Exception as exc:
        import logging
        logging.exception("Comparison saved, but PDF generation failed")
        artifact_warnings.append(
            "Comparison and evidence ZIP were saved, but PDF generation failed: "
            + type(exc).__name__ + ": " + str(exc)[:240]
        )

    try:
        from database.db import get_db_connection
        conn = get_db_connection()
        try:
            conn.execute("""
                INSERT OR REPLACE INTO comparison_jobs
                (comparison_id, before_name, after_name, before_sha256,
                 after_sha256, report_path, pdf_path, evidence_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                cid, report["before"]["project_name"], report["after"]["project_name"],
                report["before"]["archive_sha256"], report["after"]["archive_sha256"],
                report_path, pdf_path, evidence_path
            ))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        import logging
        logging.exception("Comparison artifacts saved, but SQLite history registration failed")

    return artifact_warnings


@comparison_bp.route("/api/comparison/analyze", methods=["POST"])
def analyze_comparison():
    if "before_file" not in request.files or "after_file" not in request.files:
        return jsonify({"error":"Upload both before_file and after_file ZIP archives."}),400
    before_upload=request.files["before_file"]; after_upload=request.files["after_file"]
    if not before_upload.filename.lower().endswith(".zip") or not after_upload.filename.lower().endswith(".zip"):
        return jsonify({"error":"Both uploads must be ZIP files."}),400
    stage = "reading uploaded ZIP archives"
    trace_started_here = False
    try:
        # Tracing every allocation slows the analysis severalfold, so it is opt-in; RSS is always recorded.
        if os.environ.get("QSHIELD_TRACE_HEAP") == "1" and not tracemalloc.is_tracing():
            tracemalloc.start()
            trace_started_here = True
        if tracemalloc.is_tracing():
            tracemalloc.reset_peak()
        analysis_started = time.perf_counter_ns()
        process_memory_before = _process_memory_snapshot()
        before_bytes=before_upload.read(); after_bytes=after_upload.read()
        archive_validation_started = time.perf_counter_ns()
        stage = "validating original ZIP archive"
        before_files, before_hash, before_size = _safe_read_zip(io.BytesIO(before_bytes))
        stage = "validating migrated ZIP archive"
        after_files, after_hash, after_size = _safe_read_zip(io.BytesIO(after_bytes))
        archive_validation_ms = round((time.perf_counter_ns() - archive_validation_started) / 1_000_000, 4)
        stage = "scanning original project"
        scan_started=time.perf_counter_ns(); before_scan=scan_detailed(before_files); before_scan_ms=(time.perf_counter_ns()-scan_started)/1_000_000
        before_analysis=_analyse(before_files, before_scan)
        stage = "scanning migrated project"
        scan_started=time.perf_counter_ns(); after_scan=scan_detailed(after_files, previous=before_scan); after_scan_ms=(time.perf_counter_ns()-scan_started)/1_000_000
        after_analysis=_analyse(after_files, after_scan)
        for analysis, elapsed in ((before_analysis, before_scan_ms), (after_analysis, after_scan_ms)):
            # The scan runs before _analyse so that its result can be shared with the verifier.
            for key in ("scanner_detection_ms", "analysis_total_ms"):
                analysis["performance"][key] = round(analysis["performance"][key] + elapsed, 4)
        stage = "comparing cryptographic findings and source changes"
        comparison=_compare(before_analysis,after_analysis,before_files,after_files,(before_scan,after_scan))
        current_heap_bytes, peak_heap_bytes = tracemalloc.get_traced_memory() if tracemalloc.is_tracing() else (None, None)
        process_memory_after = _process_memory_snapshot()
        execution_metrics = {
            "archive_validation_ms": archive_validation_ms,
            "before_analysis_ms": before_analysis.get("performance", {}).get("analysis_total_ms"),
            "after_analysis_ms": after_analysis.get("performance", {}).get("analysis_total_ms"),
            "comparison_ms": comparison.get("performance", {}).get("comparison_total_ms"),
            "analysis_total_ms": round((time.perf_counter_ns() - analysis_started) / 1_000_000, 4),
            "python_heap_peak_bytes": peak_heap_bytes,
            "python_heap_current_bytes": current_heap_bytes,
            "process_memory_before": process_memory_before,
            "process_memory_after": process_memory_after,
            "process_peak_rss_bytes": process_memory_after.get("peak_rss_bytes"),
            "memory_measurement_scope": "Python heap figures are recorded only when QSHIELD_TRACE_HEAP=1; process RSS is a process-wide snapshot/high-water mark and may include other work in the same server process.",
        }
        # Use the same source verifier for the initial comparison and the explicit
        # verification action. This prevents the status card from relying on a
        # narrower token-only heuristic while the Overview uses deeper checks.
        stage = "checking migrated PQC source evidence"
        pqc_verification = _verify_pqc_source(after_files, run_provider_self_test=False)
        report_status = pqc_verification.get("verification_level", "NO_SOURCE_EVIDENCE")
        if report_status == "STATIC_INTEGRATION_STRUCTURE_PRESENT":
            comparison["pqc_migration_status"] = "PQC_STATIC_INTEGRATION_STRUCTURE_PRESENT"
        elif report_status == "STATIC_KEM_OPERATION_PATTERN_PRESENT":
            comparison["pqc_migration_status"] = "PQC_STATIC_KEM_OPERATION_PATTERN_PRESENT"
        elif report_status == "STATIC_SIGNATURE_OPERATION_PATTERN_PRESENT":
            comparison["pqc_migration_status"] = "PQC_STATIC_SIGNATURE_OPERATION_PATTERN_PRESENT"
        elif report_status == "STATIC_SIGNATURE_INTEGRATION_PATTERN_PRESENT":
            comparison["pqc_migration_status"] = "PQC_STATIC_SIGNATURE_INTEGRATION_PATTERN_PRESENT"
        elif report_status == "PARTIAL_OR_TOKEN_ONLY":
            comparison["pqc_migration_status"] = "PQC_PARTIAL_OR_TOKEN_ONLY"
        elif report_status == "LEGACY_PQC_ALIAS_REFERENCE_ONLY":
            comparison["pqc_migration_status"] = "LEGACY_PQC_ALIAS_REFERENCE_ONLY"
        else:
            comparison["pqc_migration_status"] = "NO_PQC_EVIDENCE_DETECTED"
        report={
            "product":"Q-SHIELD","module":8,"comparison_id":str(uuid.uuid4()),
            "created_at":datetime.now(timezone.utc).isoformat(),
            "before":{"project_name":request.form.get("before_name") or before_upload.filename,
                      "filename":before_upload.filename,"archive_bytes":before_size,
                      "archive_sha256":before_hash,"analysis":before_analysis},
            "after":{"project_name":request.form.get("after_name") or after_upload.filename,
                     "filename":after_upload.filename,"archive_bytes":after_size,
                     "archive_sha256":after_hash,"analysis":after_analysis},
            "comparison":comparison,"pqc_verification":pqc_verification,"benchmarks":_load_benchmarks(),
            "execution_metrics":execution_metrics,
            "benchmark_note":"Module 5 historical benchmark records; not asserted to originate from these two uploaded projects."
        }
        stage = "saving comparison report and evidence"
        artifact_warnings = _persist(report,before_bytes,after_bytes)
        if trace_started_here and tracemalloc.is_tracing():
            tracemalloc.stop()
        return jsonify({"message":"Classical vs PQC comparison completed.","comparison_id":report["comparison_id"],
                        "artifact_warnings":artifact_warnings,
                        "summary":{"before_findings":before_analysis["total_findings"],
                                   "after_findings":after_analysis["total_findings"],
                                   "resolved":comparison["findings"]["counts"]["resolved"],
                                   "remaining":comparison["findings"]["counts"]["remaining"],
                                   "review_required":comparison["findings"]["counts"]["review_required"],
                                   "new":comparison["findings"]["counts"]["new"],
                                   "migration_effectiveness_percent":comparison["migration_effectiveness_percent"],
                                   "finding_resolution_rate_percent":comparison.get("finding_resolution_rate_percent"),
                                   "verified_remediation_rate_percent":comparison.get("verified_remediation_rate_percent"),
                                   "remediation_verification":{k:v for k,v in comparison["remediation_verification"].items() if k not in ("operations","introduced")},
                                   "net_actionable_finding_change":comparison.get("net_actionable_finding_change"),
                                   "net_actionable_finding_reduction_percent":comparison.get("net_actionable_finding_reduction_percent"),
                                   "before_readiness":before_analysis["readiness"],
                                   "after_readiness":after_analysis["readiness"],
                                   "before_pqc_algorithms":before_analysis["pqc_algorithms"],
                                   "after_pqc_algorithms":after_analysis["pqc_algorithms"],
                                   "conventional_hardening_count":comparison.get("conventional_hardening_count", 0),
                                   "algorithm_transition_ledger_summary":comparison.get("algorithm_transition_ledger", {}).get("summary", {}),
                                   "pqc_migration_status":comparison.get("pqc_migration_status", "NOT_ASSESSED"),
                                   "execution_metrics": execution_metrics,
                                   "before_performance": before_analysis.get("performance", {}),
                                   "after_performance": after_analysis.get("performance", {}),
                                   "comparison_performance": comparison.get("performance", {})},
                        "endpoints":{"report":f"/api/comparison/{report['comparison_id']}",
                                     "diff":f"/api/comparison/{report['comparison_id']}/diff",
                                     "pdf":f"/api/comparison/{report['comparison_id']}/pdf",
                                     "evidence":f"/api/comparison/{report['comparison_id']}/download"}}),201
    except ValueError as e:
        if trace_started_here and tracemalloc.is_tracing():
            tracemalloc.stop()
        return jsonify({"error":str(e)}),400
    except Exception as exc:
        if trace_started_here and tracemalloc.is_tracing():
            tracemalloc.stop()
        import logging
        logging.exception("Module 8 comparison failed during stage: %s", stage)
        return jsonify({
            "error": "Comparison failed during " + stage + ": "
                     + type(exc).__name__ + ": " + str(exc)[:350],
            "stage": stage,
            "hint": "Check the Flask terminal traceback for the full stack trace. Uploaded project code is never executed."
        }),500

def _get_report(cid):
    if not re.fullmatch(r"[0-9a-fA-F-]{36}",cid or ""): return None
    path=os.path.join(STORE_DIR,cid+".json")
    if not os.path.isfile(path): return None
    with open(path,encoding="utf-8") as f: return json.load(f)

@comparison_bp.route("/api/comparison/<comparison_id>",methods=["GET"])
def get_comparison(comparison_id):
    report=_get_report(comparison_id)
    return (jsonify(report),200) if report else (jsonify({"error":"Comparison not found"}),404)

@comparison_bp.route("/api/comparison/<comparison_id>/diff",methods=["GET"])
def get_comparison_diff(comparison_id):
    report=_get_report(comparison_id)
    if not report: return jsonify({"error":"Comparison not found"}),404
    return jsonify({"comparison_id":comparison_id,"code_diffs":report["comparison"]["code_diffs"],
                    "file_changes":report["comparison"]["files"]})

@comparison_bp.route("/api/comparison/<comparison_id>/pdf",methods=["GET"])
def download_comparison_pdf(comparison_id):
    report=_get_report(comparison_id)
    if not report: return jsonify({"error":"Comparison not found"}),404
    path=os.path.join(STORE_DIR,comparison_id+".pdf")
    return send_file(path,as_attachment=True,download_name="QSHIELD_Classical_vs_PQC_Report.pdf",mimetype="application/pdf")

@comparison_bp.route("/api/comparison/<comparison_id>/download",methods=["GET"])
def download_comparison_evidence(comparison_id):
    report=_get_report(comparison_id)
    if not report: return jsonify({"error":"Comparison not found"}),404
    path=os.path.join(STORE_DIR,comparison_id+"_evidence.zip")
    return send_file(path,as_attachment=True,download_name="QSHIELD_Comparison_Evidence.zip",mimetype="application/zip")

# ---------------------------------------------------------------------------
# Module 8.3 - source-level and functional PQC verification
# ---------------------------------------------------------------------------
def _provider_result(status, detail, **metrics):
    return {"status": status, "detail": detail, **metrics}


def _provider_test_mlkem():
    """Exercise the server's ML-KEM-768 -> HKDF -> AES-GCM provider path."""
    try:
        import os
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        recipient_private = MLKEM768PrivateKey.generate()
        recipient_public = recipient_private.public_key()
        sender_secret, kem_ciphertext = recipient_public.encapsulate()
        recipient_secret = recipient_private.decapsulate(kem_ciphertext)
        shared_match = sender_secret == recipient_secret
        if not shared_match:
            return _provider_result("FAIL", "ML-KEM-768 sender/recipient shared secrets differ.", shared_secret_match=False)

        salt = os.urandom(16)
        info = b"Q-SHIELD provider verification v2 / ML-KEM-768"
        key_sender = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(sender_secret)
        key_recipient = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(recipient_secret)
        nonce = os.urandom(12)
        aad = b"Q-SHIELD provider verification AAD"
        plaintext = b"Q-SHIELD provider ML-KEM/HKDF/AES-GCM test"
        ciphertext = AESGCM(key_sender).encrypt(nonce, plaintext, aad)
        recovered = AESGCM(key_recipient).decrypt(nonce, ciphertext, aad)
        if recovered != plaintext:
            return _provider_result("FAIL", "ML-KEM-derived AES-256-GCM round-trip did not recover the plaintext.", shared_secret_match=True, aes_gcm_round_trip=False)

        tampered = bytearray(ciphertext)
        tampered[-1] ^= 1
        tamper_rejected = False
        try:
            AESGCM(key_recipient).decrypt(nonce, bytes(tampered), aad)
        except InvalidTag:
            tamper_rejected = True
        if not tamper_rejected:
            return _provider_result("FAIL", "AES-256-GCM did not reject the modified authentication tag.", shared_secret_match=True, aes_gcm_round_trip=True, tamper_rejected=False)

        return _provider_result(
            "PASS",
            "Server provider passed ML-KEM-768 encapsulation/decapsulation, shared-secret equality, HKDF-SHA256, AES-256-GCM round-trip and tag-tamper rejection.",
            standard="FIPS 203", public_key_bytes=len(recipient_public.public_bytes_raw()),
            ciphertext_bytes=len(kem_ciphertext), shared_secret_bytes=len(sender_secret),
            shared_secret_match=True, aes_gcm_round_trip=True, tamper_rejected=True,
            private_key_disclosed=False, shared_secret_disclosed=False,
        )
    except (ImportError, AttributeError) as exc:
        return _provider_result("UNAVAILABLE", f"ML-KEM-768 provider API unavailable: {type(exc).__name__}.")
    except Exception as exc:
        from cryptography.exceptions import UnsupportedAlgorithm
        if isinstance(exc, UnsupportedAlgorithm):
            return _provider_result("UNAVAILABLE", "ML-KEM-768 is not supported by the active cryptography backend.")
        return _provider_result("FAIL", f"ML-KEM-768 provider test failed: {type(exc).__name__}.")


def _provider_test_mldsa():
    """Exercise ML-DSA-65 signing, verification and two negative cases."""
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        private_key = MLDSA65PrivateKey.generate()
        public_key = private_key.public_key()
        message = b"Q-SHIELD provider verification v2 / ML-DSA-65"
        context = b"qshield-provider-verification-v2"
        signature = private_key.sign(message, context=context)
        public_key.verify(signature, message, context=context)

        tampered_message_rejected = False
        try:
            public_key.verify(signature, message + b"-modified", context=context)
        except InvalidSignature:
            tampered_message_rejected = True

        altered_signature = bytearray(signature)
        altered_signature[len(altered_signature) // 2] ^= 1
        tampered_signature_rejected = False
        try:
            public_key.verify(bytes(altered_signature), message, context=context)
        except InvalidSignature:
            tampered_signature_rejected = True

        if not tampered_message_rejected or not tampered_signature_rejected:
            return _provider_result("FAIL", "ML-DSA-65 failed a negative signature-verification check.",
                                    tampered_message_rejected=tampered_message_rejected,
                                    tampered_signature_rejected=tampered_signature_rejected)
        public_bytes = public_key.public_bytes_raw()
        return _provider_result(
            "PASS", "Server provider passed ML-DSA-65 key generation, signing, verification and tampered-message/signature rejection.",
            standard="FIPS 204", public_key_bytes=len(public_bytes), signature_bytes=len(signature),
            signature_valid=True, tampered_message_rejected=True,
            tampered_signature_rejected=True, private_key_disclosed=False,
        )
    except (ImportError, AttributeError):
        return _provider_result("UNAVAILABLE", "ML-DSA-65 provider API is unavailable in the active cryptography installation.")
    except Exception as exc:
        try:
            from cryptography.exceptions import UnsupportedAlgorithm
            if isinstance(exc, UnsupportedAlgorithm):
                return _provider_result("UNAVAILABLE", "ML-DSA-65 is not supported by the active cryptography backend.")
        except Exception:
            pass
        return _provider_result("FAIL", f"ML-DSA-65 provider test failed: {type(exc).__name__}.")


def _provider_test_slhdsa():
    """Attempt an explicit SLH-DSA-SHA2-128s provider test when an API exists."""
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import slhdsa
        private_class = getattr(slhdsa, "SLHDSA_SHA2_128SPrivateKey", None)
        if private_class is None:
            return _provider_result("UNAVAILABLE", "The active cryptography provider does not expose SLH-DSA-SHA2-128s.")
        private_key = private_class.generate()
        public_key = private_key.public_key()
        message = b"Q-SHIELD provider verification v2 / SLH-DSA-SHA2-128s"
        signature = private_key.sign(message)
        public_key.verify(signature, message)
        tampered_message_rejected = False
        try:
            public_key.verify(signature, message + b"-modified")
        except InvalidSignature:
            tampered_message_rejected = True
        if not tampered_message_rejected:
            return _provider_result("FAIL", "SLH-DSA-SHA2-128s did not reject the modified message.")
        return _provider_result(
            "PASS", "Server provider passed SLH-DSA-SHA2-128s key generation, signing, verification and modified-message rejection.",
            standard="FIPS 205", signature_bytes=len(signature),
            tampered_message_rejected=True, private_key_disclosed=False,
        )
    except (ImportError, AttributeError):
        return _provider_result("UNAVAILABLE", "SLH-DSA provider API is not available in the active cryptography installation.")
    except Exception as exc:
        try:
            from cryptography.exceptions import UnsupportedAlgorithm
            if isinstance(exc, UnsupportedAlgorithm):
                return _provider_result("UNAVAILABLE", "SLH-DSA-SHA2-128s is not supported by the active cryptography backend.")
        except Exception:
            pass
        return _provider_result("FAIL", f"SLH-DSA provider test failed: {type(exc).__name__}.")


def _run_qshield_provider_self_test():
    """Test Q-SHIELD's server provider, not any uploaded application code."""
    import importlib.metadata
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        openssl_version = backend.openssl_version_text()
    except Exception:
        openssl_version = "unavailable"
    try:
        cryptography_version = importlib.metadata.version("cryptography")
    except Exception:
        cryptography_version = "unknown"

    algorithm_results = {
        "ML-KEM-768": _provider_test_mlkem(),
        "ML-DSA-65": _provider_test_mldsa(),
        "SLH-DSA-SHA2-128s": _provider_test_slhdsa(),
    }
    required = (algorithm_results["ML-KEM-768"], algorithm_results["ML-DSA-65"])
    if any(item["status"] == "FAIL" for item in algorithm_results.values()):
        overall = "FAIL"
    elif all(item["status"] == "PASS" for item in required):
        overall = "PASS" if algorithm_results["SLH-DSA-SHA2-128s"]["status"] == "PASS" else "PASS_WITH_LIMITATIONS"
    elif all(item["status"] == "UNAVAILABLE" for item in required) and not any(
        item["status"] == "PASS" for item in algorithm_results.values()
    ):
        overall = "UNAVAILABLE"
    else:
        overall = "PARTIAL"

    kem = algorithm_results["ML-KEM-768"]
    mldsa = algorithm_results["ML-DSA-65"]
    detail = (
        f"Server provider verification: ML-KEM-768={kem['status']}; "
        f"ML-DSA-65={mldsa['status']}; "
        f"SLH-DSA-SHA2-128s={algorithm_results['SLH-DSA-SHA2-128s']['status']}. "
        "These tests exercise Q-SHIELD's installed provider only; uploaded source was not executed."
    )
    return {
        "status": overall,
        "detail": detail,
        "provider_scope": "QSHIELD_SERVER_ENVIRONMENT_ONLY",
        "uploaded_application_executed": False,
        "cryptography_version": cryptography_version,
        "cryptography_openssl_version": openssl_version,
        "algorithms": algorithm_results,
        # Backward-compatible summary fields used by previous reports/UI.
        "shared_secret_match": kem.get("shared_secret_match"),
        "aes_gcm_round_trip": kem.get("aes_gcm_round_trip"),
        "tamper_rejected": kem.get("tamper_rejected"),
        "private_keys_disclosed": False,
        "shared_secrets_disclosed": False,
    }


def _family_patterns():
    return {
        "ML-KEM": {
            "provider": r"(?:MLKEM(?:512|768|1024)PrivateKey|pqcrypto\.kem\.ml_kem_\d+)",
            "key_generation": r"(?:MLKEM(?:512|768|1024)PrivateKey\s*\.\s*generate\s*\(|generate_keypair\s*\()",
            "public_key": r"(?:\.public_key\s*\(|generate_keypair\s*\()",
            "encapsulation": r"(?:\.encapsulate\s*\(|encap_secret|pqcrypto\.kem\.ml_kem_\d+\.encrypt\s*\()",
            "decapsulation": r"(?:\.decapsulate\s*\(|decap_secret|pqcrypto\.kem\.ml_kem_\d+\.decrypt\s*\()",
            "shared_secret_equality": r"(?:assert\s+[^\n]*(?:shared|secret)[^\n]*==[^\n]*(?:shared|secret)|(?:shared|secret)\w*\s*==\s*(?:shared|secret)\w*)",
            "hkdf_derivation": r"HKDF\s*\(.*?(?:SHA256|SHA_256)",
            "aead_encryption": r"AESGCM\s*\(.*?\.encrypt\s*\(",
            "aead_decryption": r"AESGCM\s*\(.*?\.decrypt\s*\(",
        },
        "ML-DSA": {
            "provider": r"(?:MLDSA(?:44|65|87)PrivateKey|pqcrypto\.sign\.ml_dsa_\d+)",
            "key_generation": r"(?:MLDSA(?:44|65|87)PrivateKey\s*\.\s*generate\s*\(|generate_keypair\s*\()",
            "public_key": r"(?:\.public_key\s*\(|generate_keypair\s*\()",
            "signing": r"(?:\.sign\s*\(|sign_message\s*\()",
            "verification": r"(?:\.verify\s*\(|verify_message\s*\(|verify_signature\s*\()",
            "negative_verification_case": r"(?:InvalidSignature|tamper(?:ed)?|corrupt(?:ed)?|bad_signature|invalid_signature)",
        },
        "SLH-DSA": {
            "provider": r"(?:SLHDSA_(?:SHA2|SHAKE)_(?:128|192|256)[SF]PrivateKey|pqcrypto\.sign\.slh_dsa_(?:sha2|shake)_(?:128|192|256)[sf])",
            "key_generation": r"(?:SLHDSA_(?:SHA2|SHAKE)_(?:128|192|256)[SF]PrivateKey\s*\.\s*generate\s*\(|generate_keypair\s*\()",
            "public_key": r"(?:\.public_key\s*\(|generate_keypair\s*\()",
            "signing": r"(?:\.sign\s*\(|sign_message\s*\()",
            "verification": r"(?:\.verify\s*\(|verify_message\s*\(|verify_signature\s*\()",
            "negative_verification_case": r"(?:InvalidSignature|tamper(?:ed)?|corrupt(?:ed)?|bad_signature|invalid_signature)",
        },
    }


def _pqc_parameter_sets(source):
    """Return explicit standardized parameter-set identifiers present in source."""
    found = {"ML-KEM": set(), "ML-DSA": set(), "SLH-DSA": set()}
    for match in re.finditer(r"\bML[\s_-]?KEM[\s_-]?(512|768|1024)\b|\bMLKEM(512|768|1024)PrivateKey\b", source, re.I):
        value = next((part for part in match.groups() if part), None)
        if value:
            found["ML-KEM"].add(f"ML-KEM-{value}")
    for match in re.finditer(r"\bML[\s_-]?DSA[\s_-]?(44|65|87)\b|\bMLDSA(44|65|87)PrivateKey\b", source, re.I):
        value = next((part for part in match.groups() if part), None)
        if value:
            found["ML-DSA"].add(f"ML-DSA-{value}")
    for match in re.finditer(r"SLH[\s_-]?DSA[\s_-]?(SHA2|SHAKE)[\s_-]?(128|192|256)[\s_-]?([SF])|SLHDSA_(SHA2|SHAKE)_(128|192|256)([SF])PrivateKey", source, re.I):
        groups = match.groups()
        family = groups[0] or groups[3]
        strength = groups[1] or groups[4]
        variant = groups[2] or groups[5]
        found["SLH-DSA"].add(f"SLH-DSA-{family.upper()}-{strength}{variant.lower()}")
    return {key: sorted(values) for key, values in found.items()}


def _pqc_source_checks_for_file(source, raw_source=None):
    """Conservative per-file checks; generic OQS constructors need an explicit family name."""
    patterns = _family_patterns()
    raw_source = raw_source if raw_source is not None else source
    checks = {}
    oqs_family_patterns = {
        "ML-KEM": r"oqs\.KeyEncapsulation\s*\(\s*['\"][^'\"]*ML[-_ ]?KEM",
        "ML-DSA": r"oqs\.Signature\s*\(\s*['\"][^'\"]*ML[-_ ]?DSA",
        "SLH-DSA": r"oqs\.Signature\s*\(\s*['\"][^'\"]*SLH[-_ ]?DSA",
    }
    for family, family_patterns in patterns.items():
        provider = bool(
            re.search(family_patterns["provider"], source, re.I | re.S)
            or re.search(oqs_family_patterns[family], raw_source, re.I | re.S)
        )
        for key, pattern in family_patterns.items():
            if key == "provider":
                checks[f"{family.lower().replace('-', '')}_provider"] = provider
            elif key in {"key_generation", "public_key", "encapsulation", "decapsulation", "shared_secret_equality", "hkdf_derivation", "aead_encryption", "aead_decryption", "signing", "verification", "negative_verification_case"}:
                detected = bool(re.search(pattern, source, re.I | re.S))
                # Do not count generic crypto calls as PQC evidence without a
                # provider/class/module identifier in this same source file.
                checks[f"{family.lower().replace('-', '')}_{key}"] = bool(provider and detected)
    return checks


def _mask_python_docstrings(source):
    """Blank Python module/class/function docstrings while preserving other literals.

    This allows an explicit OQS algorithm string passed to a constructor to remain
    available for family identification, while preventing explanatory docstrings
    from being counted as implementation evidence. If the source is syntactically
    invalid, the conservative fallback masks all string literals.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, TypeError):
        return _mask_strings(source, True)

    encoded = bytearray(source.encode("utf-8"))
    lines = source.splitlines(keepends=True)
    line_offsets = []
    offset = 0
    for line in lines:
        line_offsets.append(offset)
        offset += len(line.encode("utf-8"))

    scope_types = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    spans = []
    for node in ast.walk(tree):
        if not isinstance(node, scope_types):
            continue
        body = getattr(node, "body", None) or []
        if not body or not isinstance(body[0], ast.Expr):
            continue
        value = getattr(body[0], "value", None)
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            continue
        expression = body[0]
        start_line = getattr(expression, "lineno", None)
        end_line = getattr(expression, "end_lineno", None)
        start_col = getattr(expression, "col_offset", None)
        end_col = getattr(expression, "end_col_offset", None)
        if None in (start_line, end_line, start_col, end_col):
            continue
        if start_line < 1 or end_line < start_line or end_line > len(line_offsets):
            continue
        start = line_offsets[start_line - 1] + start_col
        end = line_offsets[end_line - 1] + end_col
        if 0 <= start <= end <= len(encoded):
            spans.append((start, end))

    for start, end in spans:
        for index in range(start, end):
            if encoded[index] not in (10, 13):
                encoded[index] = 32
    return encoded.decode("utf-8")


def _standard_family_token_pattern(family):
    """Match a standardized family identifier, never a generic OQS class name."""
    patterns = {
        "ML-KEM": r"\bML[\s_-]?KEM(?:[\s_-]?(?:512|768|1024))?\b|\bMLKEM(?:512|768|1024)PrivateKey\b|pqcrypto\.kem\.ml_kem_\d+",
        "ML-DSA": r"\bML[\s_-]?DSA(?:[\s_-]?(?:44|65|87))?\b|\bMLDSA(?:44|65|87)PrivateKey\b|pqcrypto\.sign\.ml_dsa_\d+",
        "SLH-DSA": r"\bSLH[\s_-]?DSA(?:[\s_-]?(?:SHA2|SHAKE)[\s_-]?(?:128|192|256)[\s_-]?[SF])?\b|SLHDSA_(?:SHA2|SHAKE)_(?:128|192|256)[SF]PrivateKey|pqcrypto\.sign\.slh_dsa_",
    }
    return patterns[family]


def _verify_pqc_source(files, run_provider_self_test=True):
    """Static per-file family checks plus a separate Q-SHIELD provider test.

    This function never imports or executes an uploaded module. A complete set
    of regular-expression matches is labelled STRUCTURAL PATTERN EVIDENCE only.
    """
    source_extensions = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".c", ".h", ".cpp", ".go", ".rs", ".php", ".cs"}
    inspected = {}
    raw_inspected = {}
    for filename, source in files.items():
        ext = PurePosixPath(filename).suffix.lower()
        lowered = filename.lower()
        if ext not in source_extensions or any(x in lowered for x in ("readme", "report", "changelog", "manifest")):
            continue
        if ext == ".py":
            raw_code = _mask_python_docstrings(_remove_python_comments(source))
            cleaned = _mask_strings(raw_code, True)
        else:
            raw_code = _remove_other_comments(source)
            cleaned = _mask_strings(raw_code, False)
        inspected[filename] = cleaned
        raw_inspected[filename] = raw_code

    per_file_checks = {
        filename: _pqc_source_checks_for_file(source, raw_inspected.get(filename, source))
        for filename, source in sorted(inspected.items())
    }
    check_names = list(_pqc_source_checks_for_file("").keys())
    checks = {key: any(file_checks.get(key, False) for file_checks in per_file_checks.values()) for key in check_names}

    family_defs = {
        "ML-KEM": {
            "required": ["mlkem_key_generation", "mlkem_public_key", "mlkem_encapsulation", "mlkem_decapsulation", "mlkem_shared_secret_equality"],
            "integrated": ["mlkem_key_generation", "mlkem_public_key", "mlkem_encapsulation", "mlkem_decapsulation", "mlkem_shared_secret_equality", "mlkem_hkdf_derivation", "mlkem_aead_encryption", "mlkem_aead_decryption"],
        },
        "ML-DSA": {
            "required": ["mldsa_key_generation", "mldsa_public_key", "mldsa_signing", "mldsa_verification"],
            "integrated": ["mldsa_key_generation", "mldsa_public_key", "mldsa_signing", "mldsa_verification", "mldsa_negative_verification_case"],
        },
        "SLH-DSA": {
            "required": ["slhdsa_key_generation", "slhdsa_public_key", "slhdsa_signing", "slhdsa_verification"],
            "integrated": ["slhdsa_key_generation", "slhdsa_public_key", "slhdsa_signing", "slhdsa_verification", "slhdsa_negative_verification_case"],
        },
    }
    algorithm_results = {}
    for family, definition in family_defs.items():
        prefix = family.lower().replace("-", "")
        family_files = {}
        parameter_sets = set()
        parameter_sets_by_file = {}
        for filename, source in inspected.items():
            file_checks = per_file_checks[filename]
            local_names = [name for name in definition["integrated"] if file_checks.get(name, False)]
            # Each family's operation checks must occur in one file; a report
            # cannot combine unrelated fragments from multiple files.
            if any(file_checks.get(name, False) for name in definition["required"]):
                family_files[filename] = {name: bool(file_checks.get(name, False)) for name in definition["integrated"]}
            file_parameter_sets = _pqc_parameter_sets(raw_inspected.get(filename, source))[family]
            if file_parameter_sets:
                parameter_sets_by_file[filename] = file_parameter_sets
                parameter_sets.update(file_parameter_sets)
        complete_files = [name for name, checks_for_file in family_files.items()
                          if all(checks_for_file.get(check, False) for check in definition["required"])]
        integrated_files = [name for name, checks_for_file in family_files.items()
                            if all(checks_for_file.get(check, False) for check in definition["integrated"])]
        evidence_files = sorted(family_files)
        if integrated_files:
            level = "STATIC_INTEGRATED_WORKFLOW_PATTERN_PRESENT"
        elif complete_files:
            level = "STATIC_OPERATION_WORKFLOW_PATTERN_PRESENT"
        elif evidence_files:
            level = "PARTIAL_OPERATION_PATTERN"
        else:
            # Also include identifier-only tokens that were found in the original code files.
            family_token = _standard_family_token_pattern(family)
            has_token = any(re.search(family_token, raw_inspected.get(filename, source), re.I) for filename, source in inspected.items())
            level = "STATIC_REFERENCE_ONLY" if has_token else "NO_SOURCE_EVIDENCE"
        algorithm_results[family] = {
            "static_verification_level": level,
            "parameter_sets_detected": sorted(parameter_sets),
            "parameter_sets_by_file": parameter_sets_by_file,
            "evidence_files": evidence_files,
            "complete_workflow_files": complete_files,
            "integrated_workflow_files": integrated_files,
            "checks_by_file": family_files,
            "required_checks": definition["required"],
            "integrated_checks": definition["integrated"],
            "runtime_application_verification": "NOT_PERFORMED",
        }

    evidence = []
    evidence_patterns = {
        # A generic OQS class or method name is not enough to attribute an
        # algorithm family. The explicit standardized identifier is required.
        "ML-KEM": r"MLKEM|ML[\s_-]?KEM|pqcrypto\.kem\.ml_kem",
        "ML-DSA": r"MLDSA|ML[\s_-]?DSA|pqcrypto\.sign\.ml_dsa",
        "SLH-DSA": r"SLHDSA|SLH[\s_-]?DSA|pqcrypto\.sign\.slh_dsa",
    }
    for filename, source in sorted(inspected.items()):
        for lineno, line in enumerate(source.splitlines(), 1):
            for family, pattern in evidence_patterns.items():
                if re.search(pattern, line, re.I):
                    evidence.append({"algorithm": family, "file": filename, "line": lineno,
                                     "evidence": line.strip()[:240], "verification": "UNVERIFIED_STATIC_SOURCE"})

    kem = algorithm_results["ML-KEM"]
    mldsa = algorithm_results["ML-DSA"]
    if kem["static_verification_level"] == "STATIC_INTEGRATED_WORKFLOW_PATTERN_PRESENT":
        top_level = "STATIC_INTEGRATION_STRUCTURE_PRESENT"
    elif kem["static_verification_level"] == "STATIC_OPERATION_WORKFLOW_PATTERN_PRESENT":
        top_level = "STATIC_KEM_OPERATION_PATTERN_PRESENT"
    elif any(algorithm_results[x]["static_verification_level"] == "STATIC_INTEGRATED_WORKFLOW_PATTERN_PRESENT" for x in ("ML-DSA", "SLH-DSA")):
        top_level = "STATIC_SIGNATURE_INTEGRATION_PATTERN_PRESENT"
    elif any(algorithm_results[x]["static_verification_level"] == "STATIC_OPERATION_WORKFLOW_PATTERN_PRESENT" for x in ("ML-DSA", "SLH-DSA")):
        top_level = "STATIC_SIGNATURE_OPERATION_PATTERN_PRESENT"
    elif evidence or any(x["static_verification_level"] == "STATIC_REFERENCE_ONLY" for x in algorithm_results.values()):
        top_level = "PARTIAL_OR_TOKEN_ONLY"
    elif _collect_legacy_pqc_aliases(inspected):
        top_level = "LEGACY_PQC_ALIAS_REFERENCE_ONLY"
    else:
        top_level = "NO_SOURCE_EVIDENCE"

    runtime = (_run_qshield_provider_self_test() if run_provider_self_test else {
        "status": "NOT_RUN",
        "detail": "Provider self-test was not run during static comparison; use the explicit verification action to run it.",
        "algorithms": {},
        "uploaded_application_executed": False,
    })
    return {
        "verification_level": top_level,
        "verification_scope": "STATIC_SOURCE_PATTERN_ANALYSIS_ONLY",
        "source_checks_scope": "AGGREGATE_INDICATORS_ACROSS_FILES; workflow completeness is evaluated within one source file per algorithm family",
        "uploaded_application_executed": False,
        "application_runtime_verification": "NOT_PERFORMED",
        "algorithm_verification": algorithm_results,
        "source_checks": checks,
        "source_checks_by_file": per_file_checks,
        "source_checks_passed": sum(1 for value in checks.values() if value),
        "source_checks_total": len(checks),
        "source_evidence": evidence,
        "legacy_aliases": _collect_legacy_pqc_aliases(inspected),
        "runtime_self_test": runtime,
        "classical_residuals": {
            "RSA": bool(re.search(r"\bRSA\b|rsa\.", "\n".join(inspected.values()), re.I)),
            "ECC_ECDH_ECDSA": bool(re.search(r"ECDH|ECDSA|EllipticCurve|ec\.", "\n".join(inspected.values()), re.I)),
        },
        "limitations": [
            "Uploaded source is statically inspected and never executed.",
            "Source checks are evaluated per file, but they do not establish data flow, reachability or that calls execute in one application path.",
            "Q-SHIELD provider tests exercise the server's installed cryptography provider only; they do not test the uploaded application.",
            "Static source patterns are not proof of correct protocol design, interoperability, key management or production security.",
            "SLH-DSA provider testing is reported unavailable when the installed provider exposes no supported SLH-DSA API.",
        ],
    }


def _collect_legacy_pqc_aliases(inspected):
    aliases = []
    patterns = {
        "Kyber (pre-standardization)": r"\bKyber(?:[-_ ]?(?:512|768|1024))?\b",
        "Dilithium (pre-standardization)": r"\bDilithium(?:[-_ ]?(?:2|3|5))?\b",
        "SPHINCS+ (pre-standardization)": r"\bSPHINCS(?:[+_-]?PLUS)?\b",
    }
    for filename, source in sorted(inspected.items()):
        for label, pattern in patterns.items():
            for match in re.finditer(pattern, source, re.I):
                aliases.append({"alias": label, "token": match.group(0), "file": filename,
                                "classification": "LEGACY_ALIAS_REFERENCE_ONLY",
                                "note": "Not relabelled as a current FIPS standardized algorithm."})
    return aliases

@comparison_bp.route("/api/comparison/<comparison_id>/verify-pqc", methods=["POST", "GET"])
def verify_comparison_pqc(comparison_id):
    report = _get_report(comparison_id)
    if not report:
        return jsonify({"error": "Comparison not found. Re-run the before/after comparison and try again."}), 404

    evidence_path = os.path.join(STORE_DIR, comparison_id + "_evidence.zip")
    if not os.path.isfile(evidence_path):
        return jsonify({"error": "The saved comparison evidence archive is missing. Re-run the comparison to recreate it."}), 404

    try:
        with zipfile.ZipFile(evidence_path, "r") as archive:
            required = {"migrated_project.zip"}
            missing = required.difference(archive.namelist())
            if missing:
                return jsonify({"error": "Comparison evidence is incomplete; migrated_project.zip is missing. Re-run comparison."}), 409
            after_bytes = archive.read("migrated_project.zip")

        after_files, _, _ = _safe_read_zip(io.BytesIO(after_bytes))
        if not isinstance(after_files, dict) or not after_files:
            return jsonify({"error": "No supported source files were found in the saved migrated archive."}), 422

        # Uploaded application code is only inspected as text. The optional provider
        # test exercises Q-SHIELD's own installed library and is isolated from the app.
        verification = _verify_pqc_source(after_files, run_provider_self_test=True)
        report["pqc_verification"] = verification
        report.setdefault("comparison", {})
        runtime_status = verification.get("runtime_self_test", {}).get("status", "NOT_RUN")
        level = verification.get("verification_level", "NO_SOURCE_EVIDENCE")
        if level == "STATIC_INTEGRATION_STRUCTURE_PRESENT":
            status = "PQC_STATIC_KEM_AEAD_INTEGRATION_PATTERN_PROVIDER_" + str(runtime_status)
        elif level == "STATIC_KEM_OPERATION_PATTERN_PRESENT":
            status = "PQC_STATIC_KEM_OPERATION_PATTERN_PROVIDER_" + str(runtime_status)
        elif level == "STATIC_SIGNATURE_OPERATION_PATTERN_PRESENT":
            status = "PQC_STATIC_SIGNATURE_OPERATION_PATTERN_PROVIDER_" + str(runtime_status)
        elif level == "STATIC_SIGNATURE_INTEGRATION_PATTERN_PRESENT":
            status = "PQC_STATIC_SIGNATURE_INTEGRATION_PATTERN_PROVIDER_" + str(runtime_status)
        elif level == "LEGACY_PQC_ALIAS_REFERENCE_ONLY":
            status = "LEGACY_PQC_ALIAS_REFERENCE_ONLY_PROVIDER_" + str(runtime_status)
        elif level == "PARTIAL_OR_TOKEN_ONLY":
            status = "PQC_PARTIAL_OR_TOKEN_ONLY_PROVIDER_" + str(runtime_status)
        elif verification.get("legacy_aliases"):
            status = "LEGACY_PQC_ALIAS_REFERENCE_ONLY_PROVIDER_" + str(runtime_status)
        else:
            status = "NO_PQC_EVIDENCE_DETECTED_PROVIDER_" + str(runtime_status)
        report["comparison"]["pqc_migration_status"] = status

        # Annotate only with per-file, per-family structural evidence. Never use
        # a global OR across files to imply that one file implements a workflow.
        family_results = verification.get("algorithm_verification", {})
        for item in report.get("after", {}).get("analysis", {}).get("pqc_evidence", []):
            family = item.get("algorithm")
            file_name = item.get("file")
            family_result = family_results.get(family, {})
            file_checks = family_result.get("checks_by_file", {}).get(file_name, {})
            complete = bool(file_checks) and all(
                file_checks.get(check, False) for check in family_result.get("required_checks", [])
            )
            if complete:
                item["verification"] = "STATIC_OPERATION_PATTERN_SET_PRESENT"
                item["classification"] = "STATIC_PATTERN_CHECKS_COMPLETE"
                item["note"] = (
                    f"A complete set of {family} operation patterns was detected in this source file. "
                    "This is static evidence only; uploaded application code was not executed."
                )
            else:
                item["verification"] = "UNVERIFIED_STATIC_SOURCE"
                item["classification"] = "STATIC_REFERENCE_OR_PARTIAL_PATTERN"
                item["note"] = "The source reference or partial API pattern is not a complete verified cryptographic workflow."

        # Save the authoritative JSON first. PDF/evidence refresh is secondary: a
        # report-rendering issue must not turn successful source verification into HTTP 500.
        report_path = os.path.join(STORE_DIR, comparison_id + ".json")
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)

        artifact_warnings = []
        try:
            pdf = _build_pdf(report)
            with open(os.path.join(STORE_DIR, comparison_id + ".pdf"), "wb") as handle:
                handle.write(pdf.getvalue())
        except Exception as exc:
            import logging
            logging.exception("PQC verification succeeded but comparison PDF refresh failed")
            artifact_warnings.append("Verification saved, but PDF refresh failed: " + type(exc).__name__)

        try:
            before_bytes = None
            with zipfile.ZipFile(evidence_path, "r") as archive:
                if "original_project.zip" in archive.namelist():
                    before_bytes = archive.read("original_project.zip")
            if before_bytes is not None:
                temp_path = evidence_path + ".tmp"
                with zipfile.ZipFile(temp_path, "w", zipfile.ZIP_DEFLATED) as out:
                    out.writestr("comparison_report.json", json.dumps(report, indent=2))
                    out.writestr("original_project.zip", before_bytes)
                    out.writestr("migrated_project.zip", after_bytes)
                    for index, item in enumerate(report.get("comparison", {}).get("code_diffs", []), 1):
                        out.writestr("diffs/" + str(index).zfill(3) + "_" + os.path.basename(item.get("file", "source.diff")) + ".diff", item.get("diff", ""))
                os.replace(temp_path, evidence_path)
        except Exception as exc:
            import logging
            logging.exception("PQC verification succeeded but evidence ZIP refresh failed")
            artifact_warnings.append("Verification saved, but evidence ZIP refresh failed: " + type(exc).__name__)

        return jsonify({
            "comparison_id": comparison_id,
            "pqc_verification": verification,
            "pqc_migration_status": status,
            "artifact_warnings": artifact_warnings,
            "pdf_endpoint": f"/api/comparison/{comparison_id}/pdf"
        }), 200
    except (zipfile.BadZipFile, KeyError, ValueError) as exc:
        import logging
        logging.exception("Invalid saved comparison evidence during PQC verification")
        return jsonify({"error": "Could not read saved comparison evidence: " + str(exc)}), 422
    except Exception as exc:
        import logging
        logging.exception("PQC verification failed")
        return jsonify({
            "error": "PQC verification failed: " + type(exc).__name__ + ": " + str(exc)[:300],
            "hint": "Check the Flask terminal traceback. The uploaded application was not executed."
        }), 500


# ---------------------------------------------------------------------------
# Module 8.2 - explicit, narrowly-scoped PQC migration demonstrator
# ---------------------------------------------------------------------------
PQC_DEMO_PYTHON = '''"""Q-SHIELD ML-KEM-768 + HKDF-SHA256 + AES-256-GCM demonstration.

ML-KEM-768 key establishment follows NIST FIPS 203. AES-GCM is symmetric
authenticated encryption; it is not a post-quantum algorithm. This example
is educational and is not a complete application protocol.
"""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Receiver creates an ML-KEM-768 key pair.
recipient_private_key = MLKEM768PrivateKey.generate()
recipient_public_key = recipient_private_key.public_key()

# Sender establishes a shared secret using encapsulation.
shared_secret_sender, kem_ciphertext = recipient_public_key.encapsulate()

# Receiver obtains the same secret using decapsulation.
shared_secret_recipient = recipient_private_key.decapsulate(kem_ciphertext)
assert shared_secret_sender == shared_secret_recipient

# Derive an independent 256-bit AES key from the KEM shared secret.
salt = os.urandom(16)
aead_key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=salt,
    info=b"Q-SHIELD ML-KEM-768 demo v1",
).derive(shared_secret_sender)

# Encrypt and authenticate a sample message using AES-256-GCM.
nonce = os.urandom(12)
associated_data = b"Q-SHIELD demo metadata v1"
plaintext = b"Q-SHIELD post-quantum migration demonstration"
aesgcm = AESGCM(aead_key)
ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
recovered = aesgcm.decrypt(nonce, ciphertext, associated_data)
assert recovered == plaintext

print("ML-KEM-768 key generation: PASS")
print("ML-KEM-768 encapsulation/decapsulation: PASS")
print("Shared-secret equality: PASS")
print("HKDF-SHA256 key derivation: PASS")
print("AES-256-GCM authenticated encryption/decryption: PASS")
print(f"ML-KEM ciphertext bytes: {len(kem_ciphertext)}")
print(f"AES-GCM ciphertext bytes (including tag): {len(ciphertext)}")
print(f"Recovered plaintext matches: {recovered == plaintext}")
'''


@comparison_bp.route("/api/comparison/pqc-migrate", methods=["POST"])
def create_pqc_migration_demo():
    """Transform only a clearly demonstrative, unused Python ECDH stub.

    Real ECDH exchange flows and RSA/signature flows are not rewritten; they
    receive manual migration actions because safe migration needs protocol context.
    """
    upload = request.files.get("file")
    if upload is None or not upload.filename or not upload.filename.lower().endswith(".zip"):
        return jsonify({"error": "Upload a classical project ZIP using multipart field 'file'."}), 400
    try:
        raw = upload.read()
        _safe_read_zip(io.BytesIO(raw))  # validate limits, paths, symlinks and source content
        archive_hash = hashlib.sha256(raw).hexdigest()
        with zipfile.ZipFile(io.BytesIO(raw)) as source_zip:
            all_entries = [(info, source_zip.read(info)) for info in source_zip.infolist() if not info.is_dir()]
        output = io.BytesIO()
        modified = []
        manual = []
        transformed = False
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target_zip:
            for info, data in all_entries:
                path = info.filename.replace("\\", "/")
                if path.lower().endswith(".py"):
                    try:
                        text = data.decode("utf-8")
                    except UnicodeDecodeError:
                        text = None
                    if text is not None:
                        has_ecdh_demo = bool(
                            re.search(r"ec\.ECDH\s*\(\)", text)
                            and re.search(r"ec\.generate_private_key", text)
                        )
                        performs_exchange = bool(re.search(r"\.exchange\s*\(", text))
                        is_demo = bool(re.search(r"demo|test|example", path + " " + text, re.I))
                        if has_ecdh_demo and not performs_exchange and is_demo and not transformed:
                            data = PQC_DEMO_PYTHON.encode("utf-8")
                            modified.append({
                                "file": path,
                                "from": "Unused ECDH demonstration stub",
                                "to": "ML-KEM-768 + HKDF-SHA256 + AES-256-GCM demonstration with shared-secret and plaintext round-trip assertions",
                                "status": "TRANSFORMED_DEMO",
                                "note": "Only the non-operational demo stub was replaced; no live exchange protocol was rewritten."
                            })
                            transformed = True
                        elif re.search(r"ec\.ECDH|ec\.generate_private_key|rsa\.generate_private_key|ECDSA|RSA", text, re.I):
                            manual.append({
                                "file": path,
                                "status": "MANUAL_MIGRATION_REQUIRED",
                                "reason": "Real key agreement, RSA encryption or signature semantics require protocol-aware redesign; source was not rewritten."
                            })
                target_zip.writestr(info, data)
            report = {
                "product": "Q-SHIELD", "module": "8.3", "profile": "Python ECDH demo to ML-KEM-768 + HKDF-SHA256 + AES-256-GCM",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "original_archive_sha256": archive_hash,
                "modified_files": modified,
                "manual_migration_actions": manual,
                "pqc_status": "ML-KEM-768_DEMO_SCAFFOLD_ADDED" if transformed else "MANUAL_MIGRATION_REQUIRED",
                "pqc_algorithm": "ML-KEM-768 (NIST FIPS 203)",
                "syntax_validation": "Python source template is AST-validated by the Q-SHIELD test harness; execute only in a controlled test environment with a compatible cryptography release.",
                "limitations": [
                    "Only a demonstrative Python ECDH stub with no exchange() call is transformed.",
                    "RSA encryption and RSA/ECDSA signatures are not automatically converted.",
                    "ML-KEM is key establishment, not a digital-signature replacement.",
                    "AES-256-GCM is symmetric authenticated encryption and is not a PQC algorithm.",
                    "The generated demo requires cryptography>=50.0.0 with ML-KEM support.",
                    "This is not a production protocol or a claim of complete application PQC migration.",
                    "The generated demo includes ML-KEM key establishment, HKDF-SHA256, and AES-256-GCM authenticated encryption/decryption; verify the source and run it only in a controlled environment."
                ]
            }
            target_zip.writestr("QSHIELD_PQC_MIGRATION_REPORT.json", json.dumps(report, indent=2))
            target_zip.writestr("QSHIELD_PQC_MIGRATION_README.md", "# Q-SHIELD PQC migration output\n\nThis package contains a narrowly-scoped ML-KEM-768 + HKDF-SHA256 + AES-256-GCM demonstration migration. The demo verifies ML-KEM shared-secret equality and AES-GCM plaintext round-trip. AES-GCM is conventional authenticated encryption, not a PQC algorithm. Review QSHIELD_PQC_MIGRATION_REPORT.json. Install a compatible cryptography release (>=50.0.0), run the demo in an isolated test environment, and complete protocol, key-management, interoperability and security reviews before production use.\n")
        output.seek(0)
        job_id = str(uuid.uuid4())
        base = os.path.join(STORE_DIR, "pqc_migrations")
        os.makedirs(base, exist_ok=True)
        with open(os.path.join(base, job_id + ".zip"), "wb") as handle:
            handle.write(output.getvalue())
        with open(os.path.join(base, job_id + ".json"), "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
        return jsonify({
            "message": "PQC migration package generated.", "job_id": job_id, "report": report,
            "download_endpoint": f"/api/comparison/pqc-migrate/{job_id}/download",
            "report_endpoint": f"/api/comparison/pqc-migrate/{job_id}/report"
        }), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        import logging
        logging.exception("PQC migration generation failed")
        return jsonify({"error": "PQC migration failed. Check backend logs."}), 500


@comparison_bp.route("/api/comparison/pqc-migrate/<job_id>/report", methods=["GET"])
def get_pqc_migration_report(job_id):
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", job_id or ""):
        return jsonify({"error": "Invalid migration job ID."}), 400
    path = os.path.join(STORE_DIR, "pqc_migrations", job_id + ".json")
    if not os.path.isfile(path):
        return jsonify({"error": "PQC migration job not found."}), 404
    with open(path, encoding="utf-8") as handle:
        return jsonify(json.load(handle))


@comparison_bp.route("/api/comparison/pqc-migrate/<job_id>/download", methods=["GET"])
def download_pqc_migration(job_id):
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", job_id or ""):
        return jsonify({"error": "Invalid migration job ID."}), 400
    path = os.path.join(STORE_DIR, "pqc_migrations", job_id + ".zip")
    if not os.path.isfile(path):
        return jsonify({"error": "PQC migration package not found."}), 404
    return send_file(path, as_attachment=True, download_name="QSHIELD_PQC_Migrated_Project.zip", mimetype="application/zip")
