"""Static-scan independent public project source trees with Q-SHIELD's detector.

Run from the Q-SHIELD backend directory, after setting PYTHONPATH to that
folder. Example:
  python tools/evaluate_external_projects.py \
    --project "pyca_cryptography=../independent_projects/pyca-cryptography/src/cryptography" \
    --project "golang_xcrypto=../independent_projects/golang-crypto" \
    --project "libsodium=../independent_projects/libsodium-1.0.21/src/libsodium" \
    --output evaluation/experiment_runs/external_projects_scan.json

This script scans source files only. It never imports or executes scanned code.
It does not compute precision/recall because the external repositories have not
been independently annotated with ground truth.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
import tracemalloc
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from scanner.crypto_detector import scan_file, SUPPORTED_EXTENSIONS

TOOL_VERSION = "1.0.0"
DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".venv", "venv", "node_modules", "vendor", "build",
    "dist", "target", "out", "bin", "obj", "coverage", "site-packages",
    "testdata", "docs", "doc", "documentation", "examples", "example",
}


def parse_project(value: str) -> tuple[str, Path]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("Project must be NAME=PATH")
    name, raw_path = value.split("=", 1)
    name = name.strip()
    path = Path(raw_path.strip()).expanduser().resolve()
    if not name:
        raise argparse.ArgumentTypeError("Project name cannot be empty")
    if not path.exists() or not path.is_dir():
        raise argparse.ArgumentTypeError(f"Project path is not a directory: {path}")
    return name, path


def iter_source_files(root: Path, max_files: int, max_file_bytes: int,
                      max_total_bytes: int):
    candidates = []
    skipped_extension = skipped_excluded = skipped_large = 0
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in DEFAULT_EXCLUDED_DIRS and not d.startswith("."))
        for filename in files:
            path = Path(current) / filename
            ext = path.suffix.lower()
            if ext not in SUPPORTED_EXTENSIONS:
                skipped_extension += 1
                continue
            try:
                size = path.stat().st_size
            except OSError:
                skipped_excluded += 1
                continue
            if size > max_file_bytes:
                skipped_large += 1
                continue
            rel = path.relative_to(root).as_posix()
            candidates.append((rel, path, size))
    candidates.sort(key=lambda item: item[0].casefold())

    selected = []
    total_bytes = 0
    skipped_by_file_cap = 0
    skipped_by_total_cap = 0
    for rel, path, size in candidates:
        if len(selected) >= max_files:
            skipped_by_file_cap += 1
            continue
        if total_bytes + size > max_total_bytes:
            skipped_by_total_cap += 1
            continue
        selected.append((rel, path, size))
        total_bytes += size
    return selected, {
        "candidate_supported_files": len(candidates),
        "selected_files": len(selected),
        "selected_source_bytes": total_bytes,
        "skipped_unsupported_extension": skipped_extension,
        "skipped_excluded_or_unreadable": skipped_excluded,
        "skipped_file_over_size_limit": skipped_large,
        "skipped_file_count_cap": skipped_by_file_cap,
        "skipped_total_size_cap": skipped_by_total_cap,
    }


def discover_git_metadata(root: Path) -> dict:
    repo = next((candidate for candidate in (root, *root.parents) if (candidate / ".git").exists()), None)
    if repo is None:
        return {"git_commit": None, "git_remote_origin": None, "git_describe": None}
    def git_value(*args):
        try:
            completed = subprocess.run(
                ["git", "-C", str(repo), *args], check=True, capture_output=True,
                text=True, timeout=10
            )
            return completed.stdout.strip() or None
        except (OSError, subprocess.SubprocessError):
            return None
    return {
        "git_commit": git_value("rev-parse", "HEAD"),
        "git_remote_origin": git_value("remote", "get-url", "origin"),
        "git_describe": git_value("describe", "--tags", "--always", "--dirty"),
    }


def scan_project(name: str, root: Path, max_files: int,
                 max_file_bytes: int, max_total_bytes: int) -> dict:
    selected, coverage = iter_source_files(root, max_files, max_file_bytes, max_total_bytes)
    algorithm_counts = Counter()
    severity_counts = Counter()
    finding_counts = Counter()
    findings_by_file = Counter()
    source_hash = hashlib.sha256()
    file_manifest = []
    total_lines = 0
    raw_findings = 0

    tracemalloc.start()
    start_ns = time.perf_counter_ns()
    for rel, path, expected_size in selected:
        try:
            raw = path.read_bytes()
        except OSError:
            coverage["skipped_excluded_or_unreadable"] += 1
            continue
        total_lines += raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0)
        file_digest = hashlib.sha256(raw).hexdigest()
        source_hash.update(rel.encode("utf-8", errors="replace"))
        source_hash.update(b"\0")
        source_hash.update(bytes.fromhex(file_digest))
        file_manifest.append({"path": rel, "bytes": len(raw), "sha256": file_digest})

        findings = scan_file(rel, raw)
        raw_findings += len(findings)
        for finding in findings:
            algorithm = str(finding.get("algorithm", "Unknown"))
            severity = str(finding.get("severity", "UNKNOWN")).upper()
            description = str(finding.get("finding", ""))
            algorithm_counts[algorithm] += 1
            severity_counts[severity] += 1
            finding_counts[(algorithm, description, severity)] += 1
            findings_by_file[rel] += 1
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000
    _, heap_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    actionable = sum(count for (alg, desc, sev), count in finding_counts.items()
                     if sev not in {"INFO", "LOW"} and alg != "Cryptographic API")
    return {
        "project_name": name,
        "source_root": str(root),
        "repository_provenance": discover_git_metadata(root),
        "project_source_digest_sha256": source_hash.hexdigest(),
        "coverage": coverage,
        "source_lines": total_lines,
        "raw_scanner_findings": raw_findings,
        "actionable_non_info_findings": actionable,
        "algorithm_occurrences": dict(sorted(algorithm_counts.items())),
        "severity_occurrences": dict(sorted(severity_counts.items())),
        "unique_algorithm_finding_signatures": len(finding_counts),
        "files_with_findings": sum(1 for count in findings_by_file.values() if count),
        "scan_time_ms": round(elapsed_ms, 4),
        "python_heap_peak_bytes": heap_peak,
        "file_manifest": file_manifest,
        "interpretation_limits": [
            "Static source scanning only; scanned code was not executed.",
            "No independent ground-truth labels were created for these repositories; precision, recall, F1, FPR and FNR are not reported.",
            "Findings indicate detector matches, not confirmed vulnerabilities.",
            "The selected source root and file/size caps define the analysed subset; this is not necessarily the entire repository.",
            "Results are specific to the Q-SHIELD scanner version, its supported extensions and the recorded runtime environment.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", action="append", type=parse_project, required=True,
                        help="Repeatable NAME=PATH source root")
    parser.add_argument("--output", default="evaluation/experiment_runs/external_projects_scan.json")
    parser.add_argument("--max-files", type=int, default=500)
    parser.add_argument("--max-file-bytes", type=int, default=2 * 1024 * 1024)
    parser.add_argument("--max-total-bytes", type=int, default=50 * 1024 * 1024)
    args = parser.parse_args()

    names = [name for name, _ in args.project]
    if len(names) != len(set(names)):
        parser.error("Project names must be unique")

    try:
        import cryptography
        crypto_version = cryptography.__version__
    except Exception:
        crypto_version = None

    report = {
        "product": "Q-SHIELD",
        "experiment": "Independent public repository source-scan characterization",
        "tool_version": TOOL_VERSION,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python_version": sys.version,
            "python_implementation": platform.python_implementation(),
            "os": platform.platform(),
            "machine": platform.machine(),
            "logical_cpu_count": os.cpu_count(),
            "cryptography_version": crypto_version,
        },
        "method": {
            "scanner": "scanner.crypto_detector.scan_file from the Q-SHIELD backend",
            "execution": "Static scan only; no application code execution or dependency installation",
            "excluded_directories": sorted(DEFAULT_EXCLUDED_DIRS),
            "supported_extensions": sorted(SUPPORTED_EXTENSIONS),
            "max_files_per_project": args.max_files,
            "max_file_bytes": args.max_file_bytes,
            "max_selected_source_bytes": args.max_total_bytes,
            "ground_truth": "Not available for these repositories; detection metrics are not calculated",
        },
        "projects": [],
    }

    for name, root in args.project:
        print(f"Scanning {name}: {root}", flush=True)
        result = scan_project(name, root, args.max_files,
                              args.max_file_bytes, args.max_total_bytes)
        report["projects"].append(result)
        print(
            f"{name}: files={result['coverage']['selected_files']} "
            f"lines={result['source_lines']} findings={result['raw_scanner_findings']} "
            f"time_ms={result['scan_time_ms']:.3f} "
            f"heap={result['python_heap_peak_bytes']} bytes",
            flush=True,
        )

    output = Path(args.output).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
