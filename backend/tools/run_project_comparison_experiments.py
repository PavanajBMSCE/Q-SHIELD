"""Run controlled Q-SHIELD project-comparison experiments.

Run from the backend directory:
  python tools/run_project_comparison_experiments.py

The bundled inputs are small Q-SHIELD demonstration archives. Their outputs
are controlled functional examples, not a representative real-world study.
"""
from __future__ import annotations

import hashlib
import json
import statistics
import time
import tracemalloc
import zipfile
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

from benchmarking.engine import _capture_environment
from comparison.engine import _analyse, _compare, _safe_read_zip, _verify_pqc_source

BACKEND = Path(__file__).resolve().parents[1]
OUTPUT = BACKEND / "evaluation" / "experiment_runs" / "controlled_project_comparisons.json"
WARMUPS = 3
REPETITIONS = 10
PAIRS = [
    ("same_project_control", "test_sample.zip", "test_sample_migration.zip"),
    ("limited_pqc_migration_demo", "test_sample.zip", "QSHIELD_PQC_Migrated_Project.zip"),
    ("remediated_sample_project", "test_sample.zip", "QSHIELD_Remediated_Test_Project.zip"),
]


def percentile(values, p):
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * p
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def summary(values, unit="ms"):
    """Summarise repeated measurements with explicit, correct units."""
    suffix = "bytes" if unit == "bytes" else "ms"
    digits = 2 if unit == "bytes" else 4
    return {
        "samples": len(values),
        f"mean_{suffix}": round(statistics.fmean(values), digits),
        f"median_{suffix}": round(statistics.median(values), digits),
        f"stdev_{suffix}": round(statistics.stdev(values), digits) if len(values) > 1 else 0.0,
        f"p95_{suffix}": round(percentile(values, 0.95), digits),
        f"min_{suffix}": round(min(values), digits),
        f"max_{suffix}": round(max(values), digits),
    }


def load_archive(filename):
    archive_path = BACKEND / filename
    raw = archive_path.read_bytes()
    files, archive_hash, uncompressed_size = _safe_read_zip(BytesIO(raw))
    return {
        "name": filename,
        "path": archive_path,
        "raw": raw,
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "validated_sha256": archive_hash,
        "archive_bytes": len(raw),
        "uncompressed_bytes": uncompressed_size,
        "files": files,
    }


def run_pair(label, before_name, after_name):
    before = load_archive(before_name)
    after = load_archive(after_name)
    timing = {key: [] for key in (
        "before_analysis_ms", "after_analysis_ms", "comparison_ms", "pair_total_ms",
        "before_scanner_ms", "after_scanner_ms", "before_inventory_ms", "after_inventory_ms",
        "before_readiness_ms", "after_readiness_ms",
    )}
    peak_heap = []
    last_before = last_after = last_comparison = None

    for iteration in range(WARMUPS + REPETITIONS):
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        tracemalloc.start()
        tracemalloc.reset_peak()
        started = time.perf_counter_ns()
        before_analysis = _analyse(before["files"])
        after_analysis = _analyse(after["files"])
        comparison = _compare(before_analysis, after_analysis, before["files"], after["files"])
        _, heap_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        total_ms = (time.perf_counter_ns() - started) / 1_000_000
        if iteration >= WARMUPS:
            bp = before_analysis["performance"]
            ap = after_analysis["performance"]
            cp = comparison["performance"]
            timing["before_analysis_ms"].append(bp["analysis_total_ms"])
            timing["after_analysis_ms"].append(ap["analysis_total_ms"])
            timing["comparison_ms"].append(cp["comparison_total_ms"])
            timing["pair_total_ms"].append(round(total_ms, 4))
            timing["before_scanner_ms"].append(bp["scanner_detection_ms"])
            timing["after_scanner_ms"].append(ap["scanner_detection_ms"])
            timing["before_inventory_ms"].append(bp["inventory_generation_ms"])
            timing["after_inventory_ms"].append(ap["inventory_generation_ms"])
            timing["before_readiness_ms"].append(bp["readiness_scoring_ms"])
            timing["after_readiness_ms"].append(ap["readiness_scoring_ms"])
            peak_heap.append(int(heap_peak))
        last_before, last_after, last_comparison = before_analysis, after_analysis, comparison

    verification = _verify_pqc_source(after["files"], run_provider_self_test=False)
    counts = last_comparison["findings"]["counts"]
    result = {
        "experiment": label,
        "before": {
            "archive": before_name,
            "archive_bytes": before["archive_bytes"],
            "archive_sha256": before["raw_sha256"],
            "validated_archive_sha256": before["validated_sha256"],
            "source_file_count": last_before["file_count"],
            "source_bytes": last_before["source_bytes"],
            "raw_findings": last_before["total_findings"],
            "readiness": last_before["readiness"],
            "algorithms": last_before["algorithms"],
        },
        "after": {
            "archive": after_name,
            "archive_bytes": after["archive_bytes"],
            "archive_sha256": after["raw_sha256"],
            "validated_archive_sha256": after["validated_sha256"],
            "source_file_count": last_after["file_count"],
            "source_bytes": last_after["source_bytes"],
            "raw_findings": last_after["total_findings"],
            "readiness": last_after["readiness"],
            "algorithms": last_after["algorithms"],
        },
        "finding_transition": {
            "counts": counts,
            "resolution_rate_percent": last_comparison["migration_effectiveness_percent"],
            "net_actionable_finding_reduction_percent": last_comparison.get("net_actionable_finding_reduction_percent"),
            "net_actionable_finding_change": last_comparison.get("net_actionable_finding_change"),
            "matching_method": last_comparison["findings"].get("matching_method"),
            "limitations": last_comparison["findings"].get("limitations"),
        },
        "pqc_source_verification": verification,
        "timing": {key: summary(values) for key, values in timing.items()},
        "python_heap_peak_bytes": summary(peak_heap, unit="bytes"),
        "warmups_excluded": WARMUPS,
        "measured_repetitions": REPETITIONS,
    }
    if tracemalloc.is_tracing():
        tracemalloc.stop()
    return result


def main():
    report = {
        "product": "Q-SHIELD",
        "experiment_suite": "Controlled project-version comparison examples",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "environment": _capture_environment(),
        "method": {
            "warmups_excluded": WARMUPS,
            "measured_repetitions": REPETITIONS,
            "clock": "time.perf_counter_ns",
            "analysis": "The same backend _analyse and _compare functions used by Module 8 are called directly.",
            "uploaded_application_execution": False,
            "dataset_scope": "Small Q-SHIELD demonstration archives; not independent or representative real-world repositories.",
            "benchmark_scope": "Single local execution environment. These timings are controlled repeat measurements, not a cross-hardware performance comparison.",
        },
        "results": [run_pair(*pair) for pair in PAIRS],
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {OUTPUT}")
    for result in report["results"]:
        counts = result["finding_transition"]["counts"]
        print(
            result["experiment"],
            "resolved", counts["resolved"],
            "remaining", counts["remaining"],
            "review", counts["review_required"],
            "new", counts["new"],
            "readiness", result["before"]["readiness"]["score"],
            "->", result["after"]["readiness"]["score"],
            "PQC", result["pqc_source_verification"]["verification_level"],
        )


if __name__ == "__main__":
    main()
