"""Controlled synthetic scale test for Q-SHIELD's scan/compare core.

This is an implementation stress test, not a substitute for evaluation on
independent real-world repositories. Run from backend/ with:
  python tools/evaluate_comparison_scalability.py
"""
from __future__ import annotations

import json
import statistics
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

from benchmarking.engine import _capture_environment
from comparison.engine import _analyse, _compare

BACKEND = Path(__file__).resolve().parents[1]
OUTPUT = BACKEND / "evaluation" / "experiment_runs" / "synthetic_comparison_scalability.json"
PROJECT_SIZES = (10, 25, 50)
LINES_PER_FILE = 20
WARMUPS = 1
REPETITIONS = 3


def percentile(values, p):
    values = sorted(values)
    if len(values) == 1:
        return values[0]
    position = (len(values) - 1) * p
    low = int(position)
    high = min(low + 1, len(values) - 1)
    fraction = position - low
    return values[low] * (1 - fraction) + values[high] * fraction


def ms_summary(values):
    return {
        "samples": len(values),
        "mean_ms": round(statistics.fmean(values), 4),
        "median_ms": round(statistics.median(values), 4),
        "stdev_ms": round(statistics.stdev(values), 4) if len(values) > 1 else 0.0,
        "p95_ms": round(percentile(values, 0.95), 4),
        "min_ms": round(min(values), 4),
        "max_ms": round(max(values), 4),
    }


def byte_summary(values):
    return {
        "samples": len(values),
        "mean_bytes": round(statistics.fmean(values), 2),
        "median_bytes": round(statistics.median(values), 2),
        "stdev_bytes": round(statistics.stdev(values), 2) if len(values) > 1 else 0.0,
        "p95_bytes": round(percentile(values, 0.95), 2),
        "min_bytes": round(min(values), 2),
        "max_bytes": round(max(values), 2),
    }


def synthetic_project(file_count: int) -> dict[str, str]:
    files = {}
    for index in range(file_count):
        body = [
            "from Crypto.PublicKey import RSA",
            "",
            f"def load_key_{index}(blob):",
            f"    key = RSA.import_key(blob)  # controlled finding {index}",
            "    return key",
            "",
        ]
        for line in range(max(0, LINES_PER_FILE - len(body))):
            body.append(f"    value_{line} = {line} + {index}")
        files[f"src/module_{index:04d}.py"] = "\n".join(body) + "\n"
    return files


def run_size(file_count: int):
    before_files = synthetic_project(file_count)
    after_files = dict(before_files)
    timings = {key: [] for key in ("before_analysis", "after_analysis", "comparison", "total")}
    heap_peaks = []
    last = None

    for attempt in range(WARMUPS + REPETITIONS):
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        tracemalloc.start()
        tracemalloc.reset_peak()
        start = time.perf_counter_ns()
        before = _analyse(before_files)
        after = _analyse(after_files)
        comparison = _compare(before, after, before_files, after_files)
        _, heap_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        total = (time.perf_counter_ns() - start) / 1_000_000

        if attempt >= WARMUPS:
            timings["before_analysis"].append(before["performance"]["analysis_total_ms"])
            timings["after_analysis"].append(after["performance"]["analysis_total_ms"])
            timings["comparison"].append(comparison["performance"]["comparison_total_ms"])
            timings["total"].append(total)
            heap_peaks.append(int(heap_peak))
        last = (before, after, comparison)

    before, after, comparison = last
    return {
        "source_file_count_per_version": file_count,
        "lines_per_file": LINES_PER_FILE,
        "total_source_lines_per_version": file_count * LINES_PER_FILE,
        "source_bytes_per_version": before["source_bytes"],
        "raw_findings_per_version": before["total_findings"],
        "comparison_counts": comparison["findings"]["counts"],
        "candidate_pairs_evaluated": comparison["performance"]["finding_pairs_considered"],
        "possible_cross_product_pairs": comparison["performance"]["possible_finding_pairs"],
        "timing": {key: ms_summary(values) for key, values in timings.items()},
        "python_heap_peak": byte_summary(heap_peaks),
        "warmups_excluded": WARMUPS,
        "measured_repetitions": REPETITIONS,
    }


def main():
    report = {
        "product": "Q-SHIELD",
        "experiment": "Synthetic comparison-core scale test",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "environment": _capture_environment(),
        "method": {
            "sizes": list(PROJECT_SIZES),
            "lines_per_file": LINES_PER_FILE,
            "warmups_excluded": WARMUPS,
            "measured_repetitions": REPETITIONS,
            "clock": "time.perf_counter_ns",
            "memory": "tracemalloc peak Python-managed allocations; excludes some native allocations and is not total process RSS",
            "projects": "Synthetic Python source projects with one controlled RSA import-key finding per file; before and after contents are identical.",
            "scope_limitation": "This measures scaling of the scan/compare core on controlled synthetic inputs. It is not a representative real-repository study and does not include ZIP upload or browser overhead.",
        },
        "results": [run_size(size) for size in PROJECT_SIZES],
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {OUTPUT}")
    for row in report["results"]:
        print(
            f"files={row['source_file_count_per_version']:>3} "
            f"lines={row['total_source_lines_per_version']:>5} "
            f"mean_total_ms={row['timing']['total']['mean_ms']:>8.3f} "
            f"mean_heap_bytes={row['python_heap_peak']['mean_bytes']:>10.0f} "
            f"pairs={row['candidate_pairs_evaluated']:>7} "
            f"resolved={row['comparison_counts']['resolved']}"
        )


if __name__ == "__main__":
    main()
