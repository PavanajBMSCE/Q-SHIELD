"""Evaluate scanner output against the bundled controlled corpus.

Run from the backend directory: python tools/evaluate_scanner_corpus.py
The output is exploratory because labels are developer-curated, not independent.
"""
from __future__ import annotations

import json
from pathlib import Path
from scanner.crypto_detector import scan_file

ROOT = Path(__file__).resolve().parents[1] / "evaluation" / "scanner_corpus"
manifest = json.loads((ROOT / "ground_truth.json").read_text(encoding="utf-8"))
labels = sorted({label for row in manifest["files"] for label in row["expected_findings"]})
counts = {label: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for label in labels}
file_results = []

for row in manifest["files"]:
    source_path = ROOT / row["path"]
    source = source_path.read_bytes()
    observed = {item["algorithm"] for item in scan_file(row["path"], source)
                if item["algorithm"] != "Cryptographic API"}
    expected = set(row["expected_findings"])
    for label in labels:
        if label in expected and label in observed:
            counts[label]["tp"] += 1
        elif label not in expected and label in observed:
            counts[label]["fp"] += 1
        elif label in expected and label not in observed:
            counts[label]["fn"] += 1
        else:
            counts[label]["tn"] += 1
    file_results.append({"file": row["path"], "expected": sorted(expected), "observed": sorted(observed),
                         "match": expected == observed})

aggregate = {key: sum(item[key] for item in counts.values()) for key in ("tp", "fp", "fn", "tn")}
def safe_div(a, b):
    return a / b if b else None

tp, fp, fn, tn = (aggregate[k] for k in ("tp", "fp", "fn", "tn"))
precision = safe_div(tp, tp + fp)
recall = safe_div(tp, tp + fn)
f1 = safe_div(2 * precision * recall, precision + recall) if precision is not None and recall is not None and precision + recall else None
metrics = {
    "files": len(manifest["files"]),
    "labels": labels,
    "micro_counts": aggregate,
    "precision": precision,
    "recall": recall,
    "f1": f1,
    "false_positive_rate": safe_div(fp, fp + tn),
    "false_negative_rate": safe_div(fn, fn + tp),
    "matched_files": sum(1 for row in file_results if row["match"]),
    "exact_file_set_match_rate": safe_div(sum(1 for row in file_results if row["match"]), len(file_results)),
    "annotation_status": manifest.get("annotation_status"),
    "caution": "Controlled developer-curated corpus only; not an independent representative benchmark.",
    "per_label": counts,
    "file_results": file_results,
}
print(json.dumps(metrics, indent=2))
