"""Scan one repository with the same file selection as measure.py and store its findings."""
import json, os
from scanner.crypto_detector import SUPPORTED_EXTENSIONS, scan_project
from assessment.scoring import calculate_readiness_metrics


def scan(repo, out):
    files = {}
    for d, ds, fs in os.walk(repo):
        ds[:] = [x for x in ds if x not in {".git", "node_modules"}]
        for f in fs:
            p = os.path.join(d, f)
            if os.path.splitext(f)[1].lower() in SUPPORTED_EXTENSIONS and not os.path.islink(p) and os.path.getsize(p) < 2 << 20: files[os.path.relpath(p, repo)] = open(p, "rb").read().decode("utf-8", "replace")
    found = scan_project(files, workers=4); lines = sum(s.count("\n") for s in files.values()); json.dump({"findings": found, "lines": lines}, open(out, "w"))
    return {"findings": len(found), "score": calculate_readiness_metrics([], found, source_lines=lines)["readiness_score"], "secrets": sum(f["algorithm"] == "Hardcoded Secret" and f["confidence"] != "LOW" for f in found),
            "secrets_to_review": sum(f["algorithm"] == "Hardcoded Secret" and f["confidence"] == "LOW" for f in found)}
