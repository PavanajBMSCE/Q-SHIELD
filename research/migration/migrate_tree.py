"""Apply Q-SHIELD recipes to a source tree and record scan, patch and verification evidence.

    python migrate_tree.py --before DIR --after DIR --recipe ID [--recipe ID] [--mode pqc-only] --backend ../../backend --name NAME
"""
import argparse, hashlib, json, os, shutil, subprocess, sys

ap = argparse.ArgumentParser()
for x in ("before", "after", "backend", "name"): ap.add_argument("--" + x, required=True)
ap.add_argument("--recipe", action="append"); ap.add_argument("--mode", default="coexist"); ap.add_argument("--url"); ap.add_argument("--commit"); a = ap.parse_args(); sys.path.insert(0, os.path.abspath(a.backend))
from project_migration.recipes import run
from scanner.crypto_detector import scan_project, SUPPORTED_EXTENSIONS
from comparison.remediation_verifier import verify
from assessment.scoring import calculate_readiness_metrics, is_product_code


def load(root):
    out = {}
    for d, ds, fs in os.walk(root):
        ds[:] = sorted(x for x in ds if x not in (".git", "__pycache__", "node_modules", "build") and not x.endswith(".egg-info"))
        for f in sorted(fs):
            p = os.path.join(d, f)
            if (os.path.splitext(f)[1] in SUPPORTED_EXTENSIONS or f == "CMakeLists.txt") and not os.path.islink(p):
                try: out[os.path.relpath(p, root)] = open(p, encoding="utf-8", newline="").read()
                except UnicodeDecodeError: pass
    return out


here = os.path.dirname(os.path.abspath(__file__)); before = load(a.before); result = run(before, a.recipe, a.mode)
if os.path.exists(a.after): shutil.rmtree(a.after)
shutil.copytree(a.before, a.after, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.egg-info", "node_modules", "build"), symlinks=True)
for p, t in result["files"].items():
    if t is None: os.remove(os.path.join(a.after, p)); continue
    os.makedirs(os.path.dirname(os.path.join(a.after, p)), exist_ok=True); open(os.path.join(a.after, p), "w", encoding="utf-8", newline="").write(t)
open(f"{here}/patches/{a.name}.patch", "w", newline="").write(result["patch"])
after = load(a.after); product = lambda files: {p: s for p, s in files.items() if is_product_code(p)}
v = verify(product(before), product(after)); git = lambda *x: subprocess.run(["git", "-C", a.before, *x], capture_output=True, text=True).stdout.strip()
summary = lambda fs: {k: calculate_readiness_metrics([], fs)[k] for k in ("readiness_score", "exposure_index", "exposure_counts", "risk_level")}
strict = lambda fs: summary([{**f, "severity": "HIGH", "evidence_kind": "api_symbol", "quantum_vulnerable": True} if f["evidence_kind"] == "hybrid_component" else f for f in fs])      # every classical half counted as if it stood alone
pqc = lambda fs: sorted({f"{f['algorithm']} {f['file_name']}" for f in fs if f["algorithm"] in ("ML-KEM", "ML-DSA", "SLH-DSA") and f["confidence"] == "HIGH"})
b, c = scan_project(product(before)), scan_project(product(after))
record = {"name": a.name, "mode": a.mode, "source": {"url": a.url or git("remote", "get-url", "origin"), "commit": a.commit or git("rev-parse", "HEAD"), "tag": git("describe", "--tags"), "source_files": len(before), "product_files": len(product(before)), "product_lines": sum(s.count("\n") for s in product(before).values())},
          "recipes": result["recipes"], "patch_sha256": result["patch_sha256"], "patch_lines_added": sum(l.startswith("+") and not l.startswith("+++") for l in result["patch"].splitlines()), "patch_lines_removed": sum(l.startswith("-") and not l.startswith("---") for l in result["patch"].splitlines()),
          "scan_before": summary(b), "scan_after": summary(c), "scan_after_hybrids_counted_as_classical": strict(c), "whole_repository_with_tests_and_examples": {"before": summary(scan_project(before)), "after": summary(scan_project(after))}, "remaining": [{k: f[k] for k in ("file_name", "line_number", "algorithm", "finding", "detected_usage")} for f in c if f["is_weak"] or f["quantum_vulnerable"] or f["severity"] == "MEDIUM"], "pqc_api_sites_before": pqc(b), "pqc_api_sites_after": pqc(c), "remediation_verdicts": {k: v[k] for k in ("verdicts", "actionable_before", "still_present", "needs_review")}}
json.dump(record, open(f"{here}/results/{a.name}.json", "w"), indent=1); print(a.name, record["source"]["commit"][:10], record["source"]["product_files"], "files", record["source"]["product_lines"], "lines", f"+{record['patch_lines_added']}/-{record['patch_lines_removed']}", *(record[k]["readiness_score"] for k in ("scan_before", "scan_after", "scan_after_hybrids_counted_as_classical")), record["remediation_verdicts"]["verdicts"], [(r["id"], r["status"], r["reason"], r.get("mode"), r.get("retire_reason")) for r in result["recipes"]])
