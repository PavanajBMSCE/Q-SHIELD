"""Which operations of real applications can the recipes migrate, and what do they leave to a person?
   python recipe_survey.py --apps DIR --backend ../../backend --out results/recipe_survey.json"""
import argparse, ast, collections, json, os, subprocess, sys
ap = argparse.ArgumentParser(); [ap.add_argument("--" + x, required=True) for x in ("apps", "backend", "out")]; a = ap.parse_args(); sys.path.insert(0, os.path.abspath(a.backend))
from project_migration.recipes import run; from scanner.crypto_detector import scan_project
from comparison.remediation_verifier import verify
rows = []
for app in sorted(os.listdir(a.apps)):
    root = os.path.join(a.apps, app); files = {}
    for d, ds, fs in os.walk(root):
        ds[:] = [x for x in ds if x not in (".git", "node_modules", "tests", "test")]
        for f in fs:
            p = os.path.join(d, f)
            if f.endswith((".py", ".toml", ".cfg", ".ini")) and not os.path.islink(p):
                try: files[os.path.relpath(p, root)] = open(p, encoding="utf-8", newline="").read()
                except UnicodeDecodeError: pass
    out = run(files); after = {**files, **out["files"]}; v = verify(files, after); r = {x["id"]: x for x in out["recipes"]}
    dig = r["digest-sha256"]; git = lambda *x: subprocess.run(["git", "-C", root, *x], capture_output=True, text=True).stdout.strip()
    rows.append({"application": app, "commit": git("rev-parse", "HEAD"), "url": git("remote", "get-url", "origin"), "python_files": sum(p.endswith(".py") for p in files), "operations_before": v["actionable_before"], "verdicts": v["verdicts"], "status": {k: x["status"] for k, x in r.items()},
                 "digest_edited": dig.get("operations", []), "digest_review": dig.get("manual_review", []), "review_reasons": dict(collections.Counter(m["reason"] for m in dig.get("manual_review", [])))})
    print(app, len(files), "ops", v["actionable_before"], "edited", len(rows[-1]["digest_edited"]), "review", len(rows[-1]["digest_review"]), rows[-1]["review_reasons"], [x for x in v["verdicts"].items() if x[1]])
json.dump(rows, open(a.out, "w"), indent=1)
