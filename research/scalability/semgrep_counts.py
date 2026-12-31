"""Semgrep's CWE-326/327/328 registry rules on one repository: finding count, wall time, peak memory.
    python semgrep_counts.py EXT REPO_DIR OUT.json [--jobs 1]"""
import argparse, glob, json, os, resource, subprocess, sys, tempfile, time, yaml
ap = argparse.ArgumentParser(); [ap.add_argument(x) for x in ("ext", "repo", "out")]; ap.add_argument("--jobs", default="1"); a = ap.parse_args()
rules, langs = [], set()
for y in sorted(glob.glob(f"{a.ext}/semgrep-rules/**/*.y*ml", recursive=True)):
    if ".test." in y: continue
    try: doc = yaml.safe_load(open(y))
    except Exception: continue
    for r in (doc or {}).get("rules", []) if isinstance(doc, dict) else []:
        cwe = str(r.get("metadata", {}).get("cwe", ""))
        if any(f"CWE-{n}:" in cwe or f"CWE-{n}'" in cwe for n in (326, 327, 328)): rules.append(r)
cfg = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False); yaml.safe_dump({"rules": rules}, cfg); cfg.close()
t = time.perf_counter()
p = subprocess.run(["semgrep", "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--json", "-q", "--jobs", a.jobs, "--timeout", "30", "--max-target-bytes", "2000000", "--exclude", ".git", "--config", cfg.name, a.repo], capture_output=True, text=True)
el = time.perf_counter() - t; d = json.loads(p.stdout); os.unlink(cfg.name)
json.dump({"repository": os.path.basename(a.repo.rstrip("/")), "crypto_findings": len(d["results"]), "files_with_findings": len({r["path"] for r in d["results"]}), "rules": len(rules), "wall_s": round(el, 2), "jobs": int(a.jobs), "files_scanned": len(d["paths"]["scanned"]), "errors": len(d["errors"]),
           "peak_rss_mb": round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1), "version": d.get("version")}, open(a.out, "w"), indent=1)
print(os.path.basename(a.repo), len(d["results"]), round(el, 1), "s")
