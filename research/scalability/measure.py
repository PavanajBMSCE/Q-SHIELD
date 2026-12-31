"""Time and memory of every analysis stage on one repository.  Each repetition is a fresh process.

    python measure.py REPO_DIR OUT.json [--reps 5] [--workers 1,4] [--backend ../../backend]
"""
import argparse, json, os, random, sqlite3, statistics, subprocess, sys, time, resource

ap = argparse.ArgumentParser(); ap.add_argument("repo"); ap.add_argument("out"); ap.add_argument("--reps", type=int, default=5); ap.add_argument("--workers", default="1,4")
ap.add_argument("--backend", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../backend")); ap.add_argument("--child", type=int); ap.add_argument("--scans")
a = ap.parse_args()
SKIP = {".git", "node_modules"}


def child():
    sys.path.insert(0, os.path.abspath(a.backend)); os.environ.setdefault("QSHIELD_ENV", "test"); os.environ.setdefault("SECRET_KEY", "measurement-only")
    from scanner.crypto_detector import SUPPORTED_EXTENSIONS, scan_project
    from comparison.remediation_verifier import verify
    from assessment.scoring import calculate_readiness_metrics
    import app
    rss = lambda who=resource.RUSAGE_SELF: resource.getrusage(who).ru_maxrss / 1024
    base = rss(); clock = time.perf_counter; r = {"workers": a.child, "rss_imports_mb": round(base, 1)}
    t = clock(); files = {}
    for d, ds, fs in os.walk(a.repo):
        ds[:] = [x for x in ds if x not in SKIP]
        for f in fs:
            p = os.path.join(d, f)
            if os.path.splitext(f)[1].lower() in SUPPORTED_EXTENSIONS and not os.path.islink(p) and os.path.getsize(p) < 2 << 20: files[os.path.relpath(p, a.repo)] = open(p, "rb").read().decode("utf-8", "replace")
    r["load_s"] = clock() - t; r["files"] = len(files); r["bytes"] = sum(map(len, files.values())); r["lines"] = sum(s.count("\n") for s in files.values()); r["rss_loaded_mb"] = round(rss(), 1)
    t = clock(); findings = scan_project(files, workers=a.child); r["scan_s"] = clock() - t; r["findings"] = len(findings)
    r["rss_scan_mb"] = round(rss(), 1); r["rss_largest_worker_mb"] = round(rss(resource.RUSAGE_CHILDREN), 1)
    c = sqlite3.connect(":memory:"); c.row_factory = sqlite3.Row
    cols = ("file_name", "line_number", "algorithm", "algorithm_type", "detected_usage", "evidence_kind", "severity", "finding")
    c.execute(f"CREATE TABLE scan_results(project_id INTEGER, {','.join(cols)})"); c.execute("CREATE TABLE crypto_inventory(project_id, algorithm, algorithm_type, key_size, parameter_set, file_name, purpose, assessment, migration_priority, evidence_kind, evidence_count, verification_level)")
    c.executemany(f"INSERT INTO scan_results VALUES (1{',?' * len(cols)})", [tuple(f.get(k) for k in cols) for f in findings])
    t = clock(); app.generate_inventory(c, 1, files); r["inventory_s"] = clock() - t
    inventory = [dict(x) for x in c.execute("SELECT * FROM crypto_inventory")]; r["inventory_records"] = len(inventory)
    t = clock(); m = calculate_readiness_metrics(inventory, findings, source_lines=r["lines"]); r["score_s"] = clock() - t; r["score"] = m["readiness_score"]
    if a.child == 1:   # compare the project with a version in which 5 % of the files with findings lost their weak digests
        hit = sorted({f["file_name"] for f in findings}); chosen = set(random.Random(1).sample(hit, max(1, len(hit) // 20))) if hit else set()
        after = {p: (s.replace("md5", "sha256").replace("MD5", "SHA256") if p in chosen else s) for p, s in files.items()}
        t = clock(); v = verify(files, after); r["verify_s"] = clock() - t; r["operations_compared"] = v["actionable_before"]; r["rss_verify_mb"] = round(rss(), 1)
    if a.scans: json.dump({"findings": findings, "lines": r["lines"]}, open(a.scans, "w"))
    print(json.dumps(r))


def parent():
    rows = []
    for i in range(a.reps):
        for w in map(int, a.workers.split(",")):
            extra = ["--scans", a.scans] if a.scans and i == 0 and w == 1 else []
            p = subprocess.run([sys.executable, __file__, a.repo, a.out, "--child", str(w), "--backend", a.backend, *extra], capture_output=True, text=True)
            if p.returncode: sys.exit(p.stderr[-2000:])
            rows.append(json.loads(p.stdout.strip().splitlines()[-1]))
    summary = {k: rows[0][k] for k in ("files", "bytes", "lines", "findings", "inventory_records", "score")}
    for w in map(int, a.workers.split(",")):
        group = [r for r in rows if r["workers"] == w]
        summary[f"workers_{w}"] = {k: {"median": round(statistics.median(x), 4), "min": round(min(x), 4), "max": round(max(x), 4)} for k in group[0] if k.endswith(("_s", "_mb")) and (x := [r[k] for r in group])}
    json.dump({"repository": os.path.basename(a.repo.rstrip("/")), "reps": a.reps, "summary": summary, "runs": rows}, open(a.out, "w"), indent=1)
    s = summary["workers_1"]; print(os.path.basename(a.repo), summary["files"], summary["lines"], "lines | scan", s["scan_s"]["median"], "verify", s.get("verify_s", {}).get("median"), "rss", s["rss_scan_mb"]["median"], "findings", summary["findings"])


if __name__ == "__main__":      # worker processes import this file
    child() if a.child else parent()
