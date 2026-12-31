"""Cost of the stricter credential rule: old and new rule alternate in one process, so machine noise affects both.
    python ab_secret_rule.py REPO_DIR ..."""
import json, os, statistics, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, "../../backend"))
from scanner import crypto_detector as c
new = c._secret_evidence; old = lambda lines, i, patterns: "literal" if any(p.search(lines[i]) for p in patterns) else None; out = {}
for repo in sys.argv[1:]:
    files = {}
    for d, ds, fs in os.walk(repo):
        ds[:] = [x for x in ds if x not in {".git", "node_modules"}]
        for f in fs:
            p = os.path.join(d, f)
            if os.path.splitext(f)[1].lower() in c.SUPPORTED_EXTENSIONS and not os.path.islink(p) and os.path.getsize(p) < 2 << 20: files[p] = open(p, "rb").read().decode("utf-8", "replace")
    t = {"old": [], "new": []}
    for _ in range(4):
        for name, rule in (("old", old), ("new", new)):
            c._secret_evidence = rule; s = time.process_time(); c.scan_project(files, workers=1); t[name].append(round(time.process_time() - s, 3))
    out[os.path.basename(repo)] = {**t, "ratio_of_medians": round(statistics.median(t["new"]) / statistics.median(t["old"]), 3)}
json.dump(out, open(HERE + "/ab_secret_rule.json", "w"), indent=1); print(json.dumps(out))
