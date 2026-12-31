"""Intervals that respect clustering: the mutations of one site are not independent.  A fix counts as recognised only if exactly that one operation is reported as resolved.
    python cluster_ci.py results/test.json results/test_clustered.json"""
import json, random, sys
rows = [r for r in json.load(open(sys.argv[1]))["rows"] if r["status"] == "ok"]; sites = {}
for r in rows: sites.setdefault((r["repo"], r["file"], r["line"]), []).append(r)
keys = sorted(sites); rng = random.Random(7); out = {"sites": len(keys), "pairs": len(rows), "repositories": len({k[0] for k in keys})}
def rates(sample, m):
    neg = [r for k in sample for r in sites[k] if not r["truth"]]; pos = [r for k in sample for r in sites[k] if r["truth"]]
    return sum(bool(r[m]) for r in neg) / len(neg), sum(r[m] == 1 for r in pos) / len(pos)
for m in ("signature", "v1", "verifier"):
    fr, rec = rates(keys, m); b = [rates([rng.choice(keys) for _ in keys], m) for _ in range(2000)]
    q = lambda i: [round(sorted(x[i] for x in b)[j], 4) for j in (49, 1949)]
    bad = sum(any(r[m] for r in sites[k] if not r["truth"]) for k in keys)
    out[m] = {"false_resolution_rate": round(fr, 4), "false_resolution_ci95": q(0) if bad else [0, round(1 - .025 ** (1 / len(keys)), 4)], "sites_with_false_resolution": bad, "recognition_rate": round(rec, 4), "recognition_ci95": q(1)}
json.dump(out, open(sys.argv[2], "w"), indent=1); print(json.dumps(out))
