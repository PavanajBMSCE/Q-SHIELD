"""Findings and score of every repository with the released detector, and a check that the timings still hold.

    python rescan.py REPOS            writes scans/*.json and results_final.json   (four workers, not a timing run)
    python rescan.py REPOS --timing   one single-worker scan of five repositories against results/*.json

results/ was measured with the released detector; timing_check.json compares five repositories with an earlier session of the same detector.
"""
import json, os, subprocess, sys
from statistics import median
HERE = os.path.dirname(os.path.abspath(__file__)); REPOS = sys.argv[1]; timing = "--timing" in sys.argv; tmp = os.path.join(HERE, "tmp_measure.json"); out = {}
names = ["paramiko", "jose", "caddy", "redis", "rails"] if timing else sorted(f[:-5] for f in os.listdir(HERE + "/results"))
sys.path.insert(0, os.path.join(HERE, "../../backend")); os.environ.setdefault("SECRET_KEY", "x" * 40); os.environ.setdefault("QSHIELD_ENV", "test")
if __name__ == "__main__":
    if timing:
        for n in names:
            subprocess.run([sys.executable, "-W", "ignore", HERE + "/measure.py", f"{REPOS}/{n}", tmp, "--reps", "2", "--workers", "1"], check=True, stdout=subprocess.DEVNULL)
            a, b = (json.load(open(p))["summary"]["workers_1"] for p in (f"{HERE}/results/{n}.json", tmp))
            out[n] = {k: {"before": a[k]["median"], "after": b[k]["median"], "ratio": round(b[k]["median"] / a[k]["median"], 3)} for k in ("scan_s", "verify_s")}; print(n, out[n], flush=True)
        os.remove(tmp); out["median_ratio_scan"] = median(v["scan_s"]["ratio"] for v in out.values())
    else:
        import measure_files as m
        for n in names: out[n] = m.scan(f"{REPOS}/{n}", f"{HERE}/scans/{n}.json"); print(n, out[n], flush=True)
    json.dump(out, open(HERE + ("/timing_check.json" if timing else "/results_final.json"), "w"), indent=1)
