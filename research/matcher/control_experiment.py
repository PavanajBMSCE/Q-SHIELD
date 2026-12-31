"""Control cases with a known answer on complete repositories.

  same        two separate scans of the same version: nothing may be resolved or introduced
  introduced  one MD5 call added to an existing file: exactly this operation must be reported as introduced
  partial     half of the weak digest calls replaced by SHA-256: exactly these must be reported as remediated
  deleted     a file with weak digest calls deleted: none of them may count as remediated

    python control_experiment.py --repos DIR --out results/controls.json --skip simplejwt
"""
import argparse, json, os, random, sys, time
from concurrent.futures import ProcessPoolExecutor, as_completed

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [HERE, os.path.join(HERE, "../../backend")]
from mutation_experiment import SITES, go_import, strong, sub

ADD = {".py": "\n\ndef added_probe(value):\n    import hashlib\n    return hashlib.md5(value).hexdigest()\n", ".js": "\n\nfunction addedProbe(v) { return require('crypto').createHash('md5').update(v).digest('hex'); }\n",
       ".ts": "\n\nfunction addedProbe(v) { return require('crypto').createHash('md5').update(v).digest('hex'); }\n", ".rb": "\n\ndef added_probe(value)\n  Digest::MD5.hexdigest(value)\nend\n",
       ".java": "\nclass AddedProbe { byte[] f(byte[] v) throws Exception { return java.security.MessageDigest.getInstance(\"MD5\").digest(v); } }\n"}


def load(root):
    from scanner.crypto_detector import SUPPORTED_EXTENSIONS
    out = {}
    for d, ds, fs in os.walk(root):
        ds[:] = [x for x in ds if x not in (".git", "node_modules")]
        for f in fs:
            p = os.path.join(d, f)
            if os.path.splitext(f)[1].lower() in SUPPORTED_EXTENSIONS and not os.path.islink(p) and os.path.getsize(p) < 2 << 20: out[os.path.relpath(p, root)] = open(p, "rb").read().decode("utf-8", "replace")
    return out


def run(root):
    from comparison.remediation_verifier import scan_detailed, verify
    t = time.time(); name = os.path.basename(root); files = load(root); rng = random.Random(name); first = scan_detailed(files); rows = []
    def record(case, result, expected_sites=(), expected_introduced=0):
        got = {(o["before"]["file"], o["before"]["line"]) for o in result["operations"] if o["remediated"]}; want = set(expected_sites); new = result["introduced"]
        rows.append({"repo": name, "case": case, "operations": result["actionable_before"], "expected": len(want), "found": len(got & want), "false": sorted(map(list, got - want)), "missed": sorted(map(list, want - got)),
                     "introduced": len(new), "expected_introduced": expected_introduced, "introduced_at": [[n["file"], n["line"], n["algorithm"]] for n in new[:5]],
                     "deleted_verdicts": None, "ok": got == want and len(new) == expected_introduced})
        return result
    base = record("same", verify(files, dict(files), before_scan=first, after_scan=scan_detailed(dict(files))))
    weak = {(o["before"]["file"], o["before"]["line"]) for o in base["operations"] if o["weak_today"]}
    pool = [p for p in sorted(files) if os.path.splitext(p)[1] in ADD and files[p].strip() and "\x00" not in files[p]]
    for p in rng.sample(pool, min(3, len(pool))):
        r = record("introduced", verify(files, {**files, p: files[p] + ADD[os.path.splitext(p)[1]]}, before_scan=first), (), 1)
        if any(n["file"] != p for n in r["introduced"]): rows[-1]["ok"] = False
    sites = {}
    for p, s in files.items():
        for m in SITES[os.path.splitext(p)[1]].finditer(s) if os.path.splitext(p)[1] in SITES else ():
            line = s.count("\n", 0, m.start()) + 1
            if (p, line) in weak: sites.setdefault((p, line), m)          # calls that the scanner reported
    keys = sorted(sites)
    if len(keys) >= 2:
        chosen = set(rng.sample(keys, len(keys) // 2)); after = dict(files)
        for p, line in sorted(chosen, key=lambda k: (k[0], -sites[k].start())):
            ext = os.path.splitext(p)[1]; after[p] = sub(after[p], sites[p, line], strong(ext, sites[p, line]))
        for p in {p for p, _ in chosen if p.endswith(".go")}: after[p] = go_import(after[p], "crypto/sha256")
        record("partial", verify(files, after, before_scan=first), chosen); rows[-1]["kept"] = len(keys) - len(chosen)
    if keys:
        p = rng.choice(sorted({k[0] for k in keys})); r = record("deleted", verify(files, {k: v for k, v in files.items() if k != p}, before_scan=first))
        rows[-1]["deleted_verdicts"] = [o["verdict"] for o in r["operations"] if o["before"]["file"] == p]
    return name, round(time.time() - t), rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--repos", required=True); ap.add_argument("--out", required=True); ap.add_argument("--only"); ap.add_argument("--skip", default=""); ap.add_argument("--workers", type=int, default=4); a = ap.parse_args()
    roots = [os.path.join(a.repos, r) for r in sorted(os.listdir(a.repos)) if os.path.isdir(os.path.join(a.repos, r)) and (not a.only or r in a.only.split(",")) and r not in a.skip.split(",")]
    size = lambda r: sum(len(f) for _, _, f in os.walk(r)); roots.sort(key=size, reverse=True); rows = []
    with ProcessPoolExecutor(a.workers, max_tasks_per_child=1) as pool:
        for f in as_completed([pool.submit(run, r) for r in roots]):
            name, sec, got = f.result(); rows += got; print(name, sec, "s", [(r["case"], r["ok"], r["found"], r["expected"], len(r["false"]), r["introduced"]) for r in got], flush=True)
    rows.sort(key=lambda r: (r["case"], r["repo"])); summary = {}
    for c in ("same", "introduced", "partial", "deleted"):
        x = [r for r in rows if r["case"] == c]
        summary[c] = {"pairs": len(x), "repositories": len({r["repo"] for r in x}), "exact": sum(r["ok"] for r in x), "operations": sum(r["operations"] for r in x), "expected": sum(r["expected"] for r in x), "found": sum(r["found"] for r in x),
                      "false_remediated": sum(len(r["false"]) for r in x), "introduced": sum(r["introduced"] for r in x), "expected_introduced": sum(r["expected_introduced"] for r in x), "kept": sum(r.get("kept", 0) for r in x)}
    json.dump({"repositories": len(roots), "summary": summary, "rows": rows}, open(a.out, "w"), indent=1); print(json.dumps(summary, indent=1))
