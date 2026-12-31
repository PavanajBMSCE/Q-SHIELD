"""Evaluate detectors on the third-party-labelled dataset.

    python evaluate.py --ext EXT --cases cases.jsonl --tool qshield --backend ../../backend --split heldout --out r.json
Tools: qshield (any backend checkout), semgrep, bandit, gosec.
"""
from __future__ import annotations
import argparse, json, math, os, re, subprocess, sys, time
from collections import defaultdict


def wilson(k, n, z=1.959964):
    if not n: return None
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0, c - h), 4), round(min(1, c + h), 4)]


def metrics(tp, fp, fn, tn):
    r = lambda a, b: round(a / b, 4) if b else None
    p, rc = r(tp, tp + fp), r(tp, tp + fn)
    return {"n": tp + fp + fn + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": p, "recall": rc,
            "f1": r(2 * tp, 2 * tp + fp + fn), "fpr": r(fp, fp + tn), "fnr": r(fn, fn + tp),
            "precision_ci95": wilson(tp, tp + fp), "recall_ci95": wilson(tp, tp + fn), "fpr_ci95": wilson(fp, fp + tn)}


WEAK_V1 = {"MD5", "SHA-1", "DES"}


def qshield_weak(f):
    if "is_weak" in f:
        return bool(f["is_weak"])
    if f["algorithm"] in WEAK_V1: return True
    return f["algorithm"] in ("Weak Configuration", "AES") and f["severity"] == "HIGH"


def run_qshield(ext, cases, backend):
    sys.path.insert(0, os.path.abspath(backend))
    from scanner import crypto_detector as cd
    ctx_scan = getattr(cd, "scan_project", None)
    out = {}
    for path in sorted({c["path"] for c in cases}):
        ctx = next(c["ctx"] for c in cases if c["path"] == path)
        raw = open(f"{ext}/{path}", "rb").read()
        if ctx_scan:
            files = {path: raw, **{p: open(f"{ext}/{p}", "rb").read() for p in ctx}}
            fs = [f for f in ctx_scan(files) if f["file_name"] == path]
        else:
            fs = cd.scan_file(path, raw) if os.path.splitext(path)[1].lower() in cd.SUPPORTED_EXTENSIONS else []
        out[path] = [{"line": f["line_number"], "start": f.get("start_line", f["line_number"]), "algorithm": f["algorithm"], "weak": qshield_weak(f) and f["algorithm"] != "Hardcoded Secret", "why": f["finding"]} for f in fs]
    return out


SEMGREP_IDS = re.compile(r"CWE-(326|327|328)\b")


def run_semgrep(ext, cases, tmp):
    import yaml, glob
    cfg = f"{tmp}/crypto_rules.yaml"; rules = []; seen = set()
    for y in sorted(glob.glob(f"{ext}/semgrep-rules/**/*.y*ml", recursive=True)):
        try: doc = yaml.safe_load(open(y))
        except Exception: continue
        if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
            for r in doc["rules"]:
                if SEMGREP_IDS.search(str(r.get("metadata", {}).get("cwe", ""))) and r["id"] not in ("gcm-detection",):
                    r = dict(r); r["id"] = re.sub(r"\W", "-", os.path.relpath(y, ext)) + "." + r["id"]
                    if r["id"] not in seen: seen.add(r["id"]); rules.append(r)
    yaml.safe_dump({"rules": rules}, open(cfg, "w"))
    lst = sorted({c["path"] for c in cases if c["dataset"] != "semgrep"})
    out = {p: [] for p in lst}
    for i in range(0, len(lst), 400):
        r = subprocess.run(["semgrep", "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--json", "-q", "--config", cfg,
                            "--max-target-bytes=0", *lst[i:i + 400]], cwd=ext, capture_output=True, text=True)
        for f in json.loads(r.stdout)["results"]:
            out[f["path"]].append({"line": f["start"]["line"], "algorithm": f["check_id"].split(".")[-1], "weak": True, "why": f["check_id"]})
    return out


def run_bandit(ext, cases, tmp):
    lst = sorted({c["path"] for c in cases if c["path"].endswith(".py")}); out = {p: [] for p in lst}
    ids = "B303,B304,B305,B324,B413,B502,B503,B504,B505"
    r = subprocess.run([sys.executable, "-m", "bandit", "-q", "-f", "json", "-t", ids, *lst], cwd=ext, capture_output=True, text=True)
    for f in json.loads(r.stdout)["results"]:
        if f["test_id"] == "B413": continue   # import-only rule
        out[os.path.normpath(f["filename"])].append({"line": f["line_number"], "algorithm": f["test_id"], "weak": True, "why": f["issue_text"][:80]})
    return out


def run_gosec(ext, cases, tmp):
    import shutil
    out = {}
    for p in sorted({c["path"] for c in cases if c["path"].endswith(".go") and c["dataset"] != "gosec"}):
        d = f"{tmp}/g"; shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
        shutil.copy(f"{ext}/{p}", f"{d}/main.go"); open(f"{d}/go.mod", "w").write("module x\ngo 1.24\n")
        r = subprocess.run(["gosec", "-quiet", "-fmt=json", "-include=G401,G402,G403,G405,G406", "./..."], cwd=d, capture_output=True, text=True)
        try: res = json.loads(r.stdout)["Issues"] or []
        except Exception: res = []
        out[p] = [{"line": int(str(f["line"]).split("-")[0]), "algorithm": f["rule_id"], "weak": True, "why": f["details"]} for f in res]
    return out


def decide(case, fs):
    if case["kind"] == "weak_file":
        return any(f["weak"] for f in fs)
    a, b = case["line"]
    fs = [f for f in fs if a <= f["line"] <= b or a <= f.get("start", f["line"]) <= b]   # argument line or statement start
    if case["kind"] == "inventory":
        return any(f["algorithm"] == case["expected"] for f in fs)
    return any(f["weak"] for f in fs)


def main():
    ap = argparse.ArgumentParser()
    for x in ("ext", "cases", "tool", "out"): ap.add_argument("--" + x, required=True)
    ap.add_argument("--backend"); ap.add_argument("--split", default="heldout"); ap.add_argument("--tmp", default="/tmp")
    ap.add_argument("--errors", action="store_true")
    a = ap.parse_args(); ext = os.path.abspath(a.ext)
    cases = [json.loads(l) for l in open(a.cases)]
    cases = [c for c in cases if a.split == "all" or c["split"] == a.split]
    t = time.perf_counter()
    found = {"qshield": lambda: run_qshield(ext, cases, a.backend), "semgrep": lambda: run_semgrep(ext, cases, a.tmp),
             "bandit": lambda: run_bandit(ext, cases, a.tmp), "gosec": lambda: run_gosec(ext, cases, a.tmp)}[a.tool]()
    elapsed = time.perf_counter() - t
    groups, errors = defaultdict(lambda: [0, 0, 0, 0]), []
    inv = defaultdict(lambda: [0, 0]); fam_file = {"truth": set(), "found": set()}
    for c in cases:
        if c["path"] not in found: continue
        fs = found[c["path"]]; hit = decide(c, fs)
        if c["kind"] == "inventory":
            for g in ("all", "lang:" + c["language"], "family:" + c["expected"]):
                inv[g][0] += hit; inv[g][1] += 1
            fam_file["truth"].add((c["path"], c["expected"]))
            if not hit: errors.append({"id": c["id"], "type": "INV_MISS"})
            continue
        idx = (0 if hit else 2) if c["expected"] else (1 if hit else 3)
        for g in ("all", "lang:" + c["language"], "dataset:" + c["dataset"]):
            groups[g][idx] += 1
        if idx in (1, 2):
            errors.append({"id": c["id"], "type": "FP" if idx == 1 else "FN",
                           "findings": [f for f in fs if f["weak"]][:4]})
    inv_paths = {p for p, _ in fam_file["truth"]}
    known = {f for _, f in fam_file["truth"]}
    fam_file["found"] = {(p, f["algorithm"]) for p in inv_paths for f in found.get(p, []) if f["algorithm"] in known}
    both = fam_file["truth"] & fam_file["found"]
    res = {"tool": a.tool, "backend": a.backend, "split": a.split, "seconds": round(elapsed, 3),
           "weak": {g: metrics(*v) for g, v in sorted(groups.items())},
           "inventory_line_recall": {g: {"found": k, "n": n, "recall": round(k / n, 4), "ci95": wilson(k, n)} for g, (k, n) in sorted(inv.items())},
           "inventory_file_family": {"truth": len(fam_file["truth"]), "reported": len(fam_file["found"]), "matched": len(both),
                                     "recall": round(len(both) / max(1, len(fam_file["truth"])), 4),
                                     "precision_lower_bound": round(len(both) / max(1, len(fam_file["found"])), 4)},
           "errors": errors}
    json.dump(res, open(a.out, "w"), indent=1)
    for g, m in res["weak"].items(): print(f"{g:28s} n={m['n']:<5d} TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']}  P={m['precision']} R={m['recall']} F1={m['f1']} FPR={m['fpr']}")
    print("inventory", res["inventory_line_recall"].get("all"), res["inventory_file_family"])
    if a.errors:
        for e in errors: print(json.dumps(e)[:300])


if __name__ == "__main__":
    main()
