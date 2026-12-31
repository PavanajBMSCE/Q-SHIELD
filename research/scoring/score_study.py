"""Validity and sensitivity of the readiness score, compared with Eq. (1) of the first manuscript.

  A. Labelled bundles   projects assembled from held-out third-party benchmark files, so the number of
                        unsafe files is known independently of Q-SHIELD
  B. Real repositories  agreement with the crypto findings of an independent analyser (Semgrep rules)
  C. Discrimination     how often two projects with different exposure receive the same score
  D. Sensitivity        rank stability and band changes when weights, scale and thresholds are perturbed

    python score_study.py --ext EXT --cases ../accuracy/cases.jsonl --scans DIR --semgrep DIR --backend ../../backend --out results/scoring.json
"""
import argparse, itertools, json, os, random, sys
from collections import Counter, defaultdict


def ranks(x):
    order = sorted(range(len(x)), key=lambda i: x[i]); r = [0.0] * len(x); i = 0
    while i < len(x):
        j = i
        while j + 1 < len(x) and x[order[j + 1]] == x[order[i]]: j += 1
        for k in range(i, j + 1): r[order[k]] = (i + j) / 2
        i = j + 1
    return r


def spearman(a, b):
    a, b = ranks(a), ranks(b); ma, mb = sum(a) / len(a), sum(b) / len(b)
    num = sum((x - ma) * (y - mb) for x, y in zip(a, b)); den = (sum((x - ma) ** 2 for x in a) * sum((y - mb) ** 2 for y in b)) ** .5
    return num / den if den else float("nan")


def kendall(a, b):
    """tau-b"""
    c = d = ta = tb = 0
    for i, j in itertools.combinations(range(len(a)), 2):
        x, y = (a[i] > a[j]) - (a[i] < a[j]), (b[i] > b[j]) - (b[i] < b[j])
        if x and y: c += x == y; d += x != y
        elif x: tb += 1
        elif y: ta += 1
    return (c - d) / (((c + d + ta) * (c + d + tb)) ** .5 or 1)


def boot(a, b, fn, reps=1000, seed=7):
    rng = random.Random(seed); v = []
    for _ in range(reps):
        i = [rng.randrange(len(a)) for _ in a]; r = fn([a[k] for k in i], [b[k] for k in i])
        if r == r: v.append(r)
    v.sort(); return [round(v[int(len(v) * .025)], 3), round(v[int(len(v) * .975)], 3)]


def main():
    ap = argparse.ArgumentParser()
    for x in ("ext", "cases", "scans", "semgrep", "backend", "out"): ap.add_argument("--" + x, required=True)
    a = ap.parse_args(); sys.path.insert(0, os.path.abspath(a.backend))
    from assessment.scoring import BANDS, EXPOSURE_WEIGHTS, SCALE_K, band, calculate_eq1_metrics, calculate_readiness_metrics, exposure_counts, score_from_counts
    from inventory.metadata import INVENTORY_ALGORITHMS
    from scanner.crypto_detector import scan_project
    out = {"weights": EXPOSURE_WEIGHTS, "scale": SCALE_K}
    inv = lambda fs: [dict(algorithm=k[0]) for k in {(f["algorithm"], f["file_name"]) for f in fs if f["algorithm"] in INVENTORY_ALGORITHMS and f["confidence"] != "LOW"}]

    # A -------------------------------------------------------------------------------------------
    cases = [c for c in map(json.loads, open(a.cases)) if c["split"] == "heldout" and c["kind"] == "weak_file" and c["dataset"] in ("owasp-java", "owasp-python", "cryptoapi-bench", "gosec")]
    found = {}
    for c in cases:
        files = {p: open(f"{a.ext}/{p}", "rb").read() for p in [c["path"], *c["ctx"]]}
        found[c["path"]] = [f for f in scan_project(files) if f["file_name"] == c["path"]]
    bad, good = [c for c in cases if c["expected"]], [c for c in cases if not c["expected"]]
    rng = random.Random(20261230); truth, new, old, sat = [], [], [], 0
    for _ in range(400):
        n = rng.choice([5, 10, 20, 40, 80]); k = round(n * rng.random())
        pick = rng.sample(bad, min(k, len(bad))) + rng.sample(good, min(n - k, len(good)))
        fs = [f for c in pick for f in found[c["path"]]]
        truth.append(sum(c["expected"] for c in pick)); new.append(calculate_readiness_metrics(inv(fs), fs)["exposure_index"])
        e = calculate_eq1_metrics(inv(fs), fs); old.append(100 - e["readiness_score"]); sat += bool(e["saturated_categories"])
    many = [i for i, t in enumerate(truth) if t >= 5]
    out["labelled_bundles"] = {"bundles": len(truth), "source_files": len(cases), "unsafe_files_range": [min(truth), max(truth)],
        "exposure_spearman": round(spearman(truth, new), 3), "exposure_ci95": boot(truth, new, spearman), "eq1_spearman": round(spearman(truth, old), 3), "eq1_ci95": boot(truth, old, spearman), "eq1_saturated_fraction": round(sat / len(truth), 3),
        "subset_5_or_more_unsafe": {"n": len(many), "exposure_spearman": round(spearman([truth[i] for i in many], [new[i] for i in many]), 3), "eq1_spearman": round(spearman([truth[i] for i in many], [old[i] for i in many]), 3)}}

    # B, C ----------------------------------------------------------------------------------------
    names, N, O, counts, S, kloc = [], [], [], [], [], []
    for f in sorted(os.listdir(a.scans)):
        scan = json.load(open(f"{a.scans}/{f}")); fs = scan["findings"]; name = f[:-5]
        m = calculate_readiness_metrics(inv(fs), fs); e = calculate_eq1_metrics(inv(fs), fs)
        names.append(name); N.append(m["exposure_index"]); O.append(e["readiness_score"]); counts.append(m["exposure_counts"]); kloc.append(scan["lines"] / 1000)
        p = f"{a.semgrep}/{f}"; S.append(json.load(open(p))["crypto_findings"] if os.path.exists(p) else None)
    have = [i for i, s in enumerate(S) if s is not None]; s = [S[i] for i in have]
    weak = [counts[i]["disallowed_today"] for i in have]
    out["real_repositories"] = {"n": len(names), "with_semgrep": len(have),
        "disallowed_vs_semgrep_spearman": round(spearman(weak, s), 3), "disallowed_ci95": boot(weak, s, spearman),
        "exposure_vs_semgrep_spearman": round(spearman([N[i] for i in have], s), 3), "exposure_ci95": boot([N[i] for i in have], s, spearman),
        "eq1_vs_semgrep_spearman": round(spearman([100 - O[i] for i in have], s), 3), "eq1_ci95": boot([100 - O[i] for i in have], s, spearman),
        "table": [{"repository": n, "kloc": round(k, 1), "readiness": round(score_from_counts(c)[0], 1), "exposure": x, "per_kloc": round(x / k, 2), "counts": c, "eq1_score": o, "semgrep": g} for n, k, c, x, o, g in zip(names, kloc, counts, N, O, S)]}
    pairs = [(i, j) for i, j in itertools.combinations(range(len(names)), 2) if N[i] != N[j]]
    out["discrimination"] = {"pairs_with_different_exposure": len(pairs), "eq1_ties": sum(O[i] == O[j] for i, j in pairs), "eq1_tie_rate": round(sum(O[i] == O[j] for i, j in pairs) / len(pairs), 3), "exposure_ties": 0,
        "eq1_distinct_scores": len(set(O)), "exposure_distinct_values": len(set(N)), "eq1_minimum_score": min(O), "projects_at_eq1_minimum": sum(o == min(O) for o in O)}

    # D -------------------------------------------------------------------------------------------
    base = [score_from_counts(c)[0] for c in counts]; rng = random.Random(42); res = {}
    for label, spread in (("+/-25%", .25), ("+/-50%", .5)):
        tau, flips = [], 0
        for _ in range(1000):
            w = {k: v * rng.uniform(1 - spread, 1 + spread) for k, v in EXPOSURE_WEIGHTS.items()}; r = [score_from_counts(c, w)[0] for c in counts]
            tau.append(kendall(base, r)); flips += sum(band(x) != band(y) for x, y in zip(base, r))
        tau.sort(); res[label] = {"draws": 1000, "kendall_tau_median": round(tau[500], 3), "kendall_tau_p2.5": round(tau[25], 3), "band_change_rate": round(flips / (1000 * len(base)), 3)}
    tau = []
    for _ in range(1000):                                   # any weights that respect the ordering taken from the standards
        x = sorted((rng.random() for _ in range(4)), reverse=True); w = dict(zip(("disallowed_today", "quantum_key_establishment", "quantum_signature", "legacy_review"), (1.0, *x[1:]))); w["exposed_secret"] = 1.0
        tau.append(kendall(base, [score_from_counts(c, w)[0] for c in counts]))
    tau.sort(); res["any order-preserving weights"] = {"draws": 1000, "kendall_tau_median": round(tau[500], 3), "kendall_tau_p2.5": round(tau[25], 3)}
    res["scale K"] = {str(k): {"kendall_tau": round(kendall(base, [score_from_counts(c, scale=k)[0] for c in counts]), 3), "band_change_rate": round(sum(band(x) != band(score_from_counts(c, scale=k)[0]) for x, c in zip(base, counts)) / len(base), 3)} for k in (5, 20)}
    res["band thresholds"] = {f"{d:+d}": round(sum(band(x) != band(x, [(l + d if l else 0, n) for l, n in BANDS]) for x in base) / len(base), 3) for d in (-10, -5, 5, 10)}
    drop = {}
    for k in EXPOSURE_WEIGHTS: drop[k] = round(kendall(base, [score_from_counts(c, {**EXPOSURE_WEIGHTS, k: 0})[0] for c in counts]), 3)
    res["class removed (kendall tau)"] = drop
    out["sensitivity"] = res
    json.dump(out, open(a.out, "w"), indent=1); print(json.dumps({k: ({x: y for x, y in v.items() if x != "table"} if isinstance(v, dict) else v) for k, v in out.items()}, indent=0))
    for t in out["real_repositories"]["table"]: print(t["repository"], t["kloc"], t["readiness"], t["exposure"], list(t["counts"].values()), t["eq1_score"], t["semgrep"])


if __name__ == "__main__": main()
