"""Paired comparison, macro averages, bootstrap CIs and root causes from evaluate.py outputs.

    python summarize.py --ext EXT --cases cases.jsonl --results results --out results/summary.json
"""
import argparse, json, math, random, re
from collections import Counter, defaultdict


def prf(rows):
    tp = sum(p and y for y, p in rows); fp = sum(p and not y for y, p in rows); fn = sum(y and not p for y, p in rows); tn = len(rows) - tp - fp - fn
    d = lambda a, b: a / b if b else float("nan")
    return dict(n=len(rows), tp=tp, fp=fp, fn=fn, tn=tn, precision=d(tp, tp + fp), recall=d(tp, tp + fn), f1=d(2 * tp, 2 * tp + fp + fn), fpr=d(fp, fp + tn), fnr=d(fn, tp + fn),
                balanced_accuracy=(d(tp, tp + fn) + d(tn, tn + fp)) / 2)


def mcnemar(b, c):
    """Exact two-sided McNemar p-value."""
    n = b + c
    if n == 0: return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def cluster_bootstrap(rows, clusters, reps=2000, seed=20261230):
    rng = random.Random(seed); by = defaultdict(list)
    for r, c in zip(rows, clusters): by[c].append(r)
    keys = list(by); out = defaultdict(list)
    for _ in range(reps):
        m = prf([r for k in rng.choices(keys, k=len(keys)) for r in by[k]])
        for k in ("precision", "recall", "f1", "fpr"):
            if m[k] == m[k]: out[k].append(m[k])
    return {k: [round(sorted(v)[int(len(v) * q)], 4) for q in (0.025, 0.975)] for k, v in out.items()}


# Root causes were assigned by reading every held-out error; each rule below names the cases it covers.
CAUSES = [
    (r"cryptoapi-bench:.*ABPSCase", "FP", "path-insensitive: weak value assigned on an infeasible or overwritten branch"),
    (r"cryptoapi-bench:.*(ABICase|BBCase)", "FN", "value reaches the API through object fields or calls across classes"),
    (r"gosec:.*g403", "FP", "path- or type-insensitive key-size resolution"), (r"gosec:.*g403", "FN", "key size computed or passed through unresolved data flow"),
    (r"semgrep:.*(bad_imports|blowfish-insufficient|use-of-md5|use-of-md5-digest)", "FP", "suite label conflict: line is marked 'ok' for one rule although it uses an algorithm other rules of the suite flag"),
    (r"semgrep:.*bad_imports", "FN", "label concerns a non-cryptographic module (CGI)"),
    (r"semgrep:.*(rsa-key-size|rsa_key)", "FN", "policy difference: suite requires RSA >= 3072 bits, Q-SHIELD applies the 2048-bit minimum of SP 800-131A"),
    (r"semgrep:terraform|kics:.*positive2", "FN", "infrastructure default or provider policy name: insecure setting is absent or implied, or the line precedes it"),
    (r"semgrep:.*(weak-crypto\.php|sha224-hash|insecure-cipher-mode)", "FN", "API or parameter not in the knowledge base"),
    (r"codeql:.*Test\.java#L(47|48|49|50)$", "FN", "policy difference: CBC reported as MEDIUM review item, not as weak"),
    (r"codeql:.*java", "FN", "unresolved or unknown algorithm name / property default"),
    (r"codeql:.*broken_crypto\.rb", "FP", "suite label conflict: Blowfish/CAST5/IDEA labelled strong, but not approved by SP 800-131A"),
    (r"codeql:.*test\.cpp", "FP", "name heuristic on a macro whose body was removed"), (r"codeql:.*test\.cpp", "FN", "in-house wrapper name not decomposed (also missed by CodeQL)"),
    (r"kics:", "FP", "setting is insecure but outside the scope of the labelled query"),
]


def main():
    ap = argparse.ArgumentParser()
    for x in ("ext", "cases", "results", "out"): ap.add_argument("--" + x, required=True)
    a = ap.parse_args(); C = {c["id"]: c for c in map(json.loads, open(a.cases))}
    res = {}; tools = {}
    for tool in ("v1", "v2", "semgrep", "bandit", "gosec"):
        d = json.load(open(f"{a.results}/{tool}_heldout.json")); wrong = {e["id"] for e in d["errors"]}
        paths = lambda c: (tool in ("v1", "v2") or (tool == "semgrep" and c["dataset"] != "semgrep") or (tool == "bandit" and c["path"].endswith(".py"))
                           or (tool == "gosec" and c["path"].endswith(".go") and c["dataset"] != "gosec"))
        tools[tool] = {i: (bool(c["expected"]), bool(c["expected"]) != (i in wrong)) for i, c in C.items()
                       if c["split"] == "heldout" and c["kind"] != "inventory" and paths(c)}
        m = prf(list(tools[tool].values()))
        assert m["n"] == d["weak"]["all"]["n"] and m["tp"] == d["weak"]["all"]["tp"] and m["fp"] == d["weak"]["all"]["fp"], (tool, m)
    v2 = tools["v2"]
    clusters = lambda ids: [C[i]["path"] for i in ids]
    res["overall"] = {t: {**prf(list(r.values())), "bootstrap_ci95": cluster_bootstrap(list(r.values()), clusters(r))} for t, r in tools.items()}
    macro = {}
    for t in ("v1", "v2"):
        per = defaultdict(list)
        for i, r in tools[t].items(): per[C[i]["dataset"]].append(r)
        ms = {k: prf(v) for k, v in per.items()}
        macro[t] = {"datasets": len(ms), **{k: sum(m[k] for m in ms.values() if m[k] == m[k]) / sum(m[k] == m[k] for m in ms.values()) for k in ("precision", "recall", "f1", "fpr")}}
    res["macro_over_datasets"] = macro
    res["paired"] = {}
    for t in ("v1", "semgrep", "bandit", "gosec"):
        ids = list(tools[t]); ok = lambda T, i: tools[T][i][0] == tools[T][i][1]
        b = sum(ok("v2", i) and not ok(t, i) for i in ids); c = sum(ok(t, i) and not ok("v2", i) for i in ids)
        res["paired"][t] = {"common_cases": len(ids), "qshield": prf([v2[i] for i in ids]), "other": prf([tools[t][i] for i in ids]), "only_qshield_correct": b, "only_other_correct": c, "mcnemar_exact_p": mcnemar(b, c)}
    causes, unassigned = Counter(), []
    for i, (y, p) in v2.items():
        if y == p: continue
        kind = "FN" if y else "FP"
        hit = next((txt for rx, k, txt in CAUSES if k == kind and re.search(rx, i)), None)
        if hit: causes[(kind, hit)] += 1
        else: unassigned.append((kind, i))
    res["root_causes"] = [{"type": k, "cause": t, "count": n} for (k, t), n in sorted(causes.items(), key=lambda x: (x[0][0], -x[1]))]
    res["unassigned"] = unassigned
    r4 = lambda o: {k: r4(v) for k, v in o.items()} if isinstance(o, dict) else [r4(x) for x in o] if isinstance(o, list) else float(f"{o:.4g}") if isinstance(o, float) else o
    json.dump(r4(res), open(a.out, "w"), indent=1)
    print(json.dumps(r4(res), indent=0)[:6500])


if __name__ == "__main__": main()
