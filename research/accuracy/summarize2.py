"""Second held-out set and configuration files labelled by running programs: intervals clustered by file, paired tests, per source and language.

    python summarize2.py            (reads results/set2_*, results/executed_*; writes results/summary2.json)
"""
import json, os
from collections import defaultdict
from summarize import cluster_bootstrap, mcnemar, prf

H = os.path.dirname(os.path.abspath(__file__)); L = lambda p: json.load(open(os.path.join(H, p)))
lines = lambda p: {c["id"]: c for c in map(json.loads, open(os.path.join(H, p)))}


def table(cases, result, keep=lambda c: True):
    d = L(f"results/{result}"); wrong = {e["id"] for e in d["errors"]}
    rows = {i: (bool(c["expected"]), bool(c["expected"]) != (i in wrong)) for i, c in cases.items() if c.get("split", "heldout") == "heldout" and c.get("kind") != "inventory" and keep(c)}
    m, w = prf(list(rows.values())), d["weak"]["all"]; assert (m["n"], m["tp"], m["fp"]) == (w["n"], w["tp"], w["fp"]), (result, m, w)
    return rows


def full(cases, rows): return {**prf(list(rows.values())), "bootstrap_ci95": cluster_bootstrap(list(rows.values()), [cases[i]["path"] for i in rows])}


def paired(a, b):
    ids = sorted(set(a) & set(b)); ok = lambda r, i: r[i][0] == r[i][1]
    return {"common_cases": len(ids), "qshield": prf([a[i] for i in ids]), "other": prf([b[i] for i in ids]),
            "mcnemar_exact_p": mcnemar(sum(ok(a, i) and not ok(b, i) for i in ids), sum(ok(b, i) and not ok(a, i) for i in ids))}


C, E = lines("cases2.jsonl"), lines("cases_executed.jsonl")
now, old = table(C, "set2_iter2_heldout.json"), table(C, "set2_iter1_heldout.json")
sg, bd = table(C, "set2_semgrep_heldout.json"), table(C, "set2_bandit_heldout.json", lambda c: c["path"].endswith(".py"))
x_now, x_old = table(E, "executed_final.json"), table(E, "executed_iter1.json"); src = defaultdict(list); src_old = defaultdict(list)
for i in now: src[C[i]["dataset"]].append(now[i]); src_old[C[i]["dataset"]].append(old[i])
out = {"set2": {"qshield": full(C, now), "iteration1": full(C, old), "semgrep": full(C, sg), "bandit": full(C, bd), "files": len({C[i]["path"] for i in now}),
                "by_source": {k: {"now": prf(v), "iteration1": prf(src_old[k])} for k, v in sorted(src.items())},
                "paired": {"semgrep": paired(now, sg), "bandit": paired(now, bd), "iteration1": paired(now, old)}},
       "executed": {"qshield": full(E, x_now), "iteration1": full(E, x_old), "paired_iteration1": paired(x_now, x_old)}}
json.dump(out, open(os.path.join(H, "results/summary2.json"), "w"), indent=1, default=float)
for k in ("qshield", "iteration1", "semgrep", "bandit"): print(k, {a: b if isinstance(b, (int, dict)) else round(b, 3) for a, b in out["set2"][k].items()})
print(out["set2"]["paired"]); print({k: (v["now"]["n"], round(v["now"]["f1"], 3)) for k, v in out["set2"]["by_source"].items()}); print(out["executed"]["qshield"])
