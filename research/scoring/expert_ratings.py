"""The class weights of the readiness score against severity ratings that other people published.

    python expert_ratings.py --advisories adv.jsonl --projects ../migration/results --out results/expert_ratings.json      (needs the package `cvss`)

Two sources: ratings.json (six tools; the severity that each vendor gives its own rules) and the CVSS v3 base scores that
reviewers gave to GitHub-reviewed advisories.  Ratings of one source are compared with each other only; the numbers of different
scales are never averaged as if they were one scale.  A dedicated expert study is still missing: these ratings were made for
other purposes, and only two of the tools rate quantum-vulnerable algorithms at all.
"""
import argparse, glob, itertools, json, os, statistics, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../backend"))
from assessment.scoring import EXPOSURE_WEIGHTS, score_from_counts
from score_study import kendall

SECRET, ALGO = {"CWE-798", "CWE-321", "CWE-259"}, {"CWE-326", "CWE-327", "CWE-328", "CWE-757", "CWE-1240", "CWE-916"}


def main():
    ap = argparse.ArgumentParser(); [ap.add_argument("--" + x, required=True) for x in ("advisories", "projects", "out")]; a = ap.parse_args(); here = os.path.dirname(os.path.abspath(__file__))
    from cvss import CVSS3
    panel, pairs = json.load(open(f"{here}/ratings.json"))["raters"], {}
    for r in panel:
        place = (lambda v: v / r["scale"][-1]) if isinstance(r["scale"][0], int) else (lambda v: r["scale"].index(v) / (len(r["scale"]) - 1))
        r["relative"] = {k: round(place(v[0]), 2) for k, v in r["ratings"].items()}
        for x, y in itertools.combinations(EXPOSURE_WEIGHTS, 2):
            if x in r["relative"] and y in r["relative"]:
                d, w = r["relative"][x] - r["relative"][y], EXPOSURE_WEIGHTS[x] - EXPOSURE_WEIGHTS[y]
                verdict = "same order" if d * w > 0 or d == w == 0 else "opposite order" if d * w < 0 else "rater separates, weights equal" if w == 0 else "rater equal, weights separate"
                pairs.setdefault(f"{x} vs {y}", {}).setdefault(verdict, []).append(r["rater"])
    groups = {"exposed_secret": [], "disallowed_today": []}
    for x in map(json.loads, open(a.advisories)):
        cwe = set(x["database_specific"].get("cwe_ids", [])); v = next((s["score"] for s in x.get("severity", []) if s["type"] == "CVSS_V3"), None)
        if x.get("withdrawn") or not v or bool(cwe & SECRET) == bool(cwe & ALGO): continue
        groups["exposed_secret" if cwe & SECRET else "disallowed_today"].append(float(CVSS3(v).base_score))
    A, B = groups["exposed_secret"], groups["disallowed_today"]; more = sum((x > y) + .5 * (x == y) for x in A for y in B) / (len(A) * len(B))
    cvss = {k: {"advisories": len(v), "median": statistics.median(v), "mean": round(statistics.mean(v), 2), "quartiles": [round(q, 1) for q in statistics.quantiles(v, n=4)]} for k, v in groups.items()}
    cvss["probability_secret_rated_higher"] = round(more, 3)
    alternatives = {"Q-SHIELD": EXPOSURE_WEIGHTS,
        "disallowed algorithms at the CodeQL ratio (7.5/9.8)": {**EXPOSURE_WEIGHTS, "disallowed_today": .77},
        "quantum classes at the published LOW ratings": {**EXPOSURE_WEIGHTS, "quantum_key_establishment": .25, "quantum_signature": .25},
        "both": {**EXPOSURE_WEIGHTS, "disallowed_today": .77, "quantum_key_establishment": .25, "quantum_signature": .25}}
    projects = {}
    for f in sorted(glob.glob(f"{a.projects}/*-pqc-only.json")):
        d = json.load(open(f))
        if "scan_before" in d: projects[os.path.basename(f)[:-14]] = {n: [round(score_from_counts(d[s]["exposure_counts"], w)[0], 1) for s in ("scan_before", "scan_after")] for n, w in alternatives.items()}
    table = [t["counts"] for t in json.load(open(f"{here}/results/scoring.json"))["real_repositories"]["table"]]; base = [score_from_counts(c)[0] for c in table]
    out = {"panel": panel, "pairs": pairs, "cvss_v3": cvss, "alternative_weights": alternatives, "migrated_projects_before_after": projects,
           "repositories": len(table), "kendall_tau_of_repository_ranking": {n: round(kendall(base, [score_from_counts(c, w)[0] for c in table]), 3) for n, w in alternatives.items()}}
    json.dump(out, open(a.out, "w"), indent=1); print(json.dumps({k: v for k, v in out.items() if k != "panel"}, indent=1))


main()
