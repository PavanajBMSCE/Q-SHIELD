"""Does the exposure fall when maintainers fix a cryptographic weakness that advisory reviewers accepted?

    python fix_study.py --fixes DIR --advisories adv.jsonl --backend ../../backend --out results/fix_commits.json

The judgement is not the authors': the maintainers wrote the fix and GitHub's reviewers confirmed the weakness.  Every advisory
fetched by fetch_fixes.py is counted, including those about protocol logic, timing or key handling, which no list of
algorithms can show.  `visible` = the scanner reports some exposure of the matching kind in the changed files before the fix.
"""
import argparse, collections, json, math, os, sys

SECRET = {"CWE-798", "CWE-321"}


def sign_test(k, n):
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(max(k, n - k), n + 1)) / 2 ** n) if n else None


def main():
    ap = argparse.ArgumentParser(); [ap.add_argument("--" + x, required=True) for x in ("fixes", "advisories", "backend", "out")]; a = ap.parse_args(); sys.path.insert(0, os.path.abspath(a.backend))
    from assessment.scoring import exposure_counts, score_from_counts
    from scanner.crypto_detector import scan_project
    A = {x["id"]: x for x in map(json.loads, open(a.advisories))}; rows = []
    for ident in sorted(os.listdir(a.fixes)):
        meta = json.load(open(f"{a.fixes}/{ident}/meta.json"))
        if meta["status"] != "ok": continue
        counts = {}
        for side in ("before", "after"):
            root = f"{a.fixes}/{ident}/{side}"; files = {os.path.relpath(f"{d}/{f}", root): open(f"{d}/{f}", "rb").read() for d, _, fs in os.walk(root) for f in fs}
            counts[side] = exposure_counts([], scan_project(files)) if files else {}
        cwe = sorted(A[ident]["database_specific"]["cwe_ids"]); kinds = {"exposed_secret"} if SECRET & set(cwe) else set(); kinds |= {"disallowed_today", "legacy_review", "quantum_signature", "quantum_key_establishment"} if set(cwe) - SECRET - {"CWE-200", "CWE-287", "CWE-522", "CWE-284"} else set()
        x = {s: score_from_counts(c)[1] if c else 0.0 for s, c in counts.items()}; k = {s: sum(c.get(q, 0) for q in kinds) for s, c in counts.items()}
        rows.append(dict(id=ident, repo=meta["repo"], commit=meta["sha"], cwe=cwe, severity=A[ident]["database_specific"]["severity"], files=len(meta["files"]), exposure_before=round(x["before"], 2), exposure_after=round(x["after"], 2),
                         matching_before=k["before"], matching_after=k["after"], counts_before=counts["before"], counts_after=counts["after"], summary=A[ident]["summary"]))
    def tally(rs, b="exposure_before", c="exposure_after"):
        d = sum(r[c] < r[b] for r in rs); u = sum(r[c] > r[b] for r in rs)
        return {"n": len(rs), "falls": d, "unchanged": len(rs) - d - u, "rises": u, "sign_test_p": sign_test(d, d + u)}
    vis = [r for r in rows if r["matching_before"]]; algo = [r for r in rows if {"CWE-327", "CWE-328", "CWE-326", "CWE-757", "CWE-916", "CWE-1240"} & set(r["cwe"])]; sec = [r for r in rows if SECRET & set(r["cwe"])]
    out = {"advisories": len(rows), "all": tally(rows), "visible_before_fix": tally(vis), "visible_matching_kind": tally(vis, "matching_before", "matching_after"),
           "algorithm_CWEs": tally(algo), "algorithm_CWEs_visible": tally([r for r in algo if r in vis]), "secret_CWEs": tally(sec), "secret_CWEs_visible": tally([r for r in sec if r in vis]), "rows": rows}
    json.dump(out, open(a.out, "w"), indent=1); print(json.dumps({k: v for k, v in out.items() if k != "rows"}, indent=1))


main()
