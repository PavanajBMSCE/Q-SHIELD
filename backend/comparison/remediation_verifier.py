"""Operation-level verification of claimed cryptographic remediation.

A finding disappears from a report for many reasons that are not remediation:
the file or function was renamed, the algorithm name was moved into a constant,
it is now chosen at run time, the call was deleted, or the finding text changed.
This module therefore never compares file names, line numbers or finding prose.
It pairs *cryptographic operations* between two versions using

  * the operation's role (digest, cipher, public-key, KDF, protocol setting),
  * the library calls made by its enclosing function (project-defined and local
    names are excluded, so renaming has no effect), and
  * weak positional hints (same or content-paired file, same function name),

and derives a verdict from what the paired operation does now:

  RESOLVED        same operation, now an acceptable algorithm
  MIGRATED_PQC    quantum-vulnerable operation, now a standardised PQC (or hybrid) one
  PERSISTS        same weak/vulnerable algorithm, wherever it is now located
  REPLACED_WEAK   a different algorithm that is itself unacceptable
  SUPPRESSED      same algorithm, now declared non-security (e.g. usedforsecurity=False)
  UNVERIFIABLE    the operation is present but its algorithm is no longer determinable
  REMOVED_REVIEW  the operation is gone and no replacement was found

Only the first two count as static remediation, and even they are evidence about
source code: `functional_validation` stays NOT_RUN until behaviour is tested.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from scanner.algorithms import PQC, QUANTUM_VULNERABLE
from scanner.crypto_detector import ProjectScan, scan_detailed

REMEDIATED = ("RESOLVED", "MIGRATED_PQC")
STILL_PRESENT = ("PERSISTS", "REPLACED_WEAK", "SUPPRESSED")
NEEDS_REVIEW = ("UNVERIFIABLE", "REMOVED_REVIEW")
MIN_SCORE = 0.40            # pairing threshold; the sensitivity of the verdicts to it is reported in research/matcher


@dataclass
class Site:
    path: str
    line: int
    role: str
    families: frozenset
    weak: bool
    quantum: bool
    resolved: bool
    function: str
    callee: str
    context: Counter
    index: int
    finding: dict | None = None
    labels: tuple = ()
    pair: "Site | None" = field(default=None, repr=False)


def _similar(a: Counter, b: Counter) -> float:
    if not a and not b:
        return 0.5                      # no evidence either way
    union = sum((a | b).values())
    return sum((a & b).values()) / union if union else 0.0


def extract_sites(scan: ProjectScan) -> tuple[list[Site], dict]:
    """All cryptographic operation sites of a project version, and per-file call profiles."""
    sites, profiles = [], {}
    for path, source in scan.sources.items():
        found, operations = scan.results[path]
        findings = [f for f in found if f["confidence"] != "LOW" and f["algorithm"] not in ("Hardcoded Secret", "Cryptographic API")]
        text = source.decode("utf-8", "replace") if isinstance(source, bytes) else str(source)
        profiles[path] = Counter(w for op in operations for w in op.context) + Counter(line.strip() for line in text.splitlines() if len(line.strip()) > 12)
        claimed = set()
        for op in operations:
            own = [f for f in findings if op.line <= f["line_number"] <= op.end_line and any(a.family == f["algorithm"] or a.family == "TLS" for a in op.assets)]
            claimed.update(id(f) for f in own)
            main = max(own, key=lambda f: (f["is_weak"], f["quantum_vulnerable"]), default=None)
            sites.append(Site(path, op.line, op.role, frozenset(a.family for a in op.assets), any(a.weak for a in op.assets),
                              any(a.family in QUANTUM_VULNERABLE for a in op.assets), bool(op.assets), op.scope.rsplit("/", 1)[-1], op.callee.rsplit(".", 1)[-1],
                              Counter(op.context), op.index, main, tuple(sorted({f"{a.variant or a.family}-{a.mode}" if a.mode and a.mode not in (a.variant or "") else a.variant or a.family for a in op.assets}))))
        lines = text.splitlines()
        for i, f in enumerate(findings):
            if id(f) in claimed or f["algorithm"] == "Weak Configuration" and f["finding"].startswith("AES"):
                continue
            tls = f["algorithm"] == "Weak Configuration"
            # Settings have no enclosing function: their context is the neighbouring keys, without values.
            near = Counter(w for n in lines[max(0, f["line_number"] - 4):f["line_number"] + 3] for w in [n.strip().split("=")[0].split(":")[0].strip(" \"'-")] if w)
            sites.append(Site(path, f["line_number"], "tls" if tls else "any", frozenset({"TLS" if tls else f["algorithm"]}), f["is_weak"], f["quantum_vulnerable"], True,
                              "", "", near, 10_000 + i, f, (f["variant"] or f["algorithm"],)))
    # Nested calls of one statement describe the same operation: keep the one that names an algorithm.
    unique = {}
    for s in sites:
        key = (s.path, s.line, s.role, s.families)
        if key not in unique or (s.finding and not unique[key].finding):
            unique[key] = s
    return list(unique.values()), profiles


def _pair_files(before: dict, after: dict) -> dict:
    """Map each before-path to its after-path: identity, else the most similar added file."""
    mapping = {p: p for p in before if p in after}
    added = [p for p in after if p not in before]
    for old in (p for p in before if p not in after):
        best = max(((_similar(before[old], after[n]), n) for n in added), default=(0, None))
        if best[0] >= 0.5:
            mapping[old] = best[1]; added.remove(best[1])
    return mapping


def _align(before: list, after: list) -> list:
    """Pairs (i, j) of equal operations in the best common order of two lists of (signature, line text).

    An equal operation on an unedited line counts 3, an equal operation 2 and a changed one 1.
    """
    n, m = len(before), len(after)
    if n * m > 4_000_000:                   # generated files with thousands of identical calls: by order only
        return [(k, k) for k in range(min(n, m)) if before[k][0] == after[k][0]]
    worth = lambda i, j: (3 if before[i][1] == after[j][1] else 2) if before[i][0] == after[j][0] else 1
    best = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            best[i][j] = max(best[i + 1][j + 1] + worth(i, j), best[i + 1][j], best[i][j + 1])
    pairs, i, j = [], 0, 0
    while i < n and j < m:
        if best[i][j] == best[i + 1][j + 1] + worth(i, j):
            if before[i][0] == after[j][0]:
                pairs.append((i, j))
            i, j = i + 1, j + 1
        elif best[i][j] == best[i + 1][j]:
            i += 1
        else:
            j += 1
    return pairs


def _score(b: Site, a: Site, mapping: dict) -> float:
    if b.role != a.role and "any" not in (b.role, a.role):
        return 0.0
    context = _similar(b.context, a.context)
    same_file = mapping.get(b.path) == a.path
    same_function = b.function == a.function
    # Evidence of identity must come from the surrounding code, not from the algorithm alone.
    if context < 0.5 and not (same_file and (same_function or b.context == a.context)):
        return 0.0
    distance = abs(b.index - a.index) if same_file else 50
    return 0.40 * context + 0.20 * same_file + 0.10 * same_function + 0.10 * (b.callee == a.callee) + 0.15 * (b.families == a.families and bool(b.families)) + 0.05 / (1 + distance)


def _verdict(b: Site, a: Site) -> str:
    if not a.resolved:
        return "UNVERIFIABLE"
    if b.weak:
        if not a.weak:
            same = a.families & b.families
            if same and a.finding is not None and "usedforsecurity" in a.finding["finding"]:
                return "SUPPRESSED"
            return "RESOLVED"
        return "PERSISTS" if a.families & b.families else "REPLACED_WEAK"
    if a.families & PQC:
        return "MIGRATED_PQC"
    return "PERSISTS" if a.quantum else "UNVERIFIABLE"


_WHY = {
    "RESOLVED": "The same operation now uses {new}.", "MIGRATED_PQC": "The same public-key operation now uses {new}.",
    "PERSISTS": "The operation still uses {new} at {where}.", "REPLACED_WEAK": "The operation was changed to {new}, which is also unacceptable.",
    "SUPPRESSED": "The algorithm is unchanged; the call was only declared as not used for security.",
    "UNVERIFIABLE": "The operation is still present at {where}, but its algorithm can no longer be determined statically.",
    "REMOVED_REVIEW": "The operation is absent and no replacement was found; its removal needs a reviewer.",
}


def verify(before_files: dict, after_files: dict, *, min_score: float = MIN_SCORE, before_scan: ProjectScan | None = None, after_scan: ProjectScan | None = None) -> dict:
    """Compare two project versions (``{path: source}``) and return one verdict per actionable operation.

    Scans that the caller already has are used as they are.
    """
    before_scan = before_scan or scan_detailed(before_files)
    after_scan = after_scan or scan_detailed(after_files, previous=before_scan)
    before, before_profiles = extract_sites(before_scan)
    after, after_profiles = extract_sites(after_scan)
    mapping = _pair_files(before_profiles, after_profiles)
    free = set(range(len(after)))
    # 1. Operations whose algorithm, file and surroundings are unchanged.  Where several calls of one function look
    #    the same, their order decides, so that a fix is reported at the call that was changed.
    signature = lambda s, path: (path, s.function, s.role, s.families, s.weak, tuple(sorted(s.context.items())))
    index, groups = defaultdict(list), defaultdict(lambda: ([], []))
    keys, after_keys = [signature(b, mapping.get(b.path)) for b in before], [signature(a, a.path) for a in after]
    for j, key in enumerate(after_keys):
        index[key].append(j)
    repeated = {key[:3] for key, count in Counter(keys).items() if key in index and (count > 1 or len(index[key]) > 1)}
    for side, sites, sites_keys in ((0, before, keys), (1, after, after_keys)):
        for k, key in enumerate(sites_keys):
            if key[:3] in repeated:
                groups[key[:3]][side].append(k)
    lines = {}
    def described(scan, sites, sites_keys, k):
        path = sites[k].path
        if (id(scan), path) not in lines:
            raw = scan.sources[path]
            lines[id(scan), path] = (raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)).splitlines()
        text = lines[id(scan), path]
        return sites_keys[k], text[sites[k].line - 1].strip() if sites[k].line <= len(text) else ""
    def pair(i, j):
        before[i].pair = after[j]; free.discard(j); index[keys[i]].remove(j)
    for old, new in groups.values():
        old.sort(key=lambda k: before[k].line); new.sort(key=lambda k: after[k].line)
        for i, j in _align([described(before_scan, before, keys, k) for k in old], [described(after_scan, after, after_keys, k) for k in new]):
            pair(old[i], new[j])
    for i, key in enumerate(keys):
        if before[i].pair is None and index.get(key):
            pair(i, index[key][0])
    # 2. Best remaining pairs. Sites that were already acceptable take part too, so a safe call that
    #    existed before can never be mistaken for the replacement of a weak one.
    candidates = [(s, i, j) for i, b in enumerate(before) if b.pair is None for j in free if (s := _score(b, after[j], mapping)) >= min_score]
    for _, i, j in sorted(candidates, key=lambda c: (-c[0], c[1], c[2])):
        if before[i].pair is None and j in free:
            before[i].pair = after[j]; free.discard(j)
    # 3. Conservation: an unexplained weak operation of the same family means the original moved.
    spare = defaultdict(list)
    for j in sorted(free):
        for family in after[j].families if after[j].weak or after[j].quantum else ():
            spare[family].append(j)
    results = []
    for b in before:
        if not (b.weak or b.quantum):
            continue
        a, basis = b.pair, "PAIRED_OPERATION"
        if a is None:
            j = next((j for family in b.families for j in spare[family] if j in free), None)
            if j is not None:
                a, basis = after[j], "FAMILY_CONSERVATION"; free.discard(j)
        verdict = _verdict(b, a) if a is not None else "REMOVED_REVIEW"
        if basis == "FAMILY_CONSERVATION" and verdict in REMEDIATED:
            verdict = "UNVERIFIABLE"
        where = f"{a.path}:{a.line}" if a else ""
        results.append({
            "verdict": verdict, "remediated": verdict in REMEDIATED, "algorithm": ", ".join(b.labels), "families": sorted(b.families), "role": b.role,
            "weak_today": b.weak, "quantum_vulnerable": b.quantum, "before": {"file": b.path, "line": b.line, "function": b.function},
            "after": {"file": a.path, "line": a.line, "function": a.function, "algorithm": ", ".join(a.labels) or None} if a else None,
            "basis": basis if a else "NO_COUNTERPART", "context_similarity": round(_similar(b.context, a.context), 3) if a else None,
            "explanation": _WHY[verdict].format(new=", ".join(a.labels) if a else "", where=where), "functional_validation": "NOT_RUN",
        })
    introduced = [{"file": after[j].path, "line": after[j].line, "algorithm": ", ".join(after[j].labels), "weak_today": after[j].weak, "quantum_vulnerable": after[j].quantum}
                  for j in sorted(free) if after[j].weak or after[j].quantum]
    counts = Counter(r["verdict"] for r in results)
    weak = [r for r in results if r["weak_today"]]
    return {
        "method": "OPERATION_LEVEL_VERIFICATION_V2", "actionable_before": len(results), "verdicts": {k: counts.get(k, 0) for k in (*REMEDIATED, *STILL_PRESENT, *NEEDS_REVIEW)},
        "weak_before": len(weak), "weak_resolved": sum(r["remediated"] for r in weak), "remediated": sum(r["remediated"] for r in results),
        "still_present": sum(r["verdict"] in STILL_PRESENT for r in results), "needs_review": sum(r["verdict"] in NEEDS_REVIEW for r in results),
        "introduced": introduced, "operations": results,
        "limitations": "Static source evidence. Reflection, generated code, native libraries and unsupported languages are not analysed; behaviour must be confirmed by tests.",
    }
