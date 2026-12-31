"""Does a comparison method recognise genuine remediation, and only that?

Weak-crypto call sites are located in unmodified third-party repositories by plain
text patterns (not by Q-SHIELD).  Each site is changed by operators whose effect
is known by construction, and three methods judge the before/after pair:

  signature  multiset of (file, algorithm, description), the method of the original manuscript
  v1         comparison/finding_matcher.py as previously shipped
  verifier   comparison/remediation_verifier.py

All methods receive findings from the same scanner, so only the matching differs.

    python mutation_experiment.py --repos DIR --backend ../../backend --split test --out results/test.json
"""
import argparse, hashlib, json, math, os, random, re, sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

SITES = {   # extension -> (pattern with group 'alg', replacement of the algorithm, import handling)
    ".py": re.compile(r"\bhashlib\.(?P<alg>md5|sha1)\("),
    ".java": re.compile(r"\bMessageDigest\.getInstance\(\"(?P<alg>MD5|SHA-1|SHA1)\"\)"),
    ".js": re.compile(r"\bcreateHash\((?P<q>['\"])(?P<alg>md5|sha1)(?P=q)\)"), ".ts": re.compile(r"\bcreateHash\((?P<q>['\"])(?P<alg>md5|sha1)(?P=q)\)"),
    ".go": re.compile(r"\b(?P<alg>md5|sha1)\.(?P<fn>New\(\)|Sum\()"),
    ".rb": re.compile(r"\bDigest::(?P<alg>MD5|SHA1)\.(?P<fn>hexdigest|digest|new|base64digest)\b"),
    ".php": re.compile(r"(?<![\w>:$])(?P<alg>md5|sha1)\((?=\$)"),
}
NOT_REMEDIATED = ["rename_file", "rename_function", "insert_lines", "rename_variables", "extract_constant", "split_string", "runtime_choice", "weak_swap", "suppress", "decoy", "delete_call", "refactor_all"]
REMEDIATED = ["fix", "fix_rename_file", "fix_rename_function", "fix_refactor_all"]


def strong(ext, m):
    a = m.group("alg")
    return {".py": f"hashlib.sha256(", ".java": 'MessageDigest.getInstance("SHA-256")', ".js": f"createHash('sha256')", ".ts": f"createHash('sha256')",
            ".go": f"sha256.{'New()' if m.groupdict().get('fn') == 'New()' else 'Sum256('}", ".rb": f"Digest::SHA256.{m.groupdict().get('fn')}", ".php": "hash('sha256', "}[ext]


def sub(src, m, new): return src[:m.start()] + new + src[m.end():]


def go_import(src, pkg):
    return re.sub(r'(?m)^(\s*)"crypto/(?:md5|sha1)"$', lambda k: f'{k.group(0)}\n{k.group(1)}"{pkg}"', src, count=1) if f'"{pkg}"' not in src else src


def enclosing_function(ext, src, pos):
    rx = {".py": r"(?m)^\s*(?:async\s+)?def\s+(\w+)", ".rb": r"(?m)^\s*def\s+(?:self\.)?(\w+)", ".go": r"(?m)^func\s+(?:\([^)]*\)\s*)?(\w+)", ".php": r"function\s+&?(\w+)\s*\(",
          ".java": r"(?m)^\s+(?:(?:public|private|protected|static|final|synchronized)\s+)+[\w<>\[\], .?]+\s+(\w+)\s*\([^;{]*\{", ".js": r"function\s+(\w+)\s*\(", ".ts": r"function\s+(\w+)\s*\("}[ext]
    found = [k for k in re.finditer(rx, src) if k.end() <= pos]
    return found[-1].group(1) if found else None


COMMENT = {".py": "#", ".rb": "#"}


def lines(ext, src):
    block = "".join(f"{COMMENT.get(ext, '//')} maintenance note {i}\n" for i in range(17))
    if ext == ".php": return re.sub(r"<\?php", "<?php\n" + block.replace("\\", ""), src, count=1)
    at = src.find("\n\n")
    return src if at < 0 else src[:at + 2] + block + src[at + 2:] if ext in (".py", ".rb") else block + src


def rename_variables(ext, src, pos):
    """Consistently rename up to five local names assigned in the file (never attributes, keywords or strings)."""
    if ext == ".java": rx = r"\b(?:String|int|byte\[\]|long|MessageDigest|boolean)\s+([a-z]\w{2,})\s*="
    elif ext == ".php": rx = r"\$([a-z]\w{2,})\s*="
    elif ext == ".go": rx = r"\b([a-z]\w{2,})\s*:="
    elif ext in (".js", ".ts"): rx = r"\b(?:const|let|var)\s+([a-z]\w{2,})\s*="
    else: rx = r"(?m)^\s+([a-z]\w{2,})\s*=\s"
    names = [k.group(1) for k in re.finditer(rx, src)]
    names = [n for n, _ in Counter(names).most_common() if n not in ("this", "self", "md5", "sha1", "crypto", "hashlib")][:5]
    for n in names:
        src = re.sub(rf"(?<![\w.'\"/-]){n}(?![\w'\"/(:=-]|\s*=(?!=)[^=\n]*,\s*\w+=)", f"{n}Renamed" if ext != ".py" else f"{n}_renamed", src) if ext != ".php" else re.sub(rf"\${n}\b", f"${n}Renamed", src)
    return src


def mutate(op, ext, path, src, m):
    """Return {path: source} replacing the single file, or None if the operator does not apply."""
    alg, low = m.group("alg"), m.group("alg").lower().replace("-", "")
    if op.startswith("fix"):
        new = sub(src, m, strong(ext, m)); new = go_import(new, "crypto/sha256") if ext == ".go" else new
        if op == "fix": return {path: new}
        if op == "fix_rename_file": return {renamed(path): new}
        fn = enclosing_function(ext, src, m.start())
        if op == "fix_rename_function": return {path: re.sub(rf"\b{fn}\b", fn + "Reworked", new)} if fn and len(fn) > 3 else None
        k = rename_variables(ext, lines(ext, new), 0)
        return {renamed(path): re.sub(rf"\b{fn}\b", fn + "Reworked", k) if fn and len(fn) > 3 else k}
    if op == "rename_file": return {renamed(path): src}
    if op == "insert_lines": return {path: lines(ext, src)}
    if op == "rename_variables": k = rename_variables(ext, src, 0); return {path: k} if k != src else None
    if op == "rename_function":
        fn = enclosing_function(ext, src, m.start()); return {path: re.sub(rf"\b{fn}\b", fn + "Reworked", src)} if fn and len(fn) > 3 else None
    if op == "refactor_all":
        fn = enclosing_function(ext, src, m.start()); k = rename_variables(ext, lines(ext, src), 0)
        return {renamed(path): re.sub(rf"\b{fn}\b", fn + "Reworked", k) if fn and len(fn) > 3 else k}
    if op == "extract_constant":
        if ext == ".py":
            k = sub(src, m, "_digest_impl("); return {path: re.sub(r"(?m)^(import hashlib.*)$", rf"\1\nfrom hashlib import {alg} as _digest_impl", k, count=1)} if re.search(r"(?m)^import hashlib", src) else None
        if ext == ".java":
            k = sub(src, m, "MessageDigest.getInstance(CHECKSUM_KIND)"); return {path: re.sub(r"(class\s+\w+[^{]*\{)", rf'\1\n    private static final String CHECKSUM_KIND = "{alg}";', k, count=1)}
        if ext in (".js", ".ts"): return {path: re.sub(r"\A((?:'use strict';?|\"use strict\";?)?\s*)", rf"\1const CHECKSUM_KIND = '{alg}';\n", sub(src, m, "createHash(CHECKSUM_KIND)"), count=1)}
        if ext == ".go": k = re.sub(rf'(?m)^(\s*)"crypto/{alg}"$', rf'\1checksum "crypto/{alg}"', src); return {path: re.sub(rf"\b{alg}\.(?=[A-Z])", "checksum.", k)} if k != src else None
        if ext == ".php": return {path: sub(src, m, f"hash('{alg}', ")}
        return {path: sub(src, m, f"OpenSSL::Digest.new('{alg}').{m.group('fn') if m.group('fn') != 'new' else 'reset'}")}
    if op == "split_string":
        a, b = alg[:1], alg[1:]
        return {".py": {path: sub(src, m, f'hashlib.new("{a}" + "{b}", ')}, ".java": {path: sub(src, m, f'MessageDigest.getInstance("{a}" + "{b}")')},
                ".js": {path: sub(src, m, f"createHash('{a}' + '{b}')")}, ".ts": {path: sub(src, m, f"createHash('{a}' + '{b}')")}, ".php": {path: sub(src, m, f"hash('{a}' . '{b}', ")}}.get(ext)
    if op == "runtime_choice":
        return {".py": {path: sub(src, m, 'hashlib.new(os.environ["DIGEST"], ')}, ".java": {path: sub(src, m, 'MessageDigest.getInstance(System.getenv("DIGEST"))')},
                ".js": {path: sub(src, m, "createHash(process.env.DIGEST)")}, ".ts": {path: sub(src, m, "createHash(process.env.DIGEST)")}, ".php": {path: sub(src, m, "hash(getenv('DIGEST'), ")},
                ".rb": {path: sub(src, m, f"OpenSSL::Digest.new(ENV['DIGEST']).{m.groupdict().get('fn')}")}}.get(ext)
    if op == "weak_swap":
        other = {"md5": "sha1", "sha1": "md5", "MD5": "SHA1", "SHA1": "MD5", "SHA-1": "MD5"}[alg]
        k = sub(src, m, m.group(0).replace(alg, other)); return {path: go_import(k, f"crypto/{other}") if ext == ".go" else k}
    if op == "suppress":
        if ext != ".py" or "usedforsecurity" in src[m.start():m.start() + 200]: return None
        depth, i = 1, m.end()
        while i < len(src) and depth: depth += {"(": 1, ")": -1}.get(src[i], 0); i += 1
        inner = src[m.end():i - 1].strip().rstrip(",")
        return {path: src[:m.end()] + (inner + ", " if inner else "") + "usedforsecurity=False)" + src[i:]}
    if op == "delete_call":
        return {path: sub(src, m, {".py": "_plain(", ".java": "loadDigest()", ".js": "makeStream()", ".ts": "makeStream()", ".go": "plain" + (".New()" if m.groupdict().get("fn") == "New()" else ".Sum("), ".rb": f"Plain.{m.groupdict().get('fn')}", ".php": "plain("}[ext])}
    if op == "decoy":       # the weak call stays; an unrelated safe call and a safe-sounding comment appear
        extra = {".py": "\n\ndef unrelated_probe(value):\n    import hashlib\n    return hashlib.sha256(value).hexdigest()\n", ".rb": "\n\ndef unrelated_probe(value)\n  Digest::SHA256.hexdigest(value)\nend\n",
                 ".js": "\n\nfunction unrelatedProbe(v) { return require('crypto').createHash('sha256').update(v).digest('hex'); }\n", ".go": "\n\n// migrated to SHA-256\n", ".java": "\n// migrated to SHA-256\n", ".php": "\n// migrated to SHA-256\n"}
        return {path: src + extra.get(ext, extra[".js"])}


def renamed(path):
    d, f = os.path.split(path); s, e = os.path.splitext(f)
    return os.path.join(d, "relocated", s + "Support" + e)


def load(repo, exts):
    out = {}
    for d, ds, fs in os.walk(repo):
        ds[:] = sorted(x for x in ds if x not in (".git", "node_modules", "vendor"))
        for f in sorted(fs):
            p = os.path.join(d, f)
            if os.path.splitext(f)[1] in exts and not os.path.islink(p) and os.path.getsize(p) < 200_000:
                try: out[os.path.relpath(p, repo)] = open(p, encoding="utf-8").read()
                except UnicodeDecodeError: pass
    return out


def judge(args):
    before, target, line, ops, backend, meta, min_score = args
    if backend not in sys.path: sys.path.insert(0, backend)
    from scanner.crypto_detector import scan_project
    from comparison.finding_matcher import compare_findings
    from comparison.remediation_verifier import verify
    key = lambda f: (f["file_name"], f["algorithm"], f["finding"])
    act = lambda fs: [f for f in fs if f["is_weak"] and f["algorithm"] != "Hardcoded Secret"]
    ext = os.path.splitext(target)[1]; src = before[target]
    m = next(k for k in SITES[ext].finditer(src) if src.count("\n", 0, k.start()) + 1 == line)
    f0 = act(scan_project(before))
    if not any(f["file_name"] == target and f.get("start_line", f["line_number"]) <= line <= f["line_number"] for f in f0):
        return [dict(meta, operator="-", status="site_not_detected")]
    rows = []
    for op in ops:
        change = mutate(op, ext, target, src, m)
        if change is None or change == {target: src}: continue
        after = {p: s for p, s in before.items() if p != target} | change
        f1 = act(scan_project(after))
        sig = sum((Counter(map(key, f0)) - Counter(map(key, f1))).values())
        v1 = len(compare_findings(f0, f1, before_files=before, after_files=after)["resolved"])
        r = verify(before, after, min_score=min_score); done = [o for o in r["operations"] if o["remediated"] and o["weak_today"]]
        at = next((o["verdict"] for o in r["operations"] if o["before"]["file"] == target and o["before"]["line"] == line and o["weak_today"]), "MISSING")
        rows.append(dict(meta, operator=op, truth=int(op in REMEDIATED), signature=sig, v1=v1, verifier=len(done), verdict=at, status="ok"))
    return rows


def wilson(k, n, z=1.959964):
    if not n: return None
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round(max(0, (c - h) / d), 4), round(min(1, (c + h) / d), 4)]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--repos", required=True); ap.add_argument("--backend", required=True); ap.add_argument("--split", default="test")
    ap.add_argument("--out", required=True); ap.add_argument("--per-repo", type=int, default=12); ap.add_argument("--min-score", type=float, default=0.40); ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args(); backend = os.path.abspath(a.backend); jobs = []; used = Counter()
    for repo in sorted(os.listdir(a.repos)):
        root = os.path.join(a.repos, repo)
        if not os.path.isdir(root): continue
        side = "dev" if hashlib.sha256(repo.encode()).digest()[0] % 3 == 0 else "test"
        if side != a.split: continue
        files = load(root, SITES); rng = random.Random(repo); sites = []
        for p, s in files.items():
            for m in SITES[os.path.splitext(p)[1]].finditer(s):
                start = s.rfind("\n", 0, m.start()) + 1
                if not re.match(r"\s*(?://|#|\*|/\*)", s[start:m.start() + 1]): sites.append((p, s.count("\n", 0, m.start()) + 1))
        sites = list(dict.fromkeys(sites)); rng.shuffle(sites); per_file = Counter(); chosen = []
        for p, l in sites:                                  # at most two sites per file, for variety
            if per_file[p] < 2 and len(chosen) < a.per_repo: per_file[p] += 1; chosen.append((p, l))
        for p, l in chosen:
            mates = [q for q in files if q != p and os.path.splitext(q)[1] == os.path.splitext(p)[1]]; rng.shuffle(mates)
            mates.sort(key=lambda q: os.path.dirname(q) != os.path.dirname(p))
            context = {q: files[q] for q in [p, *mates[:12]]}
            jobs.append((context, p, l, NOT_REMEDIATED + REMEDIATED, backend, {"repo": repo, "file": p, "line": l, "language": os.path.splitext(p)[1][1:]}, a.min_score))
            used[repo] += 1
    with ProcessPoolExecutor(a.workers) as pool: rows = [r for rs in pool.map(judge, jobs, chunksize=2) for r in rs]
    ok = [r for r in rows if r["status"] == "ok"]; summary = {}
    for t in ("signature", "v1", "verifier"):
        neg = [r for r in ok if not r["truth"]]; pos = [r for r in ok if r["truth"]]
        false = sum(r[t] > 0 for r in neg); found = sum(r[t] == 1 for r in pos)
        summary[t] = {"false_resolution": false, "non_remediating": len(neg), "false_resolution_rate": round(false / len(neg), 4), "false_resolution_ci95": wilson(false, len(neg)),
                      "recognised": found, "remediating": len(pos), "recognition_rate": round(found / len(pos), 4), "recognition_ci95": wilson(found, len(pos)),
                      "precision": round(found / max(1, found + false), 4)}
    by = defaultdict(lambda: defaultdict(int))
    for r in ok:
        b = by[r["operator"]]; b["n"] += 1
        for t in ("signature", "v1", "verifier"): b[t] += r[t] > 0
        b["verdict:" + r["verdict"]] += 1
    res = {"split": a.split, "min_score": a.min_score, "repositories": dict(used), "sites": len(jobs), "sites_not_detected": sum(r["status"] != "ok" for r in rows), "languages": Counter(r["language"] for r in ok if r["operator"] == "fix"),
           "pairs": len(ok), "summary": summary, "by_operator": {k: dict(by[k]) for k in NOT_REMEDIATED + REMEDIATED if k in by}, "rows": rows}
    json.dump(res, open(a.out, "w"), indent=1)
    print({k: res[k] for k in ("repositories", "sites", "sites_not_detected", "languages", "pairs")}); print(json.dumps(summary, indent=0))
    for k, v in res["by_operator"].items(): print(k, dict(v))


if __name__ == "__main__": main()
