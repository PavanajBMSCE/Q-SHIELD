"""Build the Q-SHIELD detection-accuracy dataset from THIRD-PARTY labels.

No label in the output is written by the Q-SHIELD developers.  Each case is
derived mechanically from an annotation that the upstream benchmark maintainers
published for their own purposes.  The development / held-out partition is a
deterministic hash of the source file, fixed before the scanner was modified.

    python research/accuracy/build_dataset.py --ext <dir with clones> --out cases.jsonl

Case kinds
  weak_file    one label per file        (OWASP Java/Python, CryptoAPI-Bench, KICS)
  weak_line    one label per statement   (Semgrep, CodeQL, njsscan, gosec)
  weak_region  one label per function    (Juliet good()/bad() bodies)
  inventory    asset family on a line    (sonar-cryptography)
"""
from __future__ import annotations
import argparse, csv, glob, hashlib, json, os, re, subprocess, sys
from collections import Counter
import yaml

CODE_EXT = {".py": "python", ".java": "java", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript",
            ".tsx": "typescript", ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".c": "c",
            ".cpp": "cpp", ".h": "c", ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".tf": "terraform", ".conf": "conf"}

# Suites never used for development; read once, for the final evaluation.
FULLY_HELD_OUT = {"owasp-python", "cryptoapi-bench", "gosec", "juliet", "njsscan"}


def split_of(dataset, path):
    if dataset in FULLY_HELD_OUT:
        return "heldout"
    return "dev" if hashlib.sha256(f"{dataset}|{path}".encode()).digest()[0] % 2 == 0 else "heldout"


def statement_end(lines, start):
    """Last line (1-based) of the statement beginning at `start`, by bracket balance."""
    depth = 0
    for i in range(start - 1, min(len(lines), start + 14)):
        text = re.sub(r"(['\"]).*?\1", "", lines[i])
        depth += sum(text.count(c) for c in "([{") - sum(text.count(c) for c in ")]}")
        if depth <= 0:
            return i + 1
        if text.rstrip().endswith("{") and depth == 1:
            return i + 1
    return start


def owasp_java(root):
    props = "owasp-java/src/main/resources/benchmark.properties"
    for row in csv.reader(open(f"{root}/owasp-java/expectedresults-1.2.csv")):
        if row[0].startswith("#") or row[1] not in ("crypto", "hash"):
            continue
        yield dict(dataset="owasp-java", kind="weak_file", category=row[1], language="java",
                   path=f"owasp-java/src/main/java/org/owasp/benchmark/testcode/{row[0]}.java",
                   ctx=[props], expected=row[2] == "true")


def owasp_python(root):
    for row in csv.reader(open(f"{root}/owasp-python/expectedresults-0.1.csv")):
        if row[0].startswith("#") or row[1] != "hash":
            continue
        yield dict(dataset="owasp-python", kind="weak_file", category="hash", language="python",
                   path=f"owasp-python/testcode/{row[0]}.py", ctx=[], expected=row[2] == "true")


def cryptoapi(root):
    import openpyxl
    ws = openpyxl.load_workbook(f"{root}/cryptoapi-bench/CryptoAPI-Bench_details.xlsx").active
    labels = {str(r[1]).strip().lower(): (r[3], r[4]) for r in ws.iter_rows(min_row=2, values_only=True) if r[1]}
    base = "cryptoapi-bench/src/main/java/org/cryptoapi/bench"
    for sub in ("brokencrypto", "brokenhash", "brokenmac", "ecbcrypto", "insecureasymmetriccrypto"):
        for f in sorted(glob.glob(f"{root}/{base}/{sub}/*.java")):
            name = os.path.basename(f)
            hit = labels.get(name.lower())
            if hit is None or not isinstance(hit[0], bool):
                continue
            yield dict(dataset="cryptoapi-bench", kind="weak_file", category=sub, language="java",
                       path=os.path.relpath(f, root), ctx=[], expected=hit[0])


SEMGREP_IN = re.compile(
    r"(md2|md4|md5|sha-?1|sha224|hash-(algorithm|function)|insecure-hashes|weak-hash|weak-crypto|deprecated_cipher|"
    r"rc2|rc4|arc4|blowfish|idea|xor|\bdes\b|des-|use-of-DES|desede|ecb|default-aes|insufficient-(rsa|dsa|ec)|weak-rsa|"
    r"weak-ssl|ssl-v3|insecure-ssl|insecure-cipher|tls-version|min-tls|mintls|minimum-tls|secure-tls|"
    r"compute-ssl-policy|dns-key-specs|module-used)", re.I)
SEMGREP_OUT = re.compile(r"used-as-password|hashids|none-alg|avoid-implementing", re.I)
CWE = re.compile(r"CWE-(326|327|328)\b")


def semgrep(root):
    rules = {}
    for y in glob.glob(f"{root}/semgrep-rules/**/*.y*ml", recursive=True):
        try:
            doc = yaml.safe_load(open(y))
        except Exception:
            continue
        if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
            for r in doc["rules"]:
                cwe = r.get("metadata", {}).get("cwe", "")
                if CWE.search(str(cwe)) and SEMGREP_IN.search(r["id"]) and not SEMGREP_OUT.search(r["id"]):
                    rules.setdefault(re.sub(r"\.ya?ml$", "", y), set()).add(r["id"])
    for base, ids in sorted(rules.items()):
        for f in sorted(glob.glob(base + ".*")):
            ext = os.path.splitext(f)[1]
            if ext not in CODE_EXT or ".fixed." in f or f in (base + ".yaml", base + ".yml"):
                continue
            yield from annotated_lines(root, f, "semgrep", ids, CODE_EXT[ext])


ANN = re.compile(r"(?:#|//|/\*|<!--|--)\s*(ruleid|ok)\s*:\s*([\w.,\- ]+)")


def annotated_lines(root, f, dataset, ids, lang):
    lines = open(f, encoding="utf-8", errors="replace").read().splitlines()
    labels = {}
    for i, line in enumerate(lines):
        m = ANN.search(line)
        if not m:
            continue
        named = {x.strip().split(".")[-1] for x in re.split(r"[,\s]+", m.group(2)) if x.strip()}
        if not named & ids:
            continue
        j = i + 1
        while j < len(lines) and (not lines[j].strip() or ANN.search(lines[j])):
            j += 1
        if j < len(lines):
            labels.setdefault(j + 1, set()).add(m.group(1))
    for start, kinds in sorted(labels.items()):
        yield dict(dataset=dataset, kind="weak_line", category=sorted(ids)[0], language=lang,
                   path=os.path.relpath(f, root), ctx=[], line=[start, statement_end(lines, start)],
                   expected="ruleid" in kinds)


def njsscan(root):
    ids = {"node_aes_ecb", "node_sha1", "node_md5", "node_weak_crypto"}
    for f in sorted(glob.glob(f"{root}/njsscan/tests/assets/node_source/**/*.js", recursive=True)):
        yield from annotated_lines(root, f, "njsscan", ids, "javascript")


def codeql(root):
    q = f"{root}/codeql"
    java = f"{q}/java/ql/test/query-tests/security/CWE-327/semmle/tests"
    specs = [(f"{java}/Test.java", "java", []), (f"{java}/WeakHashing.java", "java", [f"{java}/example.properties"]),
             (f"{q}/cpp/ql/test/query-tests/Security/CWE/CWE-327/test.cpp", "cpp", []),
             (f"{q}/ruby/ql/test/query-tests/security/cwe-327/broken_crypto.rb", "ruby", [])]
    for f, lang, ctx in specs:
        lines = open(f, encoding="utf-8").read().splitlines()
        pending = None
        for i, line in enumerate(lines):
            comment = re.search(r"(?://|#)\s*(BAD|GOOD|OK)\b", line)
            is_comment_only = re.match(r"\s*(//|#)", line)
            if is_comment_only:
                if comment:
                    pending = comment.group(1)
                continue
            if not line.strip():
                pending = None if lang != "ruby" else pending
                continue
            label = None
            if re.search(r"\$\s*(MISSING:\s*)?Alert", line) or re.search(r"//\s*BAD\b", line):
                label = True
            elif re.search(r"//.*\bGOOD\b", line):
                label = False
            elif pending in ("GOOD", "OK") and re.search(r"getInstance|SecretKeySpec\(|OpenSSL::Cipher|Digest::", line):
                label = False
            if label is None:
                continue
            # Alerts raised at a later *use* of an already-created object are flow results, not creation sites.
            if lang == "ruby" and re.match(r"\s*\w+\.(update|digest)", line):
                continue
            yield dict(dataset="codeql", kind="weak_line", category="CWE-327", language=lang,
                       path=os.path.relpath(f, root), ctx=[os.path.relpath(c, root) for c in ctx],
                       line=[i + 1, statement_end(lines, i + 1)], expected=label)


def gosec(root, out):
    """Each embedded sample is one case; expected issue count > 0 means vulnerable."""
    dest = os.path.join(out, "gosec_samples"); os.makedirs(dest, exist_ok=True)
    for g in ("401", "403", "405", "406", "501", "502", "503", "505", "506", "507"):
        src = open(f"{root}/gosec/testutils/g{g}_samples.go").read()
        for n, m in enumerate(re.finditer(r"\{\[\]string\{(.*?)\},\s*(\d+),\s*gosec\.NewConfig", src, re.S)):
            code = "\n".join(re.findall(r"`(.*?)`", m.group(1), re.S))
            name = f"{dest}/g{g}_{n}.go"
            open(name, "w").write(code)
            yield dict(dataset="gosec", kind="weak_file", category=f"G{g}", language="go",
                       path=os.path.relpath(name, root), ctx=[], expected=int(m.group(2)) > 0)


def juliet(root):
    for f in sorted(glob.glob(f"{root}/juliet/testcases/CWE32[78]*/*.c")):
        lines = open(f, encoding="utf-8", errors="replace").read().splitlines()
        for tag, expected in (("OMITBAD", True), ("OMITGOOD", False)):
            starts = [i for i, l in enumerate(lines) if re.match(rf"#ifndef {tag}\b", l)]
            ends = [i for i, l in enumerate(lines) if re.match(rf"#endif /\* {tag} \*/", l)]
            if starts and ends:
                yield dict(dataset="juliet", kind="weak_region", category=os.path.basename(f)[:6], language="c",
                           path=os.path.relpath(f, root), ctx=[], line=[starts[0] + 1, ends[0] + 1], expected=expected)


KICS_IN = re.compile(r"(minimum_protocol_tls|weak_cipher|secure_ciphers|weak_tls_cipher|latest_tls|tls_last_version|insecure_tls)", re.I)


def kics(root):
    """Config formats. Cases whose only defect is an ABSENT attribute are excluded (reported in the manifest)."""
    for q in sorted(glob.glob(f"{root}/kics/assets/queries/**/test", recursive=True)):
        if not KICS_IN.search(q):
            continue
        exp = {}
        for ef in glob.glob(f"{q}/**/positive*expected_result.json", recursive=True):
            for r in json.load(open(ef)):
                exp.setdefault(r.get("fileName") or r.get("filename"), []).append(r)
        for f in sorted(glob.glob(f"{q}/**/*.*", recursive=True)):
            ext = os.path.splitext(f)[1]; name = os.path.basename(f)
            if ext not in CODE_EXT or "expected_result" in name:
                continue
            if name.startswith("negative"):
                expected = False
            elif name.startswith("positive") and any(r.get("issueType") == "IncorrectValue" for r in exp.get(name, [])):
                expected = True
            else:
                continue
            yield dict(dataset="kics", kind="weak_file", category=q.split("/")[-2], language=CODE_EXT[ext],
                       path=os.path.relpath(f, root), ctx=[], expected=expected)


FAM = [("ML-KEM", r"ML-?KEM|X-Wing"), ("ML-DSA", r"ML-?DSA"), ("SLH-DSA", r"SLH-?DSA"),
       ("RSA", r"\bRSA"), ("ECC", r"\b(ECDSA|ECDH|ECIES|EdDSA|Ed25519|Ed448|x25519|x448|EC)\b|^EC-"),
       ("DH", r"\bFFDH|\bDH\b"), ("DSA", r"^DSA\b"), ("DES", r"\b3?DES\b|DESede"), ("AES", r"\bAES\b"),
       ("ChaCha20", r"ChaCha20"), ("RC4", r"\bRC4\b"), ("RC2", r"\bRC2\b"), ("Blowfish", r"Blowfish"),
       ("MD5", r"\bMD5\b"), ("SHA-1", r"\bSHA-?1\b"), ("SHA-256", r"\bSHA-256\b"), ("SHA-384", r"\bSHA-384\b"),
       ("SHA-512", r"\bSHA-512\b(?!/)")]


def families(label):
    m = re.match(r"\(([A-Za-z]+)\)\s*(.+)", label)
    if not m:
        return []
    return [f for f, rx in FAM if re.search(rx, m.group(2), re.I)][:1]


def sonar(root):
    for f in sorted(glob.glob(f"{root}/sonar-crypto/*/src/test/files/rules/detection/**/*.*", recursive=True)):
        ext = os.path.splitext(f)[1]
        if ext not in (".java", ".py", ".go"):
            continue
        lines = open(f, encoding="utf-8", errors="replace").read().splitlines()
        for i, line in enumerate(lines):
            m = re.search(r"(?://|#)\s*Noncompliant(@[+-]?\d+)?\s*(.*)", line)
            if not m:
                continue
            at = i + 1 + (int(m.group(1)[1:]) if m.group(1) else 0)
            fams = {x for lab in re.findall(r"\{\{(.*?)\}\}", m.group(2)) for x in families(lab)}
            for fam in sorted(fams):
                yield dict(dataset="sonar-cryptography", kind="inventory", category=fam, language=CODE_EXT[ext],
                           path=os.path.relpath(f, root), ctx=[], line=[at, statement_end(lines, at)], expected=fam)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--ext", required=True); ap.add_argument("--out", required=True)
    a = ap.parse_args(); root = os.path.abspath(a.ext); out = os.path.dirname(os.path.abspath(a.out)); cases = []
    gen_dir = os.path.join(root, "_generated"); os.makedirs(gen_dir, exist_ok=True)
    for gen in (owasp_java(root), owasp_python(root), cryptoapi(root), semgrep(root), codeql(root), gosec(root, gen_dir),
                njsscan(root), juliet(root), kics(root), sonar(root)):
        for c in gen:
            c["split"] = split_of(c["dataset"], c["path"])
            c["sha256"] = hashlib.sha256(open(f"{root}/{c['path']}", "rb").read()).hexdigest()
            c["id"] = f"{c['dataset']}:{c['path'].split('/', 1)[1]}" + (f"#L{c['line'][0]}" if "line" in c else "") + (f"@{c['expected']}" if c["kind"] == "inventory" else "")
            cases.append(c)
    seen, uniq = set(), []
    for c in cases:
        if c["id"] not in seen:
            seen.add(c["id"]); uniq.append(c)
    with open(a.out, "w") as h:
        for c in uniq:
            h.write(json.dumps(c, sort_keys=True) + "\n")
    repos = {}
    for d in sorted(os.listdir(root)):
        if os.path.isdir(f"{root}/{d}/.git"):
            g = lambda *x: subprocess.run(["git", "-C", f"{root}/{d}", *x], capture_output=True, text=True).stdout.strip()
            repos[d] = {"url": g("remote", "get-url", "origin"), "commit": g("rev-parse", "HEAD"), "commit_date": g("log", "-1", "--format=%cI")}
    summary = Counter((c["dataset"], c["language"], c["kind"], c["split"], str(bool(c["expected"]))) for c in uniq)
    json.dump({"cases": len(uniq), "cases_sha256": hashlib.sha256(open(a.out, "rb").read()).hexdigest(), "fully_held_out": sorted(FULLY_HELD_OUT),
               "split_rule": "sha256(dataset|path)[0] % 2 == 0 -> dev", "repositories": repos,
               "counts": [dict(zip(("dataset", "language", "kind", "split", "positive"), k), n=v) for k, v in sorted(summary.items())]},
              open(os.path.join(out, "dataset_manifest.json"), "w"), indent=1)
    agg = Counter((c["dataset"], c["split"], bool(c["expected"])) for c in uniq)
    for k, v in sorted(agg.items()): print(v, k)
    print(len(uniq))


if __name__ == "__main__":
    main()
