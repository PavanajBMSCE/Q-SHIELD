"""Second labelled data set (iteration 2): formats and languages without held-out labels in the first one.

    python build_dataset2.py --ext <dir with clones> --out cases2.jsonl

Labels are derived mechanically from the test files of SonarSource analyzers (C#, JavaScript/TypeScript, Java,
Python, PHP, Terraform, CloudFormation, .properties) and of Checkov (Terraform, CloudFormation).  These suites are
held out completely.  Trivy checks are used for development.  Negative cases are statements that the
maintainers mark as compliant, or that call the same function or set the same key as a reported statement of
the same file without being reported (their own tests fail on any unexpected report).
SonarSource rule S5542 (mode and padding) is left out: it also rejects CBC and PKCS#1 v1.5, which Q-SHIELD reports
as "review", not as weak.  SonarSource writes its JavaScript tests as text for one rule that serves both languages; they
are stored here as TypeScript, of which JavaScript is a subset."""
import argparse, ast, glob, hashlib, json, os, re, subprocess
from collections import Counter

import yaml

from build_dataset import CODE_EXT, statement_end

EXT = {**CODE_EXT, ".properties": "properties", ".ini": "ini", ".toml": "toml", ".env": "env", ".xml": "xml"}
NET = "sonar-dotnet/analyzers/tests/SonarAnalyzer.Test/TestCases"
PY, PHP = "sonar-python/python-checks/src/test/resources/checks", "sonar-php/php-checks/src/test/resources/checks"
JAVA = "sonar-java/java-checks-test-sources/default/src/main/java/checks"
FILES = {"S4790 weak hash": [f"{NET}/CreatingHashAlgorithms*.cs", f"{PY}/hotspots/hashing/hashingData.py", f"{PHP}/InsecureHashCheck.php", f"{PHP}/security/CryptographicHashCheck.php", f"{JAVA}/security/DataHashingCheckSample.java"],
         "S5547 weak cipher": [f"{NET}/InsecureEncryptionAlgorithm*.cs", f"{PY}/robustCipherAlgorithm*.py", f"{PHP}/security/RobustCipherAlgorithmCheck.php", f"{JAVA}/StrongCipherAlgorithmCheckSample.java"],
         "S4426 key size": [f"{NET}/CryptographicKeyShouldNotBeTooShort*.cs", f"{PY}/hotspots/strongCryptographicKeys.py", f"{PHP}/CryptographicKeySize.php", f"{JAVA}/security/CryptographicKeySizeCheck.java"],
         "S4423 weak TLS": [f"{NET}/WeakSslTlsProtocols*.cs", f"{PY}/weakSSLProtocol*.py", f"{PHP}/WeakSSLProtocolCheck.php", f"{JAVA}/**/WeakSSLContext*.java", "sonar-iac/iac-extensions/*/src/test/resources/checks/WeakSSLProtocolCheck/**/*.*"]}
NOTE = re.compile(r"(?://|#|<!--)\s*(Noncompliant|Compliant|FN|OK)\b(?:@([+-]\d+))?([^\n]*)")
CALLEE = re.compile(r"(?:\bnew\s+([\w.]+)|([\w.:>$-]+)\s*\(|^\s*[\"']?([\w.\-\[\]]+)[\"']?\s*[:=])")


def names(text):
    code = re.split(r"\s(?://|#)", text)[0]
    return {re.split(r"[.:>]", x)[-1].split("[")[0].lower() for m in CALLEE.finditer(code) for x in m.groups() if x} - {"if", "for", "while", "print", "", "foo", "require", "def", "public", "function"}


def commented(root):
    for rule, patterns in FILES.items():
        for f in sorted({f for p in patterns for f in glob.glob(f"{root}/{p}", recursive=True)}):
            ext = os.path.splitext(f)[1]
            if ext not in EXT or os.path.getsize(f) < 5: continue
            lines = open(f, encoding="utf-8-sig", errors="replace").read().splitlines(); labels = {}
            for i, line in enumerate(lines, 1):
                m = NOTE.search(line)
                if not m: continue
                at = i + int(m.group(2) or 0)
                if not m.group(2) and re.match(r"\s*(?://|#)", line): continue            # a remark on its own line, not an annotation of code
                labels[at] = m.group(1) in ("Noncompliant", "FN") and not re.search(r"\bFP\b", m.group(3))
            used = set().union(*(names(lines[a - 1]) for a, bad in labels.items() if bad and a <= len(lines))) if labels else set()
            spans = [(a, statement_end(lines, a)) for a, bad in labels.items() if bad]
            for i, line in enumerate(lines, 1):
                if i in labels or re.match(r"\s*(?://|#|\*|/\*)", line) or any(a <= i <= b for a, b in spans): continue
                if names(line) & used: labels[i] = False
            for at, bad in sorted(labels.items()):
                if at <= len(lines) and lines[at - 1].strip():
                    yield dict(dataset="sonarsource", kind="weak_line", category=rule, language=EXT[ext], path=os.path.relpath(f, root), ctx=[], line=[at, statement_end(lines, at)], expected=bad)


def sonarjs(root, out):
    """Every `code` text of the rule tests is one file: valid = no report, invalid = at least one report."""
    dest = f"{out}/sonarjs"; os.makedirs(dest, exist_ok=True); base = f"{root}/sonarjs/packages/analysis/src/jsts/rules"
    for rule, name in (("S5547", "S5547 weak cipher"), ("S4426", "S4426 key size"), ("S4423", "S4423 weak TLS")):
        text = open(f"{base}/{rule}/unit.test.ts", encoding="utf-8").read()
        marks = sorted((m.start(), m.group(1)) for m in re.finditer(r"\b(valid|invalid)\s*:\s*\[", text)); n = 0
        for m in re.finditer(r"code\s*:\s*`((?:[^`\\]|\\.)*)`", text):
            state = [k for p, k in marks if p < m.start()][-1]; path = f"{dest}/{rule}_{n}.ts"; n += 1
            open(path, "w").write(m.group(1).replace("\\`", "`").replace("\\$", "$"))
            yield dict(dataset="sonarsource", kind="weak_file", category=name, language="typescript", path=os.path.relpath(path, root), ctx=[], expected=state == "invalid")
    for rule, name in (("S4790", "S4790 weak hash"), ("S4423", "S4423 weak TLS")):
        path = f"{dest}/{rule}_fixture.ts"; lines = open(f"{base}/{rule}/cb.fixture.js", encoding="utf-8").read().splitlines(); open(path, "w").write("\n".join(lines) + "\n")
        bad = {i for i, l in enumerate(lines, 1) if re.search(r"//\s*Noncompliant", l)}; used = set().union(*(names(lines[i - 1]) for i in bad))
        for i, l in enumerate(lines, 1):
            if i in bad or not re.match(r"\s*//", l) and names(l) & used:
                yield dict(dataset="sonarsource", kind="weak_line", category=name, language="typescript", path=os.path.relpath(path, root), ctx=[], line=[i, statement_end(lines, i)], expected=i in bad)


CHECKOV = re.compile(r"(TLSVersion|MinTLS|MinimumTls|TLS12|TLSProtocol|DomainNameTLS|SecureProtocols|TLSPolic|CloudsearchDomainTLS|SSLPolicy|RSASHA1|SlotMinTLS)", re.I)


def checkov(root):
    for t in sorted(glob.glob(f"{root}/checkov/tests/*/checks/resource/*/test_*.py")):
        if not CHECKOV.search(os.path.basename(t)) or "TransferServer" in t: continue
        tree = ast.parse(open(t).read()); sets, dirs = {}, []
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and isinstance(n.value, (ast.Set, ast.List)):
                sets.setdefault(n.targets[0].id, set()).update(e.value for e in n.value.elts if isinstance(e, ast.Constant))
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search(r"example_\w+$", n.value): dirs.append(re.search(r"example_\w+$", n.value).group(0))
        good, bad = (set().union(*(v for k, v in sets.items() if w in k)) for w in ("pass", "fail"))
        for d in dirs:
            for f in sorted(glob.glob(f"{os.path.dirname(t)}/{d}/**/*.*", recursive=True)):
                ext = os.path.splitext(f)[1]
                if ext not in (".tf", ".yaml", ".yml", ".json"): continue
                lines = open(f, encoding="utf-8", errors="replace").read().splitlines()
                for name in sorted(good | bad):
                    kind, _, res = name.rpartition("."); start = None
                    if ext == ".tf": start = next((i for i, l in enumerate(lines, 1) if re.match(rf'\s*resource\s+"?{re.escape(kind)}"?\s+"?{re.escape(res)}"?\s*\{{', l)), None)
                    else: start = next((i for i, l in enumerate(lines, 1) if re.match(rf'\s*"?{re.escape(res)}"?\s*:', l)), None)
                    if start is None: continue
                    if ext in (".yaml", ".yml"):
                        ind = len(lines[start - 1]) - len(lines[start - 1].lstrip()); end = next((i - 1 for i in range(start + 1, len(lines) + 1) if lines[i - 1].strip() and len(lines[i - 1]) - len(lines[i - 1].lstrip()) <= ind), len(lines))
                    else:
                        depth, end = 0, len(lines)
                        for i in range(start, len(lines) + 1):
                            s = re.sub(r'"[^"]*"', "", lines[i - 1]); depth += s.count("{") - s.count("}")
                            if depth <= 0 and i > start or depth == 0 and "}" in s: end = i; break
                    yield dict(dataset="checkov", kind="weak_line", category=os.path.basename(t)[5:-3], language=EXT[ext], path=os.path.relpath(f, root), ctx=[], line=[start, end], expected=name in bad)


TRIVY = re.compile(r"tls_policy|secure-tls|sha1|min.?tls|tls_version", re.I)


def trivy(root, out):
    dest = f"{out}/trivy"; os.makedirs(dest, exist_ok=True)
    for f in sorted(glob.glob(f"{root}/trivy-checks/checks/cloud/**/*.yaml", recursive=True)):
        if not TRIVY.search(f): continue
        doc = yaml.safe_load(open(f)) or {}
        for block, ext in (("terraform", ".tf"), ("cloudformation", ".yaml")):
            for side in ("good", "bad"):
                for i, text in enumerate((doc.get(block) or {}).get(side) or []):
                    path = f"{dest}/{'_'.join(f.split('/')[-3:])[:-5]}_{side}{i}{ext}"; open(path, "w").write(text + "\n")
                    yield dict(dataset="trivy", kind="weak_file", category=os.path.basename(f)[:-5], language=EXT[ext], path=os.path.relpath(path, root), ctx=[], expected=side == "bad")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--ext", required=True); ap.add_argument("--out", required=True); a = ap.parse_args()
    root = os.path.abspath(a.ext); out = f"{root}/_generated"; cases, seen = [], set()
    for gen in (commented(root), sonarjs(root, out), checkov(root), trivy(root, out)):
        for c in gen:
            c["split"] = "dev" if c["dataset"] == "trivy" else "heldout"; c["sha256"] = hashlib.sha256(open(f"{root}/{c['path']}", "rb").read()).hexdigest()
            c["id"] = f"{c['dataset']}:{c['path'].split('/', 1)[1]}" + (f"#L{c['line'][0]}" if "line" in c else "")
            if c["id"] not in seen: seen.add(c["id"]); cases.append(c)
    with open(a.out, "w") as h: h.writelines(json.dumps(c, sort_keys=True) + "\n" for c in cases)
    git = lambda d, *x: subprocess.run(["git", "-C", f"{root}/{d}", *x], capture_output=True, text=True).stdout.strip()
    repos = {d: {"url": git(d, "remote", "get-url", "origin"), "commit": git(d, "rev-parse", "HEAD"), "commit_date": git(d, "log", "-1", "--format=%cI")} for d in sorted({c["path"].split("/")[0] for c in cases} - {"_generated"} | {"sonarjs", "trivy-checks"})}
    counts = Counter((c["split"], c["dataset"], c["language"], c["category"].split()[0] if c["dataset"] == "sonarsource" else "TLS policy", c["expected"]) for c in cases)
    json.dump({"cases": len(cases), "cases_sha256": hashlib.sha256(open(a.out, "rb").read()).hexdigest(), "repositories": repos,
               "counts": [dict(zip(("split", "dataset", "language", "rule", "positive"), k), n=v) for k, v in sorted(counts.items())]}, open(os.path.splitext(a.out)[0] + "_manifest.json", "w"), indent=1)
    lang = Counter((c["split"], c["dataset"], c["language"], c["expected"]) for c in cases)
    for k, v in sorted(lang.items()): print(v, *k)


if __name__ == "__main__": main()
