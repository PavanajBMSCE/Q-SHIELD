"""Third labelled data set (iteration 2): test programs of the Bearer rule set, opened only after the scanner was final.

    python build_dataset3.py --ext <dir with the clone bearer-rules> --out cases3.jsonl

One case is one test program.  Positive: Bearer's maintainers mark at least one line `bearer:expected <rule>`.
Negative: a test program of the same rules without such a mark; their own tests fail on any other report.
The rules were chosen from the rule descriptions, before any test program was read:
  included  weak hash (MD2/4/5, SHA-1, DSS), weak cipher (DES, RC4, Blowfish, ECB), weak RSA/DSA key, legacy TLS version
  left out  Adler-32 and CRC-32 (checksums), Argon2 and random numbers (not in Q-SHIELD's scope), JWT algorithm choice,
            missing TLS minimum version in Go (Go's default is TLS 1.2), and go/gosec (copies of gosec's tests, which are in the first set)
  negatives of the `weak_password_*` rules: these programs may use the weak algorithm on data that is not a password.
Bearer rules are under the Elastic License 2.0: only paths, hashes and labels are stored here, not the programs."""
import argparse, glob, hashlib, json, os, re, subprocess
from collections import Counter

from build_dataset import CODE_EXT

RULE = re.compile(r"(?:^|/)(?:weak_(?:password_)?(?:hash|encryption)_(?:md\w*|sha\w*|dss|des|rc4|blowfish|ecb_mode|rsa|dsa)|blowfish_key_size|weak_tls_version)$")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--ext", required=True); ap.add_argument("--out", required=True); a = ap.parse_args()
    root = f"{a.ext}/bearer-rules"; cases = []
    for d in sorted(glob.glob(f"{root}/tests/**/testdata", recursive=True)):
        rule = os.path.relpath(os.path.dirname(d), f"{root}/tests")
        if not RULE.search(rule) or "/gosec/" in rule: continue
        for f in sorted(glob.glob(f"{d}/**/*.*", recursive=True)):
            ext = os.path.splitext(f)[1]; raw = open(f, "rb").read()
            if ext not in CODE_EXT: continue
            bad = b"bearer:expected" in raw
            if not bad and "weak_password" in rule: continue
            path = os.path.relpath(f, a.ext)
            cases.append(dict(id=f"bearer:{rule}/{os.path.basename(f)}", dataset="bearer", split="heldout", kind="weak_file", category=rule.split("/")[-1], language=CODE_EXT[ext],
                              path=path, ctx=[], expected=bad, sha256=hashlib.sha256(raw).hexdigest()))
    with open(a.out, "w") as out:
        for c in cases: out.write(json.dumps(c, sort_keys=True) + "\n")
    count = Counter((c["language"], c["expected"]) for c in cases)
    manifest = dict(cases=len(cases), sha256=hashlib.sha256(open(a.out, "rb").read()).hexdigest(), commit=subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip(),
                    by_language={l: {"weak": count[l, True], "not_weak": count[l, False]} for l in sorted({c["language"] for c in cases})})
    json.dump(manifest, open(a.out.replace(".jsonl", "_manifest.json"), "w"), indent=1); print(json.dumps(manifest, indent=1))


main()
