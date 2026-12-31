"""Build a blinded annotation kit from real repositories (no model or author labels are included).

    python make_kit.py --repos DIR --scans ../scalability/scans --backend ../../backend --n 200

kit.csv   what annotators see: an excerpt with one marked line, no hint of what any tool reported
key.json  Q-SHIELD's prediction and the sampling weight of each item; keep it from annotators until both have finished

Half of the items are lines Q-SHIELD calls unacceptable, half are lines that mention cryptography but were not
flagged.  Items are drawn per repository, so large projects do not dominate.
"""
import argparse, csv, json, os, random, re, sys
ap = argparse.ArgumentParser(); [ap.add_argument("--" + x, required=True) for x in ("repos", "scans", "backend")]; ap.add_argument("--n", type=int, default=200); a = ap.parse_args()
sys.path.insert(0, os.path.abspath(a.backend)); from scanner.crypto_detector import SUPPORTED_EXTENSIONS
CRYPTO = re.compile(r"(?i)\b(md5|sha-?1|des(ede)?|3des|rc4|blowfish|aes|rsa|ecdsa|ecdh|x25519|ed25519|cipher|digest|hmac|keypair|tls_?v?1|ssl_?v?3|pbkdf2|bcrypt)\w*")
TESTS = re.compile(r"(^|/)(tests?|spec|testing|testdata|fixtures|vendor|third_party|node_modules)(/|$)|_test\.|\.min\.", re.I)
rng = random.Random(20261230); pools = {True: {}, False: {}}
for f in sorted(os.listdir(a.scans)):
    repo = f[:-5]; root = os.path.join(a.repos, repo); found = json.load(open(os.path.join(a.scans, f)))["findings"]
    weak = {(x["file_name"], x["line_number"]) for x in found if x["is_weak"] and x["confidence"] != "LOW" and x["algorithm"] != "Hardcoded Secret"}
    mention = []
    for d, ds, fs in os.walk(root):
        ds[:] = sorted(x for x in ds if x != ".git")
        for g in sorted(fs):
            p = os.path.join(d, g); r = os.path.relpath(p, root)
            if os.path.splitext(g)[1].lower() not in SUPPORTED_EXTENSIONS or TESTS.search(r) or os.path.islink(p) or os.path.getsize(p) > 400_000: continue
            for i, l in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
                if CRYPTO.search(l) and "(" in l and not l.lstrip().startswith(("#", "//", "*", "/*")) and (r, i) not in weak and len(l) < 300: mention.append((r, i))
    pools[True][repo] = sorted(x for x in weak if not TESTS.search(x[0])); pools[False][repo] = mention
items = []
for flag in (True, False):
    left = {r: rng.sample(v, len(v)) for r, v in pools[flag].items() if v}; total = {r: len(v) for r, v in left.items()}; taken = {}
    while left and sum(taken.values()) < a.n // 2:
        for r in sorted(left):
            if sum(taken.values()) >= a.n // 2: break
            path, line = left[r].pop(); items.append((r, path, line, flag)); taken[r] = taken.get(r, 0) + 1
            if not left[r]: del left[r]; break
    for i, (r, p, l, f, *_) in enumerate(items):
        if f == flag: items[i] = (r, p, l, f, total[r] / taken[r])
rng.shuffle(items); key = {}
with open("kit.csv", "w", newline="", encoding="utf-8") as h:
    w = csv.writer(h); w.writerow(["item", "language", "excerpt (>> marks the line to judge)", "label (UNACCEPTABLE / ACCEPTABLE / NOT_CRYPTO / UNSURE)", "algorithm", "comment"])
    for n, (r, p, l, flag, weight) in enumerate(items, 1):
        lines = open(os.path.join(a.repos, r, p), encoding="utf-8", errors="replace").read().splitlines()
        w.writerow([n, os.path.splitext(p)[1][1:], "\n".join(f"{'>>' if i == l else '  '} {lines[i - 1][:160]}" for i in range(max(1, l - 8), min(len(lines), l + 8) + 1)), "", "", ""])
        key[n] = {"repository": r, "file": p, "line": l, "qshield_unacceptable": flag, "sampling_weight": round(weight, 3)}
json.dump(key, open("key.json", "w"), indent=1); print(len(items), "items from", len({i[0] for i in items}), "repositories")
