"""Cross-implementation test of ML-KEM and ML-DSA, plus NIST ACVP known-answer tests for the provider Q-SHIELD uses.

    python interop.py --go PEER --js js/peer.mjs --java CLASSPATH --acvp ACVP_JSON_DIR --trials 20 --out results/interop.json
Every ordered pair of implementations is exercised, with altered inputs as negative controls.
"""
import argparse, itertools, json, os, platform, subprocess, sys
import cryptography
from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.exceptions import InvalidSignature

ap = argparse.ArgumentParser(); [ap.add_argument("--" + x) for x in ("go", "js", "java", "acvp", "out")]; ap.add_argument("--trials", type=int, default=20); a = ap.parse_args()
KEM = {f"ML-KEM-{n}": (getattr(mlkem, f"MLKEM{n}PrivateKey", None), getattr(mlkem, f"MLKEM{n}PublicKey", None)) for n in (512, 768, 1024)}
DSA = {f"ML-DSA-{n}": (getattr(mldsa, f"MLDSA{n}PrivateKey"), getattr(mldsa, f"MLDSA{n}PublicKey")) for n in (44, 65, 87)}


class Python:
    def ask(self, op, alg, **r):
        r = {k: bytes.fromhex(v) for k, v in r.items()}; priv, pub = {**KEM, **DSA}[alg]
        if priv is None: return {"error": "unsupported"}
        if op == "pub": return {"pub": priv.from_seed_bytes(r["seed"]).public_key().public_bytes_raw().hex()}
        if op == "enc": ss, ct = pub.from_public_bytes(r["pub"]).encapsulate(); return {"ss": ss.hex(), "ct": ct.hex()}
        if op == "dec": return {"ss": priv.from_seed_bytes(r["seed"]).decapsulate(r["ct"]).hex()}
        if op == "sign": return {"sig": priv.from_seed_bytes(r["seed"]).sign(r["msg"]).hex()}
        try: pub.from_public_bytes(r["pub"]).verify(r["sig"], r["msg"]); return {"ok": "true"}
        except InvalidSignature: return {"ok": "false"}


class Peer:
    def __init__(self, cmd, tabs=False): self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True); self.tabs = tabs
    def ask(self, op, alg, **r):
        self.p.stdin.write(("\t".join([op, alg, *(f"{k}={v}" for k, v in r.items())]) if self.tabs else json.dumps({"op": op, "alg": alg, **r})) + "\n"); self.p.stdin.flush(); line = self.p.stdout.readline().strip()
        return dict(x.split("=", 1) for x in line.split("\t")) if self.tabs else json.loads(line)


ends = {"python-openssl": Python(), "go-stdlib": Peer([a.go]), "js-noble": Peer(["node", a.js]), "java-bouncycastle": Peer(["java", "-cp", a.java, "Peer"], True)}
flip = lambda s, i=40: s[:i] + format(int(s[i], 16) ^ 1, "x") + s[i + 1:]
matrix, failures = {}, []
for alg in (*KEM, *DSA):
    able = [n for n, e in ends.items() if "error" not in e.ask("pub", alg, seed=os.urandom(64 if alg in KEM else 32).hex())]
    for x, y in itertools.product(able, able):
        good = bad = 0
        for t in range(a.trials):
            seed = os.urandom(64 if alg in KEM else 32).hex(); pubs = {ends[n].ask("pub", alg, seed=seed)["pub"] for n in able} if x == y == able[0] or t == 0 else {ends[x].ask("pub", alg, seed=seed)["pub"]}
            pub = pubs.pop(); same = not pubs
            if alg in KEM:      # y encapsulates to x's key; x decapsulates
                e = ends[y].ask("enc", alg, pub=pub); ok = ends[x].ask("dec", alg, seed=seed, ct=e["ct"]).get("ss") == e["ss"]
                neg = ends[x].ask("dec", alg, seed=seed, ct=flip(e["ct"])).get("ss") != e["ss"]
            else:               # x signs; y verifies
                msg = os.urandom(1 + t * 37).hex(); sig = ends[x].ask("sign", alg, seed=seed, msg=msg)["sig"]
                ok = ends[y].ask("ver", alg, pub=pub, msg=msg, sig=sig).get("ok") == "true"
                neg = ends[y].ask("ver", alg, pub=pub, msg=flip(msg, 0), sig=sig).get("ok") != "true" and ends[y].ask("ver", alg, pub=pub, msg=msg, sig=flip(sig)).get("ok") != "true"
            good += ok and same; bad += neg
            if not (ok and neg and same): failures.append([alg, x, y, t, ok, neg, same])
        matrix[f"{alg}: {x} -> {y}"] = {"agree": good, "altered_rejected": bad, "trials": a.trials}

# NIST ACVP vectors
kat = {}
def tally(name, ok): r = kat.setdefault(name, {"passed": 0, "total": 0}); r["passed"] += bool(ok); r["total"] += 1
def load(d):
    p, e = (json.load(open(f"{a.acvp}/{d}/{f}.json")) for f in ("prompt", "expectedResults")); exp = {(g["tgId"], t["tcId"]): t for g in e["testGroups"] for t in g["tests"]}
    for g in p["testGroups"]:
        for t in g["tests"]: yield g, t, exp[g["tgId"], t["tcId"]]
for g, t, e in load("ML-KEM-keyGen-FIPS203"):
    c = KEM[g["parameterSet"]][0]
    if c: tally(f"{g['parameterSet']} keyGen", c.from_seed_bytes(bytes.fromhex(t["d"] + t["z"])).public_key().public_bytes_raw().hex() == e["ek"].lower())
for g, t, e in load("ML-DSA-keyGen-FIPS204"):
    tally(f"{g['parameterSet']} keyGen", DSA[g["parameterSet"]][0].from_seed_bytes(bytes.fromhex(t["seed"])).public_key().public_bytes_raw().hex() == e["pk"].lower())
for g, t, e in load("ML-DSA-sigVer-FIPS204"):
    if g.get("signatureInterface") != "external" or g.get("preHash") != "pure": continue
    try: DSA[g["parameterSet"]][1].from_public_bytes(bytes.fromhex(t["pk"])).verify(bytes.fromhex(t["signature"]), bytes.fromhex(t["message"]), bytes.fromhex(t.get("context", ""))); ok = True
    except (InvalidSignature, ValueError): ok = False
    tally(f"{g['parameterSet']} sigVer", ok == e["testPassed"])
json.dump({"provider": {"cryptography": cryptography.__version__, "openssl": backend.openssl_version_text(), "python": platform.python_version()}, "matrix": matrix, "failures": failures, "acvp": kat}, open(a.out, "w"), indent=1)
print(len(matrix), "directed pairs", sum(m["agree"] for m in matrix.values()), "/", sum(m["trials"] for m in matrix.values()), "agree; altered rejected", sum(m["altered_rejected"] for m in matrix.values()), "failures", failures[:5]); print(kat)
