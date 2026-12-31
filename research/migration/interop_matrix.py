"""Cross-language check of the migrated JOSE libraries, with golang-jwt as a peer that no recipe touched.

Every library issues an ML-DSA token for every parameter set and every library verifies it (25 pairs x 3 sets);
each library must then reject forged, altered and mismatched input.  Usage: interop_matrix.py CONFIG.json OUT.json"""
import base64, concurrent.futures as cf, hashlib, hmac, json, os, subprocess, sys, tempfile

cfg = json.load(open(sys.argv[1])); MODE, PEERS, SSL = cfg["mode"], cfg["peers"], cfg["openssl"]
SETS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"); T = tempfile.mkdtemp()
ENV = {**os.environ, **cfg.get("env", {})}
def sh(cmd, env=ENV, **k): return subprocess.run(cmd, capture_output=True, timeout=60, env=env, **k)
def ssl(*a):
    r = sh([SSL, *a], {**ENV, "LD_LIBRARY_PATH": os.path.join(os.path.dirname(os.path.dirname(SSL)), "lib")}); assert r.returncode == 0, r.stderr.decode(); return r.stdout
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def path(name, data):
    p = f"{T}/{name}"; open(p, "wb").write(data if isinstance(data, bytes) else data.encode()); return p

keys = {}
for who in ("a", "b"):
    for alg in SETS:
        seed = hashlib.sha256(f"{who}{alg}".encode()).hexdigest(); p = f"{T}/{alg}-{who}"
        ssl("genpkey", "-algorithm", alg, "-pkeyopt", f"hexseed:{seed}", "-out", p + ".key"); ssl("pkey", "-in", p + ".key", "-pubout", "-out", p + ".pub")
        size = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}[alg]
        keys[alg, who] = {"key": p + ".key", "pub": p + ".pub", "seed": seed, "raw": ssl("pkey", "-in", p + ".key", "-pubout", "-outform", "DER")[-size:].hex()}
for alg, args in (("RS256", ("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")), ("ES256", ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"))):
    p = f"{T}/{alg}"; ssl("genpkey", *args, "-out", p + ".key"); ssl("pkey", "-in", p + ".key", "-pubout", "-out", p + ".pub"); keys[alg, "a"] = {"key": p + ".key", "pub": p + ".pub"}
secret = path("secret", bytes(range(1, 33)))


def issue(peer, alg, key):
    if peer == "golang-jwt": return sh([*PEERS[peer], "issue", alg], input=key["seed"].encode()).stdout.decode()
    return sh([*PEERS[peer], "issue", alg, key["key"]]).stdout.decode()


def check(peer, alg, key, token):
    if peer == "golang-jwt": r = sh([*PEERS[peer], "verify", alg], input=f"{key['raw']}\n{token}\n".encode())
    else: r = sh([*PEERS[peer], "verify", alg, key["pub"], path(f"t{hashlib.sha256((peer + alg + key['pub'] + token).encode()).hexdigest()}", token)])
    out = r.stdout.decode(); return out if r.returncode == 0 and out.startswith(("VALID", "INVALID")) else f"CRASH {r.returncode} {out} {r.stderr.decode()[-200:]}"


pool = cf.ThreadPoolExecutor(4); record = {"mode": MODE, "peers": cfg["versions"], "pairs": [], "negative": [], "other": []}
issued = {(p, a): pool.submit(issue, p, a, keys[a, "a"]) for p in PEERS for a in SETS}; issued = {k: f.result() for k, f in issued.items()}
jobs = [(i, v, a, pool.submit(check, v, a, keys[a, "a"], issued[i, a])) for i in PEERS for v in PEERS for a in SETS]
for i, v, a, f in jobs: record["pairs"].append({"issuer": i, "verifier": v, "alg": a, "result": f.result(), "ok": f.result().startswith("VALID"), "signature_bytes": len(base64.urlsafe_b64decode(issued[i, a].split(".")[-1] + "=="))})


def flip(part): raw = bytearray(base64.urlsafe_b64decode(part + "==")); raw[len(raw) // 2] ^= 1; return b64(bytes(raw))
jobs = []
for v in PEERS:
    if v == "golang-jwt": continue
    for a in SETS:
        h, p, s = issued["golang-jwt", a].split("."); k, other = keys[a, "a"], SETS[(SETS.index(a) + 1) % 3]; pem = open(k["pub"], "rb").read()
        head = lambda x: b64(json.dumps({"alg": x, "typ": "JWT"}).encode())
        cases = {"payload changed": (a, k, f"{h}.{b64(b'{"sub":"admin"}')}.{s}"), "signature bit flipped": (a, k, f"{h}.{p}.{flip(s)}"), "signature truncated": (a, k, f"{h}.{p}.{s[:-40]}"), "signature empty": (a, k, f"{h}.{p}."),
                 "another key of the same set": (a, keys[a, "b"], f"{h}.{p}.{s}"), "key of another set": (a, keys[other, "a"], f"{h}.{p}.{s}"), "verifier expects another set": (other, keys[other, "a"], f"{h}.{p}.{s}"),
                 "header renamed to another set": (a, k, f"{head(other)}.{p}.{s}"), "alg none": (a, k, f"{head('none')}.{p}."), "elliptic-curve key": (a, keys["ES256", "a"], f"{h}.{p}.{s}"),
                 "HS256 token keyed with the public key": (a, k, (m := f"{head('HS256')}.{p}") + "." + b64(hmac.new(pem, m.encode(), hashlib.sha256).digest()))}
        jobs += [(v, a, name, pool.submit(check, v, x, y, z)) for name, (x, y, z) in cases.items()]
for v, a, name, f in jobs: record["negative"].append({"verifier": v, "alg": a, "case": name, "result": f.result()[:160], "ok": f.result().startswith("INVALID")})
for v in PEERS:
    if v == "golang-jwt": continue
    t = sh([*PEERS[v], "issue", "HS256", secret]).stdout.decode(); r = check(v, "HS256", {"pub": secret}, t); record["other"].append({"library": v, "case": "HS256 still works", "result": r[:120], "ok": r.startswith("VALID")})
    for a in ("RS256", "ES256"):
        k = keys[a, "a"]; m = f"{b64(json.dumps({'alg': a, 'typ': 'JWT'}).encode())}.{b64(b'{"sub":"peer"}')}"; sig = ssl_sig = None
        path("m", m); der = ssl("dgst", "-sha256", "-sign", k["key"], f"{T}/m")
        if a == "ES256":
            r_len = der[3]; r0 = der[4:4 + r_len]; s0 = der[6 + r_len:]; der = r0.lstrip(b"\0").rjust(32, b"\0") + s0.lstrip(b"\0").rjust(32, b"\0")
        r = check(v, a, k, f"{m}.{b64(der)}"); t = sh([*PEERS[v], "issue", a, k["key"]]).stdout.decode(); want = MODE == "coexist"
        record["other"].append({"library": v, "case": f"{a} token " + ("still verified" if want else "rejected"), "result": r[:120], "ok": r.startswith("VALID" if want else "INVALID")})
        record["other"].append({"library": v, "case": f"{a} signing " + ("still works" if want else "refused"), "result": t[:60], "ok": t.startswith("INVALID") != want})
summary = {k: {"passed": sum(x["ok"] for x in record[k]), "total": len(record[k])} for k in ("pairs", "negative", "other")}; record["summary"] = summary
json.dump(record, open(sys.argv[2], "w"), indent=1); print(MODE, json.dumps(summary))
for k in ("pairs", "negative", "other"):
    for x in record[k]:
        if not x["ok"]: print("FAIL", x)
