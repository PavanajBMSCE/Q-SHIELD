"""Behavioural tests of a migrated PyJWT, and of a Django REST application (Simple JWT) running on it over HTTP.
   python test_jwt_functional.py JWTPEER_BINARY SIMPLEJWT_DIR OUT.json [pqc-only]"""
import http.client, json, os, statistics, subprocess, sys, threading, time
PEER, APP, OUT = sys.argv[1:4]; ONLY = sys.argv[4:] == ["pqc-only"]; sys.path.insert(0, APP)
import jwt
from jwt.algorithms import get_default_algorithms
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import mldsa, rsa, ec
results = []
def case(name):
    def deco(fn):
        try: results.append({"test": name, "passed": True, "detail": fn()})
        except Exception as e: results.append({"test": name, "passed": False, "detail": f"{type(e).__name__}: {str(e)[:200]}"})
    return deco
def need(ok, why="assertion failed"):
    if not ok: raise AssertionError(why)
def refuses(fn, *kinds):
    try: fn()
    except kinds as e: return type(e).__name__
    raise AssertionError("accepted")
KEYS = {"ML-DSA-44": mldsa.MLDSA44PrivateKey, "ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}
key = {n: c.generate() for n, c in KEYS.items()}
pem = lambda k: k.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption()).decode()
pub = lambda k: (k.public_key() if hasattr(k, "public_key") else k).public_bytes(S.Encoding.PEM, S.PublicFormat.SubjectPublicKeyInfo).decode()
peer = lambda *a, data: subprocess.run([PEER, *a], input=data, capture_output=True, text=True, timeout=20).stdout
for n in KEYS:
    @case(f"{n}: PEM round trip through jwt.encode / jwt.decode")
    def _(): t = jwt.encode({"sub": "u"}, pem(key[n]), algorithm=n); need(jwt.decode(t, pub(key[n]), algorithms=[n])["sub"] == "u"); return f"token {len(t)} bytes"
    @case(f"{n}: token issued here is verified by golang-jwt; altered token is not")
    def _():
        t = jwt.encode({"sub": "from-py"}, key[n], algorithm=n); raw = key[n].public_key().public_bytes_raw().hex(); r = peer("verify", n, data=f"{raw}\n{t}\n"); need(r == "VALID from-py", r)
        h, p, s = t.split("."); bad = f"{h}.{p[:-2]}{'A' if p[-2] != 'A' else 'B'}{p[-1]}.{s}"; r2 = peer("verify", n, data=f"{raw}\n{bad}\n"); need(r2.startswith("INVALID"), r2); return r
    @case(f"{n}: token issued by golang-jwt from the same seed is verified here")
    def _(): t = peer("issue", n, data=key[n].private_bytes_raw().hex() + "\n"); need(jwt.decode(t, key[n].public_key(), algorithms=[n])["sub"] == "from-go"); return "ok"
A = "ML-DSA-65"; tok = jwt.encode({"sub": "u"}, key[A], algorithm=A)
case("altered signature, wrong key and wrong parameter set are rejected")(lambda: [refuses(lambda: jwt.decode(tok[:-8] + "AAAAAAAA", key[A].public_key(), algorithms=[A]), jwt.InvalidSignatureError), refuses(lambda: jwt.decode(tok, KEYS[A].generate().public_key(), algorithms=[A]), jwt.InvalidSignatureError), refuses(lambda: jwt.decode(tok, key["ML-DSA-87"].public_key(), algorithms=[A]), jwt.InvalidKeyError)])
case("algorithm not on the allow-list is rejected")(lambda: refuses(lambda: jwt.decode(tok, key[A].public_key(), algorithms=["RS256"]), jwt.InvalidAlgorithmError))
case("key confusion: ML-DSA public key PEM cannot be used as an HMAC secret, nor an RSA key as ML-DSA")(lambda: [refuses(lambda: jwt.encode({}, pub(key[A]), algorithm="HS256"), jwt.InvalidKeyError), refuses(lambda: jwt.encode({}, rsa.generate_private_key(65537, 2048), algorithm=A), jwt.InvalidKeyError)])
@case("JWK (AKP) round trip; key without alg and mismatched halves are rejected")
def _():
    a = get_default_algorithms()[A]; j = a.to_jwk(key[A], as_dict=True); need(jwt.decode(jwt.encode({"sub": "j"}, a.from_jwk(j), algorithm=A), jwt.PyJWK(a.to_jwk(key[A].public_key(), as_dict=True)), algorithms=[A])["sub"] == "j")
    other = a.to_jwk(KEYS[A].generate(), as_dict=True); return [refuses(lambda: jwt.PyJWK({k: v for k, v in j.items() if k != "alg"}), jwt.InvalidKeyError), refuses(lambda: a.from_jwk({**j, "pub": other["pub"]}), jwt.InvalidKeyError)]

# --- Application: Django + DRF + Simple JWT, unmodified source, configured for the new algorithm, served over HTTP.
import tests.conftest as conf; conf.pytest_configure()
from django.conf import settings
settings.ALLOWED_HOSTS = ["*"]; settings.DATABASES["default"]["NAME"] = "file:q?mode=memory&cache=shared"; settings.DATABASES["default"].setdefault("OPTIONS", {})["uri"] = True
from django.core.management import call_command; call_command("migrate", verbosity=0, run_syncdb=True)
from django.contrib.auth import get_user_model; get_user_model().objects.create_user(username="alice", password="correct horse")
from django.test.testcases import LiveServerThread
from django.db import connections
from django.contrib.staticfiles.handlers import StaticFilesHandler
import rest_framework_simplejwt.tokens as T, rest_framework_simplejwt.state as state
from rest_framework_simplejwt.backends import TokenBackend
c0 = connections["default"]; c0.inc_thread_sharing(); srv = LiveServerThread("127.0.0.1", StaticFilesHandler, connections_override={"default": c0}); srv.daemon = True; srv.start(); srv.is_ready.wait()
if srv.error: raise srv.error
def call(method, path, body=None, token=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=20); h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    c.request(method, path, json.dumps(body) if body is not None else None, h); r = c.getresponse(); raw = r.read(); c.close()
    return r.status, json.loads(raw) if raw[:1] in b"{[" and raw else raw
def configure(alg, private, public):
    b = TokenBackend(alg, private, public); state.token_backend = b
    for cls in (T.Token, T.AccessToken, T.RefreshToken, T.SlidingToken, T.UntypedToken): cls._token_backend = b; cls.token_backend = b
R = rsa.generate_private_key(65537, 2048); E = ec.generate_private_key(ec.SECP256R1())
CONF = {"RS256": R, "ES256": E, **key}; body = {"username": "alice", "password": "correct horse"}
def flow(alg):
    k = CONF[alg]; configure(alg, pem(k), pub(k)); s, t = call("POST", "/token/pair/", body); need(s == 200, (s, t)); need(jwt.get_unverified_header(t["access"])["alg"] == alg)
    s, d = call("GET", "/test-view/", token=t["access"]); need(s == 200 and d == {"foo": "bar"}, (s, d)); s, d = call("GET", "/test-view/"); need(s == 401, s)
    s, d = call("POST", "/token/verify/", {"token": t["access"]}); need(s == 200, (s, d)); s, n = call("POST", "/token/refresh/", {"refresh": t["refresh"]}); need(s == 200, (s, n)); need(call("GET", "/test-view/", token=n["access"])[0] == 200)
    s, d = call("POST", "/token/blacklist/", {"refresh": t["refresh"]}); need(s == 200, (s, d)); s, d = call("POST", "/token/refresh/", {"refresh": t["refresh"]}); need(s == 401, s)
    h, p, g = t["access"].split("."); need(call("GET", "/test-view/", token=f"{h}.{p}.{g[:-8]}AAAAAAAA")[0] == 401); return t["access"]
for alg in (*([] if ONLY else ["RS256"]), *KEYS): case(f"application over HTTP with {alg}: login, access, verify, refresh, revoke, tampered token refused")(lambda: f"access token {len(flow(alg))} bytes")
case("application: wrong password refused under ML-DSA")(lambda: need(call("POST", "/token/pair/", {**body, "password": "x"})[0] == 401) or "401")
@case("application token (ML-DSA-65) is verified by golang-jwt")
def _():
    configure(A, pem(key[A]), pub(key[A])); t = call("POST", "/token/pair/", body)[1]["access"]; r = peer("verify", A, data=key[A].public_key().public_bytes_raw().hex() + "\n" + t + "\n"); need(r.startswith("VALID"), r); return r
@case("cut-over: RS256 tokens issued before the switch are refused afterwards (users must log in again)")
def _():
    if ONLY:      # the migrated library cannot issue RS256 any more, so the old token is signed without it
        import base64; from cryptography.hazmat.primitives import hashes; from cryptography.hazmat.primitives.asymmetric import padding
        refuses(lambda: jwt.encode({}, pem(R), algorithm="RS256"), NotImplementedError); configure(A, pem(key[A]), pub(key[A])); new = call("POST", "/token/pair/", body)[1]["access"]; b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
        head = b(b'{"alg":"RS256","typ":"JWT"}') + "." + new.split(".")[1]; old = head + "." + b(R.sign(head.encode(), padding.PKCS1v15(), hashes.SHA256()))
    else: old = flow("RS256")
    configure(A, pem(key[A]), pub(key[A])); s, d = call("GET", "/test-view/", token=old); need(s == 401, s); return "401; no silent acceptance"
raw = {a: {"login_ms": [], "access_ms": []} for a in (["ML-DSA-65"] if ONLY else ["RS256", "ES256", "ML-DSA-65"])}; toks = {}
for i in range(int(os.environ.get("REPS", 110))):
    for a in (list(raw) if i % 2 else list(raw)[::-1]):
        k = CONF[a]; configure(a, pem(k), pub(k)); state.token_backend.prepared_signing_key, state.token_backend.prepared_verifying_key
        t0 = time.perf_counter(); s, t = call("POST", "/token/pair/", body); t1 = time.perf_counter(); s2, _ = call("GET", "/test-view/", token=t["access"]); t2 = time.perf_counter(); assert s == s2 == 200; toks[a] = len(t["access"])
        if i >= 10: raw[a]["login_ms"].append(round((t1 - t0) * 1e3, 4)); raw[a]["access_ms"].append(round((t2 - t1) * 1e3, 4))
json.dump({"pyjwt": jwt.__version__, "module": os.path.relpath(jwt.__file__), "tests": results, "timing": raw, "token_bytes": toks}, open(OUT, "w"), indent=1)
for r in results: print("PASS" if r["passed"] else "FAIL", r["test"], "|", r["detail"])
for k, v in raw.items(): print(k, toks[k], {m: round(statistics.median(x), 2) for m, x in v.items()})
os._exit(0)
