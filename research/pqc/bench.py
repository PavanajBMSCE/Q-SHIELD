"""Primitive benchmark with controlled methodology.

Design
  * Unit of comparison is the *task*, not the primitive: "two parties agree on a 32-byte secret" and
    "sign and verify one message".  X25519 is a Diffie-Hellman function and ML-KEM a key-encapsulation
    mechanism, so single calls (exchange vs encapsulate) are not equivalent; complete tasks are.
  * Variants are interleaved in random order inside every block, so slow drift affects all alike.
  * Every process contributes one median per operation; confidence intervals come from a two-level bootstrap
    (processes, then samples), because samples of one process are not independent.
  * Nothing is discarded: medians, 95th percentiles and the coefficient of variation are reported.

    python bench.py --processes 10 --blocks 300 --out results/bench.json
"""
import argparse, json, os, platform, random, statistics, subprocess, sys, time

ap = argparse.ArgumentParser(); ap.add_argument("--processes", type=int, default=10); ap.add_argument("--blocks", type=int, default=300); ap.add_argument("--out"); ap.add_argument("--child", type=int); a = ap.parse_args()
MSG = bytes(range(256)) * 4


def tasks():
    from cryptography.hazmat.primitives import hashes, serialization as S
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa, x25519
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    kdf = lambda *s: HKDF(hashes.SHA256(), 32, None, b"qshield-bench").derive(b"".join(s))
    out, sizes = {}, {}
    # Key agreement.  Initiator has no long-term key: this is an ephemeral, forward-secret exchange.
    def x_():
        i = x25519.X25519PrivateKey.generate(); m1 = i.public_key().public_bytes_raw()
        r = x25519.X25519PrivateKey.generate(); m2 = r.public_key().public_bytes_raw(); kr = kdf(r.exchange(x25519.X25519PublicKey.from_public_bytes(m1)), m1, m2)
        ki = kdf(i.exchange(x25519.X25519PublicKey.from_public_bytes(m2)), m1, m2); assert ki == kr; return len(m1), len(m2)
    def p_():
        U, C = S.Encoding.X962, S.PublicFormat.UncompressedPoint; g = ec.SECP256R1(); load = lambda b: ec.EllipticCurvePublicKey.from_encoded_point(g, b)
        i = ec.generate_private_key(g); m1 = i.public_key().public_bytes(U, C); r = ec.generate_private_key(g); m2 = r.public_key().public_bytes(U, C)
        kr = kdf(r.exchange(ec.ECDH(), load(m1)), m1, m2); ki = kdf(i.exchange(ec.ECDH(), load(m2)), m1, m2); assert ki == kr; return len(m1), len(m2)
    def m_(n):
        P, Q = getattr(mlkem, f"MLKEM{n}PrivateKey"), getattr(mlkem, f"MLKEM{n}PublicKey")
        def f():
            i = P.generate(); m1 = i.public_key().public_bytes_raw(); ss, m2 = Q.from_public_bytes(m1).encapsulate(); kr = kdf(ss, m1, m2); ki = kdf(i.decapsulate(m2), m1, m2); assert ki == kr; return len(m1), len(m2)
        return f
    def h_():
        i = mlkem.MLKEM768PrivateKey.generate(); xi = x25519.X25519PrivateKey.generate(); m1 = i.public_key().public_bytes_raw() + xi.public_key().public_bytes_raw()
        xr = x25519.X25519PrivateKey.generate(); ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(m1[:1184]).encapsulate(); m2 = ct + xr.public_key().public_bytes_raw()
        kr = kdf(ss, xr.exchange(x25519.X25519PublicKey.from_public_bytes(m1[1184:])), m1, m2); ki = kdf(i.decapsulate(m2[:1088]), xi.exchange(x25519.X25519PublicKey.from_public_bytes(m2[1088:])), m1, m2); assert ki == kr; return len(m1), len(m2)
    # RSA key transport with an existing key (no forward secrecy); generating RSA keys per exchange is not a practice anyone uses.
    rk = rsa.generate_private_key(65537, 3072); o = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    def r_():
        s = os.urandom(32); c = rk.public_key().encrypt(s, o); assert rk.decrypt(c, o) == s; return 0, len(c)
    out |= {"agree/X25519": x_, "agree/ECDH P-256": p_, "agree/RSA-3072-OAEP (static key)": r_, "agree/X25519+ML-KEM-768": h_}
    if hasattr(mlkem, "MLKEM512PrivateKey"): out["agree/ML-KEM-512"] = m_(512)
    out |= {"agree/ML-KEM-768": m_(768), "agree/ML-KEM-1024": m_(1024)}
    for k, f in list(out.items()): i, j = f(); sizes[k] = {"initiator_bytes": i, "responder_bytes": j}
    pss = padding.PSS(padding.MGF1(hashes.SHA256()), 32); sig = {"RSA-3072-PSS": (rk, (pss, hashes.SHA256())), "ECDSA P-256": (ec.generate_private_key(ec.SECP256R1()), (ec.ECDSA(hashes.SHA256()),)), "Ed25519": (ed25519.Ed25519PrivateKey.generate(), ())}
    sig |= {f"ML-DSA-{n}": (getattr(mldsa, f"MLDSA{n}PrivateKey").generate(), ()) for n in (44, 65, 87)}
    for n, (k, e) in sig.items():
        s = k.sign(MSG, *e); p = k.public_key(); out[f"sign/{n}"] = lambda k=k, e=e: k.sign(MSG, *e); out[f"verify/{n}"] = lambda p=p, s=s, e=e: p.verify(s, MSG, *e)
        pub = p.public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo); sizes[f"sign/{n}"] = {"signature_bytes": len(s), "public_key_spki_bytes": len(pub)}
    return out, sizes


def child(seed):
    rng = random.Random(seed); t, sizes = tasks(); names = list(t); raw = {n: [] for n in names}; clock = time.perf_counter_ns
    for b in range(a.blocks + 30):                   # the first 30 blocks warm caches and are not recorded
        rng.shuffle(names)
        for n in names:
            f = t[n]; s = clock(); f(); e = clock() - s
            if b >= 30: raw[n].append(e / 1e3)
    print(json.dumps({"raw": raw, "sizes": sizes}))


def environment():
    import cryptography; from cryptography.hazmat.backends.openssl import backend
    cpu = dict(l.split(":", 1) for l in open("/proc/cpuinfo").read().split("\n\n")[0].splitlines() if ":" in l); cpu = {k.strip(): v.strip() for k, v in cpu.items()}
    read = lambda p: open(p).read().strip() if os.path.exists(p) else "not exposed"
    os_ = dict(l.split("=", 1) for l in open("/etc/os-release").read().splitlines() if "=" in l)
    return {"cpu": cpu.get("model name"), "vcpus": os.cpu_count(), "flags": [f for f in ("avx2", "avx512f", "sha_ni", "aes", "bmi2", "adx") if f in cpu.get("flags", "").split()], "virtualised": "hypervisor" in cpu.get("flags", ""), "governor": read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
            "memory_kib": read("/proc/meminfo").splitlines()[0].split()[1], "os": os_.get("PRETTY_NAME", "").strip('"'), "kernel": platform.release(), "python": platform.python_version(), "cryptography": cryptography.__version__, "openssl": backend.openssl_version_text(), "load_before": os.getloadavg()}


if a.child is not None: child(a.child); sys.exit()
env = environment(); runs = [json.loads(subprocess.run([sys.executable, __file__, "--child", str(i), "--blocks", str(a.blocks)], capture_output=True, text=True, check=True).stdout) for i in range(a.processes)]
rng = random.Random(5); med = statistics.median; names = list(runs[0]["raw"]); res = {}
def boot(n, ref=None, reps=1000):
    v = []
    for _ in range(reps):
        ps = [rng.randrange(len(runs)) for _ in runs]; f = lambda n: med([med(rng.choices(runs[p]["raw"][n], k=60)) for p in ps]); v.append(f(n) / f(ref) if ref else f(n))
    v.sort(); return [round(v[int(reps * .025)], 3), round(v[int(reps * .975)], 3)]
base = {"agree": "agree/X25519", "sign": "sign/Ed25519", "verify": "verify/Ed25519"}
for n in names:
    x = sorted(y for r in runs for y in r["raw"][n]); pm = [med(r["raw"][n]) for r in runs]; ref = base[n.split("/")[0]]
    res[n] = {"median_us": round(med(pm), 2), "ci95_us": boot(n), "p95_us": round(x[int(len(x) * .95)], 2), "cv_between_processes": round(statistics.stdev(pm) / statistics.mean(pm), 4), "samples": len(x), "ratio_to_reference": round(med(pm) / med([med(r["raw"][ref]) for r in runs]), 3), "ratio_ci95": boot(n, ref), "reference": ref, **runs[0]["sizes"].get(n, {})}
json.dump({"environment": env, "design": {"processes": a.processes, "blocks_per_process": a.blocks, "warmup_blocks": 30, "message_bytes": len(MSG), "timer": "time.perf_counter_ns", "order": "random within block"}, "results": res}, open(a.out, "w"), indent=1)
for n, r in res.items(): print(f"{n:36} {r['median_us']:9.1f} us {r['ci95_us']}  x{r['ratio_to_reference']} {r['ratio_ci95']}")
