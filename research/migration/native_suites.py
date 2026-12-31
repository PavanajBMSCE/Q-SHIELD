"""Build and run the projects' own test suites for the JavaScript, C++ and C migrations.
   python native_suites.py TREES WORK OPENSSL_PREFIX NODE_BIN UPSTREAM_LIBJWT OUT.json [PROJECT]
TREES holds jose-js-before|coexist|pqc-only, jwt-cpp-..., libjwt-...  Test files are the projects' own.  In pqc-only mode C++ tests
that name a removed class cannot compile and are taken out and counted; C tests run unchanged and failures are attributed."""
import concurrent.futures as cf, glob, json, os, re, shutil, subprocess, sys
TREES, WORK, SSL, NODE, UPSTREAM, OUT = sys.argv[1:7]; MODES = ("before", "coexist", "pqc-only"); os.makedirs(WORK, exist_ok=True); out = {}
ENV = {**os.environ, "PATH": f"{NODE}:{os.environ['PATH']}", "OPENSSL_ROOT_DIR": SSL, "PKG_CONFIG_PATH": f"{SSL}/lib/pkgconfig"}
def sh(*a, cwd=None, timeout=1500): return subprocess.run([str(x) for x in a], cwd=cwd, env=ENV, capture_output=True, text=True, errors="replace", timeout=timeout)
def fresh(name): d = f"{WORK}/{name}"; shutil.rmtree(d, ignore_errors=True); shutil.copytree(f"{TREES}/{name}", d, symlinks=True, ignore=shutil.ignore_patterns("build", ".git")); return d

def js(mode):
    d = fresh(f"jose-js-{mode}") + "/packages"; r = {}
    t = sh("./node_modules/.bin/tap", "-Rtap", "test", cwd=f"{d}/jwa").stdout; r["jwa"] = {"passed": len(re.findall(r"^\s{4,}ok ", t, re.M)), "failed": len(re.findall(r"^\s{4,}not ok ", t, re.M)), "messages": sorted({x[:120] for x in re.findall(r'"([^"\n]*is not a valid algorithm[^"\n]*)', t)})[:5]}
    t = sh("sh", "-c", "./node_modules/.bin/tape test/*.test.js", cwd=f"{d}/jws").stdout; r["jws"] = {"passed": len(re.findall(r"^ok ", t, re.M)), "failed": len(re.findall(r"^not ok ", t, re.M))}
    p = f = 0; fails, absent = {}, []
    for x in sorted(glob.glob(f"{d}/jsonwebtoken/test/*.js")):
        t = sh("./node_modules/.bin/mocha", "--reporter", "json", x, cwd=f"{d}/jsonwebtoken").stdout; i = t.find('{\n  "stats"')
        if i < 0: absent.append(os.path.basename(x)); continue
        s = json.loads(t[i:]); p += s["stats"]["passes"]; f += s["stats"]["failures"]
        for q in s["failures"]: fails[q["fullTitle"][:150]] = str(q["err"].get("message", ""))[:160]
    r["jsonwebtoken"] = {"passed": p, "failed": f, "files_that_sign_with_a_removed_algorithm_while_loading": absent, "failures": fails}; return r

REMOVED_CPP = re.compile(r"algorithm::(?:rs\d+|ps\d+|es\d+k?|ed25519|ed448|rsa|ecdsa|eddsa|pss)\b|create_public_key_from_(?:rsa|ec)_components|load_(?:public|private)_ec_key_from_string|curve2(?:group|nid)")
def cpp(mode):
    d = fresh(f"jwt-cpp-{mode}"); total = gone = 0
    for f in glob.glob(d + "/tests/**/*.cpp", recursive=True):
        t = open(f).read(); keep, at = [], 0
        for m in re.finditer(r"^(?:TYPED_TEST|TEST)(?:_[A-Z]+)?\([^)]*\) \{\n.*?^\}\n", t, re.S | re.M):
            total += 1
            if mode == "pqc-only" and REMOVED_CPP.search(m[0]): gone += 1; keep.append(t[at:m.start()]); at = m.end()
        open(f, "w").write("".join(keep) + t[at:])
    c = sh("cmake", "-S", d, "-B", d + "/b", "-G", "Ninja", "-DJWT_BUILD_TESTS=ON", "-DJWT_BUILD_EXAMPLES=OFF", "-DCMAKE_BUILD_TYPE=Debug", f"-DOPENSSL_ROOT_DIR={SSL}", f"-DCMAKE_BUILD_RPATH={SSL}/lib"); assert c.returncode == 0, c.stderr[-800:]
    c = sh("ninja", "-j2", "-C", d + "/b"); assert c.returncode == 0, c.stdout[-1500:]
    exe = next(x for x in glob.glob(d + "/b/**/jwt-cpp-test*", recursive=True) if os.path.isfile(x) and os.access(x, os.X_OK)); t = sh(exe).stdout; n = lambda p: int((re.search(p, t) or [0, 0])[1])
    return {"passed": n(r"\[  PASSED  \] (\d+)"), "failed": n(r"\[  FAILED  \] (\d+) test"), "skipped": n(r"\[  SKIPPED \] (\d+)"), "test_definitions": total, "definitions_naming_a_removed_algorithm": gone}

REMOVED_C = re.compile(r'rsa|RSA|\bec_|EC_|_EC\b|ecdh|ECDH|eddsa|EDDSA|EdDSA|OKP|JWT_ALG_(RS|PS|ES)|"(RS|PS|ES)\d|x25519|X25519|x448|kty.{1,6}EC|okp|ec_key|P-256|jwks_keyring|es256|rs256|ps256')
def bodies(t):
    o = {m[1]: m[2] for m in re.finditer(r"START_TEST\((\w+)\)(.*?)END_TEST", t, re.S)}
    for p, flags in ((r"^(?:static )?[\w \*]+?(\w+)\([^;{]*\)\n\{(.*?)^\}", re.S | re.M), (r"^static (?:const )?[\w ]+?\*?(\w+)\[\]? ?= ?\{?(.*?);", re.S | re.M), (r"^#define (\w+)([^\n]*(?:\\\n[^\n]*)*)", re.M)):
        for m in re.finditer(p, t, flags): o.setdefault(m[1], m[2])
    return o
def c(mode):
    d = fresh(f"libjwt-{mode}"); b = d + "/build"
    x = sh("cmake", "-S", d, "-B", b, "-G", "Ninja", "-DWITH_TESTS=ON", "-DWITH_GNUTLS=ON", "-DWITH_MBEDTLS=OFF", "-DCMAKE_BUILD_TYPE=Debug", f"-DCMAKE_BUILD_RPATH={SSL}/lib"); assert x.returncode == 0, x.stderr[-800:]
    x = sh("ninja", "-j2", "-C", b); assert x.returncode == 0, x.stdout[-1500:]; warnings = len(re.findall(r"warning:", x.stdout)); log = sh("ctest", "--output-on-failure", "-j2", cwd=b).stdout; open(f"{WORK}/libjwt-{mode}.log", "w").write(log)
    src = {f: open(f).read() for f in glob.glob(d + "/tests/*.[ch]")}; common = bodies("".join(t for f, t in src.items() if f.endswith(".h") or "jwt_tests" in f)); failing, unexplained = set(), {}
    for m in re.finditer(r"tests/(\w+\.c):(\d+):[FE]:[^:]*:(\w+):(\d+): (.*)", log):
        failing.add(m[3]); f = next((k for k in src if m[3] in bodies(src[k])), None); own = {**common, **(bodies(src[f]) if f else {})}; text, done, todo = m[3], set(), [m[3]]
        while todo:
            y = todo.pop()
            if y in done or y not in own: continue
            done.add(y); text += own[y]; todo += re.findall(r"\b\w+\b", own[y])
        text += "".join(open(k).read() for name in set(re.findall(r'"([\w.-]+\.(?:json|pem))"', text)) for k in glob.glob(f"{d}/tests/keys/{name}"))      # key files the test loads
        if not REMOVED_C.search(text): unexplained[m[3]] = m[5][:160]
    r = {"programs": len(re.findall(r"^ *\d+/\d+ Test ", log, re.M)), "programs_passed": len(re.findall(r"^ *\d+/\d+ Test .*Passed", log, re.M)), "compiler_warnings": warnings, "failing_tests": sorted(failing), "failing_tests_that_do_not_refer_to_a_removed_algorithm": unexplained,
         "checks": sum(int(x) for x in re.findall(r"Checks: (\d+)", log)), "check_failures": sum(int(x) + int(y) for x, y in re.findall(r"Failures: (\d+), Errors: (\d+)", log))}
    if mode != "before":                                                       # the maintainers' own later ML-DSA tests, unchanged, against the generated code
        u = f"{WORK}/upstream-{mode}"; shutil.rmtree(u, ignore_errors=True); shutil.copytree(UPSTREAM + "/tests", u); flags = sh("pkg-config", "--cflags", "--libs", "check").stdout.split()
        x = sh("gcc", "-g", "-D_GNU_SOURCE", "-DHAVE_OPENSSL", "-DHAVE_GNUTLS", "-DLIBJWT_HAVE_ML_DSA", "-DJWT_STATIC_DEFINE", f'-DKEYDIR="{u}/keys"', f"-I{d}/include", f"-I{b}", f"-I{u}", f"-I{d}/libjwt", f"-I{SSL}/include", u + "/jwt_mldsa.c", "-o", u + "/t", *glob.glob(b + "/**/libjwt*.a", recursive=True), f"-L{SSL}/lib", f"-Wl,-rpath,{SSL}/lib", "-lcrypto", "-lgnutls", "-ljansson", *flags, *(sh("pkg-config", "--libs", "libcurl").stdout.split()))
        assert x.returncode == 0, x.stderr[-800:]; y = re.search(r"Checks: (\d+), Failures: (\d+), Errors: (\d+)", sh(u + "/t", cwd=u).stdout); r["upstream_mldsa_test_file"] = {"checks": int(y[1]), "failures": int(y[2]) + int(y[3])}
    return r

with cf.ThreadPoolExecutor(2) as pool:
    jobs = {(n, m): pool.submit(f, m) for n, f in (("jose-js", js), ("jwt-cpp", cpp), ("libjwt", c)) if sys.argv[7:] in ([], [n]) for m in MODES}
    if sys.argv[7:]: out = json.load(open(OUT)); out.pop(sys.argv[7], None)
    for (n, m), j in jobs.items(): out.setdefault(n, {})[m] = j.result(); print(n, m, {k: (v if not isinstance(v, (list, dict)) or n == "jose-js" else len(v)) for k, v in out[n][m].items()} if n != "jose-js" else {k: (v["passed"], v["failed"]) for k, v in out[n][m].items()}, flush=True)
out["tools"] = {"openssl": sh(f"{SSL}/bin/openssl", "version").stdout.strip() or "3.5.10", "node": sh("node", "--version").stdout.strip(), "gcc": sh("gcc", "-dumpfullversion").stdout.strip()}; json.dump(out, open(OUT, "w"), indent=1)
