"""Labels decided by running software: start a real server with each configuration file and try obsolete handshakes.

    python label.py --tools DIR --files DIR --out cases_executed.jsonl

The authors chose the programs and wrote the files: every documented value of the TLS version and cipher settings, one at a
time, plus unset and commented-out settings.  The label is not theirs: a file is weak if the server started with it
completes a handshake with TLS 1.0, TLS 1.1, RC4 or 3DES (`probe.go`).  Files that the program refuses, or with which it
completes no handshake at all, are dropped and counted.  Files whose only finding could be a CBC suite are not generated,
because published rule sets disagree about CBC (as for SonarSource S5542 in the second set).
Tomcat runs with the algorithm restrictions of the Java build switched off, so that server.xml decides; for the same reason there
is no Tomcat file without a version setting: its result would depend on the Java build alone.
"""
import argparse, collections, concurrent.futures as cf, hashlib, itertools, json, os, re, shutil, socket, subprocess, tempfile, time

GO = "RSA_WITH_3DES_EDE_CBC_SHA RSA_WITH_AES_128_GCM_SHA256 RSA_WITH_AES_256_GCM_SHA384 ECDHE_RSA_WITH_3DES_EDE_CBC_SHA ECDHE_RSA_WITH_AES_128_GCM_SHA256 ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 ECDHE_RSA_WITH_AES_256_GCM_SHA384 ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".split()
MORE = "ECDHE_RSA_WITH_RC4_128_SHA ECDHE_ECDSA_WITH_RC4_128_SHA RSA_WITH_RC4_128_SHA".split()          # Traefik and Gitea document Go's full list
LISTS = [("ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"), ("ECDHE_RSA_WITH_AES_128_GCM_SHA256", "RSA_WITH_3DES_EDE_CBC_SHA")]
CIPHERS = ["DEFAULT", "HIGH:!aNULL:!MD5", "HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!kRSA", "ALL", "ALL:!aNULL:!eNULL", "3DES", "HIGH:3DES:!aNULL", "ECDHE+AESGCM", "ECDHE+AESGCM:ECDHE+CHACHA20", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA"]
key = lambda suites: "ec" if "ECDSA" in " ".join(suites) else "rsa"


def files(certs):
    """(program, file name, text, certificate)"""
    versions = ["1.0", "1.1", "1.2", "1.3"]
    # Traefik, dynamic configuration (TOML)
    def traefik(body, k="rsa"): return "traefik", "dynamic.toml", f'[tls.stores.default.defaultCertificate]\n  certFile = "{certs}/{k}.pem"\n  keyFile = "{certs}/{k}.key"\n\n[tls.options.default]\n{body}', k
    v = lambda x: "VersionTLS" + x.replace(".", "")
    yield traefik("  sniStrict = false\n")
    for x in versions:
        yield traefik(f'  minVersion = "{v(x)}"\n'); yield traefik(f'  # minVersion = "{v(x)}"\n'); yield traefik(f'  maxVersion = "{v(x)}"\n'); yield traefik(f'  minVersion = "VersionTLS10"\n  maxVersion = "{v(x)}"\n')
    for s in [(x,) for x in GO + MORE] + LISTS:
        yield traefik("  cipherSuites = [" + ", ".join(f'"TLS_{x}"' for x in s) + "]\n", key(s)); yield traefik("  cipherSuites = [\n" + "".join(f'    "TLS_{x}",\n' for x in s) + "  ]\n", key(s))
    # Gitea, app.ini (INI)
    def gitea(body, k="rsa"): return "gitea", "app.ini", f"RUN_MODE = prod\n\n[server]\nPROTOCOL = https\nHTTP_ADDR = 127.0.0.1\nCERT_FILE = {certs}/{k}.pem\nKEY_FILE = {certs}/{k}.key\n{body}\n[security]\nINSTALL_LOCK = true\n", k
    yield gitea("")
    for x in versions:
        yield gitea(f"SSL_MIN_VERSION = TLSv{x}\n"); yield gitea(f";SSL_MIN_VERSION = TLSv{x}\n"); yield gitea(f"SSL_MAX_VERSION = TLSv{x}\n"); yield gitea(f"SSL_MIN_VERSION=TLSv1.0\nSSL_MAX_VERSION=TLSv{x}\n")
    for s in [(x,) for x in GO + MORE] + LISTS: yield gitea("SSL_CIPHER_SUITES = " + ",".join(x.lower() for x in s) + "\n", key(s))      # Gitea's names have no TLS_ prefix
    # OpenSSL library configuration (INI)
    def openssl(body): return "openssl", "openssl.cnf", f"openssl_conf = default_conf\n\n[default_conf]\nssl_conf = ssl_sect\n\n[ssl_sect]\nsystem_default = system_default_sect\n\n[system_default_sect]\n{body}", "rsa"
    yield openssl("Options = ServerPreference\n")
    for x in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"):
        yield openssl(f"MinProtocol = {x}\n"); yield openssl(f"#MinProtocol = {x}\n"); yield openssl(f"MinProtocol = {x}\nCipherString = DEFAULT@SECLEVEL=0\n"); yield openssl(f"MinProtocol = {x}\nCipherString = DEFAULT@SECLEVEL=2\n")
    for c in CIPHERS: yield openssl(f"CipherString = {c}\n")
    # Distribution registry and Node.js, environment files (ENV)
    def registry(body, k="rsa"): return "registry", "registry.env", f"REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY=/tmp/registry\nREGISTRY_HTTP_TLS_CERTIFICATE={certs}/{k}.pem\nREGISTRY_HTTP_TLS_KEY={certs}/{k}.key\n{body}", k
    yield registry("")
    for x in versions: yield registry(f"REGISTRY_HTTP_TLS_MINIMUMTLS=tls{x}\n"); yield registry(f"#REGISTRY_HTTP_TLS_MINIMUMTLS=tls{x}\n")
    for s in [(x,) for x in GO] + LISTS: yield registry("REGISTRY_HTTP_TLS_CIPHERSUITES=[" + ",".join(f"TLS_{x}" for x in s) + "]\n", key(s))
    node = lambda body: ("node", "server.env", f"PORT=8443\n{body}", "rsa")
    yield node("NODE_OPTIONS=\n")
    for x in versions:
        for flag in ("min", "max"): yield node(f"NODE_OPTIONS=--tls-{flag}-v{x}\n")
        yield node(f"NODE_OPTIONS=--tls-min-v{x} --tls-cipher-list=DEFAULT@SECLEVEL=0\n"); yield node(f"# NODE_OPTIONS=--tls-min-v{x}\n")
    for c in CIPHERS: yield node(f"NODE_OPTIONS=--tls-cipher-list={c}\n")
    # Apache Tomcat, server.xml (XML)
    def tomcat(attrs, before=""): return "tomcat", "server.xml", f'''<?xml version="1.0" encoding="UTF-8"?>
<Server port="-1">
  <Service name="Catalina">
    {before}<Connector port="@PORT@" address="127.0.0.1" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true" scheme="https" secure="true">
      <SSLHostConfig{attrs}>
        <Certificate certificateFile="{certs}/rsa.pem" certificateKeyFile="{certs}/rsa.key" type="RSA" />
      </SSLHostConfig>
    </Connector>
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" appBase="webapps" />
    </Engine>
  </Service>
</Server>
''', "rsa"
    for p in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "TLSv1.2+TLSv1.3", "TLSv1.2,TLSv1.3", "TLSv1.1+TLSv1.2", "TLSv1,TLSv1.1,TLSv1.2", "all", "+TLSv1.2", "+TLSv1.2+TLSv1.3", "all-TLSv1", "all-TLSv1-TLSv1.1", "all-TLSv1.3", "SSLv2Hello+TLSv1.2"): yield tomcat(f' protocols="{p}"')
    for p in ("TLSv1", "TLSv1.1"): yield tomcat(' protocols="TLSv1.2"', f'<!-- protocols="{p}" -->\n    ')
    for c in CIPHERS: yield tomcat(f' protocols="TLSv1.2" ciphers="{c}"')           # so that the cipher list decides


def command(program, tools, path, work, port, cert, certs):
    env = {k: v for k, v in os.environ.items() if k not in ("NODE_OPTIONS", "JAVA_TOOL_OPTIONS")}; env["HOME"] = work
    settings = dict(l.split("=", 1) for l in open(path) if "=" in l and l[0] != "#") if path.endswith(".env") else {}
    env.update({k: v.rstrip("\n") for k, v in settings.items()})
    if program == "traefik": return [f"{tools}/traefik/traefik", f"--entrypoints.web.address=127.0.0.1:{port}", "--entrypoints.web.http.tls=true", f"--providers.file.filename={path}", "--global.checknewversion=false", "--global.sendanonymoususage=false"], env
    if program == "gitea":
        text = open(path).read().replace("[server]\n", f"[server]\nHTTP_PORT = {port}\n").replace("RUN_MODE = prod\n", f"RUN_MODE = prod\nWORK_PATH = {work}\nRUN_USER = {os.environ.get('USER') or 'root'}\nI_AM_BEING_UNSAFE_RUNNING_AS_ROOT = true\n") + f"\n[database]\nDB_TYPE = sqlite3\nPATH = {work}/g.db\n"
        open(f"{work}/run.ini", "w").write(text); env["USER"] = os.environ.get("USER") or "root"
        return [f"{tools}/gitea/gitea", "web", "-c", f"{work}/run.ini"], env
    if program == "openssl":
        env.update(OPENSSL_CONF=path, LD_LIBRARY_PATH=f"{tools}/ossl35/lib"); return [f"{tools}/ossl35/bin/openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", f"{certs}/{cert}.pem", "-key", f"{certs}/{cert}.key", "-quiet", "-www"], env
    if program == "registry":
        env.update(REGISTRY_HTTP_ADDR=f"127.0.0.1:{port}", REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY=f"{work}/r", OTEL_TRACES_EXPORTER="none"); open(f"{work}/c.yml", "w").write("version: 0.1\nstorage:\n  filesystem:\n    rootdirectory: /tmp/x\nhttp:\n  addr: :0\n  tls: {}\n")
        return [f"{tools}/registry/registry", "serve", f"{work}/c.yml"], env
    if program == "node":
        env["PORT"] = str(port); return [f"{tools}/node/bin/node", "-e", f"const fs=require('fs');require('https').createServer({{cert:fs.readFileSync('{certs}/rsa.pem'),key:fs.readFileSync('{certs}/rsa.key')}},(q,r)=>r.end()).listen(+process.env.PORT,'127.0.0.1')"], env
    for d in ("conf", "logs", "temp", "webapps", "work"): os.makedirs(f"{work}/{d}")
    shutil.copy(f"{tools}/tomcat/conf/web.xml", f"{work}/conf"); open(f"{work}/conf/server.xml", "w").write(open(path).read().replace("@PORT@", str(port)))
    open(f"{work}/s", "w").write("jdk.tls.disabledAlgorithms=\njdk.certpath.disabledAlgorithms=\njdk.tls.legacyAlgorithms=\n")      # the file decides, not the policy of this Java build
    return ["java", f"-Djava.security.properties={work}/s", f"-Dcatalina.home={tools}/tomcat", f"-Dcatalina.base={work}", f"-Djava.io.tmpdir={work}/temp", "-cp", f"{tools}/tomcat/bin/bootstrap.jar:{tools}/tomcat/bin/tomcat-juli.jar", "org.apache.catalina.startup.Bootstrap", "start"], env


def run(job):
    program, path, cert, tools, certs, probe = job
    work = tempfile.mkdtemp()
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    argv, env = command(program, tools, path, work, port, cert, certs)
    log = open(f"{work}/log", "wb"); p = subprocess.Popen(argv, env=env, cwd=work, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    try:
        end, result = time.time() + 40, "refused"
        while time.time() < end and p.poll() is None:
            try: socket.create_connection(("127.0.0.1", port), 1).close()
            except OSError: time.sleep(.15); continue
            time.sleep(1.0 if program == "traefik" else .3)                       # Traefik reads the file after it opens the port
            r = subprocess.run([probe, f"127.0.0.1:{port}"], capture_output=True, text=True); result = r.stdout.strip() if r.returncode == 0 else "no handshake"; break
        note = "" if result not in ("refused", "no handshake") else open(f"{work}/log", errors="replace").read()[-300:]
        return result, note
    finally:
        p.kill(); p.wait(); shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(); [ap.add_argument("--" + x, required=True) for x in ("tools", "files", "out")]; a = ap.parse_args(); tools, root = os.path.abspath(a.tools), os.path.abspath(a.files)
    certs = f"{tools}/certs"; os.makedirs(certs, exist_ok=True); probe = f"{tools}/probe"
    here = os.path.dirname(os.path.abspath(__file__)); subprocess.run(["go", "build", "-o", probe, f"{here}/probe.go"], check=True)
    for k, spec in (("rsa", ["rsa:2048"]), ("ec", ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"])):
        if not os.path.exists(f"{certs}/{k}.pem"): subprocess.run(["openssl", "req", "-x509", "-newkey", *spec, "-nodes", "-days", "3650", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", f"{certs}/{k}.key", "-out", f"{certs}/{k}.pem"], check=True, capture_output=True)
    jobs, seen = [], set()
    for n, (program, name, text, cert) in enumerate(files(certs)):
        if (program, text) in seen: continue
        seen.add((program, text)); path = f"{root}/{program}/{n:03d}/{name}"; os.makedirs(os.path.dirname(path), exist_ok=True); open(path, "w").write(text); jobs.append((program, path, cert, tools, certs, probe))
    with cf.ThreadPoolExecutor(4) as pool: results = list(pool.map(run, jobs))
    kinds = {".toml": "toml", ".ini": "ini", ".cnf": "ini", ".env": "env", ".xml": "xml"}; cases, count = [], collections.Counter()
    for (program, path, *_), (accepted, note) in zip(jobs, results):
        count[program, "dropped" if accepted in ("refused", "no handshake") else "weak" if accepted != "none" else "not weak"] += 1
        if accepted in ("refused", "no handshake"): print("dropped", os.path.relpath(path, root), accepted, re.sub(r"\s+", " ", note)[-160:]); continue
        raw = open(path, "rb").read(); rel = os.path.relpath(path, root)
        cases.append(dict(id="executed:" + rel, dataset="executed-" + program, split="heldout", kind="weak_file", category="TLS setting", language=kinds[os.path.splitext(path)[1]], path=rel, ctx=[], expected=accepted != "none", accepted=accepted, sha256=hashlib.sha256(raw).hexdigest()))
    with open(a.out, "w") as f: [f.write(json.dumps(c, sort_keys=True) + "\n") for c in cases]
    for k in sorted(count): print(*k, count[k])
    print("cases", len(cases), hashlib.sha256(open(a.out, "rb").read()).hexdigest())


if __name__ == "__main__": main()
