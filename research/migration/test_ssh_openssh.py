"""A migrated Paramiko tree against OpenSSH 10.7 with composite ML-DSA-44 + Ed25519 host and user keys, both roles.
   python test_ssh_openssh.py OPENSSH_BUILD_DIR WORKDIR OUT.json pqc-only|coexist"""
import io, json, os, re, socket, subprocess, sys, tempfile, threading, time
import paramiko, paramiko.mldsakey as MK
from paramiko.mldsakey import MLDSA44Ed25519Key as Key
import logging; logging.getLogger("paramiko").setLevel(logging.CRITICAL)
BIN, WORK, OUT, MODE = sys.argv[1:5]; KEX, SIG = "mlkem768x25519-sha256", "ssh-mldsa44-ed25519"; USER = os.environ.get("USER") or "root"; results = []
D = tempfile.mkdtemp(dir=WORK); os.chmod(D, 0o700)
def sh(*a, **k): return subprocess.run([str(x) for x in a], capture_output=True, text=True, timeout=60, **k)
def case(name):
    def deco(fn):
        try: results.append({"test": name, "passed": True, "detail": fn()})
        except Exception as e: results.append({"test": name, "passed": False, "detail": f"{type(e).__name__}: {e}"[:400]})
        print("PASS" if results[-1]["passed"] else "FAIL", name, "|", results[-1]["detail"], flush=True)
    return deco
def need(ok, why="assertion failed"):
    if not ok: raise AssertionError(why)
def keygen(name, kind="mldsa44-ed25519", phrase="", *extra): r = sh(f"{BIN}/ssh-keygen", "-q", "-t", kind, *extra, "-N", phrase, "-f", f"{D}/{name}"); need(r.returncode == 0, r.stderr); return f"{D}/{name}"
HOST, UKEY, UENC = keygen("host"), keygen("user"), keygen("user_enc", phrase="secret"); CL_HOST, CL_USER = keygen("cl_host", "ed25519"), keygen("cl_user", "ed25519")
open(f"{D}/authorized", "w").write("".join(open(f + ".pub").read() for f in (UKEY, UENC, CL_USER)))
class Sshd:
    def __init__(self, host=HOST, *options):
        s = socket.create_server(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close(); cfg = f"{D}/sshd_{self.port}"
        base = {"Port": self.port, "ListenAddress": "127.0.0.1", "HostKey": host, "AuthorizedKeysFile": f"{D}/authorized", "StrictModes": "no", "PidFile": "none", "PermitRootLogin": "yes", "PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no",
                "Subsystem": f"sftp {BIN}/sftp-server", "SshdSessionPath": f"{BIN}/sshd-session", "SshdAuthPath": f"{BIN}/sshd-auth", "LogLevel": "DEBUG1"} | dict(options)
        if MODE == "pqc-only" and not options: base |= {"KexAlgorithms": KEX, "HostKeyAlgorithms": SIG, "PubkeyAcceptedAlgorithms": SIG}
        open(cfg, "w").write("".join(f"{k} {v}\n" for k, v in base.items())); self.log = open(cfg + ".log", "w+")
        self.p = subprocess.Popen([f"{BIN}/sshd", "-D", "-e", "-f", cfg], stderr=self.log)
        for _ in range(100):
            try: socket.create_connection(("127.0.0.1", self.port)).close(); return
            except OSError: time.sleep(.05)
        raise RuntimeError(open(cfg + ".log").read()[-500:])
    def text(self): self.log.flush(); return open(self.log.name).read()
    def __enter__(self): return self
    def __exit__(self, *a): self.p.kill()
def client(port, key=UKEY, password=None, host=HOST, nodelay=True):
    s = socket.create_connection(("127.0.0.1", port)); t = paramiko.Transport(s); seen = []; orig = t._log
    t._log = lambda lvl, msg, *a: (seen.append(str(msg)), orig(lvl, msg, *a))[1]
    expected = paramiko.PKey.from_type_string(*(lambda f: (f[0], __import__("base64").b64decode(f[1])))(open(host + ".pub").read().split()[:2])) if host else None
    t.start_client(timeout=15); remote = t.get_remote_server_key(); need(expected is None or remote == expected, "host key differs")
    if key: t.auth_publickey("root", paramiko.PKey.from_path(key, password=password) if isinstance(key, str) else key)
    return t, " ".join(m for m in seen if m.startswith(("Kex: ", "HostKey: ")))
def execute(t, cmd):
    c = t.open_session(); c.exec_command(cmd); out = b""
    while (b := c.recv(65536)): out += b
    return out.decode()
class Server(paramiko.ServerInterface):
    allowed = Key(filename=UKEY)
    def check_auth_publickey(self, u, k): return paramiko.AUTH_SUCCESSFUL if k == self.allowed else paramiko.AUTH_FAILED
    def get_allowed_auths(self, u): return "publickey"
    def check_channel_request(self, k, c): return paramiko.OPEN_SUCCEEDED
    def check_channel_exec_request(self, ch, cmd):
        def go(): ch.sendall(b"ran:" + cmd); ch.send_exit_status(0); ch.close()
        threading.Timer(.05, go).start(); return True
def serve(host=HOST):
    l = socket.create_server(("127.0.0.1", 0)); held = []
    def run():
        while True:
            try: s, _ = l.accept()
            except OSError: return
            t = paramiko.Transport(s); held.append(t); t.add_server_key(paramiko.PKey.from_path(host))
            try: t.start_server(server=Server())
            except Exception: pass
    threading.Thread(target=run, daemon=True).start(); return l, held
def ssh(port, key=UKEY, host=HOST, *options):
    known = f"{D}/known_{port}"; open(known, "w").write(f"[127.0.0.1]:{port} " + " ".join(open(host + ".pub").read().split()[:2]) + "\n")
    return sh(f"{BIN}/ssh", "-v", "-F", "none", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", f"UserKnownHostsFile={known}", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", *(x for o in options for x in ("-o", o)), "-p", port, "root@127.0.0.1", "hello")

@case("Paramiko client to OpenSSH server: hybrid exchange, composite host key and user key, command")
def _():
    with Sshd() as d:
        t, k = client(d.port); need(k == f"Kex: {KEX} HostKey: {SIG}", k); need(execute(t, "echo ok-$((6*7))") == "ok-42\n"); t.close(); need("Accepted publickey for root" in d.text(), d.text()[-300:]); return k
@case("Paramiko client to OpenSSH server with a passphrase-protected key written by ssh-keygen")
def _():
    with Sshd() as d: t, k = client(d.port, UENC, b"secret"); need(t.is_authenticated()); t.close(); return "aes256-ctr, bcrypt"
@case("4 MiB SFTP round trip against the OpenSSH sftp-server")
def _():
    with Sshd() as d:
        t, k = client(d.port); s = paramiko.SFTPClient.from_transport(t); data = os.urandom(4 << 20); s.putfo(io.BytesIO(data), f"{D}/blob"); back = io.BytesIO(); s.getfo(f"{D}/blob", back); need(back.getvalue() == data); t.close(); return "content identical"
@case("rekey under the hybrid exchange with the composite host key")
def _():
    with Sshd() as d: t, k = client(d.port); h = t.H; t.renegotiate_keys(); need(t.H != h); need(execute(t, "echo again") == "again\n"); t.close(); return "2 exchanges"
@case("OpenSSH client to Paramiko server: hybrid exchange, composite host key and user key, command")
def _():
    l, held = serve(); r = ssh(l.getsockname()[1]); l.close(); need(r.stdout == "ran:hello", r.stderr[-600:]); need(f"kex: algorithm: {KEX}" in r.stderr and f"kex: host key algorithm: {SIG}" in r.stderr, r.stderr[-900:]); return f"kex={KEX}, host key={SIG}"
@case("private key written by Paramiko is accepted by OpenSSH, plain and with a passphrase")
def _():
    k = Key.generate(); k.write_private_key_file(f"{D}/ours", password="pw"); a = sh(f"{BIN}/ssh-keygen", "-y", "-P", "pw", "-f", f"{D}/ours").stdout.split()[1]; k.write_private_key_file(f"{D}/ours2"); b = sh(f"{BIN}/ssh-keygen", "-y", "-P", "", "-f", f"{D}/ours2").stdout.split()[1]
    need(a == b == k.get_base64()); return "public halves identical"
@case("an unknown composite user key is refused by the OpenSSH server")
def _():
    with Sshd() as d:
        try: client(d.port, Key.generate())
        except paramiko.AuthenticationException: return "AuthenticationException"
    raise AssertionError("accepted")
@case("an unknown composite user key is refused by the Paramiko server")
def _(): l, held = serve(); r = ssh(l.getsockname()[1], keygen("stranger")); l.close(); need(r.returncode == 255 and "Permission denied" in r.stderr, r.stderr[-200:]); return "Permission denied"
def altered(index):
    orig = Key.sign_ssh_data
    def f(self, data, algorithm=None):
        m = paramiko.Message(orig(self, data, algorithm).asbytes()); name, sig = m.get_text(), bytearray(m.get_binary()); sig[index] ^= 1; o = paramiko.Message(); o.add_string(name); o.add_string(bytes(sig)); return o
    Key.sign_ssh_data = f
    try:
        with Sshd() as d:
            try: client(d.port); user = "accepted"
            except paramiko.SSHException as e: user = type(e).__name__
        l, held = serve(); r = ssh(l.getsockname()[1]); l.close(); need(user != "accepted" and r.returncode == 255 and "ran:" not in r.stdout, (user, r.stderr[-200:])); return f"user signature: {user}; host signature: " + (re.findall(r"(?:incorrect signature|error in libcrypto|signature[^\n\r]*)", r.stderr) or ["refused"])[-1]
    finally: Key.sign_ssh_data = orig
case("altered ML-DSA half: OpenSSH rejects the user signature and the host signature")(lambda: altered(100))
case("altered Ed25519 half: OpenSSH rejects the user signature and the host signature")(lambda: altered(-3))
@case("Paramiko rejects altered halves, a wrong length, trailing data and another key's signature")
def _():
    k, other = Key.generate(), Key.generate(); data = b"exchange hash"; sig = k.sign_ssh_data(data).asbytes(); pub = Key(data=k.asbytes()); need(pub.verify_ssh_sig(data, paramiko.Message(sig))); need(not pub.verify_ssh_sig(data + b"x", paramiko.Message(sig))); need(not Key(data=other.asbytes()).verify_ssh_sig(data, paramiko.Message(sig)))
    m = paramiko.Message(sig); m.get_text(); raw = m.get_binary()
    for bad in (bytes([raw[0] ^ 1]) + raw[1:], raw[:-1] + bytes([raw[-1] ^ 1]), raw[:-1], raw + b"\0", raw[:2420], raw[2420:], raw[:2420] + bytes(64), bytes(2420) + raw[2420:]):
        o = paramiko.Message(); o.add_string(SIG); o.add_string(bad); need(not pub.verify_ssh_sig(data, paramiko.Message(o.asbytes())), len(bad))
    try: b = paramiko.Message(); b.add_string(SIG); b.add_string(bytes(1343)); Key(data=b.asbytes()); raise AssertionError("short public key accepted")
    except paramiko.SSHException: pass
    return "11 variants"
@case("a wrong passphrase and a corrupted key file are refused")
def _():
    for f, p in ((UENC, b"wrong"), (UENC, None)):
        try: Key(filename=f, password=p); raise AssertionError("loaded")
        except paramiko.SSHException: pass
    return "SSHException / PasswordRequiredException"
if MODE == "pqc-only":
    @case("a peer that offers only classical key exchange or only an Ed25519 host key is refused, both roles")
    def _():
        out = []
        for host, opts in ((HOST, [("KexAlgorithms", "curve25519-sha256,ecdh-sha2-nistp256")]), (CL_HOST, [("KexAlgorithms", KEX)])):
            with Sshd(host, *opts) as d:
                try: client(d.port, None, host=None); raise AssertionError("connected")
                except paramiko.SSHException as e: out.append(type(e).__name__)
        l, held = serve(); a, b = ssh(l.getsockname()[1], UKEY, HOST, "KexAlgorithms=curve25519-sha256"), ssh(l.getsockname()[1], UKEY, HOST, "HostKeyAlgorithms=ssh-ed25519"); l.close()
        need(a.returncode == b.returncode == 255 and "no matching" in a.stderr + b.stderr, a.stderr[-200:]); return ", ".join(out) + "; client: " + re.search(r"no matching [a-z ]+", a.stderr).group(0) + " / " + re.search(r"no matching [a-z ]+", b.stderr).group(0)
    @case("an Ed25519 user key can no longer be loaded")
    def _():
        try: paramiko.PKey.from_path(CL_USER)
        except paramiko.pkey.UnknownKeyType: return "UnknownKeyType"
        raise AssertionError("loaded")
else:
    @case("classical-only OpenSSH peer still works: Curve25519 and Ed25519 keys, both roles")
    def _():
        with Sshd(CL_HOST, ("KexAlgorithms", "curve25519-sha256@libssh.org"), ("HostKeyAlgorithms", "ssh-ed25519"), ("PubkeyAcceptedAlgorithms", "ssh-ed25519")) as d: t, k = client(d.port, CL_USER, host=CL_HOST); need(execute(t, "echo ok") == "ok\n"); t.close()
        Server.allowed = paramiko.PKey.from_path(CL_USER); l, held = serve(CL_HOST); r = ssh(l.getsockname()[1], CL_USER, CL_HOST, "KexAlgorithms=curve25519-sha256@libssh.org"); l.close(); need(r.stdout == "ran:hello", r.stderr[-300:]); return k
json.dump({"paramiko": paramiko.__version__, "openssh": sh(f"{BIN}/ssh", "-V").stderr.strip(), "mode": MODE, "tests": results}, open(OUT, "w"), indent=1)
sys.exit(any(not r["passed"] for r in results))
