"""Behavioural tests of a (migrated) Paramiko tree against itself and an independent Go SSH stack.
   python test_ssh_functional.py SSHPEER_BINARY OUT.json     (run in the environment where the tree is installed)"""
import hashlib, io, json, logging, os, re, socket, statistics, subprocess, sys, threading, time
import paramiko
from paramiko import transport as T
logging.getLogger("paramiko").setLevel(logging.CRITICAL)
PEER, OUT = sys.argv[1:3]; H, X = "mlkem768x25519-sha256", "curve25519-sha256@libssh.org"
from cryptography.hazmat.primitives import serialization as _S
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
KEY = paramiko.Ed25519Key.from_private_key(io.StringIO(Ed25519PrivateKey.generate().private_bytes(_S.Encoding.PEM, _S.PrivateFormat.OpenSSH, _S.NoEncryption()).decode()))
results = []
def case(name):
    def deco(fn):
        try: detail = fn(); results.append({"test": name, "passed": True, "detail": detail})
        except Exception as e: results.append({"test": name, "passed": False, "detail": f"{type(e).__name__}: {e}"})
    return deco
def need(ok, why="assertion failed"):
    if not ok: raise AssertionError(why)
class Server(paramiko.ServerInterface):
    def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL if (u, p) == ("tester", "pw") else paramiko.AUTH_FAILED
    def check_channel_request(self, k, c): return paramiko.OPEN_SUCCEEDED
    def check_channel_exec_request(self, ch, cmd):
        def go(): ch.sendall(b"ran:" + cmd); ch.send_exit_status(0); ch.close()
        threading.Timer(0.05, go).start(); return True
def serve(kex, wire=None):
    """A Paramiko server on a real TCP port; optionally behind a byte-altering proxy."""
    l = socket.create_server(("127.0.0.1", 0)); held = []
    def run():
        while True:
            try: s, _ = l.accept()
            except OSError: return
            t = paramiko.Transport(s); held.append(t); t.add_server_key(KEY); t.get_security_options().kex = kex
            try: t.start_server(server=Server())
            except Exception: pass
    threading.Thread(target=run, daemon=True).start(); return l, held
def client(port, kex=None, nodelay=False):
    s = socket.create_connection(("127.0.0.1", port))
    if nodelay: s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)   # otherwise Nagle + delayed ACK adds ~40 ms and hides the cryptography
    t = paramiko.Transport(s)
    if kex: t.get_security_options().kex = kex
    agreed = []; orig = t._log
    t._log = lambda lvl, msg, *a: (agreed.append(msg) if str(msg).startswith("Kex: ") else None, orig(lvl, msg, *a))[1]
    t.start_client(timeout=15); return t, [str(m)[5:] for m in agreed]
def execute(t, cmd="whoami"):
    c = t.open_session(); c.exec_command(cmd); out = b""
    while (b := c.recv(4096)): out += b
    return out.decode()
def go_server(kex):
    p = subprocess.Popen([PEER, "server", kex], stdout=subprocess.PIPE, text=True); return p, int(p.stdout.readline().split()[1])

@case("Paramiko client and server negotiate the hybrid method by default and run a command")
def _():
    l, held = serve(tuple(paramiko.Transport._preferred_kex)); t, k = client(l.getsockname()[1]); t.auth_password("tester", "pw"); out = execute(t); t.close(); l.close()
    need(k == [H], k); need(out == "ran:whoami", out); return f"kex={k[0]}"
@case("Paramiko client against Go x/crypto/ssh server: login, command, 4 MiB SFTP round trip")
def _():
    p, port = go_server(H)
    try:
        t, k = client(port); need(k == [H], k); t.auth_password("tester", "pw"); need(execute(t) == "ran:whoami")
        s = paramiko.SFTPClient.from_transport(t); data = os.urandom(4 << 20); s.putfo(io.BytesIO(data), "/f"); back = io.BytesIO(); s.getfo("/f", back)
        need(back.getvalue() == data, "content differs"); t.close(); return f"kex={k[0]}, sha256 match {hashlib.sha256(data).hexdigest()[:12]}"
    finally: p.kill()
@case("Go x/crypto/ssh client against Paramiko server")
def _():
    l, held = serve((H,)); r = subprocess.run([PEER, "client", H, f"127.0.0.1:{l.getsockname()[1]}"], capture_output=True, text=True, timeout=20).stdout; l.close()
    need(f"KEX {H}" in r and "OUT ran:whoami" in r, r); return r.strip().replace("\n", "; ")
@case("classical-only peer: connection falls back to X25519 in both roles")
def _():
    p, port = go_server("curve25519-sha256@libssh.org")
    try: t, k = client(port); need(k == [X], k); t.auth_password("tester", "pw"); need(execute(t) == "ran:whoami"); t.close()
    finally: p.kill()
    l, _h = serve(tuple(paramiko.Transport._preferred_kex)); r = subprocess.run([PEER, "client", "curve25519-sha256@libssh.org", f"127.0.0.1:{l.getsockname()[1]}"], capture_output=True, text=True, timeout=20).stdout; l.close()
    need("OUT ran:whoami" in r, r); return "both roles"
@case("rekey under the hybrid method keeps the session and changes the exchange hash, not the session id")
def _():
    p, port = go_server(H)
    try:
        t, k = client(port); t.auth_password("tester", "pw"); h0, sid = t.H, t.session_id; t.renegotiate_keys(); need(t.H != h0); need(t.session_id == sid); need(execute(t) == "ran:whoami"); t.close(); return "2 exchanges"
    finally: p.kill()
cls = T.Transport._kex_info.get(H)
def tampered(alter):
    """Client whose view of the server reply (or whose own share) is altered."""
    p, port = go_server(H); orig = cls._send, cls._finish
    try:
        alter()
        try: t, k = client(port, (H,)); t.auth_password("tester", "pw")
        except Exception as e: return f"rejected: {type(e).__name__}: {str(e)[:70]}"
        raise AssertionError("altered exchange was accepted")
    finally: cls._send, cls._finish = orig; p.kill()
def flip_reply(index):
    def alter():
        orig = cls._finish
        def f(self, m):
            hk, r, sig = m.get_string(), bytearray(m.get_string()), m.get_binary(); r[index] ^= 1; n = paramiko.Message(); [n.add_string(x) for x in (hk, bytes(r), sig)]; n.rewind(); return orig(self, n)
        cls._finish = f
    return alter
def client_share(change):
    def alter():
        orig = cls._send
        cls._send = lambda self, kind, *s: orig(self, kind, *([change(s[0])] if kind == 30 else s))
    return alter
case("altered ML-KEM ciphertext is rejected (implicit rejection surfaces as a signature failure)")(lambda: tampered(flip_reply(7)))
case("altered X25519 server value is rejected")(lambda: tampered(flip_reply(-5)))
def share_to_paramiko(change):
    l, held = serve((H,)); orig = cls._send
    try:
        client_share(change)()
        try: client(l.getsockname()[1], (H,))
        except Exception as e:
            time.sleep(.2); need(not any(h.active and h.initial_kex_done for h in held), "server completed the exchange"); return f"rejected by server: {type(e).__name__}"
        raise AssertionError("malformed share accepted")
    finally: cls._send = orig; l.close()
case("truncated client share is rejected by the migrated server")(lambda: share_to_paramiko(lambda c: c[:-1]))
case("non-canonical ML-KEM public key is rejected by the migrated server (FIPS 203 modulus check)")(lambda: share_to_paramiko(lambda c: b"\xff" * 384 + c[384:]))
case("all-zero X25519 share is rejected by the migrated server")(lambda: share_to_paramiko(lambda c: c[:1184] + bytes(32)))
@case("wrong password is still refused over the hybrid channel")
def _():
    p, port = go_server(H)
    try:
        t, k = client(port)
        try: t.auth_password("tester", "no")
        except paramiko.AuthenticationException: return "AuthenticationException"
        finally: t.close()
        raise AssertionError("accepted")
    finally: p.kill()
# Application-level cost: TCP connect + SSH handshake + password login + one command, interleaved.
timing = {}
for nodelay in (False, True) if cls else ():
    servers = {k: go_server(k) for k in (H, X)}; raw = {H: [], X: []}
    for i in range(int(os.environ.get("REPS", 110))):
        for k in ((H, X) if i % 2 else (X, H)):
            a = time.perf_counter(); t, _k = client(servers[k][1], (k,), nodelay); b = time.perf_counter(); t.auth_password("tester", "pw"); execute(t); c = time.perf_counter(); t.close()
            if i >= 10: raw[k].append(((b - a) * 1e3, (c - a) * 1e3))
    for p, _p in servers.values(): p.kill()
    timing |= {f"{k}{' nodelay' if nodelay else ''}": {"handshake_ms": [round(x[0], 4) for x in v], "session_ms": [round(x[1], 4) for x in v]} for k, v in raw.items()}
json.dump({"paramiko": paramiko.__version__, "module": os.path.relpath(paramiko.__file__), "tests": results, "timing": timing}, open(OUT, "w"), indent=1)
for r in results: print("PASS" if r["passed"] else "FAIL", r["test"], "|", r["detail"])
for k, v in timing.items(): print(k, {m: round(statistics.median(x), 2) for m, x in v.items()})
