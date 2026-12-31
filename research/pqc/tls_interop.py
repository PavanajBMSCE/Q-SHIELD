"""TLS 1.3 between OpenSSL (Python ssl) and Go in both roles, with certificate verification.
    python tls_interop.py TLSPEER OUT.json"""
import json, os, socket, ssl, subprocess, sys, tempfile, threading
PEER, OUT = sys.argv[1:3]; G = ("X25519MLKEM768", "X25519"); runs = []; tmp = tempfile.mkdtemp(); pem = tmp + "/peer.pem"
for g in G:                                              # OpenSSL client, Go server that accepts only g
    srv = subprocess.Popen([PEER, "serve", g, pem], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); port = int(srv.stdout.readline().split()[1])
    ctx = ssl.create_default_context(cafile=pem); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="localhost") as c:
        c.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); body = b"".join(iter(lambda: c.recv(4096), b"")).decode()
    runs.append({"client": "OpenSSL", "server": "Go", "offered": g, "negotiated": body.rsplit("\n", 1)[-1], "ok": body.endswith("\r\n\r\n" + g)})
    try:                                                 # an untrusted certificate must be refused
        with ssl.create_default_context().wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="localhost"): refused = False
    except ssl.SSLCertVerificationError: refused = True
    runs.append({"client": "OpenSSL", "server": "Go", "offered": g, "case": "untrusted certificate is refused", "ok": refused}); srv.stdin.close(); srv.wait(5)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(pem); ctx.minimum_version = ssl.TLSVersion.TLSv1_3; lst = socket.create_server(("127.0.0.1", 0))
def one():
    with ctx.wrap_socket(lst.accept()[0], server_side=True) as s: s.sendall(s.recv(16)[::-1])
for g in G:                                              # Go client that offers only g, OpenSSL server with default groups
    t = threading.Thread(target=one); t.start(); o = subprocess.run([PEER, "connect", f"127.0.0.1:{lst.getsockname()[1]}", g, pem], capture_output=True, text=True, timeout=20).stdout.strip(); t.join(5)
    runs.append({"client": "Go", "server": "OpenSSL", "offered": g, "negotiated": o.split(" ")[0], "ok": o == f"{g} gnip"})
json.dump({"openssl": ssl.OPENSSL_VERSION, "runs": runs}, open(OUT, "w"), indent=1); print(json.dumps(runs, indent=0))
