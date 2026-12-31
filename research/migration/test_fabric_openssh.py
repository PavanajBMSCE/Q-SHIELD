"""Fabric (unmodified) on a migrated Paramiko against OpenSSH that offers post-quantum key exchange, host key and user key only.
   python test_fabric_openssh.py OPENSSH_BUILD_DIR WORKDIR OUT.json NAME=VENV [NAME=VENV ...]"""
import hashlib, json, os, socket, subprocess, sys, tempfile, time
BIN, WORK, OUT = sys.argv[1:4]; D = tempfile.mkdtemp(dir=WORK); os.chmod(D, 0o700); KEX, SIG = "mlkem768x25519-sha256", "ssh-mldsa44-ed25519"
for n in ("host", "user", "stranger"): subprocess.run([f"{BIN}/ssh-keygen", "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", f"{D}/{n}"], check=True)
open(f"{D}/authorized", "w").write(open(f"{D}/user.pub").read()); s = socket.create_server(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
conf = {"Port": port, "ListenAddress": "127.0.0.1", "HostKey": f"{D}/host", "AuthorizedKeysFile": f"{D}/authorized", "StrictModes": "no", "PidFile": "none", "PermitRootLogin": "yes", "PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no",
        "Subsystem": f"sftp {BIN}/sftp-server", "SshdSessionPath": f"{BIN}/sshd-session", "SshdAuthPath": f"{BIN}/sshd-auth", "KexAlgorithms": KEX, "HostKeyAlgorithms": SIG, "PubkeyAcceptedAlgorithms": SIG, "LogLevel": "DEBUG1"}
open(f"{D}/conf", "w").write("".join(f"{k} {v}\n" for k, v in conf.items())); log = open(f"{D}/log", "w"); sshd = subprocess.Popen([f"{BIN}/sshd", "-D", "-e", "-f", f"{D}/conf"], stderr=log); time.sleep(.7)
open(f"{D}/fabfile.py", "w").write(f'''from fabric import task
import io
@task
def deploy(c):
    data = bytes(range(256)) * 4096; c.put(io.BytesIO(data), "{D}/release.bin")
    back = io.BytesIO(); c.get("{D}/release.bin", back); assert back.getvalue() == data
    print("SHA", c.run("sha256sum {D}/release.bin", hide=True).stdout.split()[0])
''')
want = hashlib.sha256(bytes(range(256)) * 4096).hexdigest(); runs = {}
try:
    for name, venv in (x.split("=", 1) for x in sys.argv[4:]):
        for user in ("user", "stranger"):
            open(f"{D}/fabric.yaml", "w").write(f"connect_kwargs:\n  key_filename: {D}/{user}\n  allow_agent: false\n  look_for_keys: false\n")
            p = subprocess.run([venv + "/bin/python", "-c", "from fabric.main import program; program.run()", "-H", f"root@127.0.0.1:{port}", "deploy"], cwd=D, capture_output=True, text=True, timeout=60, env={**os.environ, "HOME": D})
            err = [l for l in p.stderr.splitlines() if l.strip()]; runs[f"{name} / {'authorised' if user == 'user' else 'unknown'} key"] = {"exit": p.returncode, "file_sha256_correct": f"SHA {want}" in p.stdout, "error": err[-1][:200] if p.returncode and err else None}
finally: sshd.kill()
text = open(f"{D}/log").read(); version = subprocess.run([f"{BIN}/ssh", "-V"], capture_output=True, text=True).stderr.strip()
out = {"server": version, "server_offers_only": [KEX, SIG], "log_shows_hybrid_kex": f"kex: algorithm: {KEX}" in text, "log_shows_hybrid_host_key": f"kex: host key algorithm: {SIG}" in text, "runs": runs}
json.dump(out, open(OUT, "w"), indent=1); print(json.dumps(out, indent=1))
