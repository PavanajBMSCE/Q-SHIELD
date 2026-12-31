"""Fabric (an SSH deployment application, unmodified) run through its command line on the original and the migrated Paramiko,
against an independent Go SSH server that offers only the named key exchange, so success implies that this method was used.
   python test_fabric_app.py SSHPEER VENV_BEFORE VENV_AFTER OUT.json"""
import json, os, re, subprocess, sys, tempfile
PEER, before, after, OUT = sys.argv[1:5]; H, X = "mlkem768x25519-sha256", "curve25519-sha256@libssh.org"
FABFILE = '''from fabric import task
import hashlib, io
@task
def deploy(c):
    data = bytes(range(256)) * 4096
    c.put(io.BytesIO(data), "/release.bin"); back = io.BytesIO(); c.get("/release.bin", back)
    assert back.getvalue() == data
    print("REMOTE", c.run("systemctl restart app", hide=True).stdout); print("SHA", hashlib.sha256(back.getvalue()).hexdigest())
'''
def run(venv, kex):
    srv = subprocess.Popen([PEER, "server", kex], stdout=subprocess.PIPE, text=True); port = srv.stdout.readline().split()[1]
    with tempfile.TemporaryDirectory() as d:
        open(d + "/fabfile.py", "w").write(FABFILE); open(d + "/fabric.yaml", "w").write("connect_kwargs:\n  password: pw\n  allow_agent: false\n  look_for_keys: false\n")
        p = subprocess.run([venv + "/bin/python", "-c", "from fabric.main import program; program.run()", "-H", f"tester@127.0.0.1:{port}", "deploy"], cwd=d, capture_output=True, text=True, timeout=60, env={**os.environ, "HOME": d})
    srv.kill(); err = [l for l in p.stderr.splitlines() if l.strip()]
    return {"exit": p.returncode, "remote_command": (re.search(r"REMOTE (.*)", p.stdout) or [None, None])[1], "file_sha256": (re.search(r"SHA (\w+)", p.stdout) or [None, None])[1], "error": err[-1][:200] if p.returncode and err else None}
v = lambda venv: subprocess.run([venv + "/bin/python", "-m", "pip", "list", "--format=json"], capture_output=True, text=True).stdout
where = {n: subprocess.run([e + "/bin/python", "-c", "import paramiko; print(paramiko.__file__)"], capture_output=True, text=True, cwd="/").stdout.strip().split("/")[-3] for n, e in (("original", before), ("migrated", after))}
out = {"imported_paramiko_tree": where, "application": {x["name"]: x["version"] for x in json.loads(v(after)) if x["name"].lower() in ("fabric", "invoke", "paramiko", "cryptography")},
       "runs": {f"{n} / server offers {k}": run(e, k) for n, e in (("original", before), ("migrated", after)) for k in (X, H)}}
json.dump(out, open(OUT, "w"), indent=1); print(json.dumps(out, indent=1))
