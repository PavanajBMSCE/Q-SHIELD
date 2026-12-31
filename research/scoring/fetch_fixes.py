"""Changed files of the fix commits of reviewed GitHub advisories on cryptographic weaknesses, before and after the fix.

    python fetch_fixes.py --advisories adv.jsonl --out DIR      (adv.jsonl: github-reviewed records of github/advisory-database)

Selection, fixed before any scan: reviewed, not withdrawn, one of the CWE classes below, and a reference to a commit on GitHub.
The first commit reference of each advisory is used; its first parent is the state before the fix.
"""
import argparse, concurrent.futures as cf, json, os, re, shutil, subprocess, sys

CWE = {"CWE-326", "CWE-327", "CWE-328", "CWE-321", "CWE-798", "CWE-916", "CWE-757", "CWE-1240", "CWE-261", "CWE-310", "CWE-780"}
REF = re.compile(r"github\.com/([\w.-]+/[\w.-]+)/(?:commit|pull/\d+/commits)/([0-9a-f]{7,40})")
EXT = (".py .js .jsx .ts .tsx .java .c .cpp .h .hpp .cs .go .php .rb .json .yaml .yml .toml .ini .cfg .conf .env .properties .xml .tf .cc .cnf .config .mjs .cjs").split()
TEST = re.compile(r"(?:^|/)(?:tests?|specs?|__tests__|testdata|fixtures|examples?|docs?|vendor|node_modules|dist)/|(?:_test|_spec|\.test|\.spec|Tests?)\.\w+$|(?:^|/)test_|package(?:-lock)?\.json$|\.min\.js$|CHANGELOG", re.I)


def git(d, *args, timeout=150):
    return subprocess.run(["git", "-C", d, *args], capture_output=True, timeout=timeout, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})


def fetch(job):
    ident, repo, sha, out = job; d = f"{out}/{ident}"; meta = f"{d}/meta.json"
    if os.path.exists(meta): return json.load(open(meta))
    shutil.rmtree(d, ignore_errors=True); os.makedirs(f"{d}/git"); r = dict(id=ident, repo=repo, sha=sha, status="ok", files=[])
    try:
        if len(sha) < 40:
            p = subprocess.run(["curl", "-sSL", "-m", "40", "-r", "0-200", f"https://github.com/{repo}/commit/{sha}.patch"], capture_output=True).stdout.decode("latin-1"); m = re.match(r"From ([0-9a-f]{40})", p); sha = m.group(1) if m else sha
        git(f"{d}/git", "init", "-q"); url = f"https://github.com/{repo}"; git(f"{d}/git", "remote", "add", "origin", url); git(f"{d}/git", "config", "remote.origin.promisor", "true"); git(f"{d}/git", "config", "remote.origin.partialclonefilter", "blob:none")
        f = git(f"{d}/git", "fetch", "-q", "--depth", "2", "--filter=blob:none", "origin", sha)
        if f.returncode: r["status"] = "commit not available"; return r
        names = [l.split("\t") for l in git(f"{d}/git", "diff", "--name-status", "--no-renames", f"{sha}^", sha).stdout.decode("utf-8", "replace").splitlines()]
        names = [n[-1] for n in names if os.path.splitext(n[-1])[1].lower() in EXT and not TEST.search(n[-1])]
        if not names: r["status"] = "no source file changed"; return r
        if len(names) > 150: r["status"] = "more than 150 source files changed"; return r
        for side, rev in (("before", f"{sha}^"), ("after", sha)):
            for n in names:
                b = git(f"{d}/git", "show", f"{rev}:{n}")
                if b.returncode == 0 and len(b.stdout) < 2_000_000:
                    p = os.path.normpath(f"{d}/{side}/{n}"); assert p.startswith(f"{d}/{side}/"); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "wb").write(b.stdout)
        r["files"] = names; r["sha"] = sha
        return r
    except subprocess.TimeoutExpired: r["status"] = "timeout"; return r
    finally:
        shutil.rmtree(f"{d}/git", ignore_errors=True)
        if r["status"] != "timeout": json.dump(r, open(meta, "w"))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--advisories", required=True); ap.add_argument("--out", required=True); a = ap.parse_args(); out = os.path.abspath(a.out); jobs = []
    for l in open(a.advisories):
        x = json.loads(l); cwe = set(x["database_specific"].get("cwe_ids", []))
        refs = [m for r in x["references"] for m in REF.findall(r["url"])]
        if x.get("withdrawn") or not cwe & CWE or not refs: continue
        jobs.append((x["id"], refs[0][0].removesuffix(".git"), refs[0][1], out))
    with cf.ThreadPoolExecutor(8) as pool: res = list(pool.map(fetch, jobs))
    from collections import Counter
    print(len(jobs), Counter(r["status"] for r in res))


main()
