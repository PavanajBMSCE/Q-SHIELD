# Q-SHIELD

Find the cryptography in a project, see what is weak or quantum-vulnerable, plan its migration, and check
operation by operation whether a change really fixed anything.

## Run it

Needs Python 3.12 or later (tested with 3.13, 3.14 and 3.15) and Node.js 20 or later.

**Windows (PowerShell), from the project folder**

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:SECRET_KEY = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
.\.venv\Scripts\python.exe app.py
```

**Linux and macOS**

```bash
cd backend
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
export SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
python app.py
```

The backend answers at http://127.0.0.1:5000. If the page shows "Reduced accuracy", the parser files of the scanner
could not be loaded, for example because Windows application control blocked them. The scanner then searches the
affected languages only as text, and the accuracy in the article does not apply.

In a second terminal:

```bash
cd frontend
npm install
npm run dev                     # http://127.0.0.1:5173
```

Uploaded code is read in memory and never executed. Limits per archive can be changed with
`QSHIELD_MAX_ARCHIVE_MIB` (25), `QSHIELD_MAX_ARCHIVE_ENTRIES` (5000), `QSHIELD_MAX_EXPANDED_MIB` (100) and
`QSHIELD_MAX_FILE_MIB` (2).

## Test it

In `backend/`, with the environment above:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

In `frontend/`:

```bash
npm run build
```

## What is where

| Path | Content |
|---|---|
| `backend/scanner/` | syntax-tree analysis (`ir.py`, `semantic.py`), configuration rules, policy (`algorithms.py`) |
| `backend/assessment/scoring.py` | exposure index and readiness score |
| `backend/comparison/remediation_verifier.py` | verdict per cryptographic operation |
| `backend/project_migration/recipes/` | SSH hybrid ML-KEM and composite ML-DSA keys, ML-DSA tokens (Python, JavaScript, C++, C), digest upgrade; each PQC recipe can also remove the classical algorithms |
| `backend/signature_migration/`, `backend/migration_policy/` | reviews and decisions, kept until "Clear All" |
| `frontend/src/Lab.jsx` | page for modules 7.3 to 7.9 |
| `research/` | every experiment of the article: scripts, inputs, results |

## Reproduce the experiments

Each directory in `research/` starts with the script that produces its `results/`. The usage line is at the top of each file.

| Question | Directory |
|---|---|
| Detection accuracy on third-party labels and executed configurations (`PROTOCOL_ITERATION2.md`) | `accuracy/` |
| Annotation kit for independent reviewers (not yet completed) | `annotation/` |
| False "resolved" verdicts | `matcher/` |
| Readiness score | `scoring/` |
| Migration of real projects, functional tests | `migration/` |
| Interoperability, NIST vectors, benchmarks | `pqc/` |
| Time and memory on real repositories | `scalability/` |

## Limits

A finding is a static match, not a confirmed vulnerability. The scanner is not path-sensitive and misses values that
travel through object fields. The score orders projects and tracks change; it is not a probability of compromise.
A recipe produces a patch that still needs the project's own tests and a reviewer.
