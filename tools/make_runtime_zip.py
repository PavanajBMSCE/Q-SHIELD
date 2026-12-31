"""Write the application alone (no experiments, earlier outputs, uploads or database) to a ZIP: python tools/make_runtime_zip.py OUT.zip"""
import hashlib
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("assessment benchmarking certificate_migration comparison crypto_lab database end_to_end_audit hybrid_signatures inventory migration migration_policy "
            "project_migration recommendations reports scanner signature_migration tests test_sample test_sample_remediated").split()
SKIP = {"__pycache__", ".pytest_cache", "node_modules"}
KEEP = {".py", ".js", ".json", ".txt", ".ini", ".java", ".yaml", ".yml", ".env", ".config", ".xml", ".c", ".go", ".php", ".rb", ".cs", ".ts"}

files = [p for name in PACKAGES for p in (ROOT / "backend" / name).rglob("*") if p.is_file() and p.suffix in KEEP and not SKIP & set(p.parts)]
files += [p for p in (ROOT / "backend").iterdir() if p.is_file() and (p.suffix in {".py", ".ini"} or p.name in {"requirements.txt", "requirements-dev.txt", "crypto_settings.json"})]
files += [p for p in (ROOT / "frontend").rglob("*") if p.is_file() and not SKIP & set(p.parts) and p.name not in {".env", "FRONTEND_INTEGRATION_NOTES.md"}]
files.append(ROOT / "README.md")
sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ROOT).as_posix()}\n" for p in sorted(files))
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    for p in sorted(files):
        z.write(p, "Q-SHIELD/" + p.relative_to(ROOT).as_posix())
    z.writestr("Q-SHIELD/SHA256SUMS", sums)
print(len(files), "files,", Path(sys.argv[1]).stat().st_size // 1024, "KiB")
