"""Recipes locate insertion points structurally, are all-or-nothing, and never emit code that does not parse."""
import ast
import io
import zipfile

import pytest

from project_migration.recipes import run

SSH = {"lib/transport.py": '''from lib.kex_curve25519 import KexCurve25519


class Transport:
    _preferred_kex = ("ecdh-sha2-nistp256",)
    _kex_info = {"ecdh-sha2-nistp256": object}
    if KexCurve25519.is_available():
        _kex_info["curve25519-sha256"] = KexCurve25519

    def _compute_key(self, m):
        m.add_mpint(self.K)
        return m
''', "lib/kex_curve25519.py": "class KexCurve25519:\n    def _perform_exchange(self, peer):\n        return peer\n"}
JOSE = {"jose/algorithms.py": '''requires_cryptography = {
    "RS256",
}


class Algorithm:
    pass


def get_default_algorithms():
    table = {"none": None}
    if has_crypto:
        table.update({"RS256": 1})
    return table
'''}


def test_ssh_recipe_registers_hybrid_first_and_keeps_classical_methods():
    out = run(SSH, ["ssh-mlkem768x25519"])
    text = out["files"]["lib/transport.py"]
    assert out["recipes"][0]["status"] == "PATCH_GENERATED" and "lib/kex_hybrid_mlkem.py" in out["files"]
    assert text.index('_kex_info["curve25519-sha256"]') < text.index('_kex_info["mlkem768x25519-sha256"]')
    assert 'm.add_string(self.K)' in text and 'm.add_mpint(self.K)' in text
    for source in out["files"].values():
        ast.parse(source)


def test_recipes_are_idempotent():
    for files, recipe in ((SSH, "ssh-mlkem768x25519"), (JOSE, "jose-mldsa")):
        once = {**files, **run(files, [recipe])["files"]}
        again = run(once, [recipe])
        assert again["recipes"][0]["status"] == "NOT_APPLICABLE" and not again["files"]


def test_recipe_refuses_unrecognised_structure_without_partial_change():
    broken = {**SSH, "lib/transport.py": SSH["lib/transport.py"].replace("m.add_mpint(self.K)", "m.write(self.K)")}
    out = run(broken, ["ssh-mlkem768x25519"])
    assert out["files"] == {} and out["patch"] == "" and "key derivation" in out["recipes"][0]["reason"]


def test_jose_recipe_registers_three_parameter_sets():
    out = run(JOSE, ["jose-mldsa"])
    text = out["files"]["jose/algorithms.py"]
    assert text.count('"ML-DSA-65"') == 2 and "jose/mldsa.py" in out["files"]


@pytest.mark.parametrize("body, edited", [
    ("return hashlib.md5(a + b).hexdigest() == hashlib.md5(b + a).hexdigest()", True),
    ("resp.headers['ETag'] = hashlib.md5(a).hexdigest()", False),
    ("cache.set(hashlib.md5(a).hexdigest(), b)", False),
    ("return hashlib.sha1(a).hexdigest()[:8]", False),
])
def test_digest_recipe_edits_internal_digests_only(body, edited):
    out = run({"app/a.py": f"import hashlib\n\ndef f(a, b):\n    {body}\n"}, ["digest-sha256"])
    assert bool(out["files"]) is edited
    assert bool(out["recipes"][0]["manual_review"]) is not edited


def test_plan_endpoint(monkeypatch):
    import app
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in JOSE.items():
            archive.writestr(name, text)
    client = app.app.test_client()
    data = client.post("/api/project-migration/pqc-recipes/plan", data={"file": (io.BytesIO(buffer.getvalue()), "p.zip")}).get_json()
    assert data["status"] == "PATCH_REQUIRES_REVIEW_AND_TESTS" and data["validation"].startswith("NOT_RUN") and "+++ b/jose/mldsa.py" in data["patch"]
    bad = client.post("/api/project-migration/pqc-recipes/plan", data={"file": (io.BytesIO(buffer.getvalue()), "p.zip"), "recipe": "nope"})
    assert bad.status_code == 400


@pytest.mark.parametrize("source,reason", [
    ("from hashlib import md5\n\n\ndef f(x):\n    return md5(x).digest()\n", "imported by name"),
    ("import hashlib\n\n\ndef f(x):\n    return hashlib.new('sha1', x).digest()\n", "passed as a name"),
    ("import hashlib\nEMPTY = hashlib.md5(b'').digest()\n", "outside a function"),
])
def test_digest_recipe_lists_calls_it_cannot_edit(source, reason):
    out = run({"app/x.py": source}, ["digest-sha256"])
    assert not out["files"] and reason in out["recipes"][0]["manual_review"][0]["reason"]


# ---- removal of classical algorithms ("pqc-only") and the JavaScript, C and C++ recipes

SSH_FULL = {"lib/transport.py": '''from hashlib import md5, sha1, sha256
from lib.kex_curve25519 import KexCurve25519
from lib.rsakey import RSAKey


class Transport:
    _preferred_ciphers = (
        "aes128-ctr",
        "3des-cbc",
    )
    _preferred_macs = ("hmac-sha2-256", "hmac-md5")
    _preferred_keys = ("rsa-sha2-256",)
    _preferred_pubkeys = ("rsa-sha2-256",)
    _preferred_kex = ()
    _cipher_info = {
        "aes128-ctr": 1,
        "3des-cbc": 2,
    }
    _mac_info = {"hmac-sha2-256": sha256, "hmac-md5": md5}
    _key_info = {"rsa-sha2-256": RSAKey}
    _kex_info = {}
    if KexCurve25519.is_available():
        _kex_info["curve25519-sha256"] = KexCurve25519
        _preferred_kex = ("curve25519-sha256",) + _preferred_kex

    def add_server_key(self, key):
        self.keys[key.get_name()] = key
        if isinstance(key, RSAKey):
            self.keys["rsa-sha2-256"] = key

    def _compute_key(self, m):
        m.add_mpint(self.K)
        return m
''', "lib/kex_curve25519.py": SSH["lib/kex_curve25519.py"], "lib/rsakey.py": "from lib.pkey import PKey\n\n\nclass RSAKey(PKey):\n    name = 'ssh-rsa'\n",
    "lib/pkey.py": '''from pathlib import Path

OPENSSH_AUTH_MAGIC = b"openssh-key-v1"


class PKey:
    @staticmethod
    def from_path(path, password=None):
        from lib.rsakey import RSAKey

        key_path = Path(path)
        data = key_path.read_bytes()
        key_class = RSAKey
        with key_path.open() as fd:
            key = key_class.from_private_key(fd, password=password)
        return key

    def _read_private_key(self, tag, f, password=None):
        return f

    def _read_private_key_openssh(self, lines, password):
        return lines
''', "lib/client.py": '''from lib.rsakey import RSAKey


def load(path, other):
    for cls in (RSAKey, other):
        yield cls(path)
''', "tests/test_a.py": "from lib.rsakey import RSAKey\n"}


def test_ssh_removal_leaves_only_hybrid_and_composite():
    both = ["ssh-mlkem768x25519", "ssh-mldsa44-ed25519"]
    kept = run(SSH_FULL, both)["files"]
    assert "curve25519-sha256\"] = KexCurve25519" in kept["lib/transport.py"] and "RSAKey" in kept["lib/transport.py"]
    out = run(SSH_FULL, both, "pqc-only")
    text = out["files"]["lib/transport.py"]
    assert [r["mode"] for r in out["recipes"]] == ["pqc-only", "pqc-only"]
    for word in ("RSAKey", "rsa-sha2", "3des", "md5", "KexCurve25519", "curve25519-sha256@"):
        assert word not in text, word
    assert "aes128-ctr" in text and "hmac-sha2-256" in text and "mlkem768x25519-sha256" in text and "ssh-mldsa44-ed25519" in text
    assert out["files"]["lib/rsakey.py"] is None and out["files"]["lib/kex_curve25519.py"] is None and "+++ /dev/null" in out["patch"]
    assert "RSAKey" not in out["files"]["lib/client.py"] and "(MLDSA44Ed25519Key, other)" in out["files"]["lib/client.py"]
    for source in filter(None, out["files"].values()):
        ast.parse(source)


def test_jose_removal_keeps_hmac_and_adds_mldsa():
    source = JOSE["jose/algorithms.py"].replace('{"RS256": 1}', '{"RS256": RSAAlgorithm(1)}').replace('{"none": None}', '{"none": None, "HS256": HMACAlgorithm(1)}') + "\n\nif has_crypto:\n\n    class RSAAlgorithm(Algorithm):\n        pass\n"
    out = run({"jose/algorithms.py": source}, ["jose-mldsa"], "pqc-only")
    text = out["files"]["jose/algorithms.py"]
    assert out["recipes"][0]["mode"] == "pqc-only", out["recipes"][0]
    assert "RS256" not in text and "class RSAAlgorithm" not in text and "HS256" in text and "ML-DSA-65" in text


def test_removal_that_is_not_understood_keeps_the_coexist_patch():
    out = run(JOSE, ["jose-mldsa"], "pqc-only")
    entry = out["recipes"][0]
    assert entry["status"] == "PATCH_GENERATED" and entry["mode"] == "coexist" and entry["retire_reason"] and '"RS256"' in out["files"]["jose/algorithms.py"]


def test_plan_endpoint_modes():
    import app
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in SSH_FULL.items():
            archive.writestr(name, text)
    post = lambda mode: app.app.test_client().post("/api/project-migration/pqc-recipes/plan", data={"file": (io.BytesIO(buffer.getvalue()), "p.zip"), "mode": mode})
    assert post("everything").status_code == 400
    kept, removed = post("coexist").get_json(), post("pqc-only").get_json()
    assert removed["readiness"]["after"]["readiness_score"] > removed["readiness"]["before"]["readiness_score"]
    assert kept["readiness"]["after"]["readiness_score"] < removed["readiness"]["after"]["readiness_score"]


def test_plan_separates_application_code_from_tests():
    import app
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in {**SSH_FULL, "tests/test_keys.py": "import hashlib\nhashlib.md5(b'a')\n"}.items():
            archive.writestr(name, text)
    plan = app.app.test_client().post("/api/project-migration/pqc-recipes/plan", data={"file": (io.BytesIO(buffer.getvalue()), "p.zip"), "mode": "pqc-only"}).get_json()
    for side in ("before", "after"):
        assert plan["readiness_all_files"][side]["exposure_counts"]["disallowed_today"] == plan["readiness"][side]["exposure_counts"]["disallowed_today"] + 1
        assert plan["readiness_all_files"][side]["readiness_score"] < plan["readiness"][side]["readiness_score"]


def test_unknown_mode_is_refused():
    with pytest.raises(ValueError):
        run(JOSE, None, "hybrid")
