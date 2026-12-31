"""The verifier must separate genuine remediation from edits that merely hide a finding."""
import pytest

from comparison.remediation_verifier import verify

BASE = '''import hashlib, json

def sign_request(body, key):
    payload = json.dumps(body, sort_keys=True).encode()
    digest = hashlib.md5(payload + key).hexdigest()
    return {"digest": digest, "body": body}
'''


def only(after, before=None):
    result = verify(before or {"app/sign.py": BASE}, after)
    assert result["actionable_before"] == 1, result
    return result["operations"][0]["verdict"], result


@pytest.mark.parametrize("name, after, expected", [
    ("fixed", {"app/sign.py": BASE.replace("hashlib.md5", "hashlib.sha256")}, "RESOLVED"),
    ("fixed and moved", {"core/signing.py": BASE.replace("hashlib.md5", "hashlib.sha256")}, "RESOLVED"),
    ("unchanged", {"app/sign.py": BASE}, "PERSISTS"),
    ("file renamed", {"core/signing.py": BASE}, "PERSISTS"),
    ("function renamed", {"app/sign.py": BASE.replace("sign_request", "make")}, "PERSISTS"),
    ("constant extracted", {"app/sign.py": BASE.replace("hashlib.md5(", "hashlib.new(ALGO, ").replace("json\n", 'json\nALGO = "md5"\n', 1)}, "PERSISTS"),
    ("another weak digest", {"app/sign.py": BASE.replace("hashlib.md5", "hashlib.sha1")}, "REPLACED_WEAK"),
    ("chosen at run time", {"app/sign.py": BASE.replace("hashlib.md5(", 'hashlib.new(os.environ["H"], ')}, "UNVERIFIABLE"),
    ("flag added", {"app/sign.py": BASE.replace("payload + key)", "payload + key, usedforsecurity=False)")}, "SUPPRESSED"),
    ("call deleted", {"app/sign.py": BASE.replace("hashlib.md5(payload + key).hexdigest()", '""')}, "REMOVED_REVIEW"),
    ("file deleted", {"app/other.py": "x = 1\n"}, "REMOVED_REVIEW"),
])
def test_verdicts(name, after, expected):
    verdict, result = only(after)
    assert verdict == expected
    assert result["remediated"] == (expected in ("RESOLVED", "MIGRATED_PQC"))


def test_a_new_safe_call_elsewhere_is_not_taken_for_the_fix():
    verdict, _ = only({"app/sign.py": BASE + "\ndef other(x):\n    return hashlib.sha256(x).digest()\n"})
    assert verdict == "PERSISTS"


def test_introduced_weak_operation_is_reported():
    _, result = only({"app/sign.py": BASE.replace("hashlib.md5", "hashlib.sha256"), "app/new.py": "import hashlib\ndef f(password):\n    return hashlib.sha1(password).digest()\n"})
    assert result["remediated"] == 1 and result["introduced"][0]["file"] == "app/new.py"


def test_static_verdicts_never_claim_functional_validation():
    _, result = only({"app/sign.py": BASE.replace("hashlib.md5", "hashlib.sha256")})
    assert {o["functional_validation"] for o in result["operations"]} == {"NOT_RUN"}
