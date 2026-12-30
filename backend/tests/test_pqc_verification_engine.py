from unittest.mock import patch

from comparison.engine import (
    _pqc_parameter_sets,
    _build_pdf,
    _pqc_source_checks_for_file,
    _run_qshield_provider_self_test,
    _verify_pqc_source,
)


MLKEM_INTEGRATED = '''
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

recipient_private = mlkem.MLKEM768PrivateKey.generate()
recipient_public = recipient_private.public_key()
sender_secret, kem_ciphertext = recipient_public.encapsulate()
receiver_secret = recipient_private.decapsulate(kem_ciphertext)
assert sender_secret == receiver_secret
key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"qshield").derive(sender_secret)
aes = AESGCM(key)
ciphertext = aes.encrypt(nonce, plaintext, aad)
recovered = aes.decrypt(nonce, ciphertext, aad)
'''

MLDSA_WORKFLOW = '''
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.exceptions import InvalidSignature
private_key = mldsa.MLDSA65PrivateKey.generate()
public_key = private_key.public_key()
signature = private_key.sign(message, context=context)
public_key.verify(signature, message, context=context)
try:
    public_key.verify(signature, tampered_message, context=context)
except InvalidSignature:
    pass
'''

SLHDSA_WORKFLOW = '''
from cryptography.hazmat.primitives.asymmetric import slhdsa
from cryptography.exceptions import InvalidSignature
private_key = slhdsa.SLHDSA_SHA2_128SPrivateKey.generate()
public_key = private_key.public_key()
signature = private_key.sign(message)
public_key.verify(signature, message)
try:
    public_key.verify(signature, modified_message)
except InvalidSignature:
    pass
'''


def test_mlkem_static_workflow_is_scoped_to_one_file_and_never_called_runtime_verified():
    result = _verify_pqc_source({"kem_flow.py": MLKEM_INTEGRATED}, run_provider_self_test=False)
    family = result["algorithm_verification"]["ML-KEM"]

    assert family["static_verification_level"] == "STATIC_INTEGRATED_WORKFLOW_PATTERN_PRESENT"
    assert family["parameter_sets_detected"] == ["ML-KEM-768"]
    assert family["complete_workflow_files"] == ["kem_flow.py"]
    assert result["verification_scope"] == "STATIC_SOURCE_PATTERN_ANALYSIS_ONLY"
    assert result["uploaded_application_executed"] is False
    assert result["application_runtime_verification"] == "NOT_PERFORMED"


def test_mldsa_signature_workflow_and_parameter_set_are_detected_separately():
    result = _verify_pqc_source({"signatures.py": MLDSA_WORKFLOW}, run_provider_self_test=False)
    family = result["algorithm_verification"]["ML-DSA"]

    assert family["static_verification_level"] == "STATIC_INTEGRATED_WORKFLOW_PATTERN_PRESENT"
    assert family["parameter_sets_detected"] == ["ML-DSA-65"]
    assert family["complete_workflow_files"] == ["signatures.py"]
    assert result["verification_level"] == "STATIC_SIGNATURE_INTEGRATION_PATTERN_PRESENT"


def test_slhdsa_signature_workflow_and_parameter_set_are_detected():
    result = _verify_pqc_source({"slh_signatures.py": SLHDSA_WORKFLOW}, run_provider_self_test=False)
    family = result["algorithm_verification"]["SLH-DSA"]

    assert family["static_verification_level"] == "STATIC_INTEGRATED_WORKFLOW_PATTERN_PRESENT"
    assert family["parameter_sets_detected"] == ["SLH-DSA-SHA2-128s"]
    assert family["complete_workflow_files"] == ["slh_signatures.py"]
    assert result["application_runtime_verification"] == "NOT_PERFORMED"


def test_operations_split_across_files_are_not_combined_into_one_complete_workflow():
    source = {
        "kem_keys.py": '''
from cryptography.hazmat.primitives.asymmetric import mlkem
private_key = mlkem.MLKEM768PrivateKey.generate()
public_key = private_key.public_key()
''',
        "kem_exchange.py": '''
from cryptography.hazmat.primitives.asymmetric import mlkem
sender_secret, ciphertext = public_key.encapsulate()
receiver_secret = private_key.decapsulate(ciphertext)
assert sender_secret == receiver_secret
''',
    }
    result = _verify_pqc_source(source, run_provider_self_test=False)
    family = result["algorithm_verification"]["ML-KEM"]

    assert family["complete_workflow_files"] == []
    assert family["static_verification_level"] == "PARTIAL_OPERATION_PATTERN"
    assert result["verification_level"] == "PARTIAL_OR_TOKEN_ONLY"


def test_documentation_and_generated_readme_are_not_used_as_implementation_evidence():
    source = {
        "README.md": "ML-KEM-768 ML-DSA-65 SLH-DSA-SHA2-128s private_key.sign public_key.verify",
        "qshield_migration_report.py": "ML-KEM-768 ML-DSA-65",
    }
    result = _verify_pqc_source(source, run_provider_self_test=False)

    assert result["verification_level"] == "NO_SOURCE_EVIDENCE"
    assert result["source_evidence"] == []
    assert result["uploaded_application_executed"] is False


def test_legacy_kyber_dilithium_and_sphincs_are_not_relabelled_as_fips_algorithms():
    source = {
        "legacy.py": '''
from pqcrypto.kem import kyber768
from pqcrypto.sign import dilithium3
from pqcrypto.sign import sphincs_plus
'''
    }
    result = _verify_pqc_source(source, run_provider_self_test=False)

    assert result["algorithm_verification"]["ML-KEM"]["static_verification_level"] == "NO_SOURCE_EVIDENCE"
    assert result["algorithm_verification"]["ML-DSA"]["static_verification_level"] == "NO_SOURCE_EVIDENCE"
    aliases = {item["alias"] for item in result["legacy_aliases"]}
    assert "Kyber (pre-standardization)" in aliases
    assert "Dilithium (pre-standardization)" in aliases


def test_parameter_extraction_does_not_infer_unspecified_strengths():
    found = _pqc_parameter_sets("MLKEM768PrivateKey MLDSA65PrivateKey SLHDSA_SHA2_128SPrivateKey")
    assert found == {
        "ML-KEM": ["ML-KEM-768"],
        "ML-DSA": ["ML-DSA-65"],
        "SLH-DSA": ["SLH-DSA-SHA2-128s"],
    }
    assert _pqc_parameter_sets("ML-KEM ML-DSA SLH-DSA") == {
        "ML-KEM": [], "ML-DSA": [], "SLH-DSA": []
    }


def test_source_check_does_not_confuse_mldsa_with_mlkem_operations():
    checks = _pqc_source_checks_for_file(MLDSA_WORKFLOW)
    assert checks["mldsa_key_generation"] is True
    assert checks["mldsa_signing"] is True
    assert checks["mldsa_verification"] is True
    assert checks["mlkem_key_generation"] is False
    assert checks["mlkem_encapsulation"] is False


def test_provider_summary_separates_kem_mldsa_and_unavailable_slhdsa():
    with patch("comparison.engine._provider_test_mlkem", return_value={"status": "PASS", "detail": "KEM passed"}), \
         patch("comparison.engine._provider_test_mldsa", return_value={"status": "PASS", "detail": "ML-DSA passed"}), \
         patch("comparison.engine._provider_test_slhdsa", return_value={"status": "UNAVAILABLE", "detail": "SLH-DSA API unavailable"}):
        result = _run_qshield_provider_self_test()

    assert result["status"] == "PASS_WITH_LIMITATIONS"
    assert result["provider_scope"] == "QSHIELD_SERVER_ENVIRONMENT_ONLY"
    assert result["uploaded_application_executed"] is False
    assert result["algorithms"]["ML-KEM-768"]["status"] == "PASS"
    assert result["algorithms"]["ML-DSA-65"]["status"] == "PASS"
    assert result["algorithms"]["SLH-DSA-SHA2-128s"]["status"] == "UNAVAILABLE"


def test_provider_summary_fails_if_any_provider_integrity_check_fails():
    with patch("comparison.engine._provider_test_mlkem", return_value={"status": "PASS", "detail": "KEM passed"}), \
         patch("comparison.engine._provider_test_mldsa", return_value={"status": "FAIL", "detail": "signature negative test failed"}), \
         patch("comparison.engine._provider_test_slhdsa", return_value={"status": "UNAVAILABLE", "detail": "not supported"}):
        result = _run_qshield_provider_self_test()

    assert result["status"] == "FAIL"


def test_each_static_algorithm_family_has_an_independent_runtime_status_slot():
    result = _verify_pqc_source(
        {"kem.py": MLKEM_INTEGRATED, "mldsa.py": MLDSA_WORKFLOW, "slh.py": SLHDSA_WORKFLOW},
        run_provider_self_test=False,
    )
    assert set(result["algorithm_verification"]) == {"ML-KEM", "ML-DSA", "SLH-DSA"}
    assert all(item["runtime_application_verification"] == "NOT_PERFORMED"
               for item in result["algorithm_verification"].values())
    assert result["runtime_self_test"]["status"] == "NOT_RUN"


def test_python_docstrings_do_not_create_pqc_evidence_or_parameter_sets():
    source = {
        "module.py": '''
"""This documentation mentions ML-KEM-768, ML-DSA-65 and SLH-DSA-SHA2-128s.
It also describes private_key.sign and public_key.verify examples."""

def ordinary_function():
    return "no cryptographic operation"
'''
    }
    result = _verify_pqc_source(source, run_provider_self_test=False)
    assert result["verification_level"] == "NO_SOURCE_EVIDENCE"
    for family in ("ML-KEM", "ML-DSA", "SLH-DSA"):
        assert result["algorithm_verification"][family]["static_verification_level"] == "NO_SOURCE_EVIDENCE"
        assert result["algorithm_verification"][family]["parameter_sets_detected"] == []


def test_generic_oqs_constructors_are_not_attributed_to_unrelated_pqc_families():
    source = {
        "other_kem.py": '''
import oqs
kem = oqs.KeyEncapsulation("FrodoKEM-640-AES")
kem.generate_keypair()
ciphertext, secret = kem.encap_secret()
recovered = kem.decap_secret(ciphertext)
assert secret == recovered
''',
        "other_signature.py": '''
import oqs
sig = oqs.Signature("Falcon-512")
sig.generate_keypair()
value = sig.sign(message)
sig.verify(message, value)
''',
    }
    result = _verify_pqc_source(source, run_provider_self_test=False)
    assert result["verification_level"] == "NO_SOURCE_EVIDENCE"
    assert result["algorithm_verification"]["ML-KEM"]["static_verification_level"] == "NO_SOURCE_EVIDENCE"
    assert result["algorithm_verification"]["ML-DSA"]["static_verification_level"] == "NO_SOURCE_EVIDENCE"
    assert result["algorithm_verification"]["SLH-DSA"]["static_verification_level"] == "NO_SOURCE_EVIDENCE"


def test_oqs_mlkem_requires_explicit_standardized_family_in_constructor():
    source = {
        "oqs_kem.py": '''
import oqs
kem = oqs.KeyEncapsulation("ML-KEM-768")
kem.generate_keypair()
sender_secret, ciphertext = kem.encap_secret()
receiver_secret = kem.decap_secret(ciphertext)
assert sender_secret == receiver_secret
'''
    }
    result = _verify_pqc_source(source, run_provider_self_test=False)
    family = result["algorithm_verification"]["ML-KEM"]
    assert family["static_verification_level"] == "STATIC_OPERATION_WORKFLOW_PATTERN_PRESENT"
    assert family["parameter_sets_detected"] == ["ML-KEM-768"]
    assert family["complete_workflow_files"] == ["oqs_kem.py"]


def test_oqs_signature_family_requires_explicit_family_name_and_is_separate_from_kem():
    source = {
        "oqs_signature.py": '''
import oqs
signer = oqs.Signature("ML-DSA-65")
signer.generate_keypair()
signature = signer.sign(message)
signer.verify(message, signature)
# Negative case covered by tampered-message test in the application harness.
tampered_message = message + b"tampered"
'''
    }
    result = _verify_pqc_source(source, run_provider_self_test=False)
    assert result["algorithm_verification"]["ML-DSA"]["static_verification_level"] == "STATIC_INTEGRATED_WORKFLOW_PATTERN_PRESENT"
    assert result["algorithm_verification"]["ML-DSA"]["parameter_sets_detected"] == ["ML-DSA-65"]
    assert result["algorithm_verification"]["ML-KEM"]["static_verification_level"] == "NO_SOURCE_EVIDENCE"


def test_legacy_sphincs_plus_import_is_reported_as_legacy_alias_not_slh_dsa():
    result = _verify_pqc_source({"legacy_sign.py": "from pqcrypto.sign import sphincs_plus\n"}, run_provider_self_test=False)
    assert result["algorithm_verification"]["SLH-DSA"]["static_verification_level"] == "NO_SOURCE_EVIDENCE"
    assert result["verification_level"] == "LEGACY_PQC_ALIAS_REFERENCE_ONLY"
    assert any(item["alias"] == "SPHINCS+ (pre-standardization)" for item in result["legacy_aliases"])



def test_comparison_pdf_renders_per_family_static_and_provider_statuses():
    verification = _verify_pqc_source(
        {"kem_flow.py": MLKEM_INTEGRATED, "signature_flow.py": MLDSA_WORKFLOW},
        run_provider_self_test=False,
    )
    verification["runtime_self_test"] = {
        "status": "PASS_WITH_LIMITATIONS",
        "detail": "ML-KEM and ML-DSA pass; SLH-DSA provider API unavailable.",
        "provider_scope": "QSHIELD_SERVER_ENVIRONMENT_ONLY",
        "cryptography_version": "51.0.1",
        "cryptography_openssl_version": "OpenSSL 4.1.1",
        "uploaded_application_executed": False,
        "algorithms": {
            "ML-KEM-768": {"status": "PASS", "detail": "KEM round-trip passed."},
            "ML-DSA-65": {"status": "PASS", "detail": "Signature verification passed."},
            "SLH-DSA-SHA2-128s": {"status": "UNAVAILABLE", "detail": "Provider API unavailable."},
        },
    }
    readiness = {
        "score": 80,
        "risk_breakdown": {},
        "quantum_risk_warning": "One RSA record remains.",
    }
    analysis = {
        "file_count": 1,
        "readiness": readiness,
        "pqc_algorithms": {},
        "algorithms": {},
        "pqc_evidence": [],
        "legacy_pqc_evidence": [],
        "performance": {},
    }
    findings = {
        "counts": {
            "before": 0, "after": 0, "resolved": 0, "remaining": 0, "new": 0,
            "review_required": 0, "raw_scanner_before": 0, "raw_scanner_after": 0,
            "informational_before": 0, "informational_after": 0,
        },
        "resolved": [], "remaining": [], "new": [], "review_required": [],
    }
    report = {
        "comparison_id": "pqc-verification-pdf-test",
        "created_at": "2026-12-29T00:00:00+00:00",
        "before": {"project_name": "before", "analysis": analysis},
        "after": {"project_name": "after", "analysis": analysis},
        "comparison": {
            "findings": findings,
            "migration_effectiveness_percent": 0,
            "finding_resolution_rate_percent": 0,
            "net_actionable_finding_change": 0,
            "net_actionable_finding_reduction_percent": 0,
            "conventional_hardening_count": 0,
            "pqc_migration_status": "PQC_STATIC_KEM_AEAD_INTEGRATION_PATTERN_PROVIDER_PASS_WITH_LIMITATIONS",
            "modern_algorithm_adoptions": [],
            "code_diffs": [],
            "performance": {},
        },
        "pqc_verification": verification,
        "execution_metrics": {},
        "benchmarks": [],
    }
    pdf = _build_pdf(report)
    assert pdf.getvalue().startswith(b"%PDF")
    assert len(pdf.getvalue()) > 1000
