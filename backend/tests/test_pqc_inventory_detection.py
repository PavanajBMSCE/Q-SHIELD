import pytest

from scanner.crypto_detector import scan_file
from inventory.metadata import INVENTORY_ALGORITHMS, PQC_ALGORITHMS, extract_parameter_set


def test_pqc_module_import_alone_does_not_create_inventory_evidence():
    findings = scan_file(
        "imports.py",
        "from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa\n",
    )
    assert not any(x["algorithm"] in PQC_ALGORITHMS for x in findings)


def test_standardized_ml_kem_identifier_is_detected_with_parameter_set():
    findings = scan_file("kem.py", "private_key = mlkem.MLKEM768PrivateKey.generate()\n")
    item = next(x for x in findings if x["algorithm"] == "ML-KEM")
    assert item["algorithm_type"] == "Post-quantum key encapsulation"
    assert item["severity"] == "INFO"
    assert item["evidence_kind"] == "source_reference"
    assert extract_parameter_set("ML-KEM", [item]) == "ML-KEM-768"


def test_standardized_ml_dsa_identifier_is_detected_with_parameter_set():
    findings = scan_file("signature.py", "signer = mldsa.MLDSA65PrivateKey.generate()\n")
    item = next(x for x in findings if x["algorithm"] == "ML-DSA")
    assert item["algorithm_type"] == "Post-quantum digital signature"
    assert item["severity"] == "INFO"
    assert extract_parameter_set("ML-DSA", [item]) == "ML-DSA-65"


def test_standardized_slh_dsa_parameter_set_is_normalized():
    findings = scan_file(
        "slh.py",
        "signer = slh_dsa.SLHDSA_SHA2_128SPrivateKey.generate()\n",
    )
    item = next(x for x in findings if x["algorithm"] == "SLH-DSA")
    assert item["algorithm_type"] == "Post-quantum digital signature"
    assert extract_parameter_set("SLH-DSA", [item]) == "SLH-DSA-SHA2-128s"


def test_pqc_terms_in_comments_and_docstrings_do_not_create_inventory_findings():
    source = '''"""ML-KEM-768 ML-DSA-65 SLH-DSA-SHA2-128s are documentation only."""\n# ML-KEM-1024\nmessage = "ML-DSA-87"\n'''
    findings = scan_file("docs.py", source)
    assert not any(x["algorithm"] in {"ML-KEM", "ML-DSA", "SLH-DSA"} for x in findings)


def test_pqc_config_value_is_recorded_as_configuration_evidence():
    findings = scan_file(
        "crypto.json",
        '{"algorithm": "ML-KEM-1024", "description": "example only"}\n',
    )
    item = next(x for x in findings if x["algorithm"] == "ML-KEM")
    assert item["evidence_kind"] == "configuration_value"
    assert extract_parameter_set("ML-KEM", [item]) == "ML-KEM-1024"


def test_prestandard_names_are_not_silently_mislabeled_as_fips_algorithm_families():
    findings = scan_file("legacy_pqc.py", "kyber = Kyber768()\nsigner = Dilithium3()\n")
    assert not any(x["algorithm"] in {"ML-KEM", "ML-DSA", "SLH-DSA"} for x in findings)


def test_pqc_families_are_in_inventory_allowlist_and_separate_from_classical_risk_families():
    assert {"ML-KEM", "ML-DSA", "SLH-DSA"}.issubset(INVENTORY_ALGORITHMS)
    assert PQC_ALGORITHMS == {"ML-KEM", "ML-DSA", "SLH-DSA"}


def test_parameter_set_is_extracted_only_from_recorded_evidence():
    misleading_source = "# ML-KEM-1024 in docs\nactual call: MLKEM768PrivateKey.generate()"
    finding = {"detected_usage": "actual call: MLKEM768PrivateKey.generate()"}
    assert extract_parameter_set("ML-KEM", [finding]) == "ML-KEM-768"
    assert extract_parameter_set("ML-KEM", []) == "Unknown parameter set"
    assert "ML-KEM-1024" not in extract_parameter_set("ML-KEM", [finding])


def test_prestandard_parameter_aliases_are_not_upgraded_to_standardized_sets():
    kyber_finding = {"detected_usage": "Kyber768PrivateKey.generate()"}
    dilithium_finding = {"detected_usage": "Dilithium3PrivateKey.generate()"}
    assert extract_parameter_set("ML-KEM", [kyber_finding]) == "Unknown parameter set"
    assert extract_parameter_set("ML-DSA", [dilithium_finding]) == "Unknown parameter set"




@pytest.mark.parametrize(
    "algorithm, usage, expected",
    [
        ("ML-KEM", "ML-KEM-512", "ML-KEM-512"),
        ("ML-KEM", "MLKEM1024PrivateKey", "ML-KEM-1024"),
        ("ML-DSA", "ML-DSA-44", "ML-DSA-44"),
        ("ML-DSA", "MLDSA87PrivateKey", "ML-DSA-87"),
        ("SLH-DSA", "SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256f"),
    ],
)
def test_parameter_set_variants_are_normalized_without_guessing(algorithm, usage, expected):
    assert extract_parameter_set(algorithm, [{"detected_usage": usage}]) == expected


def test_pqc_inventory_is_not_counted_as_classical_quantum_vulnerable_inventory():
    from assessment.scoring import calculate_readiness_metrics

    metrics = calculate_readiness_metrics(
        [
            {"algorithm": "ML-KEM"},
            {"algorithm": "ML-DSA"},
            {"algorithm": "SLH-DSA"},
        ],
        [],
    )
    assert metrics["quantum_vulnerable_records"] == 0
    assert metrics["readiness_score"] == 100


def test_pqc_inventory_does_not_hide_a_separate_remaining_rsa_record():
    from assessment.scoring import calculate_readiness_metrics

    metrics = calculate_readiness_metrics(
        [
            {"algorithm": "ML-KEM"},
            {"algorithm": "ML-DSA"},
            {"algorithm": "RSA"},
        ],
        [],
    )
    assert metrics["quantum_vulnerable_records"] == 1
    assert metrics["quantum_vulnerable_present"] is True
