"""Exposure model: monotone, uncapped, gated, and free of double counting."""
import itertools

from assessment.scoring import EXPOSURE_WEIGHTS, calculate_readiness_metrics, classify_exposure, score_from_counts
from scanner.crypto_detector import scan_file


def finding(i, algorithm="MD5", severity="HIGH", **extra):
    return {"file_name": f"f{i}.py", "line_number": i, "algorithm": algorithm, "severity": severity, "finding": "x", **extra}


def test_every_additional_operation_lowers_the_score():
    scores = [calculate_readiness_metrics([], [finding(i) for i in range(n)])["exposure_index"] for n in range(40)]
    assert all(a < b for a, b in itertools.pairwise(scores))
    raw = [score_from_counts({"disallowed_today": n})[0] for n in range(500)]
    assert all(a > b for a, b in itertools.pairwise(raw))


def test_clean_project_scores_100_and_low():
    r = calculate_readiness_metrics([], [])
    assert (r["readiness_score"], r["risk_level"], r["exposure_index"]) == (100, "LOW", 0)
    assert "not proof of quantum safety" in r["risk_level_basis"]


def test_half_score_at_scale():
    assert calculate_readiness_metrics([], [finding(i) for i in range(10)])["readiness_score"] == 50


def test_gate_prevents_dilution():
    r = calculate_readiness_metrics([], [finding(1, "RSA")])
    assert r["score_band_risk_level"] == "LOW" and r["risk_level"] == "HIGH" and r["risk_floor"]["applied"]


def test_signature_and_key_establishment_are_weighted_differently():
    assert classify_exposure(finding(1, "ECC", variant="ECDSA")) == "quantum_signature"
    assert classify_exposure(finding(1, "ECC", variant="X25519")) == "quantum_key_establishment"
    assert classify_exposure(finding(1, "DH")) == "quantum_key_establishment"


def test_ecb_companion_record_is_not_counted_twice():
    found = scan_file("A.java", 'class A { void f() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }')
    assert {f["algorithm"] for f in found} == {"AES", "Weak Configuration"}
    assert calculate_readiness_metrics([], found)["exposure_counts"]["disallowed_today"] == 1


def test_unconfirmed_text_and_safe_algorithms_carry_no_exposure():
    assert classify_exposure(finding(1, "RSA", "INFO", confidence="LOW", evidence_kind="lexical_reference")) is None
    assert classify_exposure(finding(1, "SHA-256", "INFO")) is None


def test_class_points_sum_to_total():
    rows = [finding(1), finding(2, "RSA"), finding(3, "Hardcoded Secret", "CRITICAL"), finding(4, "AES", "MEDIUM")]
    r = calculate_readiness_metrics([], rows)
    assert abs(sum(b["score_points"] for b in r["risk_breakdown"].values()) - r["total_risk_points"]) < 0.05
    assert set(r["risk_breakdown"]) == set(EXPOSURE_WEIGHTS)


def test_original_equation_remains_available_for_traceability():
    rows = [finding(i, "Weak Configuration") for i in range(9)]
    assert calculate_readiness_metrics([], rows)["eq1_legacy"]["score"] == 85


def test_inventory_does_not_restore_findings_that_were_judged_harmless():
    from assessment.scoring import calculate_readiness_metrics
    comment = {"algorithm": "SHA-1", "severity": "INFO", "confidence": "LOW", "evidence_kind": "lexical_reference", "is_weak": False, "file_name": "a.java", "line_number": 3}
    assert calculate_readiness_metrics([{"algorithm": "SHA-1"}], [comment])["readiness_score"] == 100
    assert calculate_readiness_metrics([{"algorithm": "SHA-1"}], [])["readiness_score"] < 100        # an inventory without findings still counts
