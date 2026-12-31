"""Eq. (1) of the first manuscript is kept for traceability; these tests pin its behaviour."""
from assessment.scoring import calculate_eq1_metrics


def test_readiness_breakdown_matches_audit_report_example():
    inventory = [
        {"algorithm": "RSA"}, {"algorithm": "ECC"},
        {"algorithm": "MD5"}, {"algorithm": "MD5"},
        {"algorithm": "DES"}, {"algorithm": "SHA-1"},
    ]
    findings = [
        {"file_name": "config.js", "line_number": 14, "algorithm": "Hardcoded Secret",
         "severity": "CRITICAL", "finding": "Potential hardcoded credential"},
        {"file_name": "main.py", "line_number": 21, "algorithm": "Hardcoded Secret",
         "severity": "CRITICAL", "finding": "Potential hardcoded credential"},
    ]
    findings.extend(
        {"file_name": f"source_{i}.py", "line_number": i + 1,
         "algorithm": "Weak Configuration", "severity": "HIGH",
         "finding": "Weak configuration detected"}
        for i in range(7)
    )
    result = calculate_eq1_metrics(inventory, findings)
    assert result["readiness_score"] == 5
    assert result["risk_level"] == "CRITICAL"
    assert result["total_risk_points"] == 95
    assert result["risk_breakdown"]["quantum_vulnerable"]["deduction"] == 40
    assert result["risk_breakdown"]["deprecated_algorithms"]["deduction"] == 30
    assert result["risk_breakdown"]["critical_findings"]["deduction"] == 10
    assert result["risk_breakdown"]["weak_configurations"]["deduction"] == 15


def test_duplicate_critical_and_weak_findings_are_deduplicated():
    inventory = [{"algorithm": "RSA"}]
    finding = {"file_name": "app.py", "line_number": 8, "algorithm": "Weak Configuration",
               "severity": "CRITICAL", "finding": "TLS verification disabled"}
    result = calculate_eq1_metrics(inventory, [finding, dict(finding)])
    assert result["risk_breakdown"]["critical_findings"]["count"] == 1
    assert result["risk_breakdown"]["weak_configurations"]["count"] == 1


def test_readiness_reports_when_deduction_caps_hide_additional_records():
    inventory = [
        {"algorithm": "RSA"}, {"algorithm": "RSA"}, {"algorithm": "RSA"},
        {"algorithm": "ECC"}, {"algorithm": "ECC"},
        {"algorithm": "MD5"}, {"algorithm": "SHA-1"}, {"algorithm": "DES"},
        {"algorithm": "MD5"},
    ]
    result = calculate_eq1_metrics(inventory, [])

    quantum = result["risk_breakdown"]["quantum_vulnerable"]
    deprecated = result["risk_breakdown"]["deprecated_algorithms"]
    assert quantum["count"] == 5
    assert quantum["deduction"] == 40
    assert quantum["uncapped_deduction"] == 100
    assert quantum["records_beyond_cap"] == 3
    assert quantum["cap_reached"] is True
    assert deprecated["count"] == 4
    assert deprecated["deduction"] == 30
    assert deprecated["records_beyond_cap"] == 1
    assert "quantum_vulnerable" in result["saturated_categories"]
    assert "deprecated_algorithms" in result["saturated_categories"]
    assert result["cap_warning"]


def test_residual_rsa_applies_high_overall_risk_floor_without_changing_score():
    result = calculate_eq1_metrics([{"algorithm": "RSA"}], [])
    assert result["readiness_score"] == 80
    assert result["score_band_risk_level"] == "LOW"
    assert result["risk_level"] == "HIGH"
    assert result["overall_risk_level"] == "HIGH"
    assert result["risk_floor"]["applied"] is True
    assert result["quantum_risk_status"] == "RESIDUAL_EXPOSURE_DETECTED"
    assert result["quantum_vulnerable_present"] is True
    assert result["quantum_vulnerable_records"] == 1
    assert "minimum HIGH risk floor" in result["risk_level_basis"]
    assert "minimum HIGH overall risk classification" in result["quantum_risk_warning"]


def test_residual_ecc_applies_high_floor_and_normalises_algorithm_value():
    result = calculate_eq1_metrics([{"algorithm": " ecc "}], [])
    assert result["readiness_score"] == 80
    assert result["score_band_risk_level"] == "LOW"
    assert result["risk_level"] == "HIGH"
    assert result["quantum_vulnerable_records"] == 1


def test_critical_score_band_is_never_lowered_by_quantum_floor():
    inventory = [
        {"algorithm": "RSA"}, {"algorithm": "ECC"},
        {"algorithm": "MD5"}, {"algorithm": "SHA-1"}, {"algorithm": "DES"},
    ]
    findings = [
        {"file_name": f"critical_{i}.py", "line_number": i, "algorithm": "Hardcoded Secret",
         "severity": "CRITICAL", "finding": f"Credential issue {i}"}
        for i in range(4)
    ] + [
        {"file_name": f"weak_{i}.py", "line_number": i, "algorithm": "Weak Configuration",
         "severity": "HIGH", "finding": f"Weak configuration {i}"}
        for i in range(4)
    ]
    result = calculate_eq1_metrics(inventory, findings)
    assert result["readiness_score"] == 0
    assert result["score_band_risk_level"] == "CRITICAL"
    assert result["risk_level"] == "CRITICAL"
    assert result["risk_floor"]["applied"] is False
    assert result["quantum_risk_status"] == "RESIDUAL_EXPOSURE_DETECTED"


def test_no_detected_rsa_ecc_keeps_score_derived_risk_classification():
    result = calculate_eq1_metrics([], [])
    assert result["readiness_score"] == 100
    assert result["score_band_risk_level"] == "LOW"
    assert result["risk_level"] == "LOW"
    assert result["risk_floor"]["applied"] is False
    assert result["quantum_risk_status"] == "NO_MATCH_DETECTED_IN_INVENTORY"
    assert "not proof of quantum safety" in result["risk_level_basis"]


def test_quantum_floor_preserves_existing_migration_score_and_breakdown():
    inventory = [{"algorithm": "RSA"}, {"algorithm": "ECC"}, {"algorithm": "AES"}]
    result = calculate_eq1_metrics(inventory, [])
    assert result["readiness_score"] == 60
    assert result["score_band_risk_level"] == "MODERATE"
    assert result["risk_level"] == "HIGH"
    assert result["risk_breakdown"]["quantum_vulnerable"]["deduction"] == 40
    assert result["total_risk_points"] == 40
