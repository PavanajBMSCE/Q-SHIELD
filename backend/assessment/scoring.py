"""Shared Q-SHIELD heuristic readiness scoring.

This is a project-specific risk heuristic, not a certification or proof of quantum safety.
"""
from collections import Counter


def calculate_readiness_metrics(inventory, findings):
    inventory = [dict(x) for x in (inventory or [])]
    findings = [dict(x) for x in (findings or [])]

    # Inventory values are normalised at the boundary so harmless surrounding
    # whitespace or lowercase values cannot hide a residual quantum-vulnerable
    # record from the readiness assessment.
    quantum = [
        x for x in inventory
        if str(x.get("algorithm", "")).strip().upper() in ("RSA", "ECC")
    ]
    deprecated = [
        x for x in inventory
        if str(x.get("algorithm", "")).strip().upper() in ("MD5", "SHA-1", "DES")
    ]

    critical = {}
    weak = {}
    for row in findings:
        severity = str(row.get("severity", "INFO")).upper()
        if severity == "CRITICAL":
            critical[(row.get("file_name", row.get("file")), row.get("line_number"), row.get("algorithm"))] = row
        if str(row.get("algorithm", "")).lower() == "weak configuration":
            weak[(row.get("file_name", row.get("file")), row.get("line_number"), row.get("finding"))] = row

    scoring_categories = {
        "quantum_vulnerable": (len(quantum), 20, 40),
        "deprecated_algorithms": (len(deprecated), 10, 30),
        "critical_findings": (len(critical), 5, 15),
        "weak_configurations": (len(weak), 5, 15),
    }
    breakdown = {}
    for key, (count, points_per_record, cap) in scoring_categories.items():
        uncapped = count * points_per_record
        breakdown[key] = {
            "count": count,
            "points_per_record": points_per_record,
            "uncapped_deduction": uncapped,
            "deduction_cap": cap,
            "deduction": min(cap, uncapped),
            "cap_reached": uncapped >= cap and count > 0,
            "records_beyond_cap": max(0, count - (cap // points_per_record)),
        }
    saturated_categories = [key for key, item in breakdown.items() if item["cap_reached"]]
    total = sum(x["deduction"] for x in breakdown.values())
    score = round(max(0, 100 - total), 2)
    # Keep the numerical score band separate from the overall risk decision.
    # A high score must not suppress a known residual RSA/ECC migration exposure.
    if score >= 80:
        score_band_risk, score_band_label = "LOW", "High score band (heuristic only)"
    elif score >= 60:
        score_band_risk, score_band_label = "MODERATE", "Moderate score band (heuristic only)"
    elif score >= 40:
        score_band_risk, score_band_label = "HIGH", "Low score band (heuristic only)"
    else:
        score_band_risk, score_band_label = "CRITICAL", "Critical score band (heuristic only)"

    risk = score_band_risk
    risk_floor_applied = bool(quantum) and risk in ("LOW", "MODERATE")
    if risk_floor_applied:
        # Conservative policy floor: a detected RSA/ECC record prevents the
        # overall project risk from being labelled LOW or MODERATE, regardless
        # of a capped weighted score. This is a governance safeguard, not a
        # calibrated probability or formal risk model.
        risk = "HIGH"

    if quantum and risk_floor_applied:
        risk_level_basis = (
            "Residual RSA/ECC inventory applies the minimum HIGH risk floor; "
            f"the score-derived band is {score_band_risk}."
        )
    elif quantum:
        risk_level_basis = (
            f"The score-derived {risk} classification is retained; residual "
            "RSA/ECC inventory exposure is also present and requires migration "
            "or documented exception review."
        )
    else:
        risk_level_basis = (
            "The overall risk level follows the weighted score band. No RSA/ECC "
            "record was detected in the current inventory; this is not proof of "
            "quantum safety or complete inventory coverage."
        )

    reasons = []
    descriptions = {
        "quantum_vulnerable": (f"{len(quantum)} RSA/ECC inventory records detected. These public-key algorithms are vulnerable to sufficiently capable quantum computers."),
        "deprecated_algorithms": (f"{len(deprecated)} MD5, SHA-1 or DES inventory records detected."),
        "critical_findings": (f"{len(critical)} distinct critical findings detected. These require immediate security review."),
        "weak_configurations": (f"{len(weak)} distinct weak configuration findings detected."),
    }
    categories = {
        "quantum_vulnerable": "Quantum-vulnerable cryptography",
        "deprecated_algorithms": "Deprecated algorithms",
        "critical_findings": "Critical security findings",
        "weak_configurations": "Weak configurations",
    }
    for key, item in breakdown.items():
        if item["count"]:
            reasons.append({"category": categories[key], "count": item["count"],
                            "deduction": item["deduction"], "details": descriptions[key]})
    return {
        "readiness_score": score,
        "score": score,
        # risk_level is the overall conservative risk classification consumed
        # by assessments, comparisons, audits and reports.
        "risk_level": risk,
        "overall_risk_level": risk,
        # The score band is retained separately so readers can see the raw
        # threshold result without confusing it with residual-exposure risk.
        "score_band_risk_level": score_band_risk,
        "score_band_label": score_band_label,
        "readiness_label": score_band_label,
        "risk_level_basis": risk_level_basis,
        "risk_floor": {
            "minimum_risk_level": "HIGH",
            "applied": risk_floor_applied,
            "reason": (
                "Detected RSA/ECC inventory prevents a LOW or MODERATE overall risk label."
                if quantum else None
            ),
        },
        "quantum_risk_status": "RESIDUAL_EXPOSURE_DETECTED" if quantum else "NO_MATCH_DETECTED_IN_INVENTORY",
        "base_score": 100,
        "total_risk_points": total,
        "risk_breakdown": breakdown, "reasons": reasons,
        "quantum_vulnerable_present": bool(quantum),
        "quantum_vulnerable_records": len(quantum),
        "quantum_risk_warning": (
            f"{len(quantum)} RSA/ECC inventory record(s) remain. The heuristic score band does not establish quantum resistance; a minimum HIGH overall risk classification applies until these records are migrated or covered by a documented exception review."
            if quantum else None
        ),
        "saturated_categories": saturated_categories,
        "cap_warning": (
            "One or more deduction caps were reached. Additional records in those categories do not lower the score further. "
            "Review the reported counts and residual findings; the score may not distinguish projects with different exposure counts."
            if saturated_categories else None
        ),
        "scoring_method": "Shared rule-based weighted risk deductions using inventory records and deduplicated critical/weak findings."
    }
