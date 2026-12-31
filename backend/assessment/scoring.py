"""Q-SHIELD migration-exposure model.

Exposure index        X = sum over classes c of  w_c * n_c
Readiness             R = 100 * K / (K + X)

n_c is the number of distinct (file, line, algorithm family) operations in class c.
Every additional operation lowers R, so no cap can hide it, and the contribution
of each class to X is exact.  R orders and tracks projects; it is neither a
probability of compromise nor a certification.

Weights encode the regulatory status of each class relative to an algorithm that
is already disallowed (w = 1).  The ordering is taken from the standards; the
spacing is a judgement, examined by the sensitivity study in research/scoring:

  disallowed_today  1.0  SP 800-131A Rev. 2: not acceptable now (DES, RC4, MD5/SHA-1 for protection,
                         RSA < 2048); SP 800-38A ECB; RFC 8996 TLS < 1.2
  exposed_secret    1.0  credential or private key in source: usable by any reader
  quantum_key_establishment 0.8  IR 8547: disallowed after 2035, but recorded traffic is
                         exposed retroactively (harvest now, decrypt later)
  quantum_signature 0.5  IR 8547: same deadline, no retroactive exposure
  legacy_review     0.2  acceptable with conditions (unauthenticated modes, HMAC-SHA-1, SHA-224)

K = 10 is the scale: an exposure equal to ten disallowed operations gives R = 50.

The risk level is not read from R alone.  A gate applies the most serious class
present, so a large, mostly clean project cannot dilute a disallowed algorithm.
"""
from collections import Counter

from scanner.algorithms import QUANTUM_VULNERABLE, WEAK_CIPHER, WEAK_HASH

EXPOSURE_WEIGHTS = {"disallowed_today": 1.0, "exposed_secret": 1.0, "quantum_key_establishment": 0.8, "quantum_signature": 0.5, "legacy_review": 0.2}
SCALE_K = 10.0
BANDS = ((80, "LOW"), (60, "MODERATE"), (40, "HIGH"), (0, "CRITICAL"))
CLASS_LABELS = {
    "disallowed_today": "Algorithms, modes or protocols disallowed today", "exposed_secret": "Credentials or private keys in source",
    "quantum_key_establishment": "Quantum-vulnerable key establishment or encryption", "quantum_signature": "Quantum-vulnerable signatures",
    "legacy_review": "Legacy constructions acceptable only with conditions",
}
CLASS_BASIS = {
    "disallowed_today": "SP 800-131A Rev. 2; SP 800-38A; RFC 8996", "exposed_secret": "CWE-798 / CWE-321",
    "quantum_key_establishment": "IR 8547; FIPS 203", "quantum_signature": "IR 8547; FIPS 204 and 205", "legacy_review": "SP 800-131A Rev. 2",
}
_SIGNATURE = ("ECDSA", "ED25519", "ED448", "EDDSA", "WITHRSA", "WITHDSA", "RSASSA", "PSS", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
              "SIGN", "VERIFY", "DSS", "PKCS1V15", "PKCS1_15")


def classify_exposure(row):
    """Exposure class of one finding, or None when it carries no exposure (inventory, safe or unconfirmed)."""
    family = str(row.get("algorithm") or "").strip()
    upper, severity = family.upper(), str(row.get("severity") or "INFO").upper()
    if str(row.get("confidence") or "").upper() == "LOW" and row.get("evidence_kind") != "name_heuristic":
        return None
    if upper == "HARDCODED SECRET":
        return "exposed_secret"
    weak = row.get("is_weak")
    if weak is None:                       # rows stored before the detector recorded its decision
        weak = family in WEAK_HASH | WEAK_CIPHER and severity == "HIGH" or upper in ("WEAK CONFIGURATION", "AES") and severity in ("HIGH", "CRITICAL")
    if weak:
        return "legacy_review" if severity == "MEDIUM" else "disallowed_today"
    if upper in QUANTUM_VULNERABLE and severity != "INFO":
        text = f"{row.get('variant') or ''} {row.get('detected_usage') or ''}".upper()
        return "quantum_signature" if any(k in text for k in _SIGNATURE) else "quantum_key_establishment"
    return "legacy_review" if severity == "MEDIUM" else None


def exposure_counts(inventory, findings):
    """Distinct operations per class.  Inventory rows count only when no finding describes that family."""
    seen, families = {}, set()
    for row in findings:
        cls = classify_exposure(row)
        if cls is None:
            if row.get("evidence_kind") == "hybrid_component": families.add(str(row.get("algorithm")).strip().upper())      # assessed in place; not an unseen inventory item
            continue
        family = str(row.get("algorithm")).strip()
        if family.lower() == "weak configuration" and str(row.get("finding", "")).upper().startswith("AES"):
            family = "AES"                 # companion record of the cipher finding on the same line
        families.add(family.upper())
        key = (row.get("file_name", row.get("file")), row.get("line_number"), family)
        if key not in seen or EXPOSURE_WEIGHTS[cls] > EXPOSURE_WEIGHTS[seen[key]]:
            seen[key] = cls
    counts = Counter(seen.values())
    for row in inventory:
        name = str(row.get("algorithm") or "").strip()
        if name.upper() in families:
            continue
        cls = classify_exposure({"algorithm": {k.upper(): k for k in WEAK_HASH | WEAK_CIPHER}.get(name.upper(), name.upper()), "severity": "HIGH", "detected_usage": row.get("purpose", "")}) \
            if name.upper() in QUANTUM_VULNERABLE or name.upper() in {k.upper() for k in WEAK_HASH | WEAK_CIPHER} else None
        if cls:
            counts[cls] += 1
    return {k: counts.get(k, 0) for k in EXPOSURE_WEIGHTS}


def score_from_counts(counts, weights=None, scale=SCALE_K):
    """(readiness, exposure index) for per-class counts."""
    weights = weights or EXPOSURE_WEIGHTS
    exposure = sum(weights[k] * counts.get(k, 0) for k in weights)
    return 100.0 * scale / (scale + exposure), exposure


def band(score, bands=BANDS):
    return next(name for limit, name in bands if score >= limit)


SUPPORT_FOLDERS = ("tests/", "test/", "sites/", "demos/", "docs/", "example/", "examples/", "doxygen/")


def is_product_code(path):
    """False for tests, examples and documentation: their keys and algorithms are not deployed with the project."""
    path = str(path).replace("\\", "/")
    return not any(path.startswith(x) or "/" + x in path for x in SUPPORT_FOLDERS) and not path.endswith("CMakeLists.txt")


def calculate_readiness_metrics(inventory, findings, *, source_lines=None):
    inventory = [dict(x) for x in (inventory or [])]
    findings = [dict(x) for x in (findings or [])]
    counts = exposure_counts(inventory, findings)
    raw, exposure = score_from_counts(counts)
    score = round(raw, 1)
    score_band = band(raw)
    quantum = counts["quantum_key_establishment"] + counts["quantum_signature"]
    urgent = counts["disallowed_today"] + counts["exposed_secret"]
    gated = bool(quantum or urgent) and score_band in ("LOW", "MODERATE")
    risk = "HIGH" if gated else score_band
    breakdown, reasons = {}, []
    for key, weight in EXPOSURE_WEIGHTS.items():
        contribution = weight * counts[key]
        points = round((100 - raw) * contribution / exposure, 2) if exposure else 0.0
        breakdown[key] = {"label": CLASS_LABELS[key], "count": counts[key], "weight": weight, "exposure": round(contribution, 2), "score_points": points,
                          "deduction": points, "basis": CLASS_BASIS[key]}
        if counts[key]:
            reasons.append({"category": CLASS_LABELS[key], "count": counts[key], "deduction": points, "details": f"{counts[key]} distinct operation(s); basis: {CLASS_BASIS[key]}."})
    if gated:
        present = "an algorithm, protocol or secret that is unacceptable today" if urgent else "quantum-vulnerable public-key cryptography"
        basis = f"Gate: {present} is present, so the risk level is at least HIGH; the score band alone is {score_band}."
    elif quantum or urgent:
        basis = f"The score band is {score_band}; no gate adjustment was needed."
    else:
        basis = "The risk level follows the score band. No exposure was detected; this is not proof of quantum safety or of complete inventory coverage."
    eq1 = calculate_eq1_metrics(inventory, findings)
    return {
        "readiness_score": score, "score": score, "exposure_index": round(exposure, 2),
        "exposure_per_kloc": round(exposure / (source_lines / 1000), 3) if source_lines else None,
        "exposure_counts": counts, "risk_level": risk, "overall_risk_level": risk,
        "score_band_risk_level": score_band, "score_band_label": f"{score_band.title()} exposure band (ordinal indicator)", "readiness_label": f"{score_band.title()} exposure band (ordinal indicator)",
        "risk_level_basis": basis,
        "risk_floor": {"minimum_risk_level": "HIGH", "applied": gated, "reason": basis if gated else None},
        "quantum_risk_status": "RESIDUAL_EXPOSURE_DETECTED" if quantum else "NO_MATCH_DETECTED_IN_INVENTORY",
        "base_score": 100, "total_risk_points": round(100 - raw, 2), "risk_breakdown": breakdown, "reasons": reasons,
        "quantum_vulnerable_present": bool(quantum), "quantum_vulnerable_records": quantum,
        "quantum_risk_warning": f"{quantum} quantum-vulnerable public-key operation(s) remain; the score does not establish quantum resistance." if quantum else None,
        "saturated_categories": [], "cap_warning": None,
        "eq1_legacy": {"score": eq1["readiness_score"], "saturated_categories": eq1["saturated_categories"], "note": "Capped score of the original manuscript, shown for traceability."},
        "scoring_method": "Exposure model: R = 100*K/(K+X), X = sum(weight * distinct operations), K = 10; no caps; risk gate on the most serious class present.",
    }


def calculate_eq1_metrics(inventory, findings):
    """Capped deduction score of the first manuscript (Eq. 1), retained for traceability and comparison only."""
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
