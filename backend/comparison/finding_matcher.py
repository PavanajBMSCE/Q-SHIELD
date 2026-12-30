"""Conservative cross-version matching for Q-SHIELD scanner findings.

The matcher deliberately avoids using filenames, line numbers, or finding prose
as the sole identity of a security issue. Exact and near-exact source evidence
is preferred. Ambiguous same-algorithm candidates are kept for review instead
of being reported as resolved.

This is a heuristic source-level matcher, not proof that a vulnerability is
present or absent at runtime.
"""

from __future__ import annotations

import re
from collections import defaultdict
from difflib import SequenceMatcher
from typing import Any


ALGORITHM_ALIASES = {
    "SHA256": "SHA-256",
    "SHA_256": "SHA-256",
    "SHA1": "SHA-1",
    "SHA_1": "SHA-1",
    "3DES": "DES",
    "TRIPLEDES": "DES",
    "ECDSA": "ECC",
    "ECDH": "ECC",
    "X25519": "ECC",
    "X448": "ECC",
    "ED25519": "ECC",
    "ED448": "ECC",
}

FUZZY_SOURCE_THRESHOLD = 0.84


def canonical_algorithm(value: Any) -> str:
    """Normalize common spelling variants without merging distinct families."""
    raw = re.sub(r"\s+", "", str(value or "")).upper()
    return ALGORITHM_ALIASES.get(raw, raw)


def normalize_source_evidence(value: Any) -> str:
    """Normalize whitespace and casing while preserving code/string values."""
    text = str(value or "").strip().casefold()
    text = re.sub(r"\s+", " ", text)
    return text


def _normalize_finding(value: Any) -> str:
    text = str(value or "").casefold()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _source_similarity(left: dict, right: dict) -> float:
    a = normalize_source_evidence(left.get("detected_usage"))
    b = normalize_source_evidence(right.get("detected_usage"))
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return SequenceMatcher(None, a, b, autojunk=False).ratio()


def _candidate_score(before: dict, after: dict) -> tuple[float, str] | None:
    before_algorithm = canonical_algorithm(before.get("algorithm"))
    after_algorithm = canonical_algorithm(after.get("algorithm"))
    if not before_algorithm or before_algorithm != after_algorithm:
        return None

    before_source = normalize_source_evidence(before.get("detected_usage"))
    after_source = normalize_source_evidence(after.get("detected_usage"))
    if before_source and after_source:
        similarity = _source_similarity(before, after)
        if similarity == 1.0:
            return 1.0, "EXACT_SOURCE_EVIDENCE"
        if similarity >= FUZZY_SOURCE_THRESHOLD:
            return similarity, "SIMILAR_SOURCE_EVIDENCE"

    # A same-path, same-algorithm candidate can be relevant even when the line
    # was rewritten. It is intentionally marked ambiguous, not accepted as a
    # verified match and not counted as remediation.
    before_path = str(before.get("file_name", before.get("file", ""))).replace("\\", "/").casefold()
    after_path = str(after.get("file_name", after.get("file", ""))).replace("\\", "/").casefold()
    before_finding = _normalize_finding(before.get("finding"))
    after_finding = _normalize_finding(after.get("finding"))
    if before_path and before_path == after_path:
        if before_finding and before_finding == after_finding:
            return 0.70, "SAME_PATH_ALGORITHM_AND_FINDING_REVIEW"
        return 0.60, "SAME_PATH_AND_ALGORITHM_REVIEW"

    # Same algorithm in a different file, but no source similarity: keep the
    # pair visible as uncertain rather than reporting one fixed and one new.
    return 0.35, "SAME_ALGORITHM_REVIEW"


def _public_finding(item: dict) -> dict:
    """Return a shallow copy; the API may safely append comparison metadata."""
    return dict(item)


def _normalise_path(value: Any) -> str:
    """Normalize an archive-relative source path without case-folding it."""
    raw = str(value or "").strip().replace("\\", "/")
    parts = [part for part in raw.split("/") if part not in ("", ".")]
    return "/".join(parts)


def _path_set(files: Any) -> set[str] | None:
    """Build a normalized path set when source manifests are supplied."""
    if files is None:
        return None
    values = files.keys() if isinstance(files, dict) else files
    return {_normalise_path(value) for value in values if _normalise_path(value)}


def compare_findings(
    before_findings: list[dict],
    after_findings: list[dict],
    *,
    before_files: Any = None,
    after_files: Any = None,
) -> dict:
    """Compare finding collections using conservative, one-to-one matching.

    Matching order:
      1. Exact normalized source evidence (one-to-one, grouped by algorithm).
      2. High-similarity source evidence among the unmatched findings.
      3. Same-algorithm candidates retained for manual review.
      4. Unmatched findings whose original source path disappeared (or cannot
         be verified against the supplied manifests) are sent to manual review.
      5. Findings in a retained source file with no after-version candidate are
         reported as no longer detected by static analysis, not as runtime-
         verified vulnerability fixes.

    Exact evidence is indexed first to avoid repeatedly comparing identical
    source snippets. Fuzzy matching is limited to unmatched findings within the
    same canonical algorithm family. When file manifests are supplied, source
    deletion/reorganisation cannot silently become a remediation result.
    """
    before = [_public_finding(x) for x in before_findings]
    after = [_public_finding(x) for x in after_findings]
    before_paths = _path_set(before_files)
    after_paths = _path_set(after_files)

    used_before: set[int] = set()
    used_after: set[int] = set()
    matched = []
    review_required = []
    candidate_pairs_evaluated = 0

    # Stage 1: match exact source evidence through an index.
    before_exact: dict[tuple[str, str], list[int]] = defaultdict(list)
    after_exact: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, item in enumerate(before):
        algorithm = canonical_algorithm(item.get("algorithm"))
        source = normalize_source_evidence(item.get("detected_usage"))
        if algorithm and source:
            before_exact[(algorithm, source)].append(index)
    for index, item in enumerate(after):
        algorithm = canonical_algorithm(item.get("algorithm"))
        source = normalize_source_evidence(item.get("detected_usage"))
        if algorithm and source:
            after_exact[(algorithm, source)].append(index)

    for key, before_indices in before_exact.items():
        after_indices = after_exact.get(key, [])
        for bi, ai in zip(before_indices, after_indices):
            used_before.add(bi)
            used_after.add(ai)
            matched.append({
                "before": before[bi],
                "after": after[ai],
                "match_method": "EXACT_SOURCE_EVIDENCE",
                "confidence": 1.0,
                "status": "RETAINED",
            })
            candidate_pairs_evaluated += 1

    # Stage 2: consider fuzzy and ambiguous pairs only among unmatched items.
    after_by_algorithm: dict[str, list[int]] = defaultdict(list)
    for ai, item in enumerate(after):
        if ai in used_after:
            continue
        after_by_algorithm[canonical_algorithm(item.get("algorithm"))].append(ai)

    candidates = []
    for bi, old in enumerate(before):
        if bi in used_before:
            continue
        algorithm = canonical_algorithm(old.get("algorithm"))
        for ai in after_by_algorithm.get(algorithm, []):
            candidate_pairs_evaluated += 1
            new = after[ai]
            score = _candidate_score(old, new)
            if score is not None:
                confidence, method = score
                # Exact evidence has already been consumed in stage 1.
                candidates.append((confidence, method, bi, ai))

    # Greedy one-to-one assignment with stable tie breakers.
    candidates.sort(key=lambda x: (-x[0], x[2], x[3]))
    for confidence, method, bi, ai in candidates:
        if bi in used_before or ai in used_after:
            continue
        pair = {
            **before[bi],
            "before": before[bi],
            "after": after[ai],
            "match_method": method,
            "confidence": round(confidence, 4),
        }
        used_before.add(bi)
        used_after.add(ai)
        if method.endswith("_REVIEW"):
            pair["status"] = "REVIEW_REQUIRED"
            pair["comparison_review_reason"] = (
                "A same-algorithm candidate exists, but source evidence is insufficient "
                "to establish that this is the same finding. Manual review is required."
            )
            pair["review_reason"] = pair["comparison_review_reason"]
            review_required.append(pair)
        else:
            pair["status"] = "RETAINED"
            matched.append(pair)

    resolved = []
    for bi, item in enumerate(before):
        if bi in used_before:
            continue
        source_path = _normalise_path(item.get("file_name", item.get("file", "")))
        review_reason = None
        review_method = None
        if before_paths is not None and (not source_path or source_path not in before_paths):
            review_reason = "BASELINE_SOURCE_PATH_NOT_VERIFIED"
            review_method = "SOURCE_PATH_NOT_VERIFIED_REVIEW"
        elif after_paths is not None and (not source_path or source_path not in after_paths):
            review_reason = "SOURCE_FILE_REMOVED_OR_RELOCATED"
            review_method = "SOURCE_FILE_REMOVED_REVIEW"

        if review_reason:
            review_required.append({
                **item,
                "before": item,
                "after": None,
                "match_method": review_method,
                "confidence": 0.0,
                "status": "REVIEW_REQUIRED",
                "comparison_review_reason": review_reason,
                "review_reason": (
                    "The original source path is absent from the after-version archive "
                    "or cannot be verified. File deletion or relocation is not accepted "
                    "as evidence of cryptographic remediation; inspect the project diff "
                    "and migration rationale manually."
                ),
            })
            continue

        resolved.append({
            **item,
            "comparison_status": "NOT_DETECTED_IN_AFTER_SOURCE",
            "verification_scope": "STATIC_SOURCE_COMPARISON_ONLY",
            "source_file_retained": True if after_paths is not None else None,
            "comparison_review_reason": (
                "The finding was not detected in the retained source path by the after-version "
                "static scan. This is not a verified vulnerability fix."
            ),
        })

    new = [
        {
            **item,
            "comparison_status": "NEWLY_DETECTED_IN_AFTER_SOURCE",
            "verification_scope": "STATIC_SOURCE_COMPARISON_ONLY",
        }
        for ai, item in enumerate(after) if ai not in used_after
    ]

    remaining = [pair["before"] for pair in matched]
    remaining.extend(pair["before"] for pair in review_required)

    return {
        "resolved": resolved,
        "remaining": remaining,
        "new": new,
        "review_required": review_required,
        "matched": matched,
        "matching_method": "exact source-evidence indexing followed by one-to-one fuzzy matching and conservative ambiguity handling",
        "matching_threshold": FUZZY_SOURCE_THRESHOLD,
        "candidate_pairs_evaluated": candidate_pairs_evaluated,
        "possible_cross_product_pairs": len(before) * len(after),
        "limitations": [
            "Resolved means not detected by the after-version static scan; it is not a verified vulnerability fix.",
            "Source-level heuristic matching; not runtime vulnerability verification.",
            "Ambiguous same-algorithm cases are retained for manual review and are not counted as resolved.",
            "Findings whose source file is removed or relocated without a match are routed to manual review and are not counted as resolved.",
            "Findings no longer detected in a retained source path remain static-analysis outcomes, not verified vulnerability fixes.",
            "Findings whose algorithm category changes may appear as no longer detected and new; inspect source diffs before attributing remediation.",
            "Scanner false positives and false negatives can affect comparison outcomes.",
        ],
        "counts": {
            "before": len(before),
            "after": len(after),
            "resolved": len(resolved),
            "remaining": len(remaining),
            "new": len(new),
            "review_required": len(review_required),
            "source_file_removed_review": sum(
                1 for item in review_required
                if item.get("match_method") == "SOURCE_FILE_REMOVED_REVIEW"
            ),
            "source_path_unverified_review": sum(
                1 for item in review_required
                if item.get("match_method") == "SOURCE_PATH_NOT_VERIFIED_REVIEW"
            ),
            "reliable_matches": len(matched),
        },
    }
