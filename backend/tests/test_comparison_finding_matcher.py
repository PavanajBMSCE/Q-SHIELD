from comparison.finding_matcher import compare_findings


def finding(file_name, algorithm="RSA", usage="private_key = rsa.generate_private_key()",
            description="Migration planning", line_number=10, severity="HIGH"):
    return {
        "file_name": file_name,
        "line_number": line_number,
        "algorithm": algorithm,
        "detected_usage": usage,
        "finding": description,
        "severity": severity,
    }


def test_identical_source_in_renamed_file_is_remaining_not_resolved():
    result = compare_findings(
        [finding("old/crypto.py")],
        [finding("new/crypto.py", line_number=42)],
    )
    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 1
    assert result["matched"][0]["match_method"] == "EXACT_SOURCE_EVIDENCE"


def test_changed_finding_description_does_not_create_false_resolution():
    result = compare_findings(
        [finding("crypto.py", description="Migration planning")],
        [finding("crypto.py", description="Quantum-vulnerable public-key usage")],
    )
    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 1
    assert result["matched"][0]["match_method"] == "EXACT_SOURCE_EVIDENCE"


def test_line_movement_and_whitespace_change_are_matched():
    result = compare_findings(
        [finding("crypto.py", usage="private_key = rsa.generate_private_key()", line_number=8)],
        [finding("crypto.py", usage="private_key=rsa.generate_private_key()", line_number=80)],
    )
    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 1


def test_small_source_edit_is_retained_by_high_similarity():
    result = compare_findings(
        [finding("crypto.py", usage="private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)")],
        [finding("crypto.py", usage="private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)")],
    )
    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 1
    assert result["matched"][0]["match_method"] == "SIMILAR_SOURCE_EVIDENCE"


def test_removed_algorithm_with_no_after_candidate_is_resolved():
    result = compare_findings(
        [finding("crypto.py")],
        [finding("crypto.py", algorithm="ML-KEM", usage="MLKEM768PrivateKey.generate()")],
    )
    assert result["counts"]["resolved"] == 1
    assert result["counts"]["new"] == 1
    assert result["counts"]["remaining"] == 0


def test_ambiguous_same_algorithm_in_renamed_file_requires_review():
    result = compare_findings(
        [finding("old.py", usage="rsa.generate_private_key(key_size=2048)")],
        [finding("migrated.py", usage="RSA.import_key(existing_key)")],
    )
    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 1
    assert result["counts"]["new"] == 0
    assert result["counts"]["review_required"] == 1


def test_same_path_same_algorithm_rewritten_line_requires_review():
    result = compare_findings(
        [finding("crypto.py", usage="rsa.generate_private_key(key_size=2048)")],
        [finding("crypto.py", usage="RSA.import_key(existing_key)")],
    )
    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 1
    assert result["counts"]["review_required"] == 1


def test_empty_baseline_does_not_claim_remediation():
    result = compare_findings([], [])
    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 0
    assert result["counts"]["new"] == 0


def test_deleted_source_file_is_manual_review_not_resolved():
    result = compare_findings(
        [finding("src/crypto.py")],
        [],
        before_files={"src/crypto.py": "private_key = rsa.generate_private_key()\n"},
        after_files={"src/main.py": "print('replacement file')\n"},
    )

    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 1
    assert result["counts"]["review_required"] == 1
    assert result["counts"]["source_file_removed_review"] == 1
    review = result["review_required"][0]
    assert review["match_method"] == "SOURCE_FILE_REMOVED_REVIEW"
    assert review["after"] is None
    assert review["comparison_review_reason"] == "SOURCE_FILE_REMOVED_OR_RELOCATED"


def test_renamed_source_with_changed_algorithm_is_not_automatically_resolved():
    result = compare_findings(
        [finding("src/old_crypto.py")],
        [finding("src/new_crypto.py", algorithm="ML-KEM", usage="MLKEM768PrivateKey.generate()")],
        before_files={"src/old_crypto.py": "private_key = rsa.generate_private_key()\n"},
        after_files={"src/new_crypto.py": "kem = MLKEM768PrivateKey.generate()\n"},
    )

    assert result["counts"]["resolved"] == 0
    assert result["counts"]["remaining"] == 1
    assert result["counts"]["review_required"] == 1
    assert result["counts"]["new"] == 1
    assert result["review_required"][0]["match_method"] == "SOURCE_FILE_REMOVED_REVIEW"


def test_retained_source_without_old_finding_is_static_no_longer_detected():
    result = compare_findings(
        [finding("src/crypto.py")],
        [],
        before_files={"src/crypto.py": "private_key = rsa.generate_private_key()\n"},
        after_files={"src/crypto.py": "kem = MLKEM768PrivateKey.generate()\n"},
    )

    assert result["counts"]["resolved"] == 1
    assert result["counts"]["review_required"] == 0
    assert result["resolved"][0]["source_file_retained"] is True
    assert result["resolved"][0]["verification_scope"] == "STATIC_SOURCE_COMPARISON_ONLY"


def test_path_normalization_handles_windows_separators():
    result = compare_findings(
        [finding("src\\crypto.py")],
        [],
        before_files={"src/crypto.py": "private_key = rsa.generate_private_key()\n"},
        after_files={"src/crypto.py": "kem = MLKEM768PrivateKey.generate()\n"},
    )

    assert result["counts"]["resolved"] == 1
    assert result["counts"]["source_file_removed_review"] == 0
