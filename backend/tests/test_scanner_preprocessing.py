import pytest

from scanner.crypto_detector import (
    _mask_strings,
    _remove_other_comments,
    scan_file,
)


def algs(filename, source):
    return scan_file(filename, source)


def pairs(findings):
    return {(item["line_number"], item["algorithm"]) for item in findings}


def test_python_comments_and_docstrings_do_not_create_algorithm_findings():
    source = '''"""RSA AES MD5 are described here."""
# RSA MD5 AES
message = "RSA MD5 AES"
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
cipher = AESGCM(key)
'''
    findings = algs("sample.py", source)
    assert not any(item["algorithm"] in {"RSA", "MD5", "AES"} and item["line_number"] < 5 for item in findings)
    assert any(item["algorithm"] == "AES" and item["line_number"] == 5 for item in findings)


def test_python_ast_api_evidence_is_classified():
    findings = algs("sample.py", "import hashlib\ndigest = hashlib.sha256(data)\n")
    api = [item for item in findings if item["algorithm"] == "Cryptographic API"]
    assert api
    assert api[0]["evidence_kind"] == "python_ast_call"
    assert api[0]["line_number"] == 2


def test_java_text_block_decoys_are_masked_but_real_api_is_detected():
    source = '''class Demo {
  String docs = """
    RSA AES MD5
    Cipher.getInstance("RSA")
  """;
  void run() { Cipher.getInstance("AES/GCM/NoPadding"); }
}
'''
    findings = algs("Demo.java", source)
    assert pairs(findings) == {(6, "AES")}
    assert findings[0]["evidence_kind"] == "api_argument"


def test_cpp_raw_string_decoys_are_masked_and_openssl_symbol_detected():
    source = '''const char *docs = R"tag(RSA AES MD5 EVP_aes_256_cbc())tag";
void run() { auto *cipher = EVP_aes_256_cbc(); }
'''
    findings = algs("demo.cpp", source)
    assert pairs(findings) == {(2, "AES"), (2, "Weak Configuration")}


def test_go_raw_string_decoys_are_masked_and_rsa_call_detected():
    source = '''package demo
var docs = `RSA AES MD5 // comment-looking text`
func run() { _, _ = rsa.GenerateKey(rand.Reader, 3072) }
'''
    findings = algs("demo.go", source)
    assert pairs(findings) == {(3, "RSA")}


def test_javascript_template_text_is_masked_but_interpolation_is_scanned():
    source = '''const example = `RSA AES MD5 documentation ${crypto.createCipheriv('aes-128-cbc', key, iv)}`;
'''
    findings = algs("demo.js", source)
    assert pairs(findings) == {(1, "AES"), (1, "Weak Configuration")}
    assert all(item["evidence_kind"] in {"api_argument", "source_code_pattern"} for item in findings)


def test_javascript_regex_literal_is_not_treated_as_algorithm_usage():
    source = '''const example = /https?:\\/\\/RSA|MD5/;
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
'''
    findings = algs("demo.js", source)
    assert not any(item["algorithm"] in {"RSA", "MD5"} for item in findings)
    assert any(item["algorithm"] == "AES" and item["line_number"] == 2 for item in findings)


def test_ruby_begin_end_comments_are_removed():
    source = '''=begin
RSA AES MD5
Cipher.getInstance("RSA")
=end
key = RSA.generate(3072)
'''
    findings = algs("demo.rb", source)
    assert pairs(findings) == {(5, "RSA")}


def test_php_heredoc_decoys_are_masked_and_openssl_cipher_argument_detected():
    source = '''<?php
$docs = <<<TXT
RSA AES MD5
openssl_encrypt($x, 'AES-256-ECB')
TXT;
$ciphertext = openssl_encrypt($data, 'AES-256-CBC', $key, 0, $iv);
'''
    findings = algs("demo.php", source)
    assert pairs(findings) == {(6, "AES"), (6, "Weak Configuration")}
    assert any(item["evidence_kind"] == "api_argument" for item in findings if item["algorithm"] == "AES")


def test_csharp_raw_string_decoys_are_masked_and_real_api_detected():
    source = '''class Demo {
  string docs = """RSA AES MD5""";
  void Run() { using var aes = Aes.Create(); }
}
'''
    findings = algs("Demo.cs", source)
    assert any(item["algorithm"] == "AES" and item["line_number"] == 3 for item in findings)
    assert not any(item["algorithm"] in {"RSA", "MD5"} for item in findings)


def test_csharp_preprocessor_directives_are_not_mistaken_for_hash_comments():
    source = '''#if DEBUG
var rsa = RSA.Create();
#endif
'''
    findings = algs("Demo.cs", source)
    assert pairs(findings) == {(2, "RSA")}


def test_yaml_hash_inside_scalar_is_not_comment_but_comment_tail_is():
    source = '''description: "Uses RSA # only as documentation" # MD5 comment
algorithm: RSA # MD5 comment
'''
    findings = algs("settings.yaml", source)
    assert pairs(findings) == {(2, "RSA")}
    assert findings[0]["evidence_kind"] == "configuration_value"


def test_json_description_does_not_become_crypto_inventory_evidence():
    source = '''{
  "description": "RSA and MD5 appear in explanatory text",
  "algorithm": "AES-256-GCM"
}
'''
    findings = algs("settings.json", source)
    assert pairs(findings) == {(3, "AES")}
    assert findings[0]["evidence_kind"] == "configuration_value"


def test_xml_comments_are_ignored_but_recognised_algorithm_property_is_detected():
    source = '''<settings>
  <!-- RSA MD5 are examples only -->
  <algorithm>AES-256-GCM</algorithm>
</settings>
'''
    findings = algs("settings.xml", source)
    assert pairs(findings) == {(3, "AES")}


def test_cpp_and_c_strings_with_comment_markers_are_not_stripped_as_comments():
    source = '''const char *text = "/* RSA */ // MD5";
RSA *key = RSA_new();
'''
    findings = algs("demo.c", source)
    assert pairs(findings) == {(2, "RSA")}


def test_php_hash_comment_is_ignored_without_hiding_later_code():
    source = '''<?php
# RSA MD5 in comment
$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);
'''
    findings = algs("demo.php", source)
    assert not any(item["algorithm"] in {"RSA", "MD5"} and item["line_number"] == 2 for item in findings)
    assert any(item["algorithm"] == "RSA" and item["line_number"] == 3 for item in findings)


def test_multiline_comments_preserve_following_line_numbers():
    source = '''/* RSA AES MD5
   SHA-1 documentation
*/
const digest = crypto.createHash('sha1');
'''
    findings = algs("demo.js", source)
    assert any(item["algorithm"] == "SHA-1" and item["line_number"] == 4 for item in findings)


def test_known_java_api_argument_is_not_confused_with_documentation_literal():
    source = '''String docs = "Cipher.getInstance('RSA')";
Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
'''
    findings = algs("Demo.java", source)
    assert pairs(findings) == {(2, "RSA"), (2, "SHA-256")}
    assert all(item["evidence_kind"] == "api_argument" for item in findings)


def test_node_api_algorithm_reference_is_tagged_as_api_argument():
    source = "const c = crypto.createCipheriv('aes-256-cbc', key, iv);\n"
    findings = algs("demo.js", source)
    aes = next(item for item in findings if item["algorithm"] == "AES")
    assert aes["evidence_kind"] == "api_argument"


def test_comment_markers_in_go_raw_string_do_not_hide_following_code():
    source = '''package demo
const text = `// RSA
/* MD5 */`
var key = rsa.GenerateKey(rand.Reader, 2048)
'''
    findings = algs("demo.go", source)
    assert any(item["algorithm"] == "RSA" and item["line_number"] == 4 for item in findings)
    assert not any(item["algorithm"] == "MD5" for item in findings)


def test_non_python_preprocessor_preserves_character_count_and_line_count():
    source = '/* RSA\nAES */\nconst value = "MD5";\nRSA *key;\n'
    comment_free = _remove_other_comments(source, ".c")
    code_only = _mask_strings(comment_free, ".c")
    assert len(comment_free) == len(source)
    assert len(code_only) == len(source)
    assert comment_free.count("\n") == source.count("\n")
    assert code_only.count("\n") == source.count("\n")


def test_config_comments_are_removed_without_destroying_hash_in_unquoted_scalar():
    source = "algorithm: RSA # explanatory MD5\ndescription: value#suffix\n"
    cleaned = _remove_other_comments(source, ".yaml")
    assert "RSA" in cleaned
    assert "MD5" not in cleaned
    assert "value#suffix" in cleaned


def test_language_specific_lexer_does_not_interpret_ruby_block_markers_in_python():
    source = "message = '=begin RSA'\nkey = RSA.generate(2048)\n"
    findings = algs("demo.py", source)
    assert any(item["algorithm"] == "RSA" and item["line_number"] == 2 for item in findings)


def test_evidence_kind_is_present_for_all_finding_categories():
    source = "const cipher = crypto.createCipheriv('aes-128-ecb', key, iv);\n"
    findings = algs("demo.js", source)
    assert findings
    assert all(item.get("evidence_kind") for item in findings)


def test_php_hash_api_argument_is_detected_as_api_evidence():
    source = "$digest = hash('sha1', $data);\n"
    findings = algs("hash.php", source)
    assert any(item["algorithm"] == "SHA-1" and item["evidence_kind"] == "api_argument" for item in findings)


def test_duplicate_source_reference_and_api_argument_are_deduplicated():
    source = "const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);\n"
    findings = algs("demo.js", source)
    aes = [item for item in findings if item["algorithm"] == "AES"]
    assert len(aes) == 1


def test_csharp_interpolated_string_masks_text_but_scans_expression():
    source = '''var text = $"RSA and MD5 documentation; {Aes.Create()}";
'''
    findings = algs("Demo.cs", source)
    assert not any(item["algorithm"] in {"RSA", "MD5"} for item in findings)
    assert any(item["algorithm"] == "AES" for item in findings)


def test_yaml_url_value_is_not_truncated_as_a_javascript_comment():
    source = "repository_url: https://example.invalid/RSA/docs\nalgorithm: AES\n"
    cleaned = _remove_other_comments(source, ".yaml")
    assert "https://example.invalid/RSA/docs" in cleaned
    findings = algs("settings.yaml", source)
    assert any(item["algorithm"] == "AES" and item["line_number"] == 2 for item in findings)


def test_ruby_regex_literal_does_not_start_a_line_comment():
    source = '''pattern = /https?:\\/\\/RSA#documentation/
key = RSA.generate(2048)
'''
    findings = algs("demo.rb", source)
    assert any(item["algorithm"] == "RSA" and item["line_number"] == 2 for item in findings)


def test_multiline_java_api_call_records_literal_argument_line():
    source = '''Cipher cipher = Cipher.getInstance(
    "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
);
'''
    findings = algs("Demo.java", source)
    assert (2, "RSA") in pairs(findings)
    assert (2, "SHA-256") in pairs(findings)
    assert all(item["evidence_kind"] == "api_argument" for item in findings)


def test_multiline_php_openssl_call_detects_second_argument():
    source = '''$ciphertext = openssl_encrypt(
    $plaintext,
    'AES-256-CBC',
    $key,
    0,
    $iv
);
'''
    findings = algs("encrypt.php", source)
    assert (3, "AES") in pairs(findings)
    assert (3, "Weak Configuration") in pairs(findings)


def test_multiline_node_crypto_call_detects_first_argument():
    source = '''const cipher = crypto.createCipheriv(
    'aes-128-ecb',
    key,
    iv
);
'''
    findings = algs("encrypt.js", source)
    assert (2, "AES") in pairs(findings)
    assert (2, "Weak Configuration") in pairs(findings)
