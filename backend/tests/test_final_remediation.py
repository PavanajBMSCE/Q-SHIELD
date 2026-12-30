"""Regression tests for the Q-SHIELD final remediation improvements.

Run from backend with the project's virtual environment:
    python -m unittest tests.test_final_remediation -v
"""
import unittest

from scanner.crypto_detector import scan_file
from project_migration.engine import migrate_files
from comparison.engine import _is_informational_inventory, _is_modern_algorithm_adoption


class ScannerRemediationTests(unittest.TestCase):
    def test_aes_gcm_is_classified_as_authenticated_encryption(self):
        source = (
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "cipher = AESGCM(key)\n"
            "encrypted = cipher.encrypt(nonce, payload, aad)\n"
        )
        findings = scan_file("sample.py", source)
        aes = [item for item in findings if item["algorithm"] == "AES"]
        self.assertTrue(aes)
        self.assertTrue(all(item["severity"] == "INFO" for item in aes))
        self.assertTrue(all(item["finding"] == "Authenticated encryption adoption" for item in aes))

    def test_multiline_docstring_does_not_create_crypto_findings(self):
        source = '''"""Documentation mentioning RSA, DES, MD5 and TLSv1.0.\nMore text about ML-KEM-768.\n"""\nvalue = 1\n'''
        findings = scan_file("sample.py", source)
        self.assertEqual(findings, [])

    def test_fstring_literals_do_not_create_pqc_token_evidence(self):
        from scanner.crypto_detector import _remove_python_comments, _mask_strings
        source = 'print(f"ML-KEM-768 demonstration {len(ciphertext)}")\n'
        masked = _mask_strings(_remove_python_comments(source), True)
        self.assertNotIn("ML-KEM-768", masked)
        self.assertIn("len(ciphertext)", masked)

    def test_modern_digest_is_informational(self):
        findings = scan_file("sample.py", "import hashlib\nvalue = hashlib.sha256(b'x')\n")
        digest = [item for item in findings if item["algorithm"] == "SHA-256"]
        self.assertEqual(len(digest), 1)
        self.assertEqual(digest[0]["severity"], "INFO")


class MigrationSafetyTests(unittest.TestCase):
    def test_safe_config_upgrades_and_secret_externalization(self):
        files = {
            "config.js": (
                b'const algorithm = "AES-256-CBC";\n'
                b'const hash = "MD5";\n'
                b'const tlsVersion = "TLSv1.0";\n'
                b'const API_KEY = "DEMO_SECRET_VALUE_12345";\n'
            )
        }
        output, report = migrate_files(files, "automatic")
        text = output["config.js"].decode()
        self.assertIn('"AES-256-GCM"', text)
        self.assertIn('"SHA-256"', text)
        self.assertIn('"TLSv1.3"', text)
        self.assertIn("process.env.API_KEY", text)
        self.assertNotIn("DEMO_SECRET_VALUE_12345", text)
        self.assertTrue(any(x["rule"] == "JS_SECRET_TO_ENV" for x in report["automatic_changes"]))

    def test_python_secret_migration_preserves_future_import_order(self):
        files = {"main.py": b"\"\"\"module docs\"\"\"\nfrom __future__ import annotations\nAPI_KEY = 'DEMO_SECRET_VALUE_12345'\n"}
        output, _ = migrate_files(files, "automatic")
        text = output["main.py"].decode()
        self.assertLess(text.index("from __future__ import annotations"), text.index("import os"))
        self.assertIn("os.environ.get('API_KEY')", text)

    def test_password_md5_is_not_replaced_with_sha256(self):
        files = {"main.py": b"import hashlib\npassword_hash = hashlib.md5(b'password')\n"}
        output, report = migrate_files(files, "automatic")
        self.assertIn("hashlib.md5", output["main.py"].decode())
        self.assertTrue(any(x["category"] == "Password storage" for x in report["manual_review_items"]))

    def test_python_sha1_and_secret_migration(self):
        files = {"security.py": b"import hashlib\nsignature_hash = hashlib.sha1(b'data')\nAPI_KEY = 'DEMO_SECRET_VALUE_12345'\n"}
        output, report = migrate_files(files, "automatic")
        text = output["security.py"].decode()
        self.assertIn("hashlib.sha256", text)
        self.assertIn("import os", text)
        self.assertIn("os.environ.get('API_KEY')", text)
        self.assertNotIn("DEMO_SECRET_VALUE_12345", text)


class ComparisonClassificationTests(unittest.TestCase):
    def test_info_api_reference_is_not_actionable_security_finding(self):
        item = {"algorithm": "Cryptographic API", "severity": "INFO"}
        self.assertTrue(_is_informational_inventory(item))

    def test_aes_gcm_and_sha256_adoptions_are_not_vulnerabilities(self):
        aes = {"algorithm": "AES", "finding": "Authenticated encryption adoption", "severity": "INFO"}
        sha = {"algorithm": "SHA-256", "finding": "Modern digest adoption", "severity": "INFO"}
        self.assertTrue(_is_modern_algorithm_adoption(aes))
        self.assertTrue(_is_modern_algorithm_adoption(sha))


if __name__ == "__main__":
    unittest.main()


class NonPythonCommentHandlingTests(unittest.TestCase):
    def test_block_comments_do_not_create_crypto_findings(self):
        source = "/* RSA, ECC, MD5, and DES must not be reported */\nconst status = 'ready';\n"
        self.assertEqual(scan_file("sample.js", source), [])

    def test_comment_markers_inside_strings_are_not_removed(self):
        source = 'const endpoint = "https://example.invalid/api";\nconst algorithm = "AES-256-GCM";\n'
        findings = scan_file("sample.js", source)
        self.assertTrue(any(item["algorithm"] == "AES" for item in findings))

    def test_multiline_block_comment_preserves_following_line_numbers(self):
        source = "/* first line\nRSA in comment\n*/\nconst algorithm = \"RSA\";\n"
        findings = scan_file("sample.js", source)
        rsa = [item for item in findings if item["algorithm"] == "RSA"]
        self.assertEqual(len(rsa), 1)
        self.assertEqual(rsa[0]["line_number"], 4)

    def test_json_cryptographic_key_is_detected_but_description_is_not(self):
        from scanner.crypto_detector import scan_file
        config = '{\n  "algorithm": "RSA"\n}\n'
        description = '{\n  "description": "RSA is discussed here"\n}\n'
        self.assertTrue(any(item["algorithm"] == "RSA" for item in scan_file("config.json", config)))
        self.assertEqual(scan_file("notes.json", description), [])

    def test_typescript_and_go_algorithm_assignments_are_detected(self):
        from scanner.crypto_detector import scan_file
        ts = 'const algorithm: string = "ECDH";\n'
        go = 'algorithm := "SHA-1"\n'
        self.assertTrue(any(item["algorithm"] == "ECC" for item in scan_file("security.ts", ts)))
        self.assertTrue(any(item["algorithm"] == "SHA-1" for item in scan_file("security.go", go)))

    def test_xml_comments_are_ignored(self):
        from scanner.crypto_detector import scan_file
        source = '<!-- <algorithm>RSA</algorithm> -->\n<description>no active crypto setting</description>\n'
        self.assertEqual(scan_file("notes.xml", source), [])

    def test_slash_separated_aes_ecb_mode_is_flagged(self):
        from scanner.crypto_detector import scan_file
        source = 'String cipher = "AES/ECB/PKCS5Padding";\n'
        results = scan_file("Cipher.java", source)
        self.assertTrue(any(item["algorithm"] == "Weak Configuration" for item in results))

    def test_java_cipher_api_algorithm_argument_is_detected(self):
        from scanner.crypto_detector import scan_file
        source = 'Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        findings = scan_file("Cipher.java", source)
        self.assertTrue(any(item["algorithm"] == "AES" for item in findings))
        self.assertTrue(any(item["algorithm"] == "Weak Configuration" for item in findings))

    def test_node_cipher_api_algorithm_argument_is_detected(self):
        from scanner.crypto_detector import scan_file
        source = 'const cipher = createCipheriv("aes-256-cbc", key, iv);\n'
        findings = scan_file("cipher.js", source)
        self.assertTrue(any(item["algorithm"] == "AES" for item in findings))
        self.assertTrue(any(item["algorithm"] == "Weak Configuration" for item in findings))

    def test_python_docstring_is_not_treated_as_config_or_api_usage(self):
        from scanner.crypto_detector import scan_file
        source = '''"""Example only: algorithm = RSA; Cipher.getInstance("AES/ECB")"""\nprint("ready")\n'''
        self.assertEqual(scan_file("notes.py", source), [])

    def test_python_configuration_assignment_is_detected_outside_docstrings(self):
        from scanner.crypto_detector import scan_file
        source = '''"""algorithm = RSA (documentation only)"""\nalgorithm = "RSA"\n'''
        findings = scan_file("config.py", source)
        self.assertTrue(any(item["algorithm"] == "RSA" and item["line_number"] == 2 for item in findings))

    def test_api_call_inside_javascript_string_is_not_detected(self):
        from scanner.crypto_detector import scan_file
        source = 'const note = "createCipheriv(\\"aes-256-cbc\\")";\n'
        self.assertEqual(scan_file("note.js", source), [])

    def test_environment_secret_is_detected_but_runtime_reference_is_not(self):
        from scanner.crypto_detector import scan_file
        literal = 'API_KEY=DEMO_SECRET_VALUE_12345\n'
        reference = 'API_KEY=os.environ.get("API_KEY")\n'
        self.assertTrue(any(item["algorithm"] == "Hardcoded Secret" for item in scan_file(".env", literal)))
        self.assertFalse(any(item["algorithm"] == "Hardcoded Secret" for item in scan_file(".env", reference)))

    def test_environment_secret_is_detected_but_runtime_reference_is_not(self):
        from scanner.crypto_detector import scan_file
        literal = 'API_KEY=DEMO_SECRET_VALUE_12345\n'
        reference = 'API_KEY=os.environ.get("API_KEY")\n'
        self.assertTrue(any(item["algorithm"] == "Hardcoded Secret" for item in scan_file("config.env", literal)))
        self.assertFalse(any(item["algorithm"] == "Hardcoded Secret" for item in scan_file("config.env", reference)))
