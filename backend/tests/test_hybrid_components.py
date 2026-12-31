"""Classical halves of hybrids are credited only when they are used together with the post-quantum half."""
from scanner.crypto_detector import scan_file

HEAD = "from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa\nfrom cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nfrom cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"


def kinds(source, name="a.py"):
    return [(f["line_number"], f["evidence_kind"] == "hybrid_component", f["quantum_vulnerable"]) for f in scan_file(name, source) if f["algorithm"] == "ECC"]


def test_both_in_one_function():
    assert kinds(HEAD + "def start():\n    a = X25519PrivateKey.generate()\n    b = mlkem.MLKEM768PrivateKey.generate()\n    return a, b\n") == [(5, True, False)]


def test_alternatives_are_not_credited():
    assert kinds(HEAD + "def start(pq):\n    if pq:\n        return mlkem.MLKEM768PrivateKey.generate()\n    else:\n        return X25519PrivateKey.generate()\n") == [(8, False, True)]
    assert kinds(HEAD + "def start(pq):\n    if pq:\n        return mlkem.MLKEM768PrivateKey.generate()\n    return X25519PrivateKey.generate()\n") == [(7, False, True)]


def test_separate_functions_and_classes_are_not_credited():
    assert kinds(HEAD + "def new():\n    return mlkem.MLKEM768PrivateKey.generate()\ndef old():\n    return X25519PrivateKey.generate()\n") == [(7, False, True)]
    source = HEAD + "class H:\n    def start(self):\n        self.a = X25519PrivateKey.generate()\n        self.b = mlkem.MLKEM768PrivateKey.generate()\n    def again(self):\n        self.a = X25519PrivateKey.generate()\nclass Old:\n    def start(self):\n        self.a = X25519PrivateKey.generate()\n"
    assert kinds(source) == [(6, True, False), (9, True, False), (12, False, True)]


def test_signature_does_not_cover_key_exchange():
    assert kinds(HEAD + "def start():\n    a = X25519PrivateKey.generate()\n    b = mldsa.MLDSA44PrivateKey.generate()\n    return a, b\n") == [(5, False, True)]
    assert kinds(HEAD + "def start():\n    a = Ed25519PrivateKey.generate()\n    b = mldsa.MLDSA44PrivateKey.generate()\n    return a, b\n") == [(5, True, False)]


def test_go():
    go = 'package p\nimport ("crypto/ecdh"; "crypto/mlkem"; "crypto/rand")\nfunc both() {\n\ta, _ := ecdh.X25519().GenerateKey(rand.Reader)\n\tb, _ := mlkem.GenerateKey768()\n\t_, _ = a, b\n}\nfunc old() {\n\ta, _ := ecdh.X25519().GenerateKey(rand.Reader)\n\t_ = a\n}\nfunc either(pq bool) {\n\tif pq {\n\t\tmlkem.GenerateKey768()\n\t} else {\n\t\tecdh.X25519().GenerateKey(rand.Reader)\n\t}\n}\n'
    assert kinds(go, "a.go") == [(4, True, False), (9, False, True), (16, False, True)]


def test_not_counted_as_exposure():
    from assessment.scoring import calculate_readiness_metrics
    found = scan_file("a.py", HEAD + "def start():\n    a = X25519PrivateKey.generate()\n    b = mlkem.MLKEM768PrivateKey.generate()\n    return a, b\n")
    assert calculate_readiness_metrics([{"algorithm": "ECC"}], found)["readiness_score"] == 100
