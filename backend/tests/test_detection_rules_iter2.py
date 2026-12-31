"""Rules added after the second held-out set had been scored: target-typed `new`, masked constants, YAML protocol lists, ..."""
import pytest

from scanner.crypto_detector import scan_file


def weak(name, source):
    return sorted({f["line_number"] for f in scan_file(name, source) if f.get("is_weak")})


CS = "using System.Security.Cryptography;\nusing System.Security.Authentication;\nclass A {\n  RSACryptoServiceProvider field;\n  void M() {\n%s\n  }\n}\n"
PY = "from OpenSSL import SSL, crypto\nimport ssl, hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
SSL = "ssl:\n  protocols: "
ELB = """Resources:
  Balancer:
    Type: AWS::ElasticLoadBalancing::LoadBalancer
    Properties:
      Listeners:
        - Protocol: HTTPS
          PolicyNames: [p]
      Policies:
        - PolicyName: p
          PolicyType: SSLNegotiationPolicyType
          Attributes:
            - Name: Reference-Security-Policy
              Value: %s
"""


@pytest.mark.parametrize("name, source, lines", [
    ("a.cs", CS % "    DESCryptoServiceProvider d = new();", [6]),
    ("a.cs", CS % "    field = new(1024);", [6]),
    ("a.cs", CS % "    field = new(3072);", []),
    ("a.cs", CS % "    bool ok = HMACMD5.Verify(k, d, h);", [6]),
    ("a.cs", CS % "    var p = SslProtocols.Tls;", [6]),
    ("a.cs", CS % "    if (p != SslProtocols.Tls) { }", []),
    ("a.cs", CS % "    var p = ~SslProtocols.Tls;", []),
    ("A.java", "class A { Object a = new NullCipher(); Object b = new Md5PasswordEncoder(); }", [1]),
    ("a.php", "<?php\n$a = openssl_encrypt($d, key: $k, cipher_algo: 'rc4');\n$b = openssl_encrypt($d, key: $k, cipher_algo: 'aes-256-gcm');", [2]),
    ("a.php", "<?php\n$a = hash('haval160,3', $d);", [2]),
    ("a.py", PY + "print 'legacy'\nh = hashlib.md5('x')\nn = 10L\n", [5]),
    ("a.py", PY + "c = SSL.Context(SSL.TLS_METHOD)\n", [4]),
    ("a.py", PY + "c = SSL.Context(SSL.TLS_METHOD)\nc.set_min_proto_version(SSL.TLS1_2_VERSION)\n", []),
    ("a.py", PY + "c = SSL.Context(SSL.TLS_METHOD)\nc.set_options(SSL.OP_NO_TLSv1 | SSL.OP_NO_TLSv1_1)\n", []),
    ("a.py", PY + "c = SSL.Context(SSL.TLS_METHOD)\nc.set_options(SSL.OP_NO_TLSv1)\n", [4]),
    ("a.py", PY + "k = crypto.PKey()\nk.generate_key(crypto.TYPE_RSA, 1024)\n", [5]),
    ("a.py", PY + "k = rsa.generate_private_key(public_exponent=3, key_size=3072)\n", [4]),
    ("a.py", PY + "k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n", []),
    ("a.py", PY + "c = ssl.create_default_context()\nc.set_ciphers('DEFAULT@SECLEVEL=0:ECDH+AESGCM')\nc.set_ciphers('ECDH+3DES')\nc.set_ciphers('ECDH+AESGCM')\n", [5, 6]),
    ("settings.py", "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n", [1]),
    ("settings.py", "PASSWORD_HASHERS = ['django.contrib.auth.hashers.Argon2PasswordHasher', 'django.contrib.auth.hashers.MD5PasswordHasher']\n", []),
    ("a.yaml", SSL + "[TLSv1.1, TLSv1.2]\n", [2]), ("a.yaml", SSL + "TLSv1.2\n", []), ("a.yaml", SSL + "\n    - TLSv1.1\n    - TLSv1.2\n", [3]),
    ("a.yaml", ELB % "ELBSecurityPolicy-2016-08", [13]), ("a.yaml", ELB % "ELBSecurityPolicy-TLS13-1-2-2021-06", []),
    ("a.yaml", "Resources:\n  B:\n    Type: AWS::ElasticLoadBalancing::LoadBalancer\n    Properties:\n      Listeners:\n        - Protocol: SSL\n", [6]),
    ("a.yaml", "Resources:\n  D:\n    Type: AWS::OpenSearchService::Domain\n", [3]),
    # found by the third set and by the executed configurations; added after both had been scored
    ("a.rb", "c = Crypt::Blowfish.new(key)\nd = RC4.new(key)\ne = Blowfish.find(1)\n", [1, 2]),
    ("app.ini", "[server]\nSSL_CIPHER_SUITES = ecdhe_rsa_with_aes_128_gcm_sha256,rsa_with_3des_ede_cbc_sha\n", [2]),
    ("app.ini", "[server]\nSSL_CIPHER_SUITES = ecdhe_rsa_with_aes_128_gcm_sha256\n", []),
    ("a.env", "NODE_OPTIONS=--tls-min-v1.1\n", [1]), ("a.env", "NODE_OPTIONS=--tls-min-v1.2 --tls-cipher-list=ECDHE+AESGCM\n", []),
    # a version that is only named: seen in curl
    ("a.c", "#define CURL_SSLVERSION_SSLv3 3\nvoid f(long v, void *c) {\n  switch(v) {\n  case CURL_SSLVERSION_TLSv1_1:\n    g();\n  case CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_TLSv1_0:\n    v = CURL_SSLVERSION_TLSv1_0;\n  }\n}\n", [7]),
    ("a.go", "package a\nimport \"crypto/tls\"\nfunc f(v uint16) uint16 {\n\tswitch v {\n\tcase tls.VersionTLS10, tls.VersionTLS11:\n\t\treturn 1\n\t}\n\treturn tls.VersionTLS10\n}\n", [8]),
    ("a.cs", CS % "    switch (p) { case SslProtocols.Tls: return; }\n    p = SslProtocols.Tls;", [7]),
    ("a.php", "<?php\nswitch ($v) {\n case CURL_SSLVERSION_TLSv1_0:\n  curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);\n}\n", [4]),
    ("a.c", "#ifdef TLS1_1_VERSION\nint a(int v) { if(v <= CURL_SSLVERSION_TLSv1_0) return 0; return TLS1_1_VERSION; }\n#endif\n", [2]),
])
def test_rule(name, source, lines):
    assert weak(name, source) == lines
