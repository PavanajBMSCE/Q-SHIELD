"""Language-independent cryptographic API analysis over the Q-SHIELD IR.

Steps: (1) resolve callee names through imports, (2) resolve algorithm and
key-size arguments with bounded constant propagation (locals, fields,
constants, parameters via call sites, ternaries, concatenation, property files
and cross-file constants), (3) match an API knowledge base, (4) apply the
standards-referenced policy of `scanner.algorithms`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from scanner.algorithms import (MODERN_HASH, PQC, QUANTUM_VULNERABLE, WEAK_HASH, Asset, cipher_suite, classify, curve_bits, legacy_tls, with_key_bits)
from scanner.config_rules import ELB_POLICY, weak_cipher_list
from scanner.ir import Call, Expr, Module, parse

MAX_DEPTH = 7
MAX_VALUES = 8


@dataclass
class Detection:
    line: int
    family: str
    asset: Asset
    usage: str
    evidence: str                       # api_argument | api_symbol | key_size | tls_configuration | name_heuristic
    confidence: str = "HIGH"            # HIGH literal/type at call, MEDIUM propagated or heuristic
    trace: list = field(default_factory=list)
    start_line: int = 0                 # first line of the enclosing call; `line` is the algorithm argument


@dataclass
class Operation:
    """One cryptographic API call site, including calls whose algorithm could not be resolved."""
    line: int
    end_line: int
    scope: str
    callee: str
    role: str                           # digest | cipher | asymmetric | kdf | tls | any
    assets: list                        # Asset values; empty when unresolved
    context: tuple                      # names of the other library calls in the enclosing function
    index: int = 0


@dataclass
class ProjectContext:
    properties: dict = field(default_factory=dict)       # key -> set(values)
    constants: dict = field(default_factory=dict)        # "Class.NAME" or "NAME" -> set(values)


class Value:
    __slots__ = ("kind", "value", "line", "propagated")

    def __init__(self, kind, value, line, propagated=False):
        self.kind, self.value, self.line, self.propagated = kind, value, line, propagated


_CASE = re.compile(r"\.(?:toUpperCase|toLowerCase|trim|toString|intern|strip|lower|upper|downcase|upcase|to_s|to_sym|encode|ToUpper|ToLower|Trim|valueOf)$")
_PROPERTY = re.compile(r"(?:getProperty|getString|getInitParameter|getenv|environ\.get|\.get|GetValue|config)$")


class Resolver:
    def __init__(self, module: Module, ctx: ProjectContext):
        self.m, self.ctx = module, ctx
        self.sites = {}
        for c in module.calls:
            simple = c.name.split(".")[-1]
            if simple in ("new", "<init>"):
                simple = c.name.split(".")[-2] if "." in c.name else simple
            self.sites.setdefault(simple, []).append(c)

    def qualify(self, name):
        head, dot, rest = name.partition(".")
        if head.endswith("()"):
            return name
        target = self.m.imports.get(head)
        return f"{target}{dot}{rest}" if target and target != head else name

    def resolve(self, e: Expr | None, scope="", pos=10**12, depth=0, seen=frozenset()) -> list[Value]:
        if e is None or depth > MAX_DEPTH:
            return []
        prop = depth > 0
        k = e.kind
        if k == "str": return [Value("str", e.value, e.line, prop)]
        if k == "num": return [Value("num", e.value, e.line, prop)]
        if k in ("either", "list"):
            return [v for x in e.items[:24] for v in self.resolve(x, scope, pos, depth + 1, seen)][:24]
        if k == "dict":
            return [Value("dict", dict((a, b) for a, b in e.items if a), e.line, prop)]
        if k == "concat":
            out = [""]
            for x in e.items:
                vals = [v for v in self.resolve(x, scope, pos, depth + 1, seen) if v.kind in ("str", "num")]
                if not vals:
                    out = [o + "\0" for o in out]
                    continue
                out = [o + str(v.value) for o in out for v in vals][:MAX_VALUES]
            # 'sha' + bits with unknown bits names no digest; a bare "SHA" would read as SHA-1.
            out = [o for o in (re.sub(r"(?i)(?:hmac-?)?sha[-_]?\0|\0", "", o) for o in out) if o]
            return [Value("str", o, e.line, True) for o in out]
        if k == "index":
            idx = self.resolve(e.items[1], scope, pos, depth + 1, seen)
            base = e.items[0]
            if idx and idx[0].kind == "num" and base.kind == "name":
                for a in self._assignments(base.value, scope, pos):
                    if a.value.kind == "list" and 0 <= idx[0].value < len(a.value.items):
                        return self.resolve(a.value.items[idx[0].value], scope, pos, depth + 1, seen)
            return self.resolve(base, scope, pos, depth + 1, seen)
        if k == "call":
            return self._call(e, scope, pos, depth, seen)
        if k == "name":
            return self._name(e, scope, pos, depth, seen)
        return []

    def _call(self, e, scope, pos, depth, seen):
        name = str(e.value)
        pos_args = [a for a in e.items if isinstance(a, Expr)]
        if _CASE.search(name) and not pos_args or name in ("String.valueOf", "str", "String"):
            if pos_args:
                return self.resolve(pos_args[0], scope, pos, depth + 1, seen)
            return self._name(Expr("name", _CASE.sub("", name), e.line, e.pos), scope, pos, depth + 1, seen)
        if _PROPERTY.search(name) and pos_args:
            keys = [v.value for v in self.resolve(pos_args[0], scope, pos, depth + 1, seen) if v.kind == "str"]
            found = [Value("str", v, e.line, True) for key in keys for v in sorted(self.ctx.properties.get(key, ()))]
            if found:
                return found
            if len(pos_args) > 1:
                return self.resolve(pos_args[1], scope, pos, depth + 1, seen)
        # A same-file helper returning a constant is approximated by its recorded return assignments.
        q = self.qualify(name.removeprefix("new "))
        return [Value("obj", ("new " if name.startswith("new ") else "") + q, e.line, depth > 0)]

    def _assignments(self, name, scope, pos):
        cands = self.m.assigns.get(name, []) or self.m.assigns.get(name.split(".")[-1], []) if "." not in name or name.split(".")[0] in ("self", "this") else self.m.assigns.get(name, [])
        if not cands:
            return []
        local = [a for a in cands if a.scope == scope and scope]
        if local:
            before = sorted((a for a in local if a.pos < pos), key=lambda a: a.pos)
            out = []
            for a in reversed(before):              # last writes win; conditional writes accumulate
                out.append(a)
                if a.depth == 0:
                    break
            return out
        outer = [a for a in cands if scope.startswith(a.scope)] or cands
        return outer[-4:]

    def _name(self, e, scope, pos, depth, seen):
        name = str(e.value).removeprefix("self.")
        key = (name, scope)
        if not name or key in seen:
            return []
        seen = seen | {key}
        out = []
        assigns = self._assignments(name, scope, pos)
        param = self.m.params.get((scope, name))
        strong_local = any(a.scope == scope and a.depth == 0 for a in assigns)
        if param is not None and not strong_local:
            fn_scope = scope.split("/")
            simple = fn_scope[-1].split(".")[-1]
            if simple in ("constructor", "__init__", "__construct", "initialize") and len(fn_scope) > 1:
                simple = fn_scope[-2]
            for site in self.sites.get(simple, [])[:24]:
                arg = site.kwargs.get(name) or (site.args[param] if param < len(site.args) else None)
                if arg is not None:
                    out += self.resolve(arg, site.scope, site.pos, depth + 1, seen)
        for a in assigns:
            out += self.resolve(a.value, a.scope, a.pos, depth + 1, seen)
        for v in out:
            v.propagated = True
        if out:
            return out[:MAX_VALUES * 3]
        q = self.qualify(name)
        for k in (q, name, ".".join(name.split(".")[-2:])):
            if k in self.ctx.constants and len(self.ctx.constants[k]) <= 3:
                return [Value("str", v, e.line, True) for v in sorted(self.ctx.constants[k])]
        return [Value("sym", q, e.line, depth > 0)]


# ------------------------------------------------------------------ API knowledge base
# Algorithm named by argument N (or keyword) of the call; "kind" selects argument-specific policy.
_ARG = [
    # Java / JCA
    (re.compile(r"(?:^|\.)Cipher\.getInstance$"), 0, (), "jca_cipher"),
    (re.compile(r"(?:^|\.)(?:MessageDigest|Mac|KeyGenerator|KeyPairGenerator|KeyFactory|SecretKeyFactory|Signature|KeyAgreement|KEM|KDF|"
                r"AlgorithmParameters|AlgorithmParameterGenerator)\.getInstance$"), 0, (), ""),
    (re.compile(r"(?:^|\.)(?:SSLContext\.getInstance|setEnabledProtocols|setProtocols?|tlsVersions)$"), 0, (), "tls"),
    (re.compile(r"(?:^|\.)DigestUtils\.getDigest$|^HashAlgorithm\.Create$|(?:^|\.)(?:SymmetricAlgorithm|AsymmetricAlgorithm|KeyedHashAlgorithm|HMAC)\.Create$|CryptoConfig\.CreateFromName$"), 0, (), ""),
    # Node.js / WebCrypto / jose
    (re.compile(r"(?:^|\.)(?:createHash|createHmac|createCipheriv|createDecipheriv|createCipher|createDecipher|createSign|createVerify|"
                r"generateKeyPairSync|generateKeyPair|createECDH|getDiffieHellman)$"), 0, (), "node"),
    (re.compile(r"(?:^|\.)subtle\.(?:encrypt|decrypt|digest|sign|verify|generateKey|deriveKey|deriveBits)$"), 0, ("name", "hash"), ""),
    (re.compile(r"(?:^|\.)subtle\.importKey$"), 2, ("name", "hash"), ""),
    (re.compile(r"(?:^|\.)forge\.cipher\.create(?:Cipher|Decipher)$"), 0, (), ""),
    # Python
    (re.compile(r"(?:^|\.)django\.contrib\.auth\.hashers\.make_password$"), 2, ("hasher",), ""),
    (re.compile(r"(?:^|\.)werkzeug\.security\.generate_password_hash$"), 1, ("method",), ""),
    (re.compile(r"^hashlib\.new$|^hashlib\.file_digest$|^hashlib\.pbkdf2_hmac$"), 0, ("name", "hash_name"), "py_hash"),
    (re.compile(r"^hmac\.(?:new|digest)$"), 2, ("digestmod", "digest"), "hmac"),
    (re.compile(r"(?:^|\.)(?:jwt|jws|jose\.jwt|jose\.jws)\.encode$"), 2, ("algorithm",), ""),
    (re.compile(r"(?:^|\.)(?:jwt|jws|jose\.jwt|jose\.jws)\.decode$"), 2, ("algorithms", "algorithm"), ""),
    # Ruby
    (re.compile(r"OpenSSL\.Cipher(?:\.Cipher)?\.new$|OpenSSL\.Digest\.new$|OpenSSL\.Digest\.Digest\.new$|OpenSSL\.HMAC\.(?:digest|hexdigest|new)$|OpenSSL\.Digest\.digest$"), 0, (), ""),
    (re.compile(r"OpenSSL\.PKey\.EC(?:\.new|\.generate)$"), 0, (), "curve"),
    (re.compile(r"OpenSSL\.PKey\.generate_key$"), 0, (), ""),
    # Curves named by a string (.NET, Bouncy Castle, JCA, Node.js)
    (re.compile(r"(?:^|\.)(?:ECCurve\.CreateFromFriendlyName|\w*NamedCurves\.[Gg]etByName|ECNamedCurveTable\.(?:[Gg]etByName|getParameterSpec)|ECUtil\.getNamedCurveByName|ECGenParameterSpec)$"), 0, (), "curve"),
    # PHP
    (re.compile(r"^(?:hash|hash_hmac|hash_file|hash_init|hash_pbkdf2|mcrypt_encrypt|mcrypt_decrypt|mcrypt_module_open|mhash)$"), 0, ("algo", "cipher"), "php"),
    (re.compile(r"^(?:openssl_encrypt|openssl_decrypt|openssl_digest)$"), 1, ("cipher_algo", "method", "digest_algo"), "php"),
    (re.compile(r"^openssl_(?:sign|verify)$"), 3, ("algorithm",), "php"),
    (re.compile(r"^openssl_seal$"), 4, (), "php"),
    # C / C++
    (re.compile(r"^(?:EVP_get_digestbyname|EVP_get_cipherbyname|EVP_PKEY_CTX_new_from_name|OBJ_txt2nid)$"), 0, (), "c"),
    (re.compile(r"^(?:EVP_MD_fetch|EVP_CIPHER_fetch|EVP_KEM_fetch|EVP_SIGNATURE_fetch|EVP_KEYEXCH_fetch|EVP_MAC_fetch|EVP_PKEY_CTX_new_from_name)$"), 1, (), "c"),
    (re.compile(r"^(?:EVP_PKEY_Q_keygen)$"), 2, (), "c"),
    (re.compile(r"^(?:SSL_CTX_set_cipher_list|SSL_set_cipher_list|SSL_CTX_set_ciphersuites)$"), 1, (), "suites"),
    (re.compile(r"(?:^|\.)(?:set_ciphers|set_cipher_list|create_urllib3_context)$"), 0, ("ciphers", "cipher_list"), "suites"),
    (re.compile(r"^(?:gcry_md_hash_buffer|gcry_cipher_open|gcry_md_open|CCCrypt|CryptCreateHash|CryptDeriveKey|CryptGenKey|BCryptOpenAlgorithmProvider|"
                r"EVP_PKEY_CTX_new_id|EC_KEY_new_by_curve_name|EVP_PKEY_CTX_set_ec_paramgen_curve_nid|psa_hash_compute|psa_hash_setup|mbedtls_md_info_from_type|mbedtls_cipher_info_from_type)$"), None, (), "symbols"),
]
_KEY_SPEC = re.compile(r"(?:^|\.)SecretKeySpec$")

# Key-size carrying calls: regex, argument index, keywords, family (None = receiver's algorithm)
_BITS = [
    (re.compile(r"rsa\.generate_private_key$"), 1, ("key_size",), "RSA"),
    (re.compile(r"dsa\.(?:generate_private_key|generate_parameters)$"), 0, ("key_size",), "DSA"),
    (re.compile(r"dh\.generate_parameters$"), 1, ("key_size",), "DH"),
    (re.compile(r"(?:Crypto|Cryptodome)\.PublicKey\.(RSA|DSA)\.generate$"), 0, ("bits",), None), (re.compile(r"(?:Crypto|Cryptodome)\.PublicKey\.ElGamal\.generate$"), 0, ("bits",), "DH"),
    (re.compile(r"(?:^|/|\.)rsa\.Generate(?:MultiPrime)?Key$"), 1, (), "RSA"),
    (re.compile(r"OpenSSL\.PKey\.(RSA|DSA|DH)\.(?:new|generate)$"), 0, (), None),
    (re.compile(r"^RSA_generate_key(?:_ex)?$"), None, (), "RSA"), (re.compile(r"^EVP_PKEY_CTX_set_rsa_keygen_bits$"), 1, (), "RSA"),
    (re.compile(r"^(?:DSA_generate_parameters(?:_ex)?)$"), None, (), "DSA"), (re.compile(r"^DH_generate_parameters(?:_ex)?$"), None, (), "DH"),
    (re.compile(r"(?:^|\.)(RSA|DSA)\.Create$"), 0, (), None),
    (re.compile(r"(?:^|\.)(RSA|DSA)(?:CryptoServiceProvider|Cng|Managed|OpenSsl)$"), 0, (), None),
    (re.compile(r"(?:^|\.)(?:RsaKeyGenerationParameters|RSAKeyGenerationParameters)$"), 2, (), "RSA"),
    (re.compile(r"(?:^|\.)RSAKeyGenParameterSpec$"), 0, (), "RSA"),
    (re.compile(r"(?:^|\.)(?:ECDsa|ECDiffieHellman)Cng$"), 0, (), "ECC"),
    (re.compile(r"(?:^|\.)createDiffieHellman$"), 0, (), "DH"),
    (re.compile(r"(?:^|\.)NewKeyFromSeed$"), None, (), "ECC"),
]

# API symbols (types, functions, constants) that name the algorithm themselves.
_GO_PKG = {"crypto/md5": "MD5", "crypto/sha1": "SHA1", "crypto/des": "DES", "crypto/rc4": "RC4", "crypto/rsa": "RSA", "crypto/ecdsa": "ECDSA", "crypto/ecdh": "ECDH",
           "crypto/ed25519": "ED25519", "crypto/elliptic": "EC", "crypto/dsa": "DSA", "crypto/aes": "AES", "crypto/sha256": "SHA256", "crypto/sha512": "SHA512",
           "crypto/sha3": "SHA3-256", "crypto/mlkem": "ML-KEM", "crypto/mldsa": "ML-DSA", "crypto/hkdf": "HKDF", "crypto/pbkdf2": "PBKDF2",
           "golang.org/x/crypto/md4": "MD4", "golang.org/x/crypto/ripemd160": "RIPEMD160", "golang.org/x/crypto/blowfish": "BLOWFISH", "golang.org/x/crypto/cast5": "CAST5",
           "golang.org/x/crypto/chacha20poly1305": "CHACHA20", "golang.org/x/crypto/chacha20": "CHACHA20", "golang.org/x/crypto/curve25519": "X25519",
           "golang.org/x/crypto/sha3": "SHA3-256", "golang.org/x/crypto/ed25519": "ED25519", "golang.org/x/crypto/bcrypt": "BCRYPT", "golang.org/x/crypto/scrypt": "SCRYPT",
           "golang.org/x/crypto/argon2": "ARGON2ID", "golang.org/x/crypto/pbkdf2": "PBKDF2", "golang.org/x/crypto/hkdf": "HKDF"}
_GO_FUNC = re.compile(r"^(?:New\w*|Sum\w*|Generate\w*|Sign\w*|Verify\w*|Encrypt\w*|Decrypt\w*|P\d{3}|X25519|Key|IDKey|Extract|Expand|CompareHashAndPassword|ScalarMult|ScalarBaseMult|Encapsulate|Parse\w*)$")
_PY_PREFIX = re.compile(r"^(?:hashlib|Crypto|Cryptodome|cryptography|nacl|ecdsa|rsa|jwt|ssl|OpenSSL|passlib|M2Crypto|pyDes|argon2|bcrypt)\b")
_PY_HASHLIB = re.compile(r"^hashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|shake_\d+|scrypt)$")
_PY_PYCA = re.compile(r"^cryptography\.(?:hazmat\.(?:primitives|decrepit)\.(?:ciphers\.)?(?:hashes|algorithms|aead|asymmetric|kdf|ciphers|cmac|poly1305|serialization|hmac|keywrap)(?:\.[\w.]+)?|fernet\.\w+)")
_PY_DOME = re.compile(r"^(?:Crypto|Cryptodome)\.(?:Hash|Cipher|Signature|PublicKey|Protocol\.KDF|Protocol\.DH)\.")
_BC_SUFFIX = re.compile(r"(?:Fast|Light|Native|Bouncy)?(?:Engine|Digest|DigestSigner|Signer|KeyPairGenerator|KeyGenerator|KeyGenerationParameters|ParametersGenerator|BlockCipher|"
                        r"BasicAgreement|Agreement|KEMGenerator|KEMExtractor|Managed|CryptoServiceProvider|Cng|BytesGenerator|Verifier|Encapsulator|Decapsulator|Holder|Service|Wrapper|Encoding|"
                        r"PrivateKey|PublicKey|Provider|Cipher|Hasher|Hash|Key|OpenSsl)$")
_CS_TYPES = re.compile(r"^(?:System\.Security\.Cryptography\.)?(?:HMAC)?(?:MD5|SHA1|SHA256|SHA384|SHA512|RIPEMD160|DES|TripleDES|RC2|Aes|AesGcm|AesCcm|AesManaged|Rijndael|RijndaelManaged|RSA|DSA|ECDsa|ECDiffieHellman|ChaCha20Poly1305|MLKem|MLDsa|SlhDsa)"
                       r"(?:CryptoServiceProvider|Managed|Cng|OpenSsl)?(?:\.(?:Create|HashData|HashDataAsync|TryHashData|Verify|VerifyAsync|GenerateKey))?$")
_COMMONS = re.compile(r"(?:^|\.)(?:DigestUtils|HmacUtils|Hashing|Digests)\.(?:get|new)?((?:hmac)?(?:md2|md5|sha3|sha512|sha384|sha256|sha224|sha1|sha)\w*?)(?:Hex|Digest|Digester|Bytes)*$", re.I)
_CRYPTOJS = re.compile(r"(?:^|\.)(?:CryptoJS|crypto-js|cryptojs)(?:[./](?:algo|lib))?[./]?(Hmac)?(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160|DES|TripleDES|AES|RC4|RC4Drop|Rabbit|Blowfish)(?:\.(?:encrypt|decrypt|create))?$", re.I)
_JS_PKG = {"md5": "MD5", "js-md5": "MD5", "blueimp-md5": "MD5", "spark-md5": "MD5", "sha1": "SHA1", "js-sha1": "SHA1", "js-sha256": "SHA256", "bcrypt": "BCRYPT", "bcryptjs": "BCRYPT",
           "argon2": "ARGON2ID", "tweetnacl": "ED25519", "elliptic": "ECDSA", "node-rsa": "RSA", "scrypt-js": "SCRYPT"}
_FORGE = re.compile(r"(?:^|\.)forge\.(?:md|pki|cipher|hmac)\.(\w+)\.(?:create|generateKeyPair)$")
_PHP_FN = {"md5": "MD5", "sha1": "SHA1", "md5_file": "MD5", "sha1_file": "SHA1", "password_hash": "BCRYPT", "sodium_crypto_sign": "ED25519", "sodium_crypto_box": "X25519",
           "sodium_crypto_sign_detached": "ED25519", "sodium_crypto_secretbox": "CHACHA20"}
_RB = re.compile(r"^(?:Digest|OpenSSL\.Digest|OpenSSL\.Cipher|OpenSSL\.PKey)\.(\w+?)(\d{3})?(?:\.(?:new|digest|hexdigest|base64digest|file|generate|new_from_hash|hash))$")
_C_FN = re.compile(r"^(?:EVP_(?:md2|md4|md5|sha\w*|ripemd160|des_\w+|rc2_\w+|rc4\w*|rc5_\w+|bf_\w+|cast5_\w+|idea_\w+|aes_\w+|chacha20\w*|camellia_\w+)|"
                   r"(?:MD2|MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA|RIPEMD160)(?:_(?:Init|Update|Final|Transform)(?:_ex)?)?|(?:DES|RC4|RC2|BF|CAST|IDEA|AES|RSA|DSA|DH|ECDSA|ECDH|EC_KEY|ED25519|X25519|MLKEM\d*|MLDSA\d*)_\w+|RC4|"
                   r"(?:mbedtls|wc|gcry|psa|CC|br|nettle|crypto_(?:sign|box|kx|kem|aead))_\w+)$")
_C_CONST = re.compile(r"^(?:CALG_|GCRY_(?:MD|CIPHER|PK)_|NID_|MCRYPT_|OPENSSL_(?:CIPHER|ALGO|KEYTYPE)_|CKM_|BCRYPT_\w+_ALGORITHM|EVP_PKEY_|MBEDTLS_(?:MD|CIPHER|PK|ECP_DP)_|PSA_ALG_|kCCAlgorithm|kCCOption|OBJ_)")
_VERB = re.compile(r"(?:^|_|(?<=[a-z]))(?:EN|DE)?(?:CRYPT\w*|CIPHER\w*|CODE|CODING|SIGN|SIGNING|HASH\w*|DIGEST\w*|SET_?KEY|KEYGEN)(?=_|[A-Z]|$)", re.I)
_TLS_SYM = re.compile(r"(?:^|\.)(?:ssl\.PROTOCOL_\w+|ssl\.TLSVersion\.\w+|SSL\.\w+_METHOD|tls\.Version\w+|crypto/tls\.Version\w+|SecurityProtocolType\.\w+|SslProtocols\.\w+|(?:SecurityPolicyProtocol|TLSSecurityPolicy|SecurityPolicy|SslPolicy|MinimumTlsVersion|TlsVersion)\.\w*(?:TLS|SSL)\w*|STREAM_CRYPTO_METHOD_\w+|CURL_SSLVERSION_\w+|"
                      r"(?:TLS|SSL)v?\d*(?:_\d)?_(?:client_|server_)?method|OpenSSL\.SSL\.\w+_VERSION|SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)$")
_TLS_KEYS = re.compile(r"^(?:DEFAULT_M(?:IN|AX)_VERSION|minimumProtocolVersion|minimumTlsVersion|minTlsVersion|min_?version|max_?version|minVersion|maxVersion|secureProtocol|ssl_?version|tls_?version|minimum_version|min_proto_version|SecurityProtocol|minimum_protocol_version|minimum_tls_version|tls_security_policy|security_policy|securityPolicy|tlsSecurityPolicy)$", re.I)
_CIPHER_KEYS = re.compile(r"^(?:ciphers|cipherSuites|DEFAULT_CIPHERS|ciphersuites)$")
_MODP = {"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048, "modp15": 3072, "modp16": 4096, "modp17": 6144, "modp18": 8192}      # RFC 2409, RFC 3526
_BC_GENERATOR = re.compile(r"(?:^|[. ])(RSA|DSA|DH|ElGamal)(?:Basic)?(?:KeyPairGenerator|ParametersGenerator|ParameterGenerator)$", re.I)
_IMPORTS_KEY = re.compile(r"(?:^|\.)(?:Import\w*|FromXmlString|FromXmlStringA?)$")


# Reflective access to a cryptographic namespace, e.g. crypto[fn](..) or hashlib[name]
_DYNAMIC = re.compile(r"^(?:crypto|hashlib|Digest|OpenSSL|CryptoJS)(?:\.\w+)*\[|Digest\.const_get$|^(?:hashlib|OpenSSL)\.__getattribute__$")
_ROLES = {"SHA-224": "digest", "KDF": "kdf", "TLS": "tls"}


def _role(assets, callee):
    for a in assets:
        if a.family in _ROLES: return _ROLES[a.family]
        if a.family in WEAK_HASH or a.family in MODERN_HASH: return "digest"
        if a.family in QUANTUM_VULNERABLE or a.family in PQC: return "asymmetric"
        return "cipher"
    if re.search(r"hash|digest|hmac|\bmac\b|hashlib", callee, re.I): return "digest"
    if re.search(r"cipher|crypt", callee, re.I): return "cipher"
    if re.search(r"sign|keypair|keyagreement|kem|rsa|ecdh", callee, re.I): return "asymmetric"
    return "any"


class Engine:
    def __init__(self, lang, module, source, ctx):
        self.lang, self.m, self.r = lang, module, Resolver(module, ctx)
        self.lines = source.splitlines()
        self.out: dict = {}
        self.operations: list = []
        self._assets, self._matched = [], False

    def snippet(self, line, end=None):
        text = " ".join(s.strip() for s in self.lines[line - 1:min(end or line, line + 5)])
        return re.sub(r"\s+", " ", text)[:200]

    def add(self, line, asset, evidence, *, end=None, confidence="HIGH", trace=(), at=None):
        start, usage = line, self.snippet(line, end)
        self._assets.append(asset)
        if at and end and line < at <= end and confidence == "HIGH":
            line = at                    # the literal argument of a multi-line call
        key = (line, asset.family)
        d = Detection(line, asset.family, asset, usage, evidence, confidence, list(trace), start)
        old = self.out.get(key)
        if old is None or (asset.weak and not old.asset.weak) or (asset.mode and not old.asset.mode and asset.weak == old.asset.weak):
            self.out[key] = d

    def tls(self, line, token, end=None):
        self.add(line, Asset("TLS", token, weak=True, severity="HIGH", reason=f"Legacy protocol {token} (RFC 8996 / RFC 7568)"), "tls_configuration", end=end)

    def emit(self, call, values, *, kind="", evidence="api_argument", ignore_weak=False):
        for v in values:
            if v.kind == "dict":
                for key in ("name", "hash", "namedCurve", "algorithm"):
                    if key in v.value:
                        self.emit(call, self.r.resolve(v.value[key], call.scope, call.pos), kind=kind, evidence=evidence)
                continue
            text = v.value
            if v.kind == "num" or text is None:
                continue
            if v.kind == "obj":
                assets = self.symbol_assets(str(text).removeprefix("new "), str(text).startswith("new "))
            elif v.kind == "sym":
                assets = self.symbol_assets(str(text), False) or (classify(str(text).split(".")[-1]) if _C_CONST.match(str(text).split(".")[-1]) else [])
            else:
                if kind == "tls":
                    token = legacy_tls(text)
                    if token is None and str(text).strip().upper() == "SSL":
                        token = "SSL"
                    if token: self.tls(call.line, token, call.end_line)
                    continue
                if kind == "suites":
                    bad = weak_cipher_list(str(text))
                    if bad: self.add(call.line, Asset("TLS", bad[0], weak=True, severity="HIGH", reason=bad[1]), "tls_configuration", end=call.end_line)
                    continue
                if len(str(text)) > 80:
                    continue
                assets = classify(text, default_ecb=kind == "jca_cipher")
                if kind == "hmac":
                    assets = classify("HMAC-" + str(text))
            if kind == "hmac" and assets:
                assets = classify("HMAC-" + (assets[0].variant or assets[0].family))
            for a in assets:
                if ignore_weak and a.weak:
                    a = Asset(a.family, a.variant, a.mode, a.key_bits, False, "LOW", a.reason + "; call declares usedforsecurity=False")
                if a.family == "ECC":
                    a = with_key_bits(a, curve_bits(text))
                self.add(call.line, a, evidence, end=call.end_line, at=v.line, confidence="MEDIUM" if v.propagated else "HIGH",
                         trace=[f"resolved '{str(text)[:60]}' from line {v.line}"] if v.propagated else [])

    # -- algorithms named by a symbol ------------------------------------------------------
    def symbol_assets(self, q, is_new):
        last = q.split(".")[-1]
        if self.lang == "python":
            m = _PY_HASHLIB.match(q)
            if m: return classify(m.group(1).replace("_", "-"))
            if _PY_DOME.match(q):
                parts = q.split(".")
                if ".Protocol.DH." in q:
                    m = re.search(r"x25519|x448", q)
                    return classify(m.group(0) if m else "ECDH" if last == "key_agreement" else "")
                if parts[1] == "Cipher" and last.startswith("MODE_"):
                    return []
                name = {"ARC4": "RC4", "ARC2": "RC2", "PKCS1_OAEP": "RSA-OAEP", "PKCS1_v1_5": "RSA", "pkcs1_15": "RSA", "pss": "RSA-PSS", "PKCS1_PSS": "RSA-PSS", "eddsa": "ED25519",
                        "CAST": "CAST5", "SHA": "SHA1", "XOR": "XOR", "ECC": "EC", "DSS": "DSS", "MD2": "MD2", "ElGamal": "DH"}.get(parts[2] if parts[1] != "Protocol" else last, parts[2] if parts[1] != "Protocol" else last)
                if name == "XOR":
                    from scanner.algorithms import _policy
                    return [_policy(Asset("XOR", "XOR"))]
                return classify(name.replace("_", "-"))
            if _PY_PYCA.match(q):
                if ".keywrap." in q: return classify("AES-KW")
                if last in ("generate_key", "generate") and ".aead." in q or last == "generate_key" and "fernet" in q:
                    last = q.split(".")[-2]
                if ".modes." in q or last in ("Cipher", "HKDF", "HMAC", "Hash", "PBKDF2HMAC", "Scrypt", "Argon2id", "HKDFExpand"):
                    return classify(last) if last in ("HKDF", "Scrypt", "Argon2id", "PBKDF2HMAC", "HKDFExpand") else []
                tail = ".".join(q.split(".")[-3:])
                for mod, fam in (("ed25519.", "ED25519"), ("ed448.", "ED448"), ("x25519.", "X25519"), ("x448.", "X448"), ("mlkem.", "ML-KEM"), ("mldsa.", "ML-DSA"), ("slhdsa.", "SLH-DSA")):
                    if mod in tail:
                        return classify(last if classify(last) and mod.startswith("ml") else fam)
                if re.search(r"asymmetric\.(rsa|ec|dsa|dh)\b", q):
                    mod = re.search(r"asymmetric\.(rsa|ec|dsa|dh)\b", q).group(1)
                    a = classify(mod.upper() if mod != "ec" else last if curve_bits(last) else "EC") or classify("EC")
                    return [with_key_bits(x, curve_bits(last)) if mod == "ec" else x for x in a]
                if "asymmetric.padding" in q:
                    return classify("RSA") if last in ("OAEP", "PSS", "PKCS1v15") else []
                if "Fernet" in last: return classify("AES-CBC")[:0] or [Asset("AES", "Fernet (AES-128-CBC + HMAC)", "CBC", 128, False, "INFO", "Authenticated encryption (encrypt-then-MAC)")]
                return classify(last.upper() if last != "ARC4" else "RC4")
            if q.startswith("ssl.") or q.startswith("OpenSSL."): return []
            m = re.match(r"^passlib\.hash\.(\w+)$", q)
            if m: return classify(re.sub(r"^(?:l|nt)(?:m)?hash$", "MD4" if m.group(1) == "nthash" else "DES", m.group(1)).replace("_", "-"))
            m = re.match(r"^(?:nacl)\.(signing|public)\.", q)
            if m: return classify("ED25519" if m.group(1) == "signing" else "X25519")
            m = re.match(r"^(ecdsa|rsa)\.\w+", q)
            if m and "." in q: return classify(m.group(1))
            if re.match(r"^(bcrypt)\.(hashpw|gensalt|kdf)$", q): return classify("BCRYPT")
            return []
        if self.lang == "go":
            pkg, _, fn = q.rpartition(".")
            if pkg in _GO_PKG and _GO_FUNC.match(fn):
                name = _GO_PKG[pkg]
                if pkg == "crypto/des" and "Triple" in fn: name = "3DES"
                if "224" in fn: name = "SHA224" if name != "SHA3-256" else "SHA3-224"
                if "384" in fn: name = "SHA384"
                if name == "ML-KEM" and re.search(r"768|1024", fn): name += "-" + re.search(r"768|1024", fn).group(0)
                a = classify(name)
                return [with_key_bits(x, curve_bits(fn)) for x in a] if name == "EC" else a
            m = re.match(r"^crypto\.(MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD160)$", q)
            return classify(m.group(1)) if m else []
        if self.lang in ("javascript", "typescript", "tsx"):
            m = _CRYPTOJS.search(q)
            if m: return classify(("HMAC" if m.group(1) else "") + m.group(2))
            head = re.split(r"[.]", q)[0]
            if head in _JS_PKG and head in self.m.imports.values(): return classify(_JS_PKG[head])
            m = _FORGE.search(q)
            if m: return classify(m.group(1))
            return []
        if self.lang == "php":
            if q.lower() in _PHP_FN: return classify(_PHP_FN[q.lower()])
            if is_new and re.fullmatch(r"(?:Crypt_)?(?:DES|TripleDES|RC2|RC4|Blowfish|AES|Rijndael|RSA)", last): return classify(last.replace("Crypt_", ""))
            m = re.match(r"^(?:phpseclib\d?\.Crypt\.)?(RSA|DSA|EC|DH)\.(?:createKey|load\w*)$", q)
            return classify(m.group(1)) if m else []
        if self.lang == "ruby":
            m = _RB.match(q)
            if m: return classify(m.group(1) + (m.group(2) or ""))
            m = re.match(r"^OpenSSL\.PKey\.(RSA|DSA|DH|EC)\b", q)
            m = m or re.match(r"^(?:Crypt\.)?(Blowfish|RC4)\.new$", q)                                # gems crypt and ruby-rc4
            return classify(m.group(1)) if m else []
        if self.lang in ("c", "cpp"):
            if _C_FN.match(q):
                up = re.sub(r"^(?:EVP|MBEDTLS|WC|GCRY|PSA|CC|BR|NETTLE|CRYPTO)_", "", q, flags=re.I).upper()
                if re.match(r"^(?:MD|SHA|RSA|DH|EC|AES|DES)_(?:FREE|GET|SIZE|PRINT|DUP|UP_REF|BITS|CTX)", up): return []
                return classify(up.replace("_", "-"))
            return []
        if self.lang in ("java", "csharp"):
            m = _COMMONS.search(q)
            if m: return classify(m.group(1).replace("_", "-").upper())
            if self.lang == "csharp" and _CS_TYPES.match(q):
                t = q.removeprefix("System.Security.Cryptography.").split(".")[0]
                return classify(re.sub(r"(?:CryptoServiceProvider|Managed|Cng|OpenSsl|Gcm|Ccm)$", "", t).upper() + ("-GCM" if "Gcm" in t else ""))
            m = re.search(r"(?:^|\.)(?:JWSAlgorithm|SignatureAlgorithm|JWEAlgorithm)\.(\w+)$", q)
            if m: return classify(m.group(1))
            if last == "newInstance" and "." in q:
                last, is_new = q.split(".")[-2], True
            if is_new and _BC_SUFFIX.search(last):
                return self.type_assets(last)
        return []

    def type_assets(self, type_name):
        core = type_name
        if type_name.startswith("GCMSIV"):
            return classify("AES-SIV")
        for _ in range(3):
            core2 = _BC_SUFFIX.sub("", core)
            if core2 == core or not core2: break
            core = core2
        up = core.upper()
        if up in ("CBC", "GCM", "CTR", "HKDF", "KDF", "CCM", "PKCS1", "OAEP", "ISO9796D2", "PSS", ""):
            return classify("RSA") if up in ("PKCS1", "OAEP", "PSS") and type_name.endswith("Encoding") else classify(up) if up == "HKDF" else []
        up = {"CHACHA": "CHACHA20", "CHACHA7539": "CHACHA20", "XWING": "X-WING", "SPHINCSPLUS": "SLH-DSA", "PKCS5S2PARAMETERS": "PBKDF2", "AESLIGHT": "AES"}.get(up, up)
        up = re.sub(r"^HASH(?=ML|SLH)", "", up)
        up = re.sub(r"^(EC)(?:KEY.*|NAMED.*)?$", r"\1", up)
        up = re.sub(r"^(HMAC)(?=SHA|MD)", r"\1-", up)
        return classify(up)

    # -- driver ----------------------------------------------------------------------------
    def run(self):
        peers = {}
        for c in self.m.calls:
            name = c.name.split(".")[-1]
            if name not in self.m.funcs:            # project-defined names change under refactoring
                peers.setdefault(c.scope, []).append(name)
        for i, c in enumerate(self.m.calls):
            self._assets, self._matched = [], False
            self._visit(c)
            q = self.r.qualify(c.name)
            dynamic = _DYNAMIC.search(q) or q == "getattr" and c.args and re.match(r"hashlib|Crypto|cryptography|ssl", self.r.qualify(str(c.args[0].value)))
            if self._assets or self._matched or dynamic:
                self.operations.append(Operation(c.line, c.end_line, c.scope, q, _role(self._assets, q), list(self._assets), tuple(peers.get(c.scope, ())), i))
        for name, line, pos in self.m.refs:
            if pos in self.m.excluded and _TLS_SYM.search(self.r.qualify(name)): continue
            self._ref(name, line)
        if self.lang == "python": self._password_hashers()
        for key, expr, line in self.m.pairs:
            self._pair(key, expr, line)
        if self.lang == "csharp": self._properties()
        return sorted(self.out.values(), key=lambda d: (d.line, d.family))

    def _visit(self, c: Call):
        q = self.r.qualify(c.name)
        last = q.split(".")[-1]
        ignore = any(k in ("usedforsecurity",) and v.value == "False" for k, v in c.kwargs.items())
        matched = False
        for rx, idx, kws, kind in _ARG:
            if not rx.search(q):
                continue
            matched = self._matched = True
            if kind == "symbols":
                for a in c.args:
                    for v in self.r.resolve(a, c.scope, c.pos):
                        if v.kind == "sym" and _C_CONST.match(str(v.value)):
                            sym = str(v.value)
                            for asset in classify(re.sub(r"^(?:CALG_|GCRY_[A-Z]+_|NID_|BCRYPT_|EVP_PKEY_|kCCAlgorithm|MBEDTLS_[A-Z]+_|PSA_ALG_)", "", sym).replace("_ALGORITHM", "").replace("_", "-")):
                                self.add(c.line, with_key_bits(asset, curve_bits(sym)) if asset.family == "ECC" else asset, "api_symbol", end=c.end_line, confidence="MEDIUM" if v.propagated else "HIGH")
                continue
            arg = next((c.kwargs[k] for k in kws if k in c.kwargs), None) or (c.args[idx] if idx < len(c.args) else None)
            if arg is None and kws and not c.args and c.kwargs:
                arg = Expr("dict", None, c.line, c.pos, list(c.kwargs.items()))
            vals = self.r.resolve(arg, c.scope, c.pos)
            if kind == "php":
                vals = [Value("str", re.sub(r"^(?:MCRYPT_|OPENSSL_CIPHER_|OPENSSL_ALGO_|MHASH_)", "", str(v.value)).replace("_", "-"), v.line, v.propagated)
                        if v.kind == "sym" and _C_CONST.match(str(v.value)) or v.kind == "sym" and str(v.value).startswith("MHASH_") else v for v in vals]
                modes = [str(a.value) for a in c.args if a.kind == "name" and "MODE_ECB" in str(a.value)]
                if modes: vals = [Value("str", f"{v.value}-ECB", v.line, v.propagated) if v.kind == "str" else v for v in vals]
            if kind == "curve":
                for v in vals:
                    if v.kind == "str": self.add(c.line, with_key_bits(classify("EC")[0], curve_bits(v.value)), "api_argument", end=c.end_line)
                if not vals: self.add(c.line, classify("EC")[0], "api_argument", end=c.end_line)
                continue
            self.emit(c, vals, kind=kind, ignore_weak=ignore)
        if self.lang == "python":
            for key, value in c.kwargs.items():
                for v in self.r.resolve(value, c.scope, c.pos) if key in ("security_policy", "minimum_protocol_version", "tls_security_policy", "minimum_tls_version", "ssl_policy") else []:
                    token = legacy_tls(str(v.value)) if v.kind == "str" else None
                    if token: self.tls(value.line, token)
            if q == "OpenSSL.SSL.Context": self._pyopenssl(c)
            if re.search(r"(?:Crypto|Cryptodome)\.PublicKey\.ECC\.generate$", q):
                for v in self.r.resolve(c.kwargs.get("curve"), c.scope, c.pos):
                    if v.kind == "str" and curve_bits(v.value): self.add(c.line, with_key_bits(classify("EC")[0], curve_bits(v.value)), "key_size", end=c.end_line)
            if last == "generate_key" and (c.kwargs or len(c.args) == 2):                       # pyOpenSSL: PKey().generate_key(TYPE_RSA, 1024)
                kind = next((m.group(1) for v in self.r.resolve(c.kwargs.get("type") or (c.args[0] if c.args else None), c.scope, c.pos) for m in [re.search(r"(?:^|\.)TYPE_(RSA|DSA)$", str(v.value))] if m), None)
                for v in self.r.resolve(c.kwargs.get("bits") or (c.args[1] if len(c.args) == 2 else None), c.scope, c.pos) if kind else []:
                    if v.kind == "num": self.add(c.line, with_key_bits(classify(kind)[0], int(v.value)), "key_size", end=c.end_line)
            exponent = c.kwargs.get("public_exponent") or (c.args[0] if c.args else None) if re.search(r"asymmetric\.rsa\.generate_private_key$", q) else None
            if re.search(r"(?:Crypto|Cryptodome)\.PublicKey\.RSA\.generate$", q): exponent = c.kwargs.get("e") or (c.args[2] if len(c.args) > 2 else None)
            for v in self.r.resolve(exponent, c.scope, c.pos) if exponent is not None else []:
                if v.kind == "num" and v.value < 65537: self.add(c.line, Asset("RSA", "RSA", weak=True, severity="HIGH", reason=f"public exponent {v.value} is below 65537 (FIPS 186-5)"), "key_size", end=c.end_line)
            m = re.match(r"^pyDes\.(des|triple_des)$", q)
            if m: self.add(c.line, classify("DES" if m.group(1) == "des" else "3DES")[0], "api_symbol", end=c.end_line)
        if self.lang == "php" and q == "openssl_pkey_new" and c.args:
            for v in self.r.resolve(c.args[0], c.scope, c.pos):
                for n in self.r.resolve(v.value.get("curve_name"), c.scope, c.pos) if v.kind == "dict" else []:
                    if n.kind == "str" and curve_bits(n.value): self.add(c.line, with_key_bits(classify("EC")[0], curve_bits(n.value)), "key_size", end=c.end_line)
        if _KEY_SPEC.search(q) and c.args:
            self.emit(c, self.r.resolve(c.args[-1], c.scope, c.pos))
        if self.lang == "java" and c.is_new and last == "NullCipher":
            self.add(c.line, Asset("NULL", "NullCipher", weak=True, severity="HIGH", reason="NullCipher returns the plaintext unchanged"), "api_symbol", end=c.end_line)
        encoder = re.match(r"(?:Ldap)?(Md4|Md5|Sha)PasswordEncoder$", last) if self.lang == "java" and c.is_new else None
        if encoder: self.add(c.line, classify("SHA1" if encoder.group(1) == "Sha" else encoder.group(1))[0], "api_symbol", end=c.end_line)
        if self.lang == "java" and c.is_new and last == "DigestUtils" and c.args:
            for v in self.r.resolve(c.args[0], c.scope, c.pos):
                for a in classify(str(v.value).split(".")[-1].replace("_", "-")) if v.kind in ("str", "sym") else []:
                    self.add(c.line, a, "api_argument", end=c.end_line)
        # Symbol-named algorithm (callee itself)
        direct = self.symbol_assets(q, c.is_new)
        if self.lang == "ruby" and direct and direct[0].family in ("AES", "Blowfish", "CAST5", "RC2", "DES", "IDEA", "Camellia") and c.args:
            text = "-".join(str(v.value) for a in c.args for v in self.r.resolve(a, c.scope, c.pos) if v.kind in ("str", "num"))
            direct = classify(f"{direct[0].family}-{text}") or direct
        if self.lang == "python" and direct and direct[0].family in ("AES", "DES", "RC2", "Blowfish", "CAST5") and last == "new":
            modes = {str(v.value).split(".")[-1] for a in [*c.args[1:2], *([c.kwargs["mode"]] if "mode" in c.kwargs else [])] for v in self.r.resolve(a, c.scope, c.pos)}
            for md in modes:
                if md.startswith("MODE_"): direct = classify(f"{direct[0].family}-{md[5:]}") or direct
        for a in direct:
            if ignore and a.weak:
                a = Asset(a.family, a.variant, a.mode, a.key_bits, False, "LOW", a.reason + "; call declares usedforsecurity=False")
            self.add(c.line, a, "api_symbol", end=c.end_line)
        # Composition: wrappers constructed around another algorithm object.
        if self.lang == "python" and re.search(r"\b(?:Cipher|HMAC|HKDF|HKDFExpand|PBKDF2HMAC|Hash|CMAC|OAEP|MGF1|PSS|ECDSA|ConcatKDFHash|X963KDF)$", q) and _PY_PYCA.match(q):
            objs = [v for a in [*c.args, *c.kwargs.values()] for v in self.r.resolve(a, c.scope, c.pos)]
            ecb = any(str(v.value).endswith("modes.ECB") for v in objs if v.kind in ("obj", "sym"))
            mode = next((str(v.value).split(".")[-1] for v in objs if v.kind in ("obj", "sym") and ".modes." in str(v.value)), "")
            for v in objs:
                if v.kind not in ("obj", "sym"): continue
                for a in self.symbol_assets(str(v.value), False):
                    if mode and a.family not in ("RSA", "ECC"): a = (classify(f"{a.family}-{mode}") or [a])[0]
                    if last in ("HMAC", "HKDF", "PBKDF2HMAC", "HKDFExpand") and a.family == "SHA-1": a = classify("HMAC-SHA1")[0]
                    self.add(c.line, a, "api_argument", end=c.end_line, confidence="MEDIUM" if v.propagated else "HIGH")
            if ecb and not any(d.asset.mode == "ECB" for d in self.out.values() if d.line == c.line):
                self.add(c.line, classify("AES-ECB")[0], "api_argument", end=c.end_line)
        elif self.lang == "java" and (c.is_new or last == "newInstance") and re.search(r"(?:BlockCipher|Signer|Generator|HMac|CMac|GMac|Mac|Encoding|Extractor|Wrapper|WrapEngine|KDF\w*)$", last if c.is_new else ".".join(q.split(".")[-2:-1])):
            for a in c.args:
                for v in self.r.resolve(a, c.scope, c.pos):
                    if v.kind == "obj":
                        inner = str(v.value).removeprefix("new ")
                        for asset in self.symbol_assets(inner, True):
                            self.add(c.line, asset, "api_argument", end=c.end_line, confidence="MEDIUM")
        elif self.lang == "go" and re.search(r"\.(?:New\w*|Key|Extract|Expand|SignPKCS1v15|EncryptOAEP|SignPSS)$", q):
            for a in c.args:
                if a.kind in ("name", "call"):
                    for asset in self.symbol_assets(self.r.qualify(str(a.value)), False):
                        if "hmac" in q and asset.family == "SHA-1": asset = classify("HMAC-SHA1")[0]
                        self.add(c.line, asset, "api_argument", end=c.end_line)
        # Key sizes
        for rx, idx, kws, fam in _BITS:
            mm = rx.search(q)
            if not mm: continue
            fam = fam or mm.group(1)
            cands = [c.kwargs[k] for k in kws if k in c.kwargs] or ([c.args[idx]] if idx is not None and idx < len(c.args) else c.args if idx is None else [])
            for e in cands:
                for v in self.r.resolve(e, c.scope, c.pos):
                    if v.kind == "num" and 256 <= v.value <= 16384:
                        a = with_key_bits(classify("EC" if fam == "ECC" else fam)[0], int(v.value))
                        self.add(c.line, a, "key_size", end=c.end_line)
                        if a.weak and e.line != c.line: self.add(e.line, a, "key_size")
        if last in ("initialize", "init") and c.args and self.lang == "java" and c.receiver is not None:
            num = [v.value for v in self.r.resolve(c.args[0], c.scope, c.pos) if v.kind == "num"]
            if num:
                recv = c.receiver.value if c.receiver.kind == "name" else None
                for asg in self.r._assignments(str(recv), c.scope, c.pos) or self.m.assigns.get(str(recv), []):
                    if asg.value.kind == "call" and str(asg.value.value).endswith("KeyPairGenerator.getInstance"):
                        for v in self.r.resolve(asg.value.items[0] if asg.value.items else None, asg.scope, asg.pos):
                            for a in classify(v.value) if v.kind == "str" else []:
                                b = with_key_bits(a, int(num[0]))
                                self.add(c.line, b, "key_size", end=c.end_line)
                                if b.weak: self.add(asg.line, b, "key_size")
        if self.lang in ("javascript", "typescript", "tsx") and re.search(r"generateKeyPair(?:Sync)?$", q) and len(c.args) > 1:
            for v in self.r.resolve(c.args[1], c.scope, c.pos):
                if v.kind == "dict":
                    for key in ("modulusLength",):
                        for n in self.r.resolve(v.value.get(key), c.scope, c.pos):
                            kind = next((x.value for x in self.r.resolve(c.args[0], c.scope, c.pos) if x.kind == "str"), "rsa")
                            if n.kind == "num": self.add(c.line, with_key_bits(classify("DSA" if kind == "dsa" else "RSA")[0], n.value), "key_size", end=c.end_line)
            for v in self.r.resolve(c.args[1], c.scope, c.pos):
                curve = v.value.get("namedCurve") if v.kind == "dict" else None
                for n in self.r.resolve(curve, c.scope, c.pos) if curve is not None else []:
                    if n.kind == "str" and curve_bits(n.value): self.add(c.line, with_key_bits(classify("EC")[0], curve_bits(n.value)), "key_size", end=c.end_line)
        if self.lang in ("javascript", "typescript", "tsx") and c.args and re.search(r"(?:getDiffieHellman|createDiffieHellmanGroup|createECDH)$", q):
            for v in self.r.resolve(c.args[0], c.scope, c.pos):
                bits = _MODP.get(str(v.value)) if "DiffieHellman" in q else curve_bits(v.value)
                if bits: self.add(c.line, with_key_bits(classify("DH" if "DiffieHellman" in q else "EC")[0], bits), "key_size", end=c.end_line)
        if self.lang in ("java", "csharp"):
            self._generators(c, q, last)
        # Generic name heuristic for in-house wrappers: ENCRYPT_WITH_DES(...), md5Hash(...)
        if not matched and not direct and self.lang in ("c", "cpp") and (self.lang != "go"):
            if _VERB.search(last):
                tokens = "-".join(t for t in re.split(r"_|(?<=[a-z0-9])(?=[A-Z])", last) if t)
                for a in classify(tokens):
                    if a.weak and a.family not in ("SHA-1", "DSA") or a.family == "AES":
                        self.add(c.line, a, "name_heuristic", end=c.end_line, confidence="LOW")

    def _generators(self, c, q, last):
        """Key sizes given to a generator object, set as a property, or taken from the default of the type (.NET, Bouncy Castle)."""
        numbers = lambda e: [v.value for v in self.r.resolve(e, c.scope, c.pos) if v.kind == "num"] if e is not None else []
        peers = [x for x in self.m.calls if x.scope == c.scope]
        if last == "KeyGenerationParameters" and len(c.args) > 1:
            kinds = {m.group(1).upper() for x in peers for m in [_BC_GENERATOR.search(self.r.qualify(x.name))] if m}
            for n in numbers(c.args[1]) if len(kinds) == 1 else []:
                self.add(c.line, with_key_bits(classify(kinds.pop().replace("ELGAMAL", "DH"))[0], n), "key_size", end=c.end_line)
        if last in ("Init", "init") and c.args and c.receiver is not None:
            for v in self.r.resolve(c.receiver, c.scope, c.pos):
                m = _BC_GENERATOR.search(str(v.value)) if v.kind == "obj" else None
                for n in numbers(c.args[0]) if m else []:
                    self.add(c.line, with_key_bits(classify(m.group(1).upper().replace("ELGAMAL", "DH"))[0], n), "key_size", end=c.end_line)
        if self.lang == "csharp" and last == "RSACryptoServiceProvider" and c.is_new and not any(numbers(a) for a in c.args) and not any(_IMPORTS_KEY.search(x.name) for x in peers):
            self.add(c.line, with_key_bits(classify("RSA")[0], 1024), "key_size", end=c.end_line)         # default of the type, .NET API reference

    def _password_hashers(self):
        """Django hashes new passwords with the first entry of PASSWORD_HASHERS; the others only verify old ones."""
        for name, found in self.m.assigns.items():
            if name.split(".")[-1] != "PASSWORD_HASHERS": continue
            for a in found:
                first = a.value.items[0] if a.value.kind == "list" and a.value.items else a.value
                for v in self.r.resolve(first, a.scope, a.pos)[:1]:
                    m = re.search(r"(MD5|SHA1)PasswordHasher$", str(v.value)) if v.kind in ("str", "sym") and "PBKDF2" not in str(v.value) else None
                    if m: self.add(a.value.line, classify(m.group(1))[0], "api_argument")

    def _pyopenssl(self, c):
        """pyOpenSSL sets no minimum version itself: a version-flexible method needs set_min_proto_version or OP_NO_* options."""
        method = c.kwargs.get("method") or (c.args[0] if c.args else None)
        flexible = [v for v in self.r.resolve(method, c.scope, c.pos) if v.kind == "sym" and re.search(r"SSL\.(?:TLS(?:_SERVER|_CLIENT)?|SSLv23)_METHOD$", str(v.value))]
        if not flexible: return
        names = [n for n, found in self.m.assigns.items() if any(a.scope == c.scope and a.value.pos == c.pos for a in found)]
        options = set()
        for x in self.m.calls:
            target, _, fn = x.name.rpartition(".")
            if target.removeprefix("self.") not in names or not x.args: continue
            if fn == "set_min_proto_version" and re.search(r"TLS1_[23]_VERSION$", str(x.args[0].value)): return
            if fn == "set_options": options |= {str(n).split(".")[-1] for n, line, _ in self.m.refs if x.line <= line <= x.end_line}
        if {"OP_NO_TLSv1", "OP_NO_TLSv1_1"} <= options: return
        self.tls(c.line, str(flexible[0].value).split(".")[-1], c.end_line)

    def _properties(self):
        """`rsa.KeySize = 1024` on an object whose type names an asymmetric algorithm."""
        for name, found in self.m.assigns.items():
            if not name.endswith(".KeySize"): continue
            for a in found:
                for v in self.r.resolve(Expr("name", name[:-8], a.value.line, a.pos), a.scope, a.pos):
                    for asset in self.symbol_assets(str(v.value).removeprefix("new "), False) if v.kind in ("obj", "sym") else []:
                        for n in self.r.resolve(a.value, a.scope, a.pos) if asset.family in ("RSA", "DSA", "DH", "ECC") else []:
                            if n.kind == "num": self.add(a.value.line, with_key_bits(asset, n.value), "key_size")

    def _ref(self, name, line):
        q = self.r.qualify(name)
        last = q.split(".")[-1]
        if _TLS_SYM.search(q):
            token = legacy_tls(last)
            if ELB_POLICY.search(last): token = last
            if token is None and re.search(r"SecurityProtocolType\.Tls$|SslProtocols\.(?:Tls|Default)$|STREAM_CRYPTO_METHOD_(?:ANY|TLS|SSLv23)_(?:CLIENT|SERVER)$|TLS1_VERSION$|SSL2?3?_METHOD$", q): token = last
            if token: self.tls(line, token)
            return
        if self.lang == "python" and (_PY_HASHLIB.match(q) or re.match(r"^cryptography\..*\.(?:hashes|asymmetric\.ec)\.\w+$", q)):
            for a in self.symbol_assets(q, False): self.add(line, a, "api_symbol")
        elif self.lang == "python" and re.search(r"^cryptography\..*\.modes\.ECB$|^(?:Crypto|Cryptodome)\.Cipher\.\w+\.MODE_ECB$", q):
            self.add(line, classify("AES-ECB")[0], "api_symbol")
        elif self.lang == "go":
            for a in self.symbol_assets(q, False) if re.match(r"^crypto\.", q) or q.rpartition(".")[0] in ("crypto/md5", "crypto/sha1") else []: self.add(line, a, "api_symbol")
            if re.match(r"^crypto/tls\.TLS_", q):
                r = cipher_suite(last)
                if r and r[0] and "CBC" not in r[1]: self.add(line, Asset("TLS", last, weak=True, severity="HIGH", reason=r[1]), "tls_configuration")
        elif self.lang == "java" and re.search(r"(?:^|\.)(?:JWSAlgorithm|SignatureAlgorithm)\.\w+$", q):
            for a in self.symbol_assets(q, False): self.add(line, a, "api_symbol")
        elif self.lang == "csharp":
            if q.endswith("CipherMode.ECB"): self.add(line, classify("AES-ECB")[0], "api_symbol")
            m = re.search(r"ECCurve\.NamedCurves\.(\w+)$", q)
            if m: self.add(line, with_key_bits(classify("EC")[0], curve_bits(m.group(1))), "api_symbol")
            m = re.search(r"HashAlgorithmName\.(MD5|SHA1|SHA256|SHA384|SHA512)$", q)
            if m:
                for a in classify(m.group(1)): self.add(line, a, "api_symbol")

    def _pair(self, key, expr, line):
        if _TLS_KEYS.match(key) and self.lang in ("javascript", "typescript", "tsx", "ruby", "csharp", "php", "python"):
            for v in self.r.resolve(expr, "", 10**12):
                if v.kind in ("str", "sym"):
                    token = legacy_tls(str(v.value))
                    if token: self.tls(line, token)
        if _CIPHER_KEYS.match(key) and self.lang in ("javascript", "typescript", "tsx"):
            for v in self.r.resolve(expr, "", 10**12):
                bad = weak_cipher_list(str(v.value)) if v.kind == "str" else None
                if bad: self.add(line, Asset("TLS", bad[0], weak=True, severity="HIGH", reason=bad[1]), "tls_configuration")
        if key in ("sslPolicy", "ssl_policy") and self.lang != "php":
            for v in self.r.resolve(expr, "", 10**12):
                if v.kind == "str" and v.value.startswith("ELBSecurityPolicy") and not re.search(r"TLS13-1-[23]|TLS-1-2-|FS-1-2-", v.value): self.tls(line, v.value)
        if self.lang == "php" and key == "private_key_bits":
            for v in self.r.resolve(expr, "", 10**12):
                if v.kind == "num":
                    a = with_key_bits(classify("RSA")[0], v.value); self.add(line, a, "key_size")
        if self.lang in ("javascript", "typescript", "tsx") and key in ("algorithm", "algorithms") :
            for v in self.r.resolve(expr, "", 10**12):
                if v.kind == "str" and re.fullmatch(r"[REP]S(?:256|384|512)|EdDSA|ML-DSA-(?:44|65|87)", str(v.value)):
                    for a in classify(v.value): self.add(line, a, "api_argument")


def analyze(source: str, extension: str, ctx: ProjectContext | None = None, operations: list | None = None):
    """Return a list of `Detection`, or None if no usable parse was obtained.

    When `operations` is a list, every cryptographic call site is appended to it."""
    lang, module = parse(source, extension)
    if module is None:
        return None
    engine = Engine(lang, module, source, ctx or ProjectContext())
    detections = engine.run()
    if operations is not None:
        operations.extend(engine.operations)
    return detections


# ------------------------------------------------------------------ project-wide context
_PROP_LINE = re.compile(r"^\s*([\w.\-]+)\s*[=:]\s*(.*?)\s*$")
_CONST = re.compile(r"(?:static\s+final|final\s+static|const|public\s+const)\s+(?:string|String|std::string|char\s*\*?)?\s*\*?\s*([A-Z][A-Z0-9_]{2,})\s*(?:\[\])?\s*=\s*[\"']([^\"'\n]{2,60})[\"']")
_PYCONST = re.compile(r"^([A-Z][A-Z0-9_]{2,})\s*(?::\s*\w+\s*)?=\s*[\"']([^\"'\n]{2,60})[\"']", re.M)


def build_context(files: dict[str, str]) -> ProjectContext:
    """Collect algorithm-like values from property files and named constants across the project."""
    ctx = ProjectContext()
    for path, text in files.items():
        ext = "." + path.rsplit(".", 1)[-1].lower()
        if ext in (".properties", ".env", ".ini", ".cfg", ".conf"):
            for line in text.splitlines():
                m = _PROP_LINE.match(line)
                if m and not line.lstrip().startswith(("#", ";", "!")) and len(m.group(2)) <= 80:
                    ctx.properties.setdefault(m.group(1), set()).add(m.group(2).strip("'\""))
        elif ext in (".java", ".cs", ".php", ".c", ".h", ".cpp", ".hpp", ".go", ".js", ".ts"):
            owner = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
            for name, value in _CONST.findall(text):
                if classify(value):
                    ctx.constants.setdefault(f"{owner}.{name}", set()).add(value)
                    ctx.constants.setdefault(name, set()).add(value)
        elif ext == ".py":
            owner = path.rsplit("/", 1)[-1][:-3]
            for name, value in _PYCONST.findall(text):
                if classify(value):
                    ctx.constants.setdefault(f"{owner}.{name}", set()).add(value)
    return ctx
