"""Algorithm taxonomy and standards-referenced policy used by every Q-SHIELD detector.

`classify(text)` turns an algorithm string such as ``PBEWithMD5AndTripleDES`` or
``aes-128-ecb`` into cryptographic assets.  Whether an asset is *weak today* and
whether it is *quantum-vulnerable* are separate questions and are kept separate.

Policy references
  SP 800-131A Rev. 2  DES, 2/3-key TDEA encryption, RC2/RC4-class ciphers, <112-bit keys not acceptable
  SP 800-131A Rev. 3 (draft) / IR 8547  112-bit strength (e.g. SHA-224) deprecated after 2030
  FIPS 186-5          DSA no longer approved for signature generation
  SP 800-38A          ECB mode definition; no semantic security for repeated blocks
  RFC 8996 / RFC 7568 TLS 1.0, TLS 1.1 and SSLv3 deprecated
  IR 8547             RSA, ECDSA, EdDSA, DH, ECDH quantum-vulnerable; disallowed after 2035
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace

QUANTUM_VULNERABLE = frozenset({"RSA", "ECC", "DH", "DSA"})
PQC = frozenset({"ML-KEM", "ML-DSA", "SLH-DSA"})
WEAK_HASH = frozenset({"MD2", "MD4", "MD5", "SHA-0", "SHA-1", "RIPEMD", "HAVAL"})
WEAK_CIPHER = frozenset({"DES", "RC2", "RC4", "RC5", "IDEA", "Blowfish", "CAST5", "Skipjack", "XOR", "NULL"})
MODERN_HASH = frozenset({"SHA-256", "SHA-384", "SHA-512", "SHA-3"})
SYMMETRIC = frozenset({"AES", "ChaCha20", "Camellia", "SEED", "SM4", "ARIA"}) | WEAK_CIPHER

FAMILIES = tuple(sorted(QUANTUM_VULNERABLE | PQC | WEAK_HASH | MODERN_HASH | {"SHA-224"} | SYMMETRIC | {"KDF"}))


@dataclass(frozen=True)
class Asset:
    family: str
    variant: str = ""
    mode: str = ""
    key_bits: int | None = None
    weak: bool = False
    severity: str = "INFO"
    reason: str = ""

    @property
    def quantum_vulnerable(self) -> bool:
        return self.family in QUANTUM_VULNERABLE


_B = r"(?<![A-Z])"
_E = r"(?![A-Z])"
# Ordered: earlier patterns consume their match so that, e.g., SHA3-256 is not also SHA-256.
_TABLE: tuple[tuple[str, re.Pattern, str], ...] = tuple((f, re.compile(p), v) for f, p, v in (
    ("ML-KEM", r"ML[-_ ]?KEM[-_ ]?(?:512|768|1024)?|X[-_]?WING", ""),
    ("ML-DSA", r"ML[-_ ]?DSA[-_ ]?(?:44|65|87)?", ""),
    ("SLH-DSA", r"SLH[-_ ]?DSA(?:[-_ ]?(?:SHA2|SHAKE)[-_ ]?(?:128|192|256)[-_ ]?[SF])?", ""),
    ("DES", r"3[-_]?DES|TRIPLE[-_]?DES|DES[-_]?EDE3?|DES3|TDES|TDEA|(?:3[-_]KEY)TRIPLEDES|DES[-_]CBC3", "3DES"),
    ("ECC", r"ECDSA|ECDHE?|ECIES|ECMQV|ECNR|EDDSA|ED[-_]?25519|ED[-_]?448|X[-_]?25519|X448|" + _B + r"XDH|CURVE25519|"
            r"SEC[PT]\d{3}[RK]\d|PRIME(?:192|239|256)V\d|BRAINPOOLP?\d{3}\w*|NIST[-_ ]?[PKB][-_]?\d{3}|" + _B + r"P[-_](?:192|224|256|384|521)" + r"(?!\d)|" + _B + r"ES(?:256K?|384|512)(?!\d)|" + _B + r"EC" + _E, ""),
    ("DSA", _B + r"DSA" + _E + r"|WITHDSA|SHA\d*DSA|" + _B + r"DSS" + _E + r"(?!_SIGNATURE)", ""),
    ("RSA", r"RSA|PKCS1[-_]?(?:OAEP|V1[-_]?5|15|PSS)|" + _B + r"[RP]S(?:256|384|512)" + r"(?!\d)", ""),
    ("DH", r"DIFFIE[-_ ]?HELLMAN|FFDHE?\w*|" + _B + r"DHE?" + _E, ""),
    ("SHA-3", r"SHA[-_]?3[-_]?(?:224|256|384|512)?(?!\d)|SHAKE[-_]?(?:128|256)|KECCAK\w*", ""),
    ("SHA-512", r"SHA[-_]?512[-_/T]+(?:224|256)(?!\d)", ""),
    ("SHA-224", r"SHA[-_]?(?:2[-_])?224(?!\d)", ""),
    ("SHA-256", r"SHA[-_]?(?:2[-_])?256(?!\d)", ""),
    ("SHA-384", r"SHA[-_]?(?:2[-_])?384(?!\d)", ""),
    ("SHA-512", r"SHA[-_]?(?:2[-_])?512(?!\d)", ""),
    ("SHA-0", r"SHA[-_]?0(?!\d)", ""), ("HAVAL", r"HAVAL[-_]?\d*(?:,\d)?", ""),
    ("SHA-1", r"SHA[-_]?1(?:60)?(?!\d)|" + _B + r"SHA(?![A-Z0-9]|[-_]?\d)|" + _B + r"SHA(?=WITH|AND)", ""),
    ("MD5", r"MD[-_]?5(?!\d)", ""), ("MD4", r"MD[-_]?4(?!\d)", ""), ("MD2", r"MD[-_]?2(?!\d)", ""),
    ("RIPEMD", r"RIPE[-_]?MD[-_]?\d*|RMD[-_]?160", ""),
    ("RC4", r"A?RC[-_]?4(?!\d)|ARCFOUR", ""), ("RC2", r"A?RC[-_]?2(?!\d)", ""), ("RC5", _B + r"RC[-_]?5(?!\d)", ""),
    ("IDEA", _B + r"IDEA" + _E, ""), ("Blowfish", r"BLOWFISH|" + _B + r"BF" + _E, ""),
    ("CAST5", r"CAST[-_]?(?:5|128)?" + r"(?![A-Z0-9])", ""), ("Skipjack", r"SKIPJACK", ""),
    ("DES", _B + r"DESX?" + _E + r"|(?:WITH|AND)DES", "DES"),
    ("AES", r"AES|RIJNDAEL|FERNET", ""), ("ChaCha20", r"X?CHACHA(?:20)?", ""), ("Camellia", r"CAMELLIA", ""),
    ("SEED", _B + r"(?<!FROM_)(?<!PRIVATE_)(?<!RANDOM_)SEED" + _E + r"(?!_BYTES)", ""), ("SM4", _B + r"SM4", ""), ("ARIA", _B + r"ARIA" + _E, ""),
    ("KDF", r"PBKDF2|HKDF|SCRYPT|BCRYPT|ARGON2(?:ID|I|D)?", ""),
))
_MODE = re.compile(r"(?:(?<![A-Z])|(?<=AES))(ECB|CBC|CTR|GCM|CCM|CFB\d*|OFB|XTS|EAX|OCB|SIV|KW)(?![A-Z])")
_BITS = re.compile(r"(?:AES|CAMELLIA|ARIA|RIJNDAEL)[-_ ]?(128|192|256)")
_CANON = {"AES": "AES", "ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA"}


def _policy(a: Asset, *, hmac: bool = False) -> Asset:
    f = a.family
    if f in WEAK_HASH:
        if hmac and f == "SHA-1":
            return replace(a, severity="MEDIUM", reason="HMAC-SHA-1 is legacy; plan replacement with HMAC-SHA-256")
        return replace(a, weak=True, severity="HIGH", reason=f"{f} is not collision resistant and is unsuitable for security use")
    if f in WEAK_CIPHER:
        name = a.variant or f
        return replace(a, weak=True, severity="HIGH", reason=f"{name} is not acceptable for protecting data (SP 800-131A)")
    if f == "SHA-224" or a.variant.endswith("224"):
        return replace(a, weak=True, severity="MEDIUM", reason="112-bit collision strength; deprecated after 2030 (IR 8547; SP 800-131A Rev. 3 draft)")
    if f == "DSA":
        return replace(a, weak=True, severity="HIGH", reason="DSA is no longer approved for signature generation (FIPS 186-5) and is quantum-vulnerable")
    if a.mode == "ECB" and f in SYMMETRIC:
        return replace(a, weak=True, severity="HIGH", reason="ECB mode leaks plaintext structure and provides no semantic security")
    if f in QUANTUM_VULNERABLE:
        return replace(a, severity="HIGH", reason="Quantum-vulnerable public-key algorithm; plan post-quantum migration")
    if f == "AES":
        if a.mode in ("GCM", "CCM", "SIV", "EAX", "OCB", "KW"):
            return replace(a, reason="Authenticated encryption adoption")
        if a.mode in ("CBC", "CTR", "OFB") or a.mode.startswith("CFB"):
            return replace(a, severity="MEDIUM", reason=f"{a.mode} provides no authentication; prefer AES-GCM")
        return replace(a, severity="LOW", reason="Verify that an authenticated mode is used")
    return a


def classify(text, *, default_ecb: bool = False) -> list[Asset]:
    """Return the assets named by an algorithm string (empty when none is recognised)."""
    s = str(text or "").strip().upper()
    if not s or len(s) > 160:
        return []
    rest, found = s, []
    mode_m = _MODE.search(s)
    mode = mode_m.group(1) if mode_m else ""
    hmac = "HMAC" in s or "PBKDF2" in s or "HKDF" in s
    if s.startswith("DES/") or s == "DES":
        pass
    for family, pattern, variant in _TABLE:
        m = pattern.search(rest)
        if not m or any(a.family == family for a in found):
            continue
        token = m.group(0)
        rest = rest[:m.start()] + " " + rest[m.end():]
        v = variant or token
        a = Asset(family, v)
        if family in SYMMETRIC:
            bits = _BITS.search(s)
            a = replace(a, mode=mode, key_bits=int(bits.group(1)) if bits else None)
            if default_ecb and not mode and "/" not in s and family not in ("ChaCha20", "RC4") and s in (family.upper(), "AES", "RIJNDAEL"):
                a = replace(a, mode="ECB")
        found.append(_policy(a, hmac=hmac))
    return found


_SUITE = re.compile(r"^(?:TLS|SSL)_[A-Z0-9_]+$|^(?:(?:ECDHE|DHE|ECDH|DH)_)?(?:RSA|ECDSA|DSS|ANON|PSK)_WITH_[A-Z0-9_]+$|^(?:EXP-|EDH-|ADH-|AECDH-|ECDHE?-|DHE?-|PSK-|SRP-|AES\d{3}-|DES-|RC4-|RC2-|NULL-|CAMELLIA\d{3}-)[A-Z0-9-]+$")
_SUITE_BAD = re.compile(r"NULL|RC4|RC2|EXP(?:ORT)?|3DES|(?<![A-Z])DES|MD5|ADH|_ANON_|AECDH")


def cipher_suite(text) -> tuple[bool, str] | None:
    """(weak, reason) for a TLS cipher-suite name, or None if *text* is not one."""
    s = str(text or "").strip().upper()
    if not _SUITE.match(s):
        return None
    bad = _SUITE_BAD.search(s)
    if bad:
        return True, f"TLS cipher suite uses {bad.group(0).strip('_')}"
    if "CBC" in s or re.search(r"AES(?:_|-)?(?:128|256)-SHA\d*$", s):
        return True, "TLS cipher suite uses CBC mode without AEAD"
    return False, ""


def with_key_bits(asset: Asset, bits: int | None) -> Asset:
    """Apply minimum key-size policy (112-bit classical strength)."""
    if not bits:
        return asset
    asset = replace(asset, key_bits=bits)
    limit = {"RSA": 2048, "DSA": 2048, "DH": 2048, "ECC": 224}.get(asset.family)
    if limit and bits < limit:
        return replace(asset, weak=True, severity="HIGH",
                       reason=f"{asset.family} key size {bits} is below the {limit}-bit minimum (SP 800-131A)")
    return asset


_CURVE_BITS = re.compile(r"(?:SEC[PT]|PRIME|BRAINPOOLP?|C2[PT]NB|P[-_]?|[KB][-_]?)(\d{3})", re.I)


def curve_bits(name) -> int | None:
    m = _CURVE_BITS.search(str(name or ""))
    return int(m.group(1)) if m else None


_TLS_OLD = re.compile(
    r"SSL[-_ ]?V?[23](?!\d)|SSLV23|TLS[-_ ]?V?(?:ERSION)?[-_ ]?1(?:[-._]?[01])?(?!\d)(?![-._][2-9](?!\d))|(?<![A-Z\d.])1\.[01](?!\d|\.)|TLS1[._]?[01](?!\d)")


def legacy_tls(value, *, bare_versions: bool = False) -> str | None:
    """Return the legacy protocol named by *value* (TLS < 1.2 or any SSL), if any."""
    s = str(value or "").strip().upper()
    m = _TLS_OLD.search(s)
    if not m:
        return None
    token = m.group(0)
    if token[0].isdigit() and not bare_versions:
        return None
    return token
