"""Cryptographic settings in structured configuration (YAML, JSON, TOML, INI, .env, .properties, XML, .conf, Terraform).

Only recognised setting names are interpreted, so prose mentioning an algorithm
is never evidence.  Line numbers refer to the original file.
"""
from __future__ import annotations

import re

from scanner.algorithms import Asset, cipher_suite, classify, legacy_tls, with_key_bits

_KV = re.compile(r"""^\s*(?:-\s+|export\s+)?["']?(?P<key>[A-Za-z_][\w.\-]*)(?:\[\w*\])?["']?\s*(?:=>|[:=])\s*(?P<val>.*?)\s*,?\s*$""")
_NGINX = re.compile(r"^\s*(?P<key>ssl_protocols|ssl_ciphers|SSLProtocol|SSLCipherSuite|ssl-default-bind-options)\s+(?P<val>.+?);?\s*$", re.I)
_FLAG = re.compile(r"--(?P<key>tls-cipher-suites|tls-min-version|cipher-suites|tls-min)[=-](?P<val>[^\"'\s\]]+)")
_XML = re.compile(r"<\s*(?P<key>[\w.:-]+)[^>]*>\s*(?P<val>[^<]+?)\s*<")
_MIN_TLS = re.compile(r"(?:min|minimum|minimal)[\w-]*(?:tls|protocol|ssl)[\w-]*|(?:tls|ssl)[\w-]*min[\w-]*version[\w-]*|(?:tls|ssl)[_-]?versions?|ssl[_-]?protocols?|sslprotocol|"
                      r"(?:enabled|allowed|supported)[_-]?(?:tls|ssl)?[_-]?protocols?|tls[_-]?protocols?|security[_-]?protocol|protocol[_-]?versions?|minimumprotocolversion|tls[_-]?security[_-]?policy|ssl[_-]?policy(?:[_-]?name)?|security[_-]?policy(?:name)?", re.I)
_SUITES = re.compile(r"(?:ssl|tls)?[\w-]*cipher[\w-]*|custom[_-]?features|ssl[_-]?policy|sslpolicy", re.I)
_LIST_ITEM = re.compile(r"""^\s*-\s+["']?(?P<val>[A-Za-z0-9_.\-]+)["']?\s*$""")
_NAME_VALUE = re.compile(r"""^\s*(?:-\s+)?["']?(?:name|attribute_?name)["']?\s*[:=]\s*["']?(?P<val>[A-Za-z0-9_.\-]+)["']?\s*,?\s*$""", re.I)
_VALUE_TRUE = re.compile(r"""["']?(?:value|attribute_?value)["']?\s*[:=]\s*["']?(?P<v>\w+)""", re.I)


def _tls(token):
    return Asset("TLS", token, weak=True, severity="HIGH", reason=f"Legacy protocol {token} enabled (RFC 8996 / RFC 7568)")


# ---- settings whose meaning depends on the section, the element or the combination of values
_SECTION = re.compile(r"^\s*\[+\s*([^\]]+?)\s*\]+\s*$")
_VERSION_KEY = re.compile(r"(?:min(?:imum)?|max(?:imum)?)?[-_.]?(?:proto(?:col)?)?[-_.]?(?:version|protocol)s?|minproto(?:col)?", re.I)
_PREFIXED = re.compile(r"(?:^|[_.\-])(?:(?:min(?:imum)?|minimal)[_-]?(?:tls|ssl)(?:[_-]?(?:version|protocol))?|(?:tls|ssl)[_-]?(?:min(?:imum)?[_-]?)?(?:enabled[_-]?)?(?:version|protocol)s?|(?:https|ssl|tls)[_.-](?:enabled[-_.])?protocols?|(?:tls|jdk\.tls)\.client\.protocols)$", re.I)
_CIPHER_KEY = re.compile(r"(?:^|[_.\-])(?:(?:ssl|tls)?[_.\-]?cipher(?:s|[_-]?(?:suites?|list|string))|cipherstring|ssl[_-]?cipher)$", re.I)
_ALGORITHM_KEY = re.compile(r"(?:^|[_.\-]|(?<=[a-z]))(?:algorithm|algo|alg|cipher|digest|default_md|hash(?:ing)?|signature|mac|encryption|hmac)(?:[_.\-]?(?:algorithm|algo|type|name|method|scheme|function|func|mode))?$", re.I)
_ALIAS_BAD = {"LOW", "EXP", "EXPORT", "EXPORT40", "EXPORT56", "ENULL", "NULL", "ANULL", "ADH", "AECDH", "RC4", "RC2", "3DES", "DES", "MD5"}
_XML_ATTRIBUTES = re.compile(r"""([\w.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
ELB_POLICY = re.compile(r"^(?:FORWARD_SECRECY_|TLS13_)(?:TLS)?1_?[01](?!\d)")         # names of AWS CDK policies that accept TLS 1.0 or 1.1
_KEY_FORMATS = (".ini", ".cfg", ".conf", ".env", ".toml", ".properties", ".xml")


def _weak(reason, value):
    return Asset("TLS", value[:60], weak=True, severity="HIGH", reason=reason)


def enabled_legacy(value):
    """Legacy protocol that a protocol list leaves enabled.  Understands `all -TLSv1`, `!TLSv1`, `+TLSv1` and `A+B`."""
    signs, everything = {}, False
    for sign, word in re.findall(r"([+!-]?)\s*([A-Za-z][\w.]*|\d\.\d)", re.sub(r"(?<=[A-Za-z\d])\+", " +", value)):
        if word.lower() in ("all", "any"): everything = sign not in ("-", "!"); continue
        token = legacy_tls(word, bare_versions=True)
        if token: signs[re.sub(r"[^A-Z\d]", "", token.upper()).replace("TLSV1", "TLS1").replace("TLS10", "TLS1")] = (token, sign in ("-", "!"))
    left = next((token for token, off in signs.values() if not off), None)
    if left is None and everything and not all(signs.get(k, (None, False))[1] for k in ("TLS1", "TLS11")): return "TLSv1 (all)"
    return left


def weak_cipher_list(value):
    """First weak entry of an OpenSSL-style or comma-separated cipher list, with the reason."""
    parts = [p.strip("\"' ") for p in re.split(r"[\s,:;]+", value) if p.strip("\"' ")]
    removed = {p[1:].upper() for p in parts if p[:1] in "!-"}
    level = re.search(r"@SECLEVEL=[01](?!\d)", value, re.I)
    if level: return level.group(0), f"{level.group(0)} accepts keys below 112-bit strength and SHA-1 signatures"
    for part in parts:
        if part[:1] in "!-": continue
        name = part.lstrip("+").upper()
        if name in _ALIAS_BAD and name not in removed: return part, f"cipher list enables {part}"
        bad = next((x for x in name.split("+") if x in _ALIAS_BAD), None) if "+" in name else None              # `ECDH+3DES` selects the intersection
        if bad and not removed & {bad, name}: return part, f"cipher list enables {part}"
        if name in ("ALL", "COMPLEMENTOFALL") and "ANULL" not in removed: return part, f"cipher list {part} includes unauthenticated suites"
        if name == "ALL" and not removed & {"3DES", "DES", "MEDIUM"}: return part, f"cipher list {part} includes 3DES where the library supports it"
        found = cipher_suite(part)
        if found and found[0]: return part, found[1]
    return None


def _algorithm_value(value):
    text = value.strip("\"' ;,")
    if not re.fullmatch(r"[A-Za-z][\w./+ -]{1,39}", text) or re.search(r"\.(?:com|org|net|io|py|js|key|pem|crt|json|ya?ml|txt)$|/[a-z]{3,}/", text, re.I): return []
    rest = re.sub(r"(?i)with|and|rsa|dsa|ecdsa|hmac|aes|sha|md|des|ede|ecb|cbc|gcm|ctr|cfb|ofb|pkcs|oaep|padding|no|none|triple|crypt|hash|digest|bit|base64|hex|\d+|[-_./+ ]", "", text)
    found = classify(text)
    return found if len(rest) <= 12 else []


def settings(comment_free, extension):
    """Yield (line, Asset, text) for settings of configuration files read by servers and libraries."""
    section, open_list = "", None
    for i, line in enumerate(comment_free.splitlines(), 1):
        if not line.strip(): continue
        head = _SECTION.match(line)
        if head and extension != ".xml": section, open_list = head.group(1), None; continue
        pairs = []
        if extension == ".xml":
            element = (re.search(r"<\s*([\w.:-]+)", line) or [None, ""])[1]
            attributes = {k: a or b for k, a, b in _XML_ATTRIBUTES.findall(line)}
            named = next((attributes[k] for k in ("key", "name", "Key", "Name") if k in attributes), None)
            value = next((attributes[k] for k in ("value", "Value") if k in attributes), None)
            if named and value is None: value = (re.search(r">\s*([^<>]+?)\s*</", line) or [None, None])[1]
            if named and value: pairs.append((named, value))
            for k, v in attributes.items():
                if k.lower() == "protocols" or re.fullmatch(r"(?i)ssl_?(?:enabled)?protocols?|(?:enabled|allowed)[-_]?protocols|securityprotocol|min(?:imum)?tls(?:version)?", k): pairs.append(("tls_protocols", v))
                elif re.fullmatch(r"(?i)ciphers|ciphersuites?|enabledciphersuites", k): pairs.append(("ciphers", v))
                elif element.lower() == "machinekey" and k in ("validation", "decryption"): pairs.append(("algorithm", v))
                elif _ALGORITHM_KEY.search(k): pairs.append((k, v))
            text = re.search(r"<\s*([\w.:-]+)[^>]*>\s*([^<]+?)\s*</", line)
            if text and not named: pairs.append((text.group(1), text.group(2)))
        else:
            m = _KV.match(line) or re.match(r"^\s*(?P<key>[A-Za-z][\w-]*)\s+(?P<val>\S.*)$", line) if extension in (".conf", ".cfg", ".ini") else _KV.match(line)
            if m:
                key, val = m.group("key"), m.group("val"); open_list = key if val.startswith("[") and "]" not in val else None
                pairs.append((key, val.strip("[]")))
            elif open_list:
                pairs.append((open_list, line.strip().strip("[],")))
                if "]" in line: open_list = None
        for key, val in pairs:
            val = val.strip().strip("\"'"); key = key.removeprefix("export ").replace("enabled-", "enabled_")
            if key == "default_bits" and re.match(r"\d+\b", val) and int(re.match(r"\d+", val).group()) < 2048:
                yield i, with_key_bits(classify("RSA")[0], int(re.match(r"\d+", val).group())), line; continue
            if not val or "${" in val: continue
            tls_section = re.search(r"tls|ssl|https", section, re.I)
            explicit = _VERSION_KEY.fullmatch(key) and (tls_section or legacy_tls(val))
            if _PREFIXED.search(key) or key == "tls_protocols" or _MIN_TLS.fullmatch(key.split(".")[-1]) and (tls_section or not re.fullmatch(r"(?i)protocol[_-]?versions?", key) or legacy_tls(val)) or explicit:
                token = enabled_legacy(val)
                if token: yield i, _tls(token), line; continue
            if _CIPHER_KEY.search(key) or key == "ciphers" or tls_section and re.fullmatch(r"(?i)ciphers?|cipher_?suites", key):
                bad = weak_cipher_list(val)
                if bad: yield i, _weak(bad[1], bad[0]), line; continue
            if _ALGORITHM_KEY.search(key.split("[")[0]):
                for asset in _algorithm_value(val): yield i, asset, line


def _split(val):
    return [p for p in re.split(r"""[\s,:\[\]"']+""", val) if p]


def analyze_config(comment_free: str, extension: str):
    """Yield (line, Asset, original line) for legacy TLS versions, weak cipher suites and named algorithms."""
    if extension in _KEY_FORMATS:
        yield from settings(comment_free, extension)
    lines = comment_free.splitlines()
    list_key = None
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        node = re.search(r"--tls-min-v(1\.[01])(?!\d)", line)                                          # Node.js options, e.g. in NODE_OPTIONS
        if node: yield i, _tls(f"TLSv{node.group(1)}"), line
        node = re.search(r"--tls-cipher-list=([^\s\"']+)", line)
        bad = weak_cipher_list(node.group(1)) if node else None
        if bad: yield i, _weak(bad[1], bad[0]), line
        for m in _FLAG.finditer(line):
            for part in m.group("val").split(","):
                r = cipher_suite(part)
                if r and r[0]:
                    yield i, Asset("TLS", part, weak=True, severity="HIGH", reason=r[1]), line
                elif "min" in m.group("key") and legacy_tls(part):
                    yield i, _tls(legacy_tls(part)), line
        m = _XML.search(line) if extension == ".xml" else (_NGINX.match(line) or _KV.match(line))
        if m:
            key, val = m.group("key").split(".")[-1], m.group("val")
            list_key = key if val in ("", "[", "|", ">") else (list_key if val.startswith(("{",)) else None)
            named_protocol = key.lower() in ("protocol", "protocols") and legacy_tls(val)        # `ssl: protocols: [TLSv1.1]`
            if (_MIN_TLS.fullmatch(key) or named_protocol) and extension not in _KEY_FORMATS:
                token = enabled_legacy(val) if not val.lstrip("\"'").startswith(("ELB", "${")) else None
                if token:
                    yield i, _tls(token), line
            if key.lower() == "cloudfront_default_certificate" and val.strip("\"' ").lower() == "true":
                yield i, _tls("TLSv1 (CloudFront default certificate)"), line
            if _SUITES.fullmatch(key):
                for part in _split(val):
                    if part[:1] in "!-":
                        continue
                    r = cipher_suite(part)
                    if r and r[0]:
                        yield i, Asset("TLS", part, weak=True, severity="HIGH", reason=r[1]), line
            nv = _NAME_VALUE.match(line)
            if nv:
                # Load-balancer style attribute lists: {Name: Protocol-SSLv3|<suite>, Value: true}
                near = " ".join(lines[i - 1:i + 2])
                v = _VALUE_TRUE.search(near)
                if v and v.group("v").lower() not in ("false", "0"):
                    name = nv.group("val")
                    r = cipher_suite(name)
                    token = legacy_tls(name) if name.lower().startswith("protocol-") else None
                    if r and r[0]:
                        yield i, Asset("TLS", name, weak=True, severity="HIGH", reason=r[1]), line
                    elif token:
                        yield i, _tls(token), line
            continue
        item = _LIST_ITEM.match(line) or re.match(r"""^\s*["'](?P<val>[\w.\-]+)["']\s*,?\s*$""", line)
        if item and list_key:
            if _MIN_TLS.fullmatch(list_key):
                token = legacy_tls(item.group("val"), bare_versions=True)
                if token: yield i, _tls(token), line
            elif list_key.lower() == "protocols" and legacy_tls(item.group("val")): yield i, _tls(legacy_tls(item.group("val"))), line
            elif _SUITES.fullmatch(list_key):
                r = cipher_suite(item.group("val"))
                if r and r[0]: yield i, Asset("TLS", item.group("val"), weak=True, severity="HIGH", reason=r[1]), line
