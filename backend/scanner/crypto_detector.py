
"""Q-SHIELD detector entry points: `scan_file` (one file) and `scan_project` (cross-file context).

Detection is layered.  A parser-backed semantic pass (`scanner.semantic`) is
authoritative for source code; the lexical pass below supplies leads, handles
languages/files without a usable parse, structured configuration and secrets.
A lexical hit the semantic pass cannot confirm is retained as an unconfirmed,
low-confidence reference and is never reported as a weakness.
"""
import ast
import bisect
import io
import itertools
import os
import re
import tokenize

from scanner import semantic as _semantic
from scanner.hybrid import mark_hybrids as _mark_hybrids
from scanner.algorithms import PQC, QUANTUM_VULNERABLE, classify as _classify
from scanner.config_rules import analyze_config as _analyze_config
from scanner.iac_rules import analyze as _analyze_iac, relevant as _iac_relevant
from scanner.ir import LANGUAGE_OF as _LANGUAGE_OF


SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".go",
    ".php", ".rb", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".env",
    ".properties", ".xml", ".tf", ".cc", ".cnf", ".config", ".mjs", ".cjs"
}

ALGORITHM_PATTERNS = {
    "RSA": re.compile(
        r"\bRSA\b|rsa\.generate_private_key|"
        r"rsa\.RSAPrivateKey|rsa\.RSAPublicKey|RSA_(?:generate|new|public|private|encrypt|decrypt|sign|verify)\w*|OPENSSL_KEYTYPE_RSA",
        re.IGNORECASE
    ),
    "ECC": re.compile(
        r"\bECDSA\b|\bECDH\b|\bECC\b|"
        r"ec\.generate_private_key|ec\.SECP\d+[RK]?\d*|"
        r"\bX25519\b|\bX448\b|\bEd25519\b|\bEd448\b|"
        r"EllipticCurve|EC_KEY_(?:new|free|generate)\w*|ECDH_\w+|ECDSA_\w+",
        re.IGNORECASE
    ),
    "AES": re.compile(r"\bAES(?:-\d+)?(?:-GCM)?\b|\bAESGCM\b|\bEVP_aes_\d+_(?:gcm|cbc|ecb)\b|\bAes\.Create\b", re.IGNORECASE),
    "SHA-256": re.compile(r"(?:\b|with)SHA[-_]?256|sha256", re.IGNORECASE),
    "SHA-384": re.compile(r"(?:\b|with)SHA[-_]?384|sha384", re.IGNORECASE),
    "SHA-512": re.compile(r"(?:\b|with)SHA[-_]?512|sha512", re.IGNORECASE),
    "SHA-1": re.compile(r"\bSHA[-_]?1\b|sha1", re.IGNORECASE),
    "MD5": re.compile(r"\bMD5\b|md5", re.IGNORECASE),
    "DES": re.compile(r"\bDES\b|TripleDES|3DES|\bEVP_des_\w+|\bDES_\w+", re.IGNORECASE),
    # NIST-standardized post-quantum algorithm families. These patterns detect
    # family/parameter-set references; they do not prove correct implementation.
    "ML-KEM": re.compile(
        r"(?<![A-Za-z0-9])ML[-_ ]?KEM(?:[-_ ]?(?:512|768|1024))?(?![0-9])", re.IGNORECASE
    ),
    "ML-DSA": re.compile(
        r"(?<![A-Za-z0-9])ML[-_ ]?DSA(?:[-_ ]?(?:44|65|87))?(?![0-9])", re.IGNORECASE
    ),
    "SLH-DSA": re.compile(
        r"(?<![A-Za-z0-9])SLH[-_ ]?DSA(?:[-_ ]?(?:SHA2|SHAKE)[-_ ]?(?:128|192|256)[-_ ]?[SF])?",
        re.IGNORECASE,
    ),
}

WEAK_PATTERNS = [
    (
        re.compile(r"\bDES\b|TripleDES|\b3DES\b", re.IGNORECASE),
        "DES/3DES is deprecated or legacy cryptography",
        "HIGH"
    ),
    (
        re.compile(r"\bMD5\b|md5", re.IGNORECASE),
        "MD5 is unsuitable for security-sensitive hashing",
        "HIGH"
    ),
    (
        re.compile(r"\bSHA[-_]?1\b|sha1", re.IGNORECASE),
        "SHA-1 is deprecated for collision-resistant applications",
        "HIGH"
    ),
    (
        re.compile(r"AES[-_ ]?\d*[-_ ]?ECB|AES\.MODE_ECB|AES\s*/\s*ECB", re.IGNORECASE),
        "AES ECB mode does not provide semantic security",
        "HIGH"
    ),
    (
        re.compile(r"AES[-_ ]?\d*[-_ ]?CBC|AES\.MODE_CBC|AES\s*/\s*CBC", re.IGNORECASE),
        "AES CBC mode requires correct IV handling and separate authentication",
        "MEDIUM"
    ),
    (
        re.compile(r"TLSv?1\.0|TLSv?1\.1", re.IGNORECASE),
        "Legacy TLS protocol detected",
        "HIGH"
    ),
    (
        re.compile(r"verify\s*=\s*False", re.IGNORECASE),
        "TLS certificate verification appears disabled",
        "HIGH"
    ),
]

SECRET_PATTERNS = [
    re.compile(
        r"""(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)
        \s*[:=]\s*["'](?P<value>[^"']{8,})["']""",
        re.IGNORECASE | re.VERBOSE
    ),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        re.IGNORECASE
    ),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b")
]

_FIXTURE_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|testing|testdata|test-data|fixtures?|mocks?|mirage|examples?|samples?|docs?|testsuite|e2e|[\w-]+-tests?)/"
    r"|_test\.|[.-](?:test|spec)\.|_spec\.|Tests?\.(?:java|cs|php|kt)$", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"\$\{|\{\{|#\{|\$\(|%[sd({]|^<.*>$|^\$env:|^(.)\1+$|^(?:process\.env|os\.environ|getenv\(|env\()|change[_-]?me|replace[_-]?me|^your[_-]", re.IGNORECASE)
_LABEL = re.compile(r"[\W_]*[A-Za-z]+(?:[ ._:/-]+[A-Za-z]+)*[\W_]*")
_KEY_MATERIAL = re.compile(r"[A-Za-z0-9+/]{40}")


def _secret_evidence(lines, index, patterns):
    """None, "literal" (credential value) or "review" (only looks like one: a name, a label or a fixture).

    A PEM header counts only when key material follows, because parsers and writers contain the bare header."""
    line, best = lines[index], None
    for pattern in patterns:
        for match in pattern.finditer(line):
            if "PRIVATE KEY" in match.group().upper():
                rest = line[match.end():]
                if any(_KEY_MATERIAL.search(text) for text in (rest, *lines[index + 1:index + 6])):
                    return "literal"
                continue
            value = match.groupdict().get("value")
            if value is None:
                return "literal"                       # provider key format such as AKIA...
            value = value.strip()[:200]
            # `"&access_token=" + token + "` and minified code are not literals.
            if len(value) < 8 or value[0] in "+.,)" or _PLACEHOLDER.search(value) or re.search(r"\s", value) and re.search(r"[(){};=]", value):
                continue
            if _LABEL.fullmatch(value):
                best = "review"
            else:
                return "literal"
    return best


AST_CRYPTO_APIS = {
    "generate_private_key",
    "generate_key",
    "AESGCM",
    "PBKDF2HMAC",
    "scrypt",
    "Scrypt",
    "Argon2id",
    "bcrypt",
    "sha256",
    "sha384",
    "sha512",
    "sha1",
    "md5",
    "encrypt",
    "decrypt",
}


def _remove_python_comments(source):
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        result = []

        for token in tokens:
            if token.type == tokenize.COMMENT:
                token = tokenize.TokenInfo(
                    token.type, "", token.start, token.end, token.line
                )
            result.append(token)

        return tokenize.untokenize(result)
    except (tokenize.TokenError, IndentationError):
        return source


def _blank_span(buffer, start, end):
    """Blank a source span while preserving CR/LF and character offsets."""
    for position in range(start, min(end, len(buffer))):
        if buffer[position] not in "\r\n":
            buffer[position] = " "


def _find_quoted_end(source, start, quote, *, raw=False, doubled_quote=False):
    """Return the exclusive end of a conventional quoted literal."""
    i = start + 1
    while i < len(source):
        char = source[i]
        if doubled_quote and char == quote and i + 1 < len(source) and source[i + 1] == quote:
            i += 2
            continue
        if not raw and char == "\\":
            i += 2
            continue
        if char == quote:
            return i + 1
        i += 1
    return len(source)


def _find_js_regex_end(source, start):
    """Best-effort JavaScript regex-literal end, including escaped slashes/classes."""
    i = start + 1
    in_class = False
    escaped = False
    while i < len(source):
        char = source[i]
        if char in "\r\n":
            return start  # likely division or malformed regex; do not mask
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            i += 1
            while i < len(source) and source[i].isalpha():
                i += 1
            return i
        i += 1
    return start


def _looks_like_js_regex(source, index):
    """Heuristic for a regex literal position; avoids interpreting division as regex."""
    prefix = source[max(0, index - 200):index].rstrip()
    if not prefix:
        return True
    if prefix[-1] in "=(:,[!&|?{};\n":
        return True
    return bool(re.search(r"\b(?:return|throw|case|delete|void|typeof|instanceof|in|of|yield|await)\s*$", prefix))


def _find_heredoc_end(source, start, label):
    """Find PHP/Ruby heredoc terminator line and return its exclusive end."""
    line_start = source.find("\n", start)
    if line_start < 0:
        return len(source)
    cursor = line_start + 1
    pattern = re.compile(rf"^[ \t]*{re.escape(label)};?[ \t]*(?:\r?\n|$)", re.MULTILINE)
    match = pattern.search(source, cursor)
    return match.end() if match else len(source)


_LINE_END = re.compile(r"[\r\n]|\Z")


def _preprocess_nonpython(source, extension):
    """Return (comment-free source, executable-code view), preserving offsets/lines.

    This lightweight lexer deliberately targets common lexical forms in the
    supported languages. It is not a complete compiler parser. Comments are
    blanked in both views; literals are retained in the comment-free view and
    blanked in the executable-code view. JavaScript template interpolations are
    recursively treated as code while template text is masked.
    """
    ext = extension.lower()
    comment_chars = list(source)
    code_chars = list(source)
    n = len(source)
    php = ext == ".php"
    ruby = ext == ".rb"
    js_like = ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    xml_like = ext == ".xml"
    hash_comments = php or ruby or ext in {".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".tf"}
    slash_comments = ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".tf", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".go", ".php", ".rb"}

    def blank_both(a, b):
        _blank_span(comment_chars, a, b)
        _blank_span(code_chars, a, b)

    def blank_code(a, b):
        _blank_span(code_chars, a, b)

    # Characters that can never start a construct handled below are skipped in bulk.
    skip = re.compile(r"""[^"'`/#<$@{}R\n]*""" if ruby else r"""[^"'`/#<$@{}R]*""").match

    def process(start=0, stop_on_brace=False, brace_depth=0):
        i = start
        while i < n:
            # End of a JavaScript template interpolation.
            if stop_on_brace and source[i] == "}":
                if brace_depth == 0:
                    return i + 1
                brace_depth -= 1
                i += 1
                continue

            if stop_on_brace and source[i] == "{":
                brace_depth += 1
                i += 1
                continue

            # Ruby's =begin/=end block comments are only recognised at line start.
            if ruby and (i == 0 or source[i - 1] == "\n"):
                line_end = source.find("\n", i)
                if line_end < 0:
                    line_end = n
                if re.match(r"^[ \t]*=begin(?:\s|$)", source[i:line_end]):
                    end_match = re.search(r"(?m)^[ \t]*=end[ \t]*(?:\r?\n|$)", source[line_end + (line_end < n):])
                    if end_match:
                        end = line_end + (line_end < n) + end_match.end()
                    else:
                        end = n
                    blank_both(i, end)
                    i = end
                    continue

            # PHP heredoc/nowdoc and Ruby heredoc are literal blocks.
            if php and source.startswith("<<<", i):
                match = re.match(r"<<<\s*(?:'(?P<single>[A-Za-z_][A-Za-z0-9_]*)'|\"(?P<double>[A-Za-z_][A-Za-z0-9_]*)\"|(?P<bare>[A-Za-z_][A-Za-z0-9_]*))", source[i:])
                if match:
                    label = next(value for value in match.groupdict().values() if value)
                    end = _find_heredoc_end(source, i, label)
                    blank_code(i, end)
                    i = end
                    continue
            if ruby and source.startswith("<<", i):
                # Avoid common shift operators by requiring an identifier-like
                # delimiter followed by a newline or punctuation boundary.
                match = re.match(r"<<[-~]?(?:'(?P<single>[A-Za-z_][A-Za-z0-9_]*)'|\"(?P<double>[A-Za-z_][A-Za-z0-9_]*)\"|(?P<bare>[A-Z][A-Za-z0-9_]*))", source[i:])
                if match:
                    label = next(value for value in match.groupdict().values() if value)
                    end = _find_heredoc_end(source, i, label)
                    blank_code(i, end)
                    i = end
                    continue

            # C++ raw string: R"delimiter(contents)delimiter".
            if ext in {".c", ".cc", ".cpp", ".h", ".hpp"} and source.startswith('R"', i):
                open_paren = source.find("(", i + 2, min(n, i + 20))
                if open_paren >= 0:
                    delimiter = source[i + 2:open_paren]
                    if not any(c.isspace() or c in "\\()" for c in delimiter):
                        terminator = ")" + delimiter + '"'
                        close = source.find(terminator, open_paren + 1)
                        end = close + len(terminator) if close >= 0 else n
                        blank_code(i, end)
                        i = end
                        continue

            # Java text blocks and C# raw string literals (three or more quotes).
            if ext == ".java" and source.startswith('"""', i):
                close = source.find('"""', i + 3)
                end = close + 3 if close >= 0 else n
                blank_code(i, end)
                i = end
                continue
            if ext == ".cs" and source[i] == '"':
                quote_count = 1
                while i + quote_count < n and source[i + quote_count] == '"':
                    quote_count += 1
                if quote_count >= 3:
                    marker = '"' * quote_count
                    close = source.find(marker, i + quote_count)
                    end = close + quote_count if close >= 0 else n
                    blank_code(i, end)
                    i = end
                    continue

            # JavaScript regex literals: mask their contents before comment checks.
            if (js_like or ruby) and source[i] == "/" and i + 1 < n and source[i + 1] not in "/*" and _looks_like_js_regex(source, i):
                end = _find_js_regex_end(source, i)
                if end > i:
                    blank_code(i, end)
                    i = end
                    continue

            # Comments. PHP supports # and //; Ruby uses #; C# # directives
            # are deliberately not treated as comments.
            if source.startswith("/*", i) and slash_comments:
                close = source.find("*/", i + 2)
                end = close + 2 if close >= 0 else n
                blank_both(i, end)
                i = end
                continue
            if xml_like and source.startswith("<!--", i):
                close = source.find("-->", i + 4)
                end = close + 3 if close >= 0 else n
                blank_both(i, end)
                i = end
                continue
            if source.startswith("//", i) and slash_comments:
                end = i
                end = _LINE_END.search(source, i).start()
                blank_both(i, end)
                i = end
                continue
            if hash_comments and source[i] == "#":
                # In YAML/INI-like formats, # starts a comment only at the
                # beginning of a token or after whitespace. In PHP/Ruby it is
                # a line comment marker except PHP attributes (#[]).
                if php and source.startswith("#[", i):
                    pass
                elif i == 0 or source[i - 1].isspace() or php or ruby:
                    end = i
                    end = _LINE_END.search(source, i).start()
                    blank_both(i, end)
                    i = end
                    continue

            # C# interpolated strings: mask literal text but preserve expressions.
            if ext == ".cs":
                prefix = None
                quote_index = None
                verbatim = False
                if source.startswith('$@"', i) or source.startswith('@$"', i):
                    prefix = source[i:i + 2]
                    quote_index = i + 2
                    verbatim = True
                elif source.startswith('$"', i):
                    prefix = "$"
                    quote_index = i + 1
                if quote_index is not None:
                    blank_code(i, quote_index + 1)
                    j = quote_index + 1
                    while j < n:
                        if not verbatim and source[j] == "\\":
                            blank_code(j, min(j + 2, n))
                            j += 2
                            continue
                        if verbatim and source.startswith('""', j):
                            blank_code(j, j + 2)
                            j += 2
                            continue
                        if source.startswith("{{", j) or source.startswith("}}", j):
                            blank_code(j, j + 2)
                            j += 2
                            continue
                        if source[j] == "{":
                            j = process(j + 1, stop_on_brace=True, brace_depth=0)
                            continue
                        if source[j] == '"':
                            blank_code(j, j + 1)
                            j += 1
                            break
                        blank_code(j, j + 1)
                        j += 1
                    i = j
                    continue

            # C# verbatim strings use doubled quotes and do not treat backslash as escape.
            if ext == ".cs" and source.startswith('@"', i):
                end = _find_quoted_end(source, i + 1, '"', raw=True, doubled_quote=True)
                blank_code(i, end)
                i = end
                continue

            # JavaScript template literal: mask static text, recurse into ${...}.
            if js_like and source[i] == "`":
                blank_code(i, i + 1)
                i += 1
                while i < n:
                    if source[i] == "\\":
                        blank_code(i, min(i + 2, n))
                        i += 2
                        continue
                    if source.startswith("${", i):
                        # Keep the interpolation delimiters but process its code.
                        i += 2
                        i = process(i, stop_on_brace=True, brace_depth=0)
                        continue
                    if source[i] == "`":
                        blank_code(i, i + 1)
                        i += 1
                        break
                    blank_code(i, i + 1)
                    i += 1
                continue

            # Ordinary strings/chars. Go backticks are raw strings (no escapes).
            if source[i] in "'\"`":
                quote = source[i]
                raw = ext == ".go" and quote == "`"
                doubled = ext in {".cs"} and quote == '"'
                end = _find_quoted_end(source, i, quote, raw=raw, doubled_quote=doubled)
                blank_code(i, end)
                i = end
                continue

            i += 1
            if not (ruby and source[i - 1] == "\n"):      # Ruby needs a check at each line start
                i = skip(source, i).end()
        return i

    process()
    return "".join(comment_chars), "".join(code_chars)


def _remove_other_comments(source, extension=""):
    """Remove comments from non-Python source, preserving line/column positions."""
    return _preprocess_nonpython(source, extension)[0]


def _mask_strings(source, language):
    """Mask non-Python literals while preserving source positions.

    `language` accepts either a filename extension (preferred) or the legacy
    boolean `is_python` argument for backwards compatibility.
    """
    if language is True or language == ".py":
        try:
            lines = source.splitlines(keepends=True)
            tokens = tokenize.generate_tokens(io.StringIO(source).readline)
            string_token_types = {tokenize.STRING}
            for token_name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END"):
                token_type = getattr(tokenize, token_name, None)
                if token_type is not None:
                    string_token_types.add(token_type)
            for token in tokens:
                if token.type not in string_token_types:
                    continue
                start_line, start_col = token.start
                end_line, end_col = token.end
                for line_index in range(start_line - 1, end_line):
                    if line_index < 0 or line_index >= len(lines):
                        continue
                    line = lines[line_index]
                    segment_start = start_col if line_index == start_line - 1 else 0
                    segment_end = end_col if line_index == end_line - 1 else len(line.rstrip("\r\n"))
                    segment = line[segment_start:segment_end]
                    masked = "".join("\n" if c == "\n" else "\r" if c == "\r" else " " for c in segment)
                    lines[line_index] = line[:segment_start] + masked + line[segment_end:]
            return "".join(lines)
        except (tokenize.TokenError, IndentationError):
            return source
    extension = language if isinstance(language, str) else ""
    return _preprocess_nonpython(source, extension)[1]

# Lower-case substrings, at least one of which every match of the corresponding expression contains.
_REQUIRED = {
    "RSA": ("rsa",), "ECC": ("ecdsa", "ecdh", "ecc", "ec.", "25519", "448", "ellipticcurve", "ec_key_"), "AES": ("aes",),
    "SHA-256": ("256",), "SHA-384": ("384",), "SHA-512": ("512",), "SHA-1": ("sha1", "sha-1", "sha_1"), "MD5": ("md5",), "DES": ("des",),
    "ML-KEM": ("kem",), "ML-DSA": ("dsa",), "SLH-DSA": ("dsa",),
}
_WEAK_REQUIRED = (("des",), ("md5",), ("sha1", "sha-1", "sha_1"), ("ecb",), ("cbc",), ("tlsv1.", "tls1."), ("verify",))
_SECRET_REQUIRED = (("api_key", "api-key", "apikey", "secret_key", "secret-key", "secretkey", "access_token", "access-token", "accesstoken", "password"),
                    ("private key-----",), ("akia",))

CONFIG_EXTENSIONS = {
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".properties", ".xml", ".tf",
}
CONFIG_KEYS = (
    "algorithm|cipher|encryption|hash|tls_version|tlsversion|protocol|legacy_cipher"
)


def _extract_config_assignments(source, extension):
    """Return (line, key, value, original_line) for recognised config keys.

    This deliberately limits configuration detection to known cryptographic
    property names. A cryptographic term in a description, comment or Python
    docstring is not sufficient evidence of a configured algorithm.
    """
    entries = []
    if extension == ".py":
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return entries
        accepted = {item.casefold() for item in CONFIG_KEYS.split("|")}

        def add_value(key, value_node, line_number):
            if isinstance(key, str) and key.casefold() in accepted and isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
                lines = source.splitlines()
                original_line = lines[line_number - 1] if 0 < line_number <= len(lines) else ""
                entries.append((line_number, key, value_node.value, original_line))

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        add_value(target.id, node.value, getattr(node, "lineno", 1))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                add_value(node.target.id, node.value, getattr(node, "lineno", 1))
            elif isinstance(node, ast.Dict):
                for key_node, value_node in zip(node.keys, node.values):
                    if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                        add_value(key_node.value, value_node, getattr(key_node, "lineno", getattr(node, "lineno", 1)))
        return entries

    if extension == ".xml":
        patterns = [
            re.compile(
                rf"<\s*(?P<key>{CONFIG_KEYS})\b[^>]*>\s*(?P<value>[^<]+)",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?P<key>{CONFIG_KEYS})\s*=\s*['\"](?P<value>[^'\"]+)['\"]",
                re.IGNORECASE,
            ),
        ]
    else:
        patterns = [re.compile(
            rf"['\"]?(?P<key>{CONFIG_KEYS})['\"]?(?:\s*:\s*[A-Za-z_][A-Za-z0-9_<>, ]*)?\s*(?::=|=|:)\s*['\"]?(?P<value>[A-Za-z0-9_.:/+-]+)",
            re.IGNORECASE,
        )]

    lines = None
    for match in (m for pattern in patterns for m in pattern.finditer(source)):
        line_number = source.count("\n", 0, match.start()) + 1
        lines = lines if lines is not None else source.splitlines()
        original_line = lines[line_number - 1] if line_number <= len(lines) else ""
        entries.append((line_number, match.group("key"), match.group("value"), original_line))
    return entries


CRYPTO_API_ARGUMENT_PATTERNS = [
    re.compile(
        r"\b(?:Cipher\.getInstance|MessageDigest\.getInstance|Mac\.getInstance|"
        r"KeyFactory\.getInstance|KeyPairGenerator\.getInstance|Signature\.getInstance)"
        r"\s*\(\s*['\"]([^'\"]+)['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:createCipheriv|createDecipheriv|createCipher|createDecipher)"
        r"\s*\(\s*['\"]([^'\"]+)['\"]",
        re.IGNORECASE,
    ),
]



def _extract_crypto_api_arguments_from_source(source, code):
    """Extract selected API algorithm arguments across physical line breaks.

    Returns a mapping keyed by the physical line containing the literal
    argument. Function names are located only in the comment/string-masked
    code view, while argument values and evidence snippets come from the
    offset-aligned comment-free source.
    """
    calls = re.compile(
        r"\b(?P<name>Cipher\.getInstance|MessageDigest\.getInstance|Mac\.getInstance|"
        r"KeyFactory\.getInstance|KeyPairGenerator\.getInstance|Signature\.getInstance|"
        r"createCipheriv|createDecipheriv|createCipher|createDecipher|createHash|createHmac|"
        r"hash|hash_hmac|openssl_encrypt|openssl_decrypt)\s*\(",
        re.IGNORECASE,
    )
    by_line = {}

    def parse_arguments(open_paren):
        args = []
        arg_start = open_paren + 1
        cursor = arg_start
        depths = {"(": 0, "[": 0, "{": 0}
        quote = None
        escaped = False
        close_index = None
        while cursor < len(source):
            char = source[cursor]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
            else:
                if char in ("'", '"'):
                    quote = char
                elif char == "(":
                    depths["("] += 1
                elif char == ")":
                    if depths["("] == 0 and depths["["] == 0 and depths["{"] == 0:
                        args.append((arg_start, cursor))
                        close_index = cursor
                        break
                    depths["("] = max(0, depths["("] - 1)
                elif char == "[":
                    depths["["] += 1
                elif char == "]":
                    depths["["] = max(0, depths["["] - 1)
                elif char == "{":
                    depths["{"] += 1
                elif char == "}":
                    depths["{"] = max(0, depths["{"] - 1)
                elif char == "," and not any(depths.values()):
                    args.append((arg_start, cursor))
                    arg_start = cursor + 1
            cursor += 1
        return args, close_index

    for match in calls.finditer(code):
        name = match.group("name").casefold()
        argument_index = 1 if name in {"openssl_encrypt", "openssl_decrypt"} else 0
        args, close_index = parse_arguments(match.end() - 1)
        if argument_index >= len(args):
            continue
        start, end = args[argument_index]
        raw_argument = source[start:end].strip()
        if len(raw_argument) < 2 or raw_argument[0] not in ("'", '"') or raw_argument[-1] != raw_argument[0]:
            continue
        value = raw_argument[1:-1]
        leading_whitespace = len(source[start:end]) - len(source[start:end].lstrip())
        literal_start = start + leading_whitespace
        line_number = source.count("\n", 0, literal_start) + 1
        usage_end = close_index + 1 if close_index is not None else end
        usage = re.sub(r"\s+", " ", source[match.start():usage_end]).strip()
        by_line.setdefault(line_number, []).append((value, usage[:200]))
    return by_line



def _add_finding(findings, seen, file_name, line_number,
                 algorithm, algorithm_type, detected_usage,
                 finding, severity, recommendation,
                 evidence_kind="source_reference"):
    """Append a finding with an explicit source-evidence classification."""

    key = (file_name, line_number, algorithm)

    if key in seen:
        return

    seen.add(key)

    findings.append({
        "file_name": file_name,
        "line_number": line_number,
        "algorithm": algorithm,
        "algorithm_type": algorithm_type,
        "detected_usage": detected_usage[:200],
        "evidence_kind": evidence_kind,
        "finding": finding,
        "severity": severity,
        "recommendation": recommendation
    })


def get_algorithm_type(algorithm):
    if algorithm in ("DH", "DSA"):
        return "Asymmetric"
    if algorithm in ("RC2", "RC4", "RC5", "IDEA", "Blowfish", "CAST5", "Skipjack", "XOR", "ChaCha20", "Camellia", "SEED", "SM4", "ARIA"):
        return "Symmetric"
    if algorithm in ("MD2", "MD4", "RIPEMD"):
        return "Hashing"
    if algorithm == "KDF":
        return "Key derivation"
    if algorithm == "ML-KEM":
        return "Post-quantum key encapsulation"
    if algorithm in ("ML-DSA", "SLH-DSA"):
        return "Post-quantum digital signature"
    if algorithm in ("RSA", "ECC"):
        return "Asymmetric"
    if algorithm in ("AES", "DES"):
        return "Symmetric"
    if algorithm.startswith("SHA") or algorithm == "MD5":
        return "Hashing"
    return "Unknown"


def get_algorithm_assessment(algorithm):
    if algorithm in ("ML-KEM", "ML-DSA", "SLH-DSA"):
        return (
            "Post-quantum algorithm reference",
            "INFO",
            "Static PQC family reference detected. Verify the parameter set, required operations, provider support, key lifecycle and application-level behaviour; this reference is not proof of a valid PQC implementation.",
        )

    if algorithm in ("RSA", "ECC"):
        return (
            "Migration planning",
            "HIGH",
            "Review and plan post-quantum migration"
        )

    if algorithm in ("MD5", "SHA-1", "DES"):
        return (
            "Deprecated / weak",
            "HIGH",
            "Replace or redesign this cryptographic usage"
        )

    if algorithm == "AES":
        return (
            "Retain, review mode",
            "LOW",
            "Verify that an authenticated encryption mode is being used"
        )

    if algorithm in ("SHA-256", "SHA-384", "SHA-512"):
        return (
            "Modern digest adoption",
            "INFO",
            "Modern digest detected; confirm intended use and protocol compatibility."
        )

    return (
        "Review",
        "MEDIUM",
        "Review the cryptographic implementation"
    )


def _detect_ast_apis(source, file_name, findings, seen):
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        function_name = ""

        if isinstance(node.func, ast.Name):
            function_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            function_name = node.func.attr

        if function_name in AST_CRYPTO_APIS:
            _add_finding(
                findings, seen, file_name,
                getattr(node, "lineno", 1),
                "Cryptographic API", "Implementation",
                function_name,
                "Cryptographic API usage detected through Python AST",
                "INFO",
                "Review the cryptographic API implementation",
                evidence_kind="python_ast_call",
            )


def _lexical_scan(filename, source, extension):
    findings = []
    seen = set()
    is_python = extension == ".py"
    is_config_file = extension in CONFIG_EXTENSIONS

    comment_free = (
        _remove_python_comments(source)
        if is_python
        else _remove_other_comments(source, extension)
    )

    original_lines = comment_free.splitlines()
    code_only = _mask_strings(comment_free, is_python if is_python else extension)
    code_lines = code_only.splitlines()
    api_arguments_by_line = (
        {} if is_config_file or is_python
        else _extract_crypto_api_arguments_from_source(comment_free, code_only)
    )

    config_entries = _extract_config_assignments(comment_free, extension)
    config_by_line = {}
    for line_number, key, value, original_line in config_entries:
        config_by_line.setdefault(line_number, []).append((key, value, original_line))


    # A pattern that matches nowhere in the file cannot match on any of its lines.
    # Substring tests decide this cheaply; the exact expressions run only on candidate lines.
    lowered = comment_free.lower()

    def possible(required):
        return any(token in lowered for token in required)

    active = {name: rx for name, rx in ALGORITHM_PATTERNS.items() if possible(_REQUIRED[name])}
    active_weak = [entry for entry, required in zip(WEAK_PATTERNS, _WEAK_REQUIRED) if possible(required)]
    active_secrets = [rx for rx, required in zip(SECRET_PATTERNS, _SECRET_REQUIRED) if possible(required)]
    env_like = extension in {".env", ".ini", ".conf", ".properties"}
    if env_like:
        candidates = range(len(original_lines))
    else:
        # Only lines on which some pattern, API argument or configuration key was located need inspection.
        hits = {line - 1 for line in (*api_arguments_by_line, *config_by_line)}
        for text, patterns in ((code_only, () if is_config_file else (*active.values(), *(entry[0] for entry in active_weak))), (comment_free, active_secrets)):
            if not patterns:
                continue
            starts = [0, *itertools.accumulate(len(line) for line in text.splitlines(keepends=True))]
            hits.update(bisect.bisect_right(starts, match.start()) - 1 for rx in patterns for match in rx.finditer(text))
        candidates = sorted(hits)

    for index in candidates:
        if not 0 <= index < len(original_lines):
            continue
        original_line = original_lines[index]
        line_number = index + 1
        code_line = code_lines[index] if index < len(code_lines) else ""
        if not original_line.strip():
            continue

        # 1. Source-code detection: scan executable code only. Structured
        # configuration files use the recognised-key path below instead of
        # broad text matching, preventing descriptions from becoming findings.
        if not is_config_file:
            is_import = code_line.strip().startswith(("import ", "from "))
            for algorithm, pattern in active.items():
                if is_import and algorithm in (
                    "RSA", "ECC", "AES", "DES", "ML-KEM", "ML-DSA", "SLH-DSA"
                ):
                    # Imports alone show module availability, not use of an
                    # algorithm. A concrete source/API reference is required.
                    continue
                if pattern.search(code_line):
                    finding, severity, recommendation = get_algorithm_assessment(algorithm)
                    if algorithm == "AES":
                        if re.search(r"GCM|AESGCM", code_line, re.IGNORECASE):
                            finding = "Authenticated encryption adoption"
                            severity = "INFO"
                            recommendation = (
                                "AES-GCM provides authenticated encryption; verify nonce uniqueness, "
                                "authentication-tag handling and associated-data consistency."
                            )
                        elif re.search(r"CBC|MODE_CBC", code_line, re.IGNORECASE):
                            finding = "Review encryption mode"
                            severity = "MEDIUM"
                            recommendation = (
                                "CBC does not provide authentication. Consider authenticated encryption such as AES-GCM"
                            )
                        elif re.search(r"ECB|MODE_ECB", code_line, re.IGNORECASE):
                            finding = "Weak encryption mode"
                            severity = "HIGH"
                            recommendation = "Replace ECB with an authenticated mode such as AES-GCM"
                    _add_finding(
                        findings, seen, filename, line_number,
                        algorithm, get_algorithm_type(algorithm), code_line.strip(),
                        finding, severity, recommendation,
                        evidence_kind="source_reference",
                    )

        # 2. Inspect algorithm strings passed to selected known crypto APIs.
        # This covers common Java and Node.js patterns without treating arbitrary
        # documentation strings as active cryptographic configuration.
        api_arguments = api_arguments_by_line.get(line_number, [])
        for value, api_usage in api_arguments:
            for algorithm, pattern in active.items():
                if not pattern.search(value):
                    continue
                finding, severity, recommendation = get_algorithm_assessment(algorithm)
                if algorithm == "AES":
                    if re.search(r"GCM|AESGCM", value, re.IGNORECASE):
                        finding = "Authenticated encryption adoption"
                        severity = "INFO"
                        recommendation = (
                            "AES-GCM provides authenticated encryption; verify nonce uniqueness, "
                            "authentication-tag handling and associated-data consistency."
                        )
                    elif re.search(r"CBC", value, re.IGNORECASE):
                        finding = "Review encryption mode"
                        severity = "MEDIUM"
                        recommendation = (
                            "CBC does not provide authentication. Consider authenticated encryption such as AES-GCM"
                        )
                    elif re.search(r"ECB", value, re.IGNORECASE):
                        finding = "Weak encryption mode"
                        severity = "HIGH"
                        recommendation = "Replace ECB with an authenticated mode such as AES-GCM"
                _add_finding(
                    findings, seen, filename, line_number,
                    algorithm, get_algorithm_type(algorithm), api_usage,
                    finding, severity, recommendation,
                    evidence_kind="api_argument",
                )

        # 3. Configuration detection only considers recognised cryptographic keys.
        for key, value, config_line in config_by_line.get(line_number, []):
            for algorithm, pattern in active.items():
                if not pattern.search(value):
                    continue
                finding, severity, recommendation = get_algorithm_assessment(algorithm)
                if algorithm == "AES":
                    if re.search(r"GCM|AESGCM", value, re.IGNORECASE):
                        finding = "Authenticated encryption adoption"
                        severity = "INFO"
                        recommendation = (
                            "AES-GCM provides authenticated encryption; verify nonce uniqueness, "
                            "authentication-tag handling and associated-data consistency."
                        )
                    elif re.search(r"CBC", value, re.IGNORECASE):
                        finding = "Review encryption mode"
                        severity = "MEDIUM"
                        recommendation = (
                            "CBC does not provide authentication. Consider authenticated encryption such as AES-GCM"
                        )
                    elif re.search(r"ECB", value, re.IGNORECASE):
                        finding = "Weak encryption mode"
                        severity = "HIGH"
                        recommendation = "Replace ECB with an authenticated mode such as AES-GCM"
                _add_finding(
                    findings, seen, filename, line_number,
                    algorithm, get_algorithm_type(algorithm), config_line.strip(),
                    finding, severity, recommendation,
                    evidence_kind="configuration_value",
                )

        # 3. Weak configurations. Structured config values are checked only
        # after a recognised key was identified; source code uses executable code.
        weak_inputs = []
        if not is_config_file:
            weak_inputs.append((code_line, "source_code_pattern", original_line.strip()))
            weak_inputs.extend(
                (value, "api_argument", usage)
                for value, usage in api_arguments
            )
        weak_inputs.extend(
            (value, "configuration_value", config_line.strip())
            for _, value, config_line in config_by_line.get(line_number, [])
        )
        for candidate, evidence_kind, evidence_usage in weak_inputs:
            for pattern, description, severity in active_weak:
                if not pattern.search(candidate):
                    continue
                _add_finding(
                    findings, seen, filename, line_number,
                    "Weak Configuration", "Configuration",
                    evidence_usage, description, severity,
                    "Review and replace the weak configuration",
                    evidence_kind=evidence_kind,
                )

        # 4. Detect hardcoded secrets. Comments have already been removed.
        secret_found = _secret_evidence(original_lines, index, active_secrets) if active_secrets else None
        if secret_found is None and env_like:
            env_match = re.match(
                r"^\s*(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*(?P<value>[^\s#]{12,})\s*$",
                original_line,
                re.IGNORECASE,
            )
            if env_match:
                candidate = env_match.group("value").strip("'\"")
                if not _PLACEHOLDER.search(candidate):
                    secret_found = "review" if _LABEL.fullmatch(candidate) else "literal"
        if secret_found:
            fixture = _FIXTURE_PATH.search(filename) is not None
            confirmed = secret_found == "literal" and not fixture
            _add_finding(
                findings, seen, filename, line_number,
                "Hardcoded Secret", "Secret", "[REDACTED]",
                "Potential hardcoded credential or secret" if confirmed else
                "Credential-like value in test, example or documentation code; confirm that it is not a live credential" if fixture else
                "Credential-like name with a plain word as value; confirm that it is not a live credential",
                "CRITICAL" if confirmed else "LOW",
                "Remove the secret from source code, store it securely and rotate it",
                evidence_kind="secret_assignment" if confirmed else "secret_review",
            )

    # 5. Python AST API detection. This is supplementary evidence and does not
    # by itself establish that an API is unsafe or that a specific algorithm is used.
    if is_python:
        _detect_ast_apis(comment_free, filename, findings, seen)

    return findings, comment_free


# A file with none of these tokens cannot yield a finding, so the much slower parsers are skipped.
# `_TOKENS` are looked up in lower-cased text; `_AMBIGUOUS` covers short names that also occur inside words.
_TOKENS = (
    "aes", "rijndael", "fernet", "sha1", "sha2", "sha3", "sha5", "sha-", "sha_", "shake", "keccak", "md5", "md4", "md2", "md_5", "md-5", "md_4", "md-4", "ripemd", "rmd160",
    "3des", "des3", "tripledes", "triple_des", "triple-des", "tdes", "tdea", "desede", "des_", "des-", "des/", "arcfour", "arc4", "arc2", "rc4", "rc2", "rc5",
    "blowfish", "cast5", "cast128", "skipjack", "chacha", "camellia", "ecdsa", "ecdh", "ecies", "eddsa", "ed25519", "ed448", "25519", "x448", "elliptic", "secp",
    "prime192", "prime256", "mlkem", "ml-kem", "ml_kem", "mldsa", "ml-dsa", "ml_dsa", "slhdsa", "slh-dsa", "slh_dsa", "xwing", "x-wing", "ml kem", "ml dsa", "slh dsa",
    "diffie", "ffdh", "pbkdf", "hkdf", "scrypt", "bcrypt", "argon2", "cipher", "crypto", "hashlib", "hmac", "digest", "openssl", "mcrypt", "getinstance", "createhash",
    "createsign", "createverify", "generatekeypair", "subtle.", "hash(", "hash_", "sslcontext", "encrypt", "decrypt", "signature", "tls", "ssl",
    "legacy_cipher", "api_key", "api-key", "apikey", "secret_key", "secret-key", "secretkey", "access_token", "access-token", "accesstoken", "password", "private key", "akia",
)
_AMBIGUOUS = re.compile(
    r"(?<![a-z])rsa(?![a-z])|RSA|Rsa(?![a-z])|(?<![A-Za-z])(?:[dD][sS][aAsS]|[eE][cC][cC]?|[dD][hH][eE]?|[iI][dD][eE][aA]|[bB][fF]|[xX][oO][rR]|[mM][lL][kK][eE][mM])(?![a-z])|"
    r"(?<![A-Za-z])[dD][eE][sS](?![A-Za-z])|D[eE][sS](?![A-Za-z])|(?<![A-Za-z])[sS][hH][aA](?![a-z])|DSA|XOR|IDEA|CAST|(?<![A-Z])[REP]S(?:256|384|512)|verify\s*=\s*[fF]alse|"
    r"\b(?:algorithm|encryption|hash|protocol)\b['\"]?\s*(?::=|=|:)", )


def _relevant(source):
    lowered = source.lower()
    for token in _TOKENS:
        if token in lowered:
            return True
    return _AMBIGUOUS.search(source) is not None


_UNCONFIRMED = "Unconfirmed textual reference; the parser found no matching cryptographic API call"


def _severity_rank(value):
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(value, 0)


def _to_finding(filename, detection):
    asset = detection.asset
    if asset.family == "TLS":
        name, kind, title, advice = "Weak Configuration", "Configuration", asset.reason, "Require TLS 1.2 or later with AEAD cipher suites"
    else:
        name, kind = asset.family, get_algorithm_type(asset.family)
        title, _, advice = get_algorithm_assessment(asset.family)
        title = asset.reason or title
    return {
        "file_name": filename, "line_number": detection.line, "start_line": detection.start_line or detection.line, "algorithm": name, "algorithm_type": kind,
        "detected_usage": detection.usage[:200], "evidence_kind": detection.evidence, "finding": title,
        "severity": asset.severity, "recommendation": advice, "is_weak": asset.weak,
        "quantum_vulnerable": asset.quantum_vulnerable, "confidence": detection.confidence, "detector": "semantic",
        "variant": asset.variant, "mode": asset.mode, "key_bits": asset.key_bits, "resolution": detection.trace,
    }


def scan_file(filename, content, context=None, operations=None):
    """Return the cryptographic findings of one source or configuration file.

    `operations` may be a list that receives the call sites used for remediation verification."""
    source = content.decode("utf-8", errors="replace") if isinstance(content, bytes) else str(content)
    extension = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if extension in (".cnf", ".config"):         # same syntax under another name: OpenSSL/MySQL, .NET
        extension = ".xml" if source.lstrip("\ufeff \r\n\t").startswith("<") else ".ini"
    if not _relevant(source) and not (extension in (".tf", ".yaml", ".yml", ".json") and _iac_relevant(source)):
        return []
    lexical, comment_free = _lexical_scan(filename, source, extension)

    try:
        detections = _semantic.analyze(source, extension, context, operations) if extension in _LANGUAGE_OF else None
    except RecursionError:      # pathologically nested input: fall back to the lexical layer
        detections = None
    merged = {}
    for d in detections or []:
        merged[(d.line, "Weak Configuration" if d.asset.family == "TLS" else d.family)] = _to_finding(filename, d)
    confirmed = {}
    for d in detections or []:
        confirmed.setdefault(d.family, set()).add(d.line)

    for item in lexical:
        key = (item["line_number"], item["algorithm"])
        item.setdefault("detector", "lexical")
        item.setdefault("start_line", item["line_number"])
        name = item["algorithm"]
        structural = item["evidence_kind"] in ("configuration_value", "secret_assignment", "secret_review", "python_ast_call") or "certificate verification" in item["finding"]
        if key in merged:
            # Same asset seen by both layers: keep the richer literal evidence and the stricter severity.
            best = merged[key]
            if _severity_rank(item["severity"]) > _severity_rank(best["severity"]) and not best["resolution"] and name != "AES" and "usedforsecurity" not in best["finding"]:
                best["severity"] = item["severity"]
            if item["evidence_kind"] != "source_code_pattern":
                best["detected_usage"] = item["detected_usage"] or best["detected_usage"]
                best["evidence_kind"] = item["evidence_kind"]
            continue
        assets = _classify(name) if name not in ("Weak Configuration", "Hardcoded Secret", "Cryptographic API") else []
        weak = bool(assets and assets[0].weak) or (name in ("Weak Configuration", "AES") and item["severity"] == "HIGH") or item["evidence_kind"] == "secret_assignment"
        if name == "Weak Configuration" and re.match(r"(DES/3DES|MD5|SHA-1)", item["finding"]):
            continue      # the algorithm finding on this line already carries the weakness
        item["is_weak"] = weak
        item["quantum_vulnerable"] = name in QUANTUM_VULNERABLE
        item["confidence"] = "LOW" if item["evidence_kind"] == "secret_review" else "HIGH" if structural else "MEDIUM"
        item["variant"], item["mode"], item["key_bits"], item["resolution"] = "", "", None, []
        if detections is not None and not structural:
            if name == "Weak Configuration" and item["finding"].startswith("AES") and any(
                    d.line == item["line_number"] and d.asset.mode for d in detections):
                item["confidence"] = "HIGH"     # confirmed companion record of the cipher mode
                merged[key] = item
                continue
            if any(abs(line - item["line_number"]) <= 3 for line in confirmed.get(name, ())):
                continue  # another physical line of a statement the semantic pass already reported
            item.update(is_weak=False, confidence="LOW", severity="INFO", finding=_UNCONFIRMED,
                        evidence_kind="source_reference" if name in PQC else "lexical_reference", quantum_vulnerable=False)
        merged[key] = item

    if extension in CONFIG_EXTENSIONS:
        for line, asset, text in _analyze_config(comment_free, extension):
            key = (line, "Weak Configuration" if asset.family == "TLS" else asset.family)
            merged[key] = _to_finding(filename, _semantic.Detection(line, asset.family, asset, text.strip(), "configuration_value"))
        lines = comment_free.splitlines()
        for line, start, asset in _analyze_iac(comment_free, extension):
            key = (line, "Weak Configuration" if asset.family == "TLS" else asset.family)
            merged[key] = _to_finding(filename, _semantic.Detection(line, asset.family, asset, lines[line - 1].strip(), "resource_default" if asset.variant == "default" else "configuration_value", start_line=start))
    _mark_hybrids(source, extension, merged.values())
    return sorted(merged.values(), key=lambda item: (item["line_number"], item["algorithm"]))


def build_context(files):
    """Project-wide property/constant values used to resolve algorithm names across files."""
    texts = {}
    for name, raw in files.items():
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        if _relevant(text):
            texts[name] = text
    return _semantic.build_context(texts)


_WORKER_CONTEXT = None


def _init_worker(context):
    global _WORKER_CONTEXT
    _WORKER_CONTEXT = context


def _scan_batch(batch):
    return [scan_file(name, raw, _WORKER_CONTEXT) for name, raw in batch]


def _worker_count(selected, workers):
    if workers is not None:
        return workers
    configured = int(os.environ.get("QSHIELD_SCAN_WORKERS", "1") or 1)
    return configured if sum(map(len, selected.values())) >= 2_000_000 else 1


def _supported(files):
    return {name: raw for name, raw in files.items()
            if "." in name and "." + name.rsplit(".", 1)[-1].lower() in SUPPORTED_EXTENSIONS}


class ProjectScan:
    """Findings and cryptographic operations per file, reusable for a later version of the project."""

    def __init__(self, sources, context, results):
        self.sources, self.context, self.results = sources, context, results

    @property
    def findings(self):
        return [finding for found, _ in self.results.values() for finding in found]


def _scan_detailed(batch):
    out = []
    for name, raw in batch:
        operations = []
        out.append((name, scan_file(name, raw, _WORKER_CONTEXT, operations), operations))
    return out


def scan_detailed(files, previous=None, workers=None):
    """Like scan_project, keeping operations.  `previous` is the ProjectScan of an earlier version.

    An unchanged file is not scanned again unless a project constant it names has
    changed; any change to a property value invalidates everything.  The result is
    the same as scanning from scratch.
    """
    selected = _supported(files)
    context = build_context(selected)
    results = {}
    if previous is not None and context.properties == previous.context.properties:
        old, new = previous.context.constants, context.constants
        changed = {key.rsplit(".", 1)[-1] for key in old.keys() | new.keys() if old.get(key) != new.get(key)}
        for name, raw in selected.items():
            if previous.sources.get(name) == raw:
                text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
                if not any(key in text for key in changed):
                    results[name] = previous.results[name]
    todo = [(name, raw) for name, raw in selected.items() if name not in results]
    workers = _worker_count(dict(todo), workers)
    if workers <= 1:
        for name, raw in todo:
            operations = []
            results[name] = (scan_file(name, raw, context, operations), operations)
    else:
        from concurrent.futures import ProcessPoolExecutor
        import multiprocessing
        batches = [todo[i:i + 16] for i in range(0, len(todo), 16)]
        with ProcessPoolExecutor(workers, mp_context=multiprocessing.get_context("spawn"), initializer=_init_worker, initargs=(context,)) as pool:
            for done in pool.map(_scan_detailed, batches):
                for name, found, operations in done:
                    results[name] = (found, operations)
    return ProjectScan(selected, context, {name: results[name] for name in selected})


def scan_project(files, workers=None):
    """Scan ``{path: bytes|str}`` with cross-file constant and property resolution.

    `workers` > 1 distributes files over processes.  By default (None) the
    ``QSHIELD_SCAN_WORKERS`` setting applies, and only to projects large enough
    to repay process start-up.  Results do not depend on the worker count.
    """
    selected = _supported(files)
    context = build_context(selected)
    workers = _worker_count(selected, workers)
    if workers <= 1:
        return [finding for name, raw in selected.items() for finding in scan_file(name, raw, context)]
    from concurrent.futures import ProcessPoolExecutor
    import multiprocessing
    items = list(selected.items())
    batches = [items[i:i + 16] for i in range(0, len(items), 16)]
    with ProcessPoolExecutor(workers, mp_context=multiprocessing.get_context("spawn"), initializer=_init_worker, initargs=(context,)) as pool:
        return [finding for result in pool.map(_scan_batch, batches) for found in result for finding in found]
