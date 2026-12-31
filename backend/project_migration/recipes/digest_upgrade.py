"""MD5/SHA-1 to SHA-256 where the digest is computed and consumed inside the program.

A digest that is stored, transmitted, truncated or dictated by a protocol cannot
be replaced without changing the other side.  Such calls are listed for review
with the reason, not edited.
"""
import ast
import re

from project_migration.recipes import NotApplicable, Recipe, parse

_PROTOCOL = re.compile(r"etag|fingerprint|thumbprint|digest_?auth|\brealm|nonce|websocket|gravatar|git|ntlm|kex|handshake|x5t|checksum|content_?md5|wire|oauth|protocol|legacy|compat|migrat|header|s3|aws", re.I)
_STORED = re.compile(r"save|store|write|insert|update_?or|cache|password|passwd|persist|filename|\bpath|key_prefix|database|session", re.I)
_LENGTH = re.compile(r"\[:?\d+|== ?(?:16|20|32|40)\b|digest_size")


def _weak_call(node, imported):
    """(algorithm, reason that prevents an automatic edit or None) for a weak digest call, else None."""
    if not isinstance(node, ast.Call): return None
    name = ast.unparse(node.func)
    if name in ("hashlib.md5", "hashlib.sha1"): return name[8:], None
    if name in imported: return imported[name], "the function is imported by name, so the import has to change as well"
    if name in ("hashlib.new", "hashlib.file_digest") and any(isinstance(a, ast.Constant) and str(a.value).lower().replace("-", "") in ("md5", "sha1") for a in node.args):
        return next(str(a.value).lower().replace("-", "") for a in node.args if isinstance(a, ast.Constant)), "the algorithm is passed as a name"
    return None


def transform(files):
    changed, applied, review = {}, [], []
    for path, source in files.items():
        if not path.endswith(".py") or "hashlib" not in source or re.search(r"(^|/)(tests?|docs?|examples?)(/|_)", path):
            continue
        try: tree = parse(source)
        except NotApplicable: continue
        lines, edits = source.splitlines(keepends=True), []
        imported = {a.asname or a.name: a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == "hashlib" for a in n.names if a.name in ("md5", "sha1")}
        in_function = set()
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            for node in ast.walk(fn):
                weak = _weak_call(node, imported)
                if weak is None:
                    continue
                in_function.add(node)
                body = ast.get_source_segment(source, fn) or ""
                reason = next((why for rx, why in ((_PROTOCOL, "the digest appears to be defined by a protocol or format"), (_STORED, "the digest appears to be stored or used as a persistent key"), (_LENGTH, "the code depends on the digest length")) if rx.search(body)), weak[1])
                if any(k.arg == "usedforsecurity" and getattr(k.value, "value", True) is False for k in node.keywords): reason = "declared as not used for security"
                item = {"file": path, "line": node.lineno, "function": fn.name, "algorithm": weak[0]}
                if reason: review.append({**item, "reason": reason})
                else: edits.append((node.func.end_lineno, node.func.end_col_offset - len(node.func.attr), node.func.attr)); applied.append(item)
        for node in ast.walk(tree):
            weak = None if node in in_function else _weak_call(node, imported)
            if weak: review.append({"file": path, "line": node.lineno, "function": "", "algorithm": weak[0], "reason": weak[1] or "the call is outside a function, so its use cannot be judged locally"})
        for line, col, name in sorted(set(edits), reverse=True):
            raw = lines[line - 1].encode(); lines[line - 1] = (raw[:col] + b"sha256" + raw[col + len(name):]).decode()
        if edits: changed[path] = "".join(lines)
    unique = lambda xs: list({(x["file"], x["line"]): x for x in xs}.values())
    if not changed and not review: raise NotApplicable("no MD5 or SHA-1 call in application code")
    return changed, {"operations": unique(applied), "manual_review": unique(review), "classical_fallback": "None: digests computed earlier do not match."}


RECIPE = Recipe(
    id="digest-sha256", title="MD5/SHA-1 to SHA-256 for internal digests", operation="digest", replaces="MD5, SHA-1", introduces="SHA-256", standards=["FIPS 180-4", "SP 800-131A Rev. 2"],
    wire_change="None intended: calls whose digest crosses a boundary are listed for review, not edited.", compatibility="Digest length grows to 32 bytes.",
    residual="Boundary detection is heuristic; a reviewer must confirm that no stored digest is affected.", required_tests=["project test suite", "reads of previously stored data"], dependency="none", transform=transform)
