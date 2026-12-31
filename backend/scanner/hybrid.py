"""Recognise the classical half of a hybrid construction.

X25519 next to ML-KEM, or Ed25519 next to ML-DSA, in one key exchange or one signature does not leave the result
quantum-vulnerable: it stays secure while either half is unbroken (RFC 10042, SP 800-227, draft-ietf-lamps-pq-composite-sigs).
The rule is conservative.  Both calls must be confirmed API calls of one function and lie under the same conditions, so
code that offers the two as alternatives is not credited.  The credit then covers uses of the same curve in the same class.
It is a structural test: it does not prove that both results enter the derived key or that both signatures are checked.
"""
from __future__ import annotations

import ast

from scanner.ir import LANGUAGE_OF, _parser

PAIRS = {"ML-KEM": ("X25519", "X448", "ECDH"), "ML-DSA": ("ED25519", "ED448", "ECDSA")}
_FUNCTION = ("function", "method", "constructor", "lambda", "closure", "func_literal")
_CLASS = ("class_declaration", "class_specifier", "struct_specifier", "class_definition", "class_body", "impl_item")
_ARM = ("case", "default_case", "switch_section", "catch", "else_clause", "elseif", "elif", "when", "except")


def _python(source):
    """[(first line, last line, kind, arm key)] of functions, classes and conditional arms."""
    rows = []
    for n in ast.walk(ast.parse(source)):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)): rows.append((n.lineno, n.end_lineno, "function"))
        elif isinstance(n, ast.ClassDef): rows.append((n.lineno, n.end_lineno, "class"))
        arms = [n.body, n.orelse] if isinstance(n, ast.If) else [[n.body], [n.orelse]] if isinstance(n, ast.IfExp) else [c.body for c in n.cases] if isinstance(n, ast.Match) else [n.body] if isinstance(n, ast.ExceptHandler) else []
        rows += [(a[0].lineno, a[-1].end_lineno, "arm") for a in arms if a]
    return rows


def _tree(source, lang):
    rows, stack = [], [_parser(lang).parse(source.encode("utf-8")).root_node]
    while stack:
        n = stack.pop(); span = (n.start_point[0] + 1, n.end_point[0] + 1)
        if n.is_named:
            if n.type in _CLASS: rows.append((*span, "class"))
            elif any(k in n.type for k in _FUNCTION) and n.child_by_field_name("body") is not None: rows.append((*span, "function"))
            elif n.type.startswith(_ARM): rows.append((*span, "arm"))
            if n.type.startswith("if") or "conditional" in n.type or "ternary" in n.type:
                rows += [(a.start_point[0] + 1, a.end_point[0] + 1, "arm") for f in ("consequence", "alternative", "body") if (a := n.child_by_field_name(f)) is not None]
        stack.extend(n.children)
    return rows


def mark_hybrids(source, extension, findings):
    findings = [f for f in findings if f["detector"] == "semantic" and f["confidence"] == "HIGH" and f["evidence_kind"] in ("api_symbol", "api_argument", "source_reference")]
    quantum_safe = [f for f in findings if f["algorithm"] in PAIRS]
    classical = [f for f in findings if f["algorithm"] == "ECC" and not f["is_weak"]]
    if not quantum_safe or not classical: return
    try: rows = _python(source) if extension == ".py" else _tree(source, LANGUAGE_OF[extension])
    except (SyntaxError, KeyError, AttributeError, RecursionError): return
    inside = lambda line, kind: sorted(r for r in rows if r[2] == kind and r[0] <= line <= r[1])
    for q in quantum_safe:
        function = inside(q["line_number"], "function")
        if not function: continue
        for c in classical:
            variant = c["variant"].upper()
            if variant not in PAIRS[q["algorithm"]] or c["line_number"] == q["line_number"] and c["detected_usage"] == q["detected_usage"] and extension != ".py": continue
            if inside(c["line_number"], "function") != function or inside(c["line_number"], "arm") != inside(q["line_number"], "arm"): continue
            scope = (inside(q["line_number"], "class") or function)[-1]
            for f in classical:
                if f["variant"].upper() == variant and scope[0] <= f["line_number"] <= scope[1] and f["evidence_kind"] != "hybrid_component":
                    f.update(evidence_kind="hybrid_component", severity="INFO", quantum_vulnerable=False, recommendation="Keep both halves; retire the classical one when standards no longer ask for a hybrid",
                             finding=f"Classical half of a hybrid with {q['algorithm']} ({'same class' if f is not c else 'same function'}, line {q['line_number']})")
