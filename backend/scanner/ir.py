"""Language front ends: source -> one small intermediate representation (IR).

Python uses the standard-library ``ast``.  Java, JavaScript, TypeScript, Go, C,
C++, C#, PHP and Ruby use tree-sitter grammars.  All of them are lowered to the
same call/assignment/parameter facts so that a single analysis engine
(`scanner.semantic`) performs constant propagation and API matching.
"""
from __future__ import annotations

import ast
import importlib
import re
import threading
from dataclasses import dataclass, field


@dataclass
class Expr:
    kind: str                       # str | num | name | call | concat | either | dict | list | unknown
    value: object = None
    line: int = 0
    pos: int = 0
    items: list = field(default_factory=list)   # children / (key, Expr) pairs


@dataclass
class Call:
    name: str
    args: list
    kwargs: dict
    line: int
    end_line: int
    pos: int
    scope: str
    is_new: bool = False
    receiver: Expr | None = None


@dataclass
class Assign:
    name: str
    value: Expr
    line: int
    pos: int
    scope: str
    depth: int


@dataclass
class Module:
    calls: list = field(default_factory=list)
    refs: list = field(default_factory=list)          # (dotted name, line, pos)
    assigns: dict = field(default_factory=dict)       # name -> [Assign]
    params: dict = field(default_factory=dict)        # (scope, name) -> index
    funcs: dict = field(default_factory=dict)         # simple function name -> [scope]
    imports: dict = field(default_factory=dict)       # local alias -> imported path
    pairs: list = field(default_factory=list)         # (key, Expr, line) from object/dict literals and keyed elements
    excluded: set = field(default_factory=set)        # positions of constants that are compared or masked out
    parse_errors: bool = False

    def assign(self, a):
        self.assigns.setdefault(a.name, []).append(a)


LANGUAGE_OF = {
    ".py": "python", ".java": "java", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "tsx",
    ".go": "go", ".c": "c", ".h": "cpp", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp", ".cs": "csharp", ".php": "php", ".rb": "ruby",
}
_GRAMMAR = {
    "java": ("tree_sitter_java", "language"), "javascript": ("tree_sitter_javascript", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"), "tsx": ("tree_sitter_typescript", "language_tsx"),
    "go": ("tree_sitter_go", "language"), "c": ("tree_sitter_c", "language"), "cpp": ("tree_sitter_cpp", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"), "php": ("tree_sitter_php", "language_php"), "ruby": ("tree_sitter_ruby", "language"),
}
_local = threading.local()


def _parser(lang):
    cache = getattr(_local, "parsers", None)
    if cache is None:
        cache = _local.parsers = {}
    if lang not in cache:
        try:
            from tree_sitter import Language, Parser
            mod, fn = _GRAMMAR[lang]
            cache[lang] = Parser(Language(getattr(importlib.import_module(mod), fn)()))
        except Exception:            # grammar not installed: caller falls back to lexical detection
            cache[lang] = None
    return cache[lang]


def parser_status() -> dict:
    """Which languages are analyzed as syntax trees.  Without its grammar a language is only searched as text, which
    is less accurate; Windows application control, for example, can block the compiled grammar files."""
    ok = {lang: parser_available(lang) for lang in sorted(set(LANGUAGE_OF.values()))}
    return {"complete": all(ok.values()), "syntax_tree": [k for k, v in ok.items() if v], "text_search_only": [k for k, v in ok.items() if not v]}


def parser_available(lang) -> bool:
    return lang == "python" or (lang in _GRAMMAR and _parser(lang) is not None)


# --------------------------------------------------------------------------- Python
def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):
        inner = _dotted(node.func)
        return (inner + "()." if inner else "().") + ".".join(reversed(parts))
    return "." + ".".join(reversed(parts)) if parts else ""


class _Py(ast.NodeVisitor):
    def __init__(self, module):
        self.m, self.scope, self.depth, self.n = module, "", 0, 0
        self.callee_nodes = set()

    def pos(self, node):
        return getattr(node, "lineno", 0) * 10000 + getattr(node, "col_offset", 0)

    def expr(self, node):
        line, pos = getattr(node, "lineno", 0), self.pos(node)
        if isinstance(node, ast.Constant):
            v = node.value
            if isinstance(v, str): return Expr("str", v, line, pos)
            if isinstance(v, bytes): return Expr("str", v.decode("latin-1"), line, pos)
            if isinstance(v, bool): return Expr("name", str(v), line, pos)
            if isinstance(v, (int, float)): return Expr("num", v, line, pos)
            return Expr("unknown", None, line, pos)
        if isinstance(node, (ast.Name, ast.Attribute)):
            return Expr("name", _dotted(node), line, pos)
        if isinstance(node, ast.Call):
            return Expr("call", _dotted(node.func), line, pos,
                        [self.expr(a) for a in node.args] + [(k.arg, self.expr(k.value)) for k in node.keywords if k.arg])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return Expr("concat", None, line, pos, [self.expr(node.left), self.expr(node.right)])
        if isinstance(node, ast.JoinedStr):
            return Expr("concat", None, line, pos, [self.expr(v.value if isinstance(v, ast.FormattedValue) else v) for v in node.values])
        if isinstance(node, ast.IfExp):
            return Expr("either", None, line, pos, [self.expr(node.body), self.expr(node.orelse)])
        if isinstance(node, ast.BoolOp):
            return Expr("either", None, line, pos, [self.expr(v) for v in node.values])
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return Expr("list", None, line, pos, [self.expr(v) for v in node.elts])
        if isinstance(node, ast.Dict):
            return Expr("dict", None, line, pos, [(k.value, self.expr(v)) for k, v in zip(node.keys, node.values)
                                                  if isinstance(k, ast.Constant) and isinstance(k.value, str)])
        return Expr("unknown", None, line, pos)

    def visit_Import(self, node):
        for a in node.names:
            self.m.imports[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]

    def visit_ImportFrom(self, node):
        for a in node.names:
            self.m.imports[a.asname or a.name] = f"{node.module or ''}.{a.name}".strip(".")

    def _function(self, node):
        outer, od = self.scope, self.depth
        owner = outer.split("/")[-1] if outer else ""
        self.scope, self.depth = f"{outer}/{node.name}", 0
        args = [a.arg for a in node.args.posonlyargs + node.args.args]
        if args and args[0] in ("self", "cls"):
            args = args[1:]
        for i, a in enumerate(args):
            self.m.params[(self.scope, a)] = i
        defaults = node.args.defaults
        for a, d in zip(args[len(args) - len(defaults):] if defaults else [], defaults[-len(args):] if args else []):
            self.m.assign(Assign(a, self.expr(d), d.lineno, self.pos(d), self.scope, 1))
        self.m.funcs.setdefault(owner if node.name == "__init__" else node.name, []).append(self.scope)
        self.generic_visit(node)
        self.scope, self.depth = outer, od

    visit_FunctionDef = visit_AsyncFunctionDef = _function

    def visit_ClassDef(self, node):
        outer = self.scope
        self.scope = f"{outer}/{node.name}"
        self.generic_visit(node)
        self.scope = outer

    def _targets(self, target, value, line, pos):
        if isinstance(target, (ast.Name, ast.Attribute)):
            self.m.assign(Assign(_dotted(target).removeprefix("self."), self.expr(value), line, pos, self.scope, self.depth))
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for t, v in zip(target.elts, value.elts):
                self._targets(t, v, line, pos)

    def visit_Assign(self, node):
        for t in node.targets:
            self._targets(t, node.value, node.lineno, self.pos(node))
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._targets(node.target, node.value, node.lineno, self.pos(node))
        self.generic_visit(node)

    def _nested(self, node):
        self.depth += 1
        self.generic_visit(node)
        self.depth -= 1

    visit_If = visit_For = visit_While = visit_Try = _nested

    def visit_Dict(self, node):
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                self.m.pairs.append((k.value, self.expr(v), k.lineno))
        self.generic_visit(node)

    def visit_Call(self, node):
        name = _dotted(node.func)
        kw = {k.arg: self.expr(k.value) for k in node.keywords if k.arg}
        recv = self.expr(node.func.value) if isinstance(node.func, ast.Attribute) else None
        if name:
            self.m.calls.append(Call(name, [self.expr(a) for a in node.args], kw, node.lineno, node.end_lineno or node.lineno,
                                     self.pos(node), self.scope, receiver=recv))
        self.callee_nodes.add(id(node.func))
        self.generic_visit(node)

    def _excluded(self, node):
        """A constant that is compared or masked out is not enabled."""
        for x in ast.walk(node):
            if isinstance(x, (ast.Name, ast.Attribute)): self.m.excluded.add(self.pos(x))
        self.generic_visit(node)

    visit_Compare = _excluded

    def visit_UnaryOp(self, node):
        if isinstance(node.op, ast.Invert): self._excluded(node)
        else: self.generic_visit(node)

    def visit_Attribute(self, node):
        d = _dotted(node)
        if d and id(node) not in self.callee_nodes:
            self.m.refs.append((d, node.lineno, self.pos(node)))
        self.generic_visit(node)

    def visit_Name(self, node):
        if id(node) not in self.callee_nodes and isinstance(node.ctx, ast.Load) and node.id in self.m.imports:
            self.m.refs.append((node.id, node.lineno, self.pos(node)))


def _python(source):
    m = Module()
    for text in (source, None):
        try:
            _Py(m).visit(ast.parse(_python2(source) if text is None else text))
            return m
        except SyntaxError:
            m = Module()
        except (ValueError, RecursionError):
            return None
    return None


_PY2 = ((re.compile(r"\b(0[xX][0-9a-fA-F]+|\d+)[lL]\b"), r"\1"), (re.compile(r"\b0(\d+)\b(?!\.)"), r"0o\1"),
        (re.compile(r"^(\s*)print[ \t]+(?![=(,.])(.+?)(,?)[ \t]*$", re.M), r"\1print(\2)"), (re.compile(r"^(\s*)print[ \t]*$", re.M), r"\1print()"),
        (re.compile(r"^(\s*except\s+[\w.()\[\], ]+?),\s*(\w+)\s*:", re.M), r"\1 as \2:"), (re.compile(r"^(\s*raise\s+[\w.]+)\s*,\s*(.+)$", re.M), r"\1(\2)"),
        (re.compile(r"^(\s*)exec\s+(?!\()(.+)$", re.M), r"\1exec(\2)"), (re.compile(r"\bur(?=['\"])"), "r"), (re.compile(r"<>"), "!="))


def _python2(source):
    """Rewrite the statements that only Python 2 accepts, keeping every line where it is, so that legacy code is analysed too."""
    for pattern, text in _PY2:
        source = pattern.sub(text, source)
    return source


# --------------------------------------------------------------------------- tree-sitter
_CALL = {"method_invocation", "call_expression", "invocation_expression", "function_call_expression", "scoped_call_expression",
         "member_call_expression", "call", "nullsafe_member_call_expression"}
_NEW = {"object_creation_expression", "new_expression", "implicit_object_creation_expression"}
_STR = {"string_literal", "string", "interpreted_string_literal", "raw_string_literal", "encapsed_string", "verbatim_string_literal",
        "character_literal", "template_string", "concatenated_string", "simple_symbol", "string_fragment", "nowdoc", "heredoc"}
_NUM = {"decimal_integer_literal", "number", "int_literal", "number_literal", "integer_literal", "integer"}
_NAME = {"identifier", "field_access", "member_expression", "selector_expression", "member_access_expression", "scope_resolution", "constant",
         "name", "variable_name", "class_constant_access_expression", "qualified_identifier", "scoped_identifier", "scoped_type_identifier",
         "type_identifier", "qualified_name", "field_expression", "property_identifier", "instance_variable", "namespace_identifier",
         "shorthand_property_identifier", "qualified_type", "generic_name", "generic_type"}
_FUNC = {"method_declaration", "constructor_declaration", "function_declaration", "function_definition", "method_definition", "method",
         "singleton_method", "arrow_function", "function_expression", "func_literal", "local_function_statement", "function_item", "lambda_expression"}
_CLASS = {"class_declaration", "class_definition", "class", "class_specifier", "struct_specifier", "module", "interface_declaration",
          "struct_declaration", "class_body_declaration"}
_BLOCKISH = {"if_statement", "for_statement", "while_statement", "switch_statement", "try_statement", "enhanced_for_statement", "catch_clause",
             "switch_expression", "if", "unless", "case", "foreach_statement", "do_statement", "else_clause", "expression_switch_statement"}
_ARGLIST = {"argument_list", "arguments"}
_WS = re.compile(r"\s+|<[^<>()]*>")


class _TS:
    def __init__(self, source: bytes, lang):
        self.src, self.lang, self.m, self.types, self.root = source, lang, Module(), None, None

    def text(self, n):
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def name_of(self, n):
        t = self.text(n)
        if len(t) > 300:
            t = t[-300:]
        if t.isidentifier():
            return t
        t = _WS.sub("", t).replace("->", ".").replace("::", ".").replace("?.", ".").lstrip("$&*@:").replace("$", "")
        return t[5:] if t.startswith("this.") else t

    def string(self, n):
        t = self.text(n).strip()
        if n.type == "simple_symbol":
            return t.lstrip(":")
        if n.type == "concatenated_string":
            return "".join(self.string(c) for c in n.named_children)
        m = re.match(r"(?:[@$LuU8Rrbf]{0,3})(\"{3}|'{3}|[\"'`])(.*)\1$", t, re.S)
        return m.group(2) if m else t

    def expr(self, n, depth=0):
        if n is None or depth > 12:
            return Expr("unknown")
        k, line, pos = n.type, n.start_point[0] + 1, n.start_byte
        if k in _STR:
            subs = [c for c in n.named_children if c.type in ("template_substitution", "interpolation")]
            if subs:
                return Expr("concat", None, line, pos, [self.expr(c, depth + 1) for c in n.named_children])
            return Expr("str", self.string(n), line, pos)
        if k in _NUM:
            t = self.text(n).rstrip("uUlL").replace("_", "")
            try: return Expr("num", int(t, 0), line, pos)
            except ValueError: return Expr("unknown", None, line, pos)
        if k in ("argument", "parenthesized_expression", "template_substitution", "interpolation", "literal_element", "expression_list",
                 "cast_expression", "as_expression", "await_expression", "unary_expression", "pointer_expression", "array_element_initializer",
                 "equals_value_clause", "keyword_argument", "variable_initializer", "literal"):
            named = [c for c in n.named_children if c.type != "comment"]
            if not named:
                return Expr("name", self.name_of(n), line, pos)
            pick = named[0] if k in ("as_expression", "expression_list") else named[-1]
            return self.expr(pick, depth + 1)
        if k in _CALL or k in _NEW:
            if k == "call_expression" or k in _CALL | _NEW:
                name, args, _ = self.call_parts(n)
                return Expr("call", ("new " if k in _NEW or name.endswith(".new") else "") + name, line, pos, [self.expr(a, depth + 1) for a in args])
        if k == "composite_literal":
            return Expr("unknown", None, line, pos)
        if k in ("binary_expression", "binary"):
            op = n.child_by_field_name("operator")
            if op is not None and self.text(op) in ("+", "."):
                return Expr("concat", None, line, pos, [self.expr(n.child_by_field_name("left"), depth + 1), self.expr(n.child_by_field_name("right"), depth + 1)])
            if op is not None and self.text(op) in ("||", "??"):
                return Expr("either", None, line, pos, [self.expr(n.child_by_field_name("left"), depth + 1), self.expr(n.child_by_field_name("right"), depth + 1)])
            if op is not None and self.text(op) == "|":
                return Expr("list", None, line, pos, [self.expr(n.child_by_field_name("left"), depth + 1), self.expr(n.child_by_field_name("right"), depth + 1)])
            return Expr("unknown", None, line, pos)
        if k in ("ternary_expression", "conditional_expression", "conditional"):
            return Expr("either", None, line, pos, [self.expr(n.child_by_field_name("consequence"), depth + 1), self.expr(n.child_by_field_name("alternative"), depth + 1)])
        if k in ("array_initializer", "array", "initializer_expression", "array_creation_expression", "literal_value", "array_expression"):
            if k == "array_creation_expression" and self.lang == "php":
                pairs = []
                for e in n.named_children:
                    kids = e.named_children
                    if len(kids) == 2:
                        pairs.append((str(self.expr(kids[0], depth + 1).value), self.expr(kids[1], depth + 1)))
                    elif kids:
                        pairs.append((None, self.expr(kids[0], depth + 1)))
                return Expr("dict", None, line, pos, pairs)
            return Expr("list", None, line, pos, [self.expr(c, depth + 1) for c in n.named_children[:64]])
        if k in ("object", "hash"):
            pairs = []
            for c in n.named_children:
                key, val = c.child_by_field_name("key"), c.child_by_field_name("value")
                if key is not None and val is not None:
                    pairs.append((self.string(key).strip(":"), self.expr(val, depth + 1)))
            return Expr("dict", None, line, pos, pairs)
        if k in ("array_access", "subscript_expression", "element_access_expression", "element_reference"):
            base = n.named_children[0] if n.named_children else None
            idx = n.named_children[-1] if len(n.named_children) > 1 else None
            return Expr("index", None, line, pos, [self.expr(base, depth + 1), self.expr(idx, depth + 1)])
        if k in _NAME:
            inner = n
            obj = n.child_by_field_name("object") or n.child_by_field_name("operand") or n.child_by_field_name("expression")
            if obj is not None and obj.type in _CALL | _NEW:
                return Expr("unknown", None, line, pos)
            return Expr("name", self.name_of(inner), line, pos)
        return Expr("unknown", None, line, pos)

    def _excluded(self, n):
        """True for a constant that is compared (`p == Tls`, `case Tls:`), masked out (`~Ssl3`) or defined: it is not enabled there."""
        p, child = n.parent, n
        while p is not None and p.type in ("parenthesized_expression", "binary_expression", "prefix_unary_expression", "unary_expression", "unary_op_expression"):
            if p.type != "parenthesized_expression":
                op = p.child_by_field_name("operator") or next((c for c in p.children if not c.is_named), None)
                text = self.text(op) if op is not None else ""
                if text in ("~", "==", "!=", "===", "!==", "<", "<=", ">", ">="): return True
                if text not in ("|", "&", "+"): return False
            p, child = p.parent, p
        while p is not None and p.type in ("expression_list", "constant_pattern", "member_access_expression", "selector_expression"): p, child = p.parent, p
        if p is None: return False
        if p.type in ("case_statement", "switch_case", "expression_case", "case", "when", "pattern", "match_conditional_expression", "match_condition_list", "switch_expression_arm", "switch_label", "case_switch_label", "switch_section"):
            value = p.child_by_field_name("value") or p.child_by_field_name("pattern") or p.child_by_field_name("conditional_expressions")
            return p.type in ("pattern", "match_condition_list", "switch_label", "case_switch_label") or (child == value if value is not None else child == (p.named_children or [None])[0])
        return p.type == "preproc_defined" or p.type in ("preproc_def", "preproc_ifdef", "enumerator") and p.child_by_field_name("name") == child

    def _target_type(self, n):
        """C# `T x = new(...)` and `x = new(...)`: the type is the declared type of the target."""
        p = n.parent
        while p is not None and p.type in ("equals_value_clause", "variable_declarator", "parenthesized_expression"): p = p.parent
        if p is None: return ""
        if p.type in ("variable_declaration", "property_declaration", "parameter"):
            t = p.child_by_field_name("type"); return self.name_of(t).rstrip("?") if t is not None else ""
        if p.type == "assignment_expression":
            if self.types is None:
                self.types, walk = {}, [self.root]
                while walk:
                    x = walk.pop(); walk.extend(x.named_children)
                    t = x.child_by_field_name("type") if x.type in ("variable_declaration", "property_declaration", "parameter") else None
                    if t is None: continue
                    for d in [c for c in x.named_children if c.type == "variable_declarator"] or [x]:
                        name = d.child_by_field_name("name") or next((c for c in d.named_children if c.type == "identifier"), None)
                        if name is not None: self.types.setdefault(self.name_of(name), self.name_of(t).rstrip("?"))
            return self.types.get(self.name_of(p.child_by_field_name("left")).split(".")[-1], "")
        return ""

    def call_parts(self, n):
        k = n.type
        arglist = n.child_by_field_name("arguments") or next((c for c in n.children if c.type in _ARGLIST), None)
        args = [a for a in (arglist.named_children if arglist is not None else []) if a.type not in ("comment", "block")]
        recv = None
        if k == "implicit_object_creation_expression": return self._target_type(n), args, None
        if k in _NEW:
            t = n.child_by_field_name("type") or n.child_by_field_name("constructor") or next((c for c in n.named_children if c.type in _NAME), None)
            return (self.name_of(t) if t is not None else ""), args, None
        if k == "method_invocation":
            recv = n.child_by_field_name("object"); nm = n.child_by_field_name("name")
        elif k in ("scoped_call_expression",):
            recv = n.child_by_field_name("scope"); nm = n.child_by_field_name("name")
        elif k in ("member_call_expression", "nullsafe_member_call_expression"):
            recv = n.child_by_field_name("object"); nm = n.child_by_field_name("name")
        elif k == "call" and self.lang == "ruby":
            recv = n.child_by_field_name("receiver"); nm = n.child_by_field_name("method")
        else:
            nm = n.child_by_field_name("function")
            if nm is not None:
                o = nm.child_by_field_name("object") or nm.child_by_field_name("operand") or nm.child_by_field_name("expression") or nm.child_by_field_name("argument")
                if o is not None and o.type in _CALL | _NEW:
                    f = nm.child_by_field_name("property") or nm.child_by_field_name("field") or nm.child_by_field_name("name")
                    inner = self.call_parts(o)[0]
                    return f"{inner}().{self.name_of(f) if f is not None else ''}", args, o
                return self.name_of(nm), args, o
        if nm is None:
            return (self.name_of(recv) if recv is not None else ""), args, recv
        if recv is not None and recv.type in _CALL | _NEW:
            return f"{self.call_parts(recv)[0]}().{self.name_of(nm)}", args, recv
        return ((self.name_of(recv) + ".") if recv is not None else "") + self.name_of(nm), args, recv

    def run(self, root):
        m = self.m
        m.parse_errors = root.has_error
        self.root = root
        # Iterative walk: (node, scope, depth, is_callee)
        stack = [(root, "", 0, False)]
        while stack:
            n, scope, depth, callee = stack.pop()
            k = n.type
            if k == "comment" or not n.is_named:
                continue
            if k in _FUNC:
                nm = n.child_by_field_name("name")
                decl = n.child_by_field_name("declarator")
                if nm is None and decl is not None:
                    while decl is not None and decl.child_by_field_name("declarator") is not None and decl.type != "function_declarator":
                        decl = decl.child_by_field_name("declarator")
                    nm = decl.child_by_field_name("declarator") if decl is not None else None
                fname = self.name_of(nm) if nm is not None else f"fn{n.start_byte}"
                if nm is None and n.parent is not None and n.parent.type == "variable_declarator" and n.parent.child_by_field_name("name") is not None:
                    fname = self.name_of(n.parent.child_by_field_name("name"))
                owner = scope.split("/")[-1]
                scope, depth = f"{scope}/{fname}", 0
                m.funcs.setdefault(owner if fname in ("constructor", "__construct", "initialize") else fname.split(".")[-1], []).append(scope)
                params = n.child_by_field_name("parameters") or (decl.child_by_field_name("parameters") if decl is not None else None)
                index = 0
                for p in (params.named_children if params is not None else []):
                    if p.type == "comment":
                        continue
                    names = [c for c in p.children if c.type == "identifier"] if self.lang == "go" else None
                    if names:
                        for x in names:
                            m.params[(scope, self.name_of(x))] = index; index += 1
                        continue
                    pn = p.child_by_field_name("name") or p.child_by_field_name("pattern") or p.child_by_field_name("left") or p.child_by_field_name("declarator")
                    if pn is None:
                        pn = p if p.type in _NAME else next((c for c in reversed(p.named_children) if c.type in _NAME), None)
                    if pn is not None:
                        pname = self.name_of(pn)
                        m.params[(scope, pname)] = index
                        dv = p.child_by_field_name("value") or p.child_by_field_name("default_value") or p.child_by_field_name("right")
                        if dv is not None:
                            m.assign(Assign(pname, self.expr(dv), dv.start_point[0] + 1, dv.start_byte, scope, 1))
                    index += 1
            elif k in _CLASS:
                nm = n.child_by_field_name("name")
                scope = f"{scope}/{self.name_of(nm)}" if nm is not None else scope
            elif k in _BLOCKISH:
                depth += 1
            elif k in _CALL or k in _NEW:
                name, args, recv = self.call_parts(n)
                kw, pos_args = {}, []
                for a in args:
                    key = a.child_by_field_name("key") or a.child_by_field_name("name")
                    if a.type in ("pair", "argument") and key is not None and a.named_child_count > 1:
                        kw[self.string(key).strip(":")] = self.expr(a.named_children[-1])
                    else:
                        pos_args.append(self.expr(a))
                m.calls.append(Call(name, pos_args, kw, n.start_point[0] + 1, n.end_point[0] + 1, n.start_byte, scope, k in _NEW,
                                    self.expr(recv) if recv is not None else None))
                fn = n.child_by_field_name("function")
                for c in reversed(n.children):
                    stack.append((c, scope, depth, fn is not None and c.id == fn.id))
                continue
            elif k in ("variable_declarator", "init_declarator", "const_spec", "var_spec", "assignment_expression", "assignment", "short_var_declaration",
                       "assignment_statement", "const_element", "preproc_def", "property_element", "augmented_assignment_expression",
                       "public_field_definition", "field_definition", "constant_declarator"):
                left = (n.child_by_field_name("name") or n.child_by_field_name("left") or n.child_by_field_name("declarator") or
                        n.child_by_field_name("property") or (n.named_children[0] if n.named_children else None))
                right = n.child_by_field_name("value") or n.child_by_field_name("right")
                if right is None and n.named_child_count > 1:
                    right = n.named_children[-1]
                if left is not None and right is not None and left.id != right.id:
                    if k == "preproc_def":
                        raw = self.text(right).strip()
                        val = Expr("str", raw.strip('"'), n.start_point[0] + 1, n.start_byte) if raw[:1] == '"' else Expr("num", int(raw), n.start_point[0] + 1, n.start_byte) if raw.isdigit() else Expr("name", raw, n.start_point[0] + 1, n.start_byte)
                        m.assign(Assign(self.name_of(left), val, n.start_point[0] + 1, n.start_byte, "", 0))
                    else:
                        lefts = left.named_children if left.type == "expression_list" else [left]
                        rights = right.named_children if right.type == "expression_list" else [right]
                        for i, l in enumerate(lefts):
                            r = rights[i] if i < len(rights) else (rights[0] if len(rights) == 1 and i == 0 else None)
                            if r is None:
                                continue
                            nm = self.name_of(l).lstrip("*").split("[")[0]
                            m.assign(Assign(nm, self.expr(r), n.start_point[0] + 1, n.start_byte, scope, depth))
                            if r.type not in _FUNC:
                                m.pairs.append((nm.split(".")[-1], self.expr(r), n.start_point[0] + 1))
            elif k in ("pair", "keyed_element", "array_element_initializer"):
                kids = [c for c in n.named_children if c.type != "comment"]
                if len(kids) == 2:
                    key = kids[0]
                    kt = self.string(key) if key.type in _STR else self.name_of(key)
                    m.pairs.append((kt.strip(":\"'"), self.expr(kids[1]), n.start_point[0] + 1))
            elif k in ("import_spec",):
                path = n.child_by_field_name("path"); al = n.child_by_field_name("name")
                if path is not None:
                    p = self.string(path)
                    base = p.rsplit("/", 1)[-1]
                    if re.fullmatch(r"v\d+", base): base = p.rsplit("/", 2)[-2]
                    m.imports[self.text(al) if al is not None else base] = p
                continue
            elif k == "import_statement" and self.lang in ("javascript", "typescript", "tsx"):
                src = n.child_by_field_name("source"); mod = self.string(src) if src is not None else ""
                for x in re.findall(r"([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?", self.text(n).split("from")[0].replace("import", " ", 1)):
                    if x[0] not in ("type", "as"):
                        m.imports[x[1] or x[0]] = f"{mod}.{x[0]}" if "{" in self.text(n) else mod
                continue
            elif k in ("import_declaration", "using_directive", "package_declaration", "namespace_use_declaration") and self.lang != "go":
                t = self.name_of(n).rstrip(";").removeprefix("import").removeprefix("static").removeprefix("use").removeprefix("using")
                if t and not t.endswith("*"):
                    m.imports[re.split(r"[.\\]", t)[-1]] = t.replace("\\", ".")
                continue
            elif k in _NAME and not callee:
                p = n.parent
                if p is None or p.type not in _NAME:
                    t = self.name_of(n)
                    if t:
                        m.refs.append((t, n.start_point[0] + 1, n.start_byte))
                        if self._excluded(n): m.excluded.add(n.start_byte)
                if n.type not in ("identifier", "constant", "type_identifier", "name", "property_identifier"):
                    for c in reversed(n.children):
                        if c.type in _CALL | _NEW or (c.type in _NAME and any(g.type in _CALL | _NEW for g in c.children)):
                            stack.append((c, scope, depth, True if c.type in _NAME else False))
                continue
            for c in reversed(n.children):
                stack.append((c, scope, depth, callee and c.type in _NAME))
        # CommonJS destructuring: const {createHash: h} = require('crypto')
        if self.lang in ("javascript", "typescript", "tsx"):
            for g in re.finditer(rb"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)", self.src):
                for part in g.group(1).decode("utf-8", "replace").split(","):
                    a, _, b = part.partition(":")
                    if a.strip():
                        m.imports[(b or a).strip()] = f"{g.group(2).decode()}.{a.strip()}"
            for g in re.finditer(rb"(?:const|let|var)\s+([\w$]+)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)(?:\.([\w$]+))?", self.src):
                m.imports[g.group(1).decode()] = g.group(2).decode() + (("." + g.group(3).decode()) if g.group(3) else "")
        return m


def parse(source: str, extension: str):
    """Return (language, Module) or (language, None) when no parser result is available."""
    lang = LANGUAGE_OF.get(extension)
    if lang is None:
        return None, None
    if lang == "python":
        return lang, _python(source)
    parser = _parser(lang)
    if parser is None:
        return lang, None
    raw = source.encode("utf-8", "replace")
    if lang == "php" and b"<?" not in raw:
        raw = b"<?php " + raw
    return lang, _TS(raw, lang).run(parser.parse(raw).root_node)
