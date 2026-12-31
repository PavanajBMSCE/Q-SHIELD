"""Syntax-tree editing for Python recipes that remove code."""
from __future__ import annotations

import ast
import re

from project_migration.recipes import parse


class Py:
    """One Python file with pending edits given as whole lines or exact node positions."""

    def __init__(self, text: str):
        self.source, self.tree, self.edits = text, parse(text), []
        self.lines = text.splitlines(keepends=True); self.at = [0]
        for line in self.lines: self.at.append(self.at[-1] + len(line))

    def _pos(self, line, column):                                              # ast columns count UTF-8 bytes
        return self.at[line - 1] + len(self.lines[line - 1].encode("utf-8")[:column].decode("utf-8"))

    def of(self, node): return self.source[self._pos(node.lineno, node.col_offset):self._pos(node.end_lineno, node.end_col_offset)]
    def replace(self, node, text): self.edits.append((self._pos(node.lineno, node.col_offset), self._pos(node.end_lineno, node.end_col_offset), text))

    def remove(self, node):
        """Remove a statement with its decorators and the comment directly above it."""
        first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
        while first > 1 and self.lines[first - 2].lstrip().startswith("#") and len(self.lines[first - 2]) - len(self.lines[first - 2].lstrip()) == node.col_offset: first -= 1
        self.edits.append((self.at[first - 1], self.at[node.end_lineno], ""))

    def remove_items(self, collection, keep):
        """Drop the elements of a tuple, list, set or dict for which `keep(key, value)` is false; whole lines only."""
        pairs = list(zip(collection.keys, collection.values)) if isinstance(collection, ast.Dict) else [(e, e) for e in collection.elts]
        gone = [(k, v) for k, v in pairs if not keep(k, v)]
        if len(gone) == len(pairs): self.replace(collection, {ast.Dict: "{}", ast.Tuple: "()", ast.List: "[]", ast.Set: "set()"}[type(collection)]); return len(gone)
        rows = {}
        for k, v in pairs: rows.setdefault(k.lineno, []).append((k, v))
        for k, v in gone:
            if len(rows[k.lineno]) == 1 and collection.lineno != k.lineno:
                end = v.end_lineno
                self.edits.append((self.at[k.lineno - 1], self.at[end], ""))
            else:
                kept = [self.of(a) if a is b else f"{self.of(a)}: {self.of(b)}" for a, b in pairs if keep(a, b)]
                o, c = {ast.Dict: "{}", ast.Tuple: "()", ast.List: "[]", ast.Set: "{}"}[type(collection)]
                self.replace(collection, o + ", ".join(kept) + ("," if isinstance(collection, ast.Tuple) and len(kept) == 1 else "") + c); break
        return len(gone)

    def text(self) -> str:
        out, at = [], 0
        for start, end, new in sorted(self.edits):
            if start < at:
                if end <= at and not new: continue
                raise ValueError("overlapping edits")
            out += [self.source[at:start], new]; at = end
        return "".join([*out, self.source[at:]])


def assigned(body, name):
    return next((n for n in body if isinstance(n, (ast.Assign, ast.AnnAssign)) and any(isinstance(t, ast.Name) and t.id == name for t in (n.targets if isinstance(n, ast.Assign) else [n.target]))), None)


def used_names(tree):
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    for n in ast.walk(tree):                                                   # quoted annotations
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 200: names |= set(re.findall(r"[A-Za-z_]\w*", n.value))
    return names


def prune_imports(before: str, after: str) -> str:
    """Remove imported names that the original used and that nothing uses any more; then empty import guards."""
    was = used_names(parse(before))
    while True:
        p = Py(after); now = used_names(p.tree)
        for n in ast.walk(p.tree):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                kept = [a for a in n.names if (name := (a.asname or a.name).split(".")[0]) in now or name not in was or name == "*"]
                if not kept: p.remove(n)
                elif len(kept) < len(n.names):
                    names = [a.name + (f" as {a.asname}" if a.asname else "") for a in kept]; pad = " " * n.col_offset; prefix = f"from {'.' * n.level}{n.module or ''} import " if isinstance(n, ast.ImportFrom) else "import "
                    line = prefix + ", ".join(names)
                    p.replace(n, line if len(pad + line) < 80 or not isinstance(n, ast.ImportFrom) else prefix + "(\n" + "".join(f"{pad}    {x},\n" for x in names) + pad + ")")
            elif isinstance(n, ast.Try) and all(isinstance(x, (ast.Import, ast.ImportFrom)) for x in n.body) and all(isinstance(x, (ast.Import, ast.ImportFrom, ast.Pass)) for h in n.handlers for x in h.body) and not n.finalbody and not n.orelse:
                names = {(a.asname or a.name).split(".")[0] for x in ast.walk(n) if isinstance(x, (ast.Import, ast.ImportFrom)) for a in x.names}
                if not names & now and names <= was: p.edits = [e for e in p.edits if not p.at[n.lineno - 1] <= e[0] < p.at[n.end_lineno]]; p.remove(n)
        if not p.edits: return after
        # an import inside a removed guard may have been queued as well
        guards = [e for e in p.edits if not e[2]]; p.edits = [e for e in p.edits if not any(g is not e and g[0] <= e[0] and e[1] <= g[1] for g in guards)]
        after = p.text()
