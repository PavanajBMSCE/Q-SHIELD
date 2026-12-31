"""Syntax-tree editing for JavaScript, C and C++ recipes (positions come from the parser, never from line numbers)."""
from __future__ import annotations

import posixpath
import re

from project_migration.recipes import NotApplicable
from scanner.ir import LANGUAGE_OF, _parser


class Source:
    """One file with its syntax tree and a list of pending edits, applied together by `text()`."""

    def __init__(self, path: str, text: str):
        self.path, self.original, self.edits = path, text, []
        self.lang = LANGUAGE_OF["." + path.rsplit(".", 1)[-1].lower()]
        parser = _parser(self.lang)
        if parser is None:
            raise NotApplicable(f"the {self.lang} parser is not installed")
        self.data = text.encode("utf-8"); self.root = parser.parse(self.data).root_node
        self.newline = "\r\n" if "\r\n" in text else "\n"

    def of(self, node) -> str:
        return self.data[node.start_byte:node.end_byte].decode("utf-8")

    def walk(self, *types, within=None):
        stack = [within or self.root]
        while stack:
            n = stack.pop()
            if not types or n.type in types: yield n
            stack.extend(reversed(n.children))

    def replace(self, node, text): self.edits.append((node.start_byte, node.end_byte, text))
    def insert(self, at: int, text): self.edits.append((at, at, text))
    def remove(self, node, *, comment=True):
        """Remove a node with its own line(s) and, if directly above, its comment."""
        start, end = node.start_byte, node.end_byte
        previous = node.prev_named_sibling
        while comment and previous is not None and previous.type == "comment" and not self.data[previous.end_byte:start].decode().replace("\r", "").replace("\n", "", 1).strip(" \t"):
            line = self.data.rfind(b"\n", 0, previous.start_byte) + 1
            if self.data[line:previous.start_byte].strip(): break              # a comment after code belongs to that code
            start, previous = previous.start_byte, previous.prev_named_sibling
        while end < len(self.data) and self.data[end:end + 1] in b" \t;" and self.data[end:end + 1]: end += 1
        begin = self.data.rfind(b"\n", 0, start) + 1
        if not self.data[begin:start].strip() and self.data[end:end + 2].lstrip(b"\r")[:1] in (b"\n", b""):
            start, end = begin, self.data.find(b"\n", end) + 1 or len(self.data)
            blank = re.match(rb"[ \t\r]*\n", self.data[end:])                  # keep one of the two blank lines around the node
            if blank and re.search(rb"(?:^|\n)[ \t\r]*\n$", self.data[:start]): end += blank.end()
        self.edits.append((start, end, ""))

    def line_start(self, node) -> int: return self.data.rfind(b"\n", 0, node.start_byte) + 1
    def indent(self, node) -> str: return re.match(rb"[ \t]*", self.data[self.line_start(node):]).group().decode()

    def text(self) -> str:
        """Apply the edits.  The result must parse at least as well as the original."""
        merged = []
        for start, end, new in sorted(self.edits, key=lambda e: (e[0], e[1])):
            if merged and start < merged[-1][1]:
                if new or merged[-1][2]: raise NotApplicable(f"overlapping edits in {self.path}")
                merged[-1][1] = max(end, merged[-1][1]); continue
            merged.append([start, end, new])
        out, at = [], 0
        for start, end, new in merged:
            out += [self.data[at:start], new.replace("\r\n", "\n").replace("\n", self.newline).encode("utf-8")]; at = end
        result = b"".join([*out, self.data[at:]])
        if _errors(_parser(self.lang).parse(result).root_node) > _errors(self.root):
            raise NotApplicable(f"the rewritten {self.path} does not parse")
        return result.decode("utf-8")


def _errors(root):
    stack, n = [root], 0
    while stack:
        x = stack.pop(); n += x.type == "ERROR" or x.is_missing; stack.extend(x.children)
    return n


def product(files, *extensions):
    return {p: t for p, t in files.items() if p.endswith(extensions) and not re.search(r"(?:^|/)(?:tests?|examples?|node_modules|docs?|demos?)/", p)}


def beside(path, name): return posixpath.join(posixpath.dirname(path), name)
