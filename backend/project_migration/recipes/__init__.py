"""Operation-aware migration recipes.

A recipe migrates one *kind of cryptographic operation* in one *architecture*
(for example "SSH key exchange held in a class registry").  It locates its
insertion points in the syntax tree, never by line number or file name, and
refuses to run when any of them is absent.  A recipe therefore either produces a
complete change or none.

A recipe states what it changes on the wire, what stays compatible and which
behaviour must be tested; `tools/run_migration_study.py` performs those tests on
a real project.  The web platform only plans and patches: it never executes
uploaded code.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
from dataclasses import dataclass, field


class NotApplicable(Exception):
    """A precondition of the recipe does not hold for this project."""


@dataclass
class Recipe:
    id: str
    title: str
    operation: str                       # key-establishment | signature | digest
    replaces: str
    introduces: str
    standards: list
    wire_change: str
    compatibility: str
    residual: str
    required_tests: list
    dependency: str
    language: str = "python"
    residual_after_removal: str = ""     # replaces `residual` when the classical algorithms are removed
    transform: object = field(repr=False, default=None)     # files -> (changed files, notes)
    retire: object = field(repr=False, default=None)        # files -> (changed files, removals): drops the replaced classical algorithms

    def public(self):
        return {k: getattr(self, k) for k in ("id", "title", "operation", "replaces", "introduces", "standards", "wire_change", "compatibility", "residual", "required_tests", "dependency", "language")} | {"can_retire_classical": self.retire is not None}


def parse(source: str) -> ast.Module:
    try:
        return ast.parse(source)
    except SyntaxError as error:
        raise NotApplicable(f"source does not parse: {error}") from error


def insert_after(source: str, line: int, text: str) -> str:
    """Insert `text` after 1-based `line`, keeping the file's newline style."""
    newline = "\r\n" if "\r\n" in source else "\n"
    lines = source.splitlines(keepends=True)
    if line and not lines[line - 1].endswith(("\n", "\r")):
        lines[line - 1] += newline
    lines[line:line] = [part + newline for part in text.strip("\n").split("\n")]
    return "".join(lines)


def all_recipes() -> list[Recipe]:
    from project_migration.recipes import c_mldsa, cpp_mldsa, digest_upgrade, jose_mldsa, js_mldsa, ssh_mldsa, ssh_mlkem
    return [ssh_mlkem.RECIPE, ssh_mldsa.RECIPE, jose_mldsa.RECIPE, js_mldsa.RECIPE, c_mldsa.RECIPE, cpp_mldsa.RECIPE, digest_upgrade.RECIPE]


MODES = ("coexist", "pqc-only")


def run(files: dict, recipe_ids: list | None = None, mode: str = "coexist") -> dict:
    """Plan and apply recipes to ``{path: text}``.  The input mapping is not modified.

    `coexist` adds the post-quantum algorithm next to the classical ones.  `pqc-only` then removes the classical
    algorithms that it replaces: peers that have not migrated can no longer connect or verify."""
    if mode not in MODES:
        raise ValueError(f"unknown migration mode: {mode}")
    current, report = dict(files), []
    for recipe in all_recipes():
        if recipe_ids is not None and recipe.id not in recipe_ids:
            continue
        entry = recipe.public()
        try:
            changed, notes = recipe.transform({p: t for p, t in current.items() if t is not None})
        except NotApplicable as reason:
            report.append({**entry, "status": "NOT_APPLICABLE", "reason": str(reason), "files": []})
            continue
        entry["mode"] = "coexist"
        if mode == "pqc-only" and recipe.retire is not None:
            try:
                more, removed = recipe.retire({p: t for p, t in {**current, **changed}.items() if t is not None})
                changed = {**changed, **more}; notes = {**notes, "removed": removed, "classical_fallback": "None: the replaced classical algorithms are removed."}; entry["mode"] = mode
                entry["residual"] = recipe.residual_after_removal or recipe.residual
                entry["required_tests"] = [test for test in recipe.required_tests if not test.startswith("classical-only")] + ["a peer that offers only classical algorithms is refused"]
            except NotApplicable as reason:
                notes = {**notes, "retire_reason": str(reason)}
        for path, text in changed.items():
            if path.endswith(".py") and text is not None:
                parse(text)                 # a recipe must never emit code that does not compile
        report.append({**entry, "status": "PATCH_GENERATED", "reason": None, "files": sorted(changed), **notes})
        current.update(changed)
    touched = sorted(p for p in current if current[p] != files.get(p))          # None marks a removed file
    patch = "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for p in touched for line in difflib.unified_diff(
        files.get(p, "").splitlines(keepends=True), (current[p] or "").splitlines(keepends=True), f"a/{p}" if p in files else "/dev/null", f"b/{p}" if current[p] is not None else "/dev/null"))
    return {"recipes": report, "files": {p: current[p] for p in touched}, "patch": patch, "mode": mode, "patch_sha256": hashlib.sha256(patch.encode()).hexdigest() if patch else None,
            "status": "PATCH_REQUIRES_REVIEW_AND_TESTS" if touched else "NO_RECIPE_APPLIES",
            "validation": "NOT_RUN: apply the patch to a copy and run the project's own tests and the listed functional tests before release."}
