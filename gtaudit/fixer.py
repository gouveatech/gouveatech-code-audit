# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Optional, conservative fixing.

Removes ONLY occurrences marked as safe (invisible kinds inside comments or prose). Before
writing, it proves nothing else changed: bytes, line endings, encoding, BOM, the structure of
strings/comments and, when a tool is available, the semantics of the language.
"""

from __future__ import annotations

import ast
import difflib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .analyzer import Decoded, Finding, Options, analyze_text, decode_bytes, encode_text, render
from .i18n import t
from .lexer import COMMENT, PROSE, STRING, ContextMap

BOM_CHAR = chr(0xFEFF)


class UnsafeFix(Exception):
    def __init__(self, key: str, **detail):
        super().__init__(key)
        self.key = key
        self.detail = detail

    def text(self, lang: str) -> str:
        return t(lang, self.key, **self.detail)


@dataclass
class FixPlan:
    display: str
    path: Path
    original: bytes
    decoded: Decoded
    new_text: str
    removed: list[int]
    validations: list[str] = field(default_factory=list)

    @property
    def new_bytes(self) -> bytes:
        return encode_text(self.new_text, self.decoded)


def removable_offsets(findings: list[Finding]) -> list[int]:
    out: set[int] = set()
    for f in findings:
        if f.fixable and not f.suppressed:
            out.update(f.offsets)
    return sorted(out)


def _php_tokens(code: str) -> list | None:
    php = shutil.which("php")
    if not php:
        return None
    script = ("$t = token_get_all(file_get_contents('php://stdin')); $o = [];"
              "foreach ($t as $x) { if (is_array($x)) { if (in_array($x[0], [T_COMMENT, T_DOC_COMMENT, T_WHITESPACE], true)) continue;"
              " $o[] = [token_name($x[0]), $x[1]]; } else { $o[] = $x; } } echo json_encode($o);")
    try:
        r = subprocess.run([php, "-d", "display_errors=stderr", "-r", script], input=code.encode("utf-8"),
                           capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout.decode("utf-8"))
    except ValueError:
        return None


def validate(text: str, new: str, lang: str, decoded: Decoded, removed: list[int], original: bytes,
             ui: str = "en") -> list[str]:
    done: list[str] = []
    # 1. Only the planned characters were removed.
    rm = set(removed)
    expected = "".join(c for i, c in enumerate(text) if i not in rm)
    if expected != new or len(text) - len(new) != len(removed):
        raise UnsafeFix("e_plan")
    # 2. Bytes: reversible re-encoding, size difference equals the removed characters.
    new_bytes = encode_text(new, decoded)
    if new_bytes[len(decoded.bom):].decode(decoded.encoding) != new or encode_text(text, decoded) != original:
        raise UnsafeFix("e_roundtrip")
    removed_bytes = sum(len(text[i].encode(decoded.encoding)) for i in removed)
    if len(original) - len(new_bytes) != removed_bytes or not new_bytes.startswith(decoded.bom):
        raise UnsafeFix("e_size")
    has_bom = bool(decoded.bom) or text.startswith(BOM_CHAR)
    done.append(t(ui, "v_bytes", n=removed_bytes, enc=decoded.encoding, bom=t(ui, "v_bom") if has_bom else ""))
    # 3. Line endings untouched.
    for nl in ("\r\n", "\n", "\r"):
        if text.count(nl) != new.count(nl):
            raise UnsafeFix("e_newlines")
    done.append(t(ui, "v_newlines"))
    # 4. Same structure of strings and comments.
    a, b = ContextMap(text, lang), ContextMap(new, lang)
    if a.count(STRING) != b.count(STRING) or a.count(COMMENT) != b.count(COMMENT):
        raise UnsafeFix("e_structure")
    for i in removed:
        if a.at(i) not in (COMMENT, PROSE):
            raise UnsafeFix("e_context", i=i)
    done.append(t(ui, "v_structure"))
    # 5. Language-specific validation.
    body_a, body_b = text.lstrip(BOM_CHAR), new.lstrip(BOM_CHAR)
    if lang == "python":
        try:
            tree_a = ast.dump(ast.parse(body_a))
        except SyntaxError:
            raise UnsafeFix("e_py_invalid")
        if tree_a != ast.dump(ast.parse(body_b)):
            raise UnsafeFix("e_py_ast")
        done.append(t(ui, "v_python"))
    elif lang == "json":
        try:
            same = json.loads(body_a) == json.loads(body_b)
        except ValueError:
            raise UnsafeFix("e_json_invalid")
        if not same:
            raise UnsafeFix("e_json")
        done.append(t(ui, "v_json"))
    elif lang == "php":
        ta = _php_tokens(text)
        if ta is None:
            done.append(t(ui, "v_php_na"))
        else:
            if ta != _php_tokens(new):
                raise UnsafeFix("e_php")
            done.append(t(ui, "v_php"))
    # 6. Every other finding is still there: fixing never hides anything.
    before = [f for f in analyze_text(text, "x", lang, Options()) if not f.fixable]
    after = [f for f in analyze_text(new, "x", lang, Options()) if not f.fixable]
    if len(before) != len(after):
        raise UnsafeFix("e_remaining")
    done.append(t(ui, "v_remaining", n=len(after)))
    return done


def plan_fix(display: str, path: Path, data: bytes, lang: str, findings: list[Finding], ui: str = "en") -> FixPlan | None:
    removed = removable_offsets(findings)
    if not removed:
        return None
    decoded = decode_bytes(data)
    text = decoded.text
    rm = set(removed)
    new = "".join(c for i, c in enumerate(text) if i not in rm)
    plan = FixPlan(display, path, data, decoded, new, removed)
    plan.validations = validate(text, new, lang, decoded, removed, data, ui)
    return plan


def render_diff(plan: FixPlan) -> str:
    a = ["".join(render(c) for c in ln) for ln in plan.decoded.text.splitlines(keepends=True)]
    b = ["".join(render(c) for c in ln) for ln in plan.new_text.splitlines(keepends=True)]
    lines = difflib.unified_diff(a, b, f"a/{plan.display}", f"b/{plan.display}", n=1)
    return "".join(x if x.endswith("\n") else x + "\n" for x in lines)


def apply_plan(plan: FixPlan, backup_root: Path) -> Path:
    """Atomic write with a backup of the original. Refuses if the file changed meanwhile."""
    with open(plan.path, "rb") as fh:
        if fh.read() != plan.original:
            raise UnsafeFix("e_changed")
    backup = backup_root / plan.display.replace(":", "_")
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(plan.path, backup)
    fd, tmp = tempfile.mkstemp(prefix=".gtaudit-", dir=str(plan.path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(plan.new_bytes)
        shutil.copymode(plan.path, tmp)
        os.replace(tmp, plan.path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    with open(plan.path, "rb") as fh:
        if fh.read() != plan.new_bytes:
            shutil.copy2(backup, plan.path)
            raise UnsafeFix("e_verify")
    return backup


def default_backup_root() -> Path:
    return Path(tempfile.gettempdir()) / "gtaudit-backups" / datetime.now().strftime("%Y%m%d-%H%M%S")
