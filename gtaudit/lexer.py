# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Mapa de contexto de cada posição do arquivo: código, string, comentário, marcação ou prosa.

Não é um parser completo. É um lexer conservador cujo único papel é responder "este caractere
está num comentário/prosa (onde removê-lo não muda o comportamento) ou não?". Na dúvida, o
contexto fica como código/string e a correção automática NÃO é oferecida.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from pathlib import PurePath

CODE, STRING, COMMENT, MARKUP, PROSE, DOC_CODE, UNKNOWN = (
    "code", "string", "comment", "markup", "prose", "doc_code", "unknown")

EXT_LANG = {
    **dict.fromkeys([".php", ".phtml", ".php8", ".inc"], "php"),
    **dict.fromkeys([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"], "js"),
    ".css": "css",
    **dict.fromkeys([".scss", ".less", ".sass"], "scss"),
    ".json": "json",
    **dict.fromkeys([".jsonc", ".json5", ".code-workspace"], "jsonc"),
    **dict.fromkeys([".py", ".pyw", ".pyi"], "python"),
    **dict.fromkeys([".html", ".htm", ".xhtml", ".xml", ".svg", ".vue", ".twig", ".blade", ".xaml",
                     ".csproj", ".plist"], "html"),
    **dict.fromkeys([".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc"], "doc"),
    **dict.fromkeys([".sh", ".bash", ".zsh", ".yml", ".yaml", ".rb", ".pl", ".r", ".env",
                     ".gitignore", ".gitattributes", ".dockerignore", ".editorconfig", ".htaccess",
                     ".properties", ".mk"], "hash"),
    **dict.fromkeys([".toml", ".ini", ".cfg", ".conf"], "ini"),
    **dict.fromkeys([".ps1", ".psm1", ".psd1"], "powershell"),
    ".sql": "sql",
    **dict.fromkeys([".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".java", ".kt", ".kts", ".cs",
                     ".swift", ".dart", ".scala", ".groovy", ".gradle", ".rs", ".m", ".mm"], "clike"),
    ".go": "go",
    **dict.fromkeys([".bat", ".cmd"], "plain_code"),
    **dict.fromkeys([".csv", ".tsv"], "data"),
}
NAME_LANG = {"Dockerfile": "hash", "Makefile": "hash", "makefile": "hash", "Gemfile": "hash",
             "Rakefile": "hash", ".env": "hash", "CODEOWNERS": "hash"}

DEFAULT_CTX = {"doc": PROSE, "html": MARKUP, "data": STRING, "unknown": UNKNOWN}


def language_for(path: str) -> str:
    p = PurePath(path)
    if p.name in NAME_LANG:
        return NAME_LANG[p.name]
    if p.name.startswith(".env"):
        return "hash"
    return EXT_LANG.get(p.suffix.lower(), "unknown")


@dataclass
class Spec:
    line: tuple[str, ...] = ()
    block: tuple[tuple[str, str], ...] = ()
    quotes: tuple[str, ...] = ()
    multiline_quotes: tuple[str, ...] = ()
    raw_quotes: tuple[str, ...] = ()  # sem escape por barra invertida
    doubled_quote_escape: bool = False  # SQL/PowerShell: '' dentro de '...'
    triple: bool = False
    regex: bool = False
    hash_needs_ws: bool = False
    php: bool = False
    heredoc: bool = False
    ps_here: bool = False
    extra: dict = field(default_factory=dict)


SPECS = {
    "php": Spec(line=("//", "#"), block=(("/*", "*/"),), quotes=("'", '"', "`"),
                multiline_quotes=("'", '"', "`"), php=True, heredoc=True),
    "js": Spec(line=("//",), block=(("/*", "*/"),), quotes=("'", '"', "`"), multiline_quotes=("`",), regex=True),
    "css": Spec(block=(("/*", "*/"),), quotes=("'", '"')),
    "scss": Spec(line=("//",), block=(("/*", "*/"),), quotes=("'", '"')),
    "json": Spec(quotes=('"',)),
    "jsonc": Spec(line=("//",), block=(("/*", "*/"),), quotes=('"',)),
    "python": Spec(line=("#",), quotes=("'", '"'), triple=True),
    "hash": Spec(line=("#",), quotes=("'", '"'), multiline_quotes=("'", '"'), raw_quotes=("'",), hash_needs_ws=True),
    "ini": Spec(line=("#", ";"), quotes=("'", '"'), hash_needs_ws=True),
    "powershell": Spec(line=("#",), block=(("<#", "#>"),), quotes=("'", '"'), multiline_quotes=("'", '"'),
                       raw_quotes=("'",), doubled_quote_escape=True, ps_here=True),
    "sql": Spec(line=("--", "#"), block=(("/*", "*/"),), quotes=("'", '"', "`"), multiline_quotes=("'", '"'),
                doubled_quote_escape=True),
    "clike": Spec(line=("//",), block=(("/*", "*/"),), quotes=("'", '"')),
    "go": Spec(line=("//",), block=(("/*", "*/"),), quotes=("'", '"', "`"), multiline_quotes=("`",), raw_quotes=("`",)),
}

_REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%<>~^")
_REGEX_KEYWORDS = ("return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield", "await")
_HEREDOC_RE = re.compile(r"<<<[ \t]*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1\r?\n")
_FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})", re.M)


class ContextMap:
    def __init__(self, text: str, lang: str):
        self.lang = lang
        self.default = DEFAULT_CTX.get(lang, CODE if lang in SPECS or lang == "plain_code" else UNKNOWN)
        self.regions: list[tuple[int, int, str]] = []
        if lang == "doc":
            self._doc(text)
        elif lang == "html":
            self._html(text)
        elif lang in SPECS:
            self._code(text, SPECS[lang])
        self.regions.sort()
        self._starts = [r[0] for r in self.regions]

    def at(self, offset: int) -> str:
        i = bisect.bisect_right(self._starts, offset) - 1
        if i >= 0:
            start, end, ctx = self.regions[i]
            if start <= offset < end:
                return ctx
        return self.default

    def count(self, ctx: str) -> int:
        return sum(1 for r in self.regions if r[2] == ctx)

    # --- documentos -----------------------------------------------------------------------------
    def _doc(self, text: str) -> None:
        fences = list(_FENCE_RE.finditer(text))
        i = 0
        while i < len(fences):
            opener = fences[i]
            marker = opener.group(1)
            close = None
            for j in range(i + 1, len(fences)):
                if fences[j].group(1)[0] == marker[0] and len(fences[j].group(1)) >= len(marker):
                    close = fences[j]
                    i = j + 1
                    break
            if close is None:
                self.regions.append((opener.start(), len(text), DOC_CODE))
                break
            end = text.find("\n", close.end())
            self.regions.append((opener.start(), len(text) if end == -1 else end, DOC_CODE))
        covered = list(self.regions)
        for m in re.finditer(r"(`+)[^`\n]+?\1", text):  # código inline
            if not any(s <= m.start() < e for s, e, _ in covered):
                self.regions.append((m.start(), m.end(), DOC_CODE))

    def _html(self, text: str) -> None:
        i = 0
        while True:
            s = text.find("<!--", i)
            if s == -1:
                break
            e = text.find("-->", s + 4)
            e = len(text) if e == -1 else e + 3
            self.regions.append((s, e, COMMENT))
            i = e

    # --- código ---------------------------------------------------------------------------------
    def _code(self, text: str, spec: Spec) -> None:
        n = len(text)
        i = 0
        in_php = not spec.php
        add = self.regions.append
        last_sig = ""  # último caractere significativo de código (para regex JS)
        last_word = ""
        while i < n:
            if spec.php and not in_php:
                s = text.find("<?", i)
                if s == -1:
                    add((i, n, MARKUP))
                    break
                if s > i:
                    add((i, s, MARKUP))
                i = s + (5 if text.startswith("<?php", s) else 3 if text.startswith("<?=", s) else 2)
                in_php = True
                continue
            ch = text[i]
            if spec.php and text.startswith("?>", i):
                in_php = False
                i += 2
                continue
            # comentário de bloco
            matched = False
            for open_, close in spec.block:
                if text.startswith(open_, i):
                    e = text.find(close, i + len(open_))
                    e = n if e == -1 else e + len(close)
                    add((i, e, COMMENT))
                    i = e
                    matched = True
                    break
            if matched:
                continue
            # comentário de linha
            for tok in spec.line:
                if text.startswith(tok, i):
                    if tok == "#" and spec.php and text.startswith("#[", i):
                        continue  # atributo PHP 8
                    if tok == "#" and spec.hash_needs_ws and i > 0 and not text[i - 1].isspace():
                        continue
                    e = text.find("\n", i)
                    e = n if e == -1 else e
                    if spec.php:
                        t = text.find("?>", i, e)
                        if t != -1:
                            e = t
                    add((i, e, COMMENT))
                    i = e
                    matched = True
                    break
            if matched:
                continue
            # heredoc / nowdoc PHP
            if spec.heredoc and text.startswith("<<<", i):
                m = _HEREDOC_RE.match(text, i)
                if m:
                    ident = m.group(2)
                    close = re.compile(r"^[ \t]*" + re.escape(ident) + r"\b", re.M).search(text, m.end())
                    e = n if close is None else close.end()
                    add((i, e, STRING))
                    i = e
                    last_sig = "x"
                    continue
            # here-string PowerShell
            if spec.ps_here and text.startswith(('@"', "@'"), i):
                q = text[i + 1]
                e = text.find("\n" + q + "@", i + 2)
                e = n if e == -1 else e + 3
                add((i, e, STRING))
                i = e
                continue
            # strings
            if ch in spec.quotes:
                e = self._string_end(text, i, ch, spec)
                add((i, e, STRING))
                i = e
                last_sig = "x"
                continue
            # regex literal JS
            if spec.regex and ch == "/" and (last_sig == "" or last_sig in _REGEX_PRECEDERS or last_word in _REGEX_KEYWORDS):
                e = self._regex_end(text, i)
                if e is not None:
                    add((i, e, STRING))
                    i = e
                    last_sig = "x"
                    continue
            if not ch.isspace():
                if ch.isalnum() or ch in "_$":
                    j = i
                    while j < n and (text[j].isalnum() or text[j] in "_$"):
                        j += 1
                    last_word = text[i:j]
                    last_sig = "x"
                    i = j
                    continue
                last_sig = ch
                last_word = ""
            i += 1

    @staticmethod
    def _string_end(text: str, i: int, q: str, spec: Spec) -> int:
        n = len(text)
        if spec.triple and text.startswith(q * 3, i):
            j = i + 3
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text.startswith(q * 3, j):
                    return j + 3
                j += 1
            return n
        multiline = q in spec.multiline_quotes
        escapes = q not in spec.raw_quotes
        j = i + 1
        while j < n:
            c = text[j]
            if c == "\\" and escapes:
                j += 2
                continue
            if c == "`" and spec.ps_here and q == '"':  # escape do PowerShell
                j += 2
                continue
            if c == q:
                if spec.doubled_quote_escape and j + 1 < n and text[j + 1] == q:
                    j += 2
                    continue
                return j + 1
            if c == "\n" and not multiline:
                return j
            j += 1
        return n

    @staticmethod
    def _regex_end(text: str, i: int) -> int | None:
        n = len(text)
        if i + 1 < n and text[i + 1] in "/*":
            return None
        j = i + 1
        in_class = False
        while j < n:
            c = text[j]
            if c == "\n":
                return None
            if c == "\\":
                j += 2
                continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                j += 1
                while j < n and text[j].isalpha():  # flags
                    j += 1
                return j
            j += 1
        return None
