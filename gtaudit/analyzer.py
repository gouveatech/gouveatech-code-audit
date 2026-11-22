# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Analysis of one text file: lossless decoding and findings.

Read-only: this module never opens files for writing.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import asdict, dataclass, field

from . import rules
from .i18n import ARTIFACT_LABELS, KIND_LABELS, WHERE, t
from .lexer import CODE, COMMENT, DOC_CODE, MARKUP, PROSE, STRING, UNKNOWN, ContextMap

SUSPECT_RE = re.compile(r"[^\t\n\r\x20-\x7e]")
WORD_RE = re.compile(r"[^\W\d_]+")
ALLOW_RE = re.compile(r"gtaudit-allow(?::\s*([A-Za-z0-9+_,\s-]+))?")

# (regex, label id). Escapes keep this source file plain ASCII.
DEFAULT_ARTIFACT_PATTERNS = [
    (r"utm_source=chatgpt\.com", "utm"),
    (r"contentReference\[oaicite:\d+\]|oaicite:\d+", "oaicite"),
    (r"【\d+(?::\d+)?†[^】\n]{0,80}】", "source_marker"),
    (r"\b(?:cite|navlist|filecite)turn\d+(?:search|news|file|view)\d+", "turn_marker"),
    (r"\bAs an AI language model\b|\bComo (?:um )?modelo de linguagem(?: de IA)?\b", "ai_phrase"),
]

# Kinds that may be removed safely, but only in comments or prose.
FIXABLE_KINDS = frozenset({"zero_width", "invisible_format", "other_format", "unicode_tag",
                           "variation_selector", "noncharacter", "bidi_control", "bidi_mark", "control_char"})
SAFE_CONTEXTS = frozenset({COMMENT, PROSE})


@dataclass
class Finding:
    path: str
    line: int
    column: int
    offset: int
    codepoints: list[int]
    offsets: list[int]
    kind: str
    context: str
    severity: str
    fixable: bool
    message: str
    recommendation: str
    snippet: str
    decoded: str | None = None
    suppressed: bool = False
    suppressed_reason: str | None = None

    @property
    def codepoint_labels(self) -> list[str]:
        seen: list[str] = []
        for cp in self.codepoints:
            label = f"U+{cp:04X}"
            if label not in seen:
                seen.append(label)
        return seen

    def to_dict(self, lang: str = "en") -> dict:
        d = asdict(self)
        d["codepoints"] = [f"U+{cp:04X}" for cp in self.codepoints]
        d["names"] = sorted({rules.char_name(cp) for cp in self.codepoints})
        d["classification"] = KIND_LABELS[lang].get(self.kind, self.kind)
        d["count"] = len(self.offsets) if self.offsets else 1
        del d["offsets"]
        return d


@dataclass
class Decoded:
    text: str
    encoding: str  # utf-8 | utf-16-le | utf-16-be
    bom: bytes = b""


class NotText(Exception):
    def __init__(self, reason_key: str):
        super().__init__(reason_key)
        self.reason_key = reason_key


def decode_bytes(data: bytes) -> Decoded:
    """Strict, reversible decoding. Never 'repairs' bytes."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        enc = "utf-16-le" if data.startswith(b"\xff\xfe") else "utf-16-be"
        try:
            return Decoded(data[2:].decode(enc), enc, data[:2])
        except UnicodeDecodeError:
            raise NotText("skip_binary_utf16")
    if b"\x00" in data[:8192]:
        raise NotText("skip_binary")
    try:
        return Decoded(data.decode("utf-8"), "utf-8")  # a UTF-8 BOM stays in the text (U+FEFF at index 0)
    except UnicodeDecodeError:
        raise NotText("skip_not_utf8")


def encode_text(text: str, decoded: Decoded) -> bytes:
    return decoded.bom + text.encode(decoded.encoding)


@dataclass
class Options:
    disabled_kinds: frozenset[str] = frozenset()
    artifact_patterns: list[tuple[str, str]] = field(default_factory=lambda: list(DEFAULT_ARTIFACT_PATTERNS))
    lang: str = "en"


def render(ch: str) -> str:
    cp = ord(ch)
    if (0x20 <= cp <= 0x7E) or ch == "\t" or (rules.classify(cp) is None):
        return ch
    return "⟦" + f"U+{cp:04X}" + "⟧"


def _snippet(line_text: str, col: int, width: int = 50) -> str:
    start = max(0, col - 1 - width)
    end = min(len(line_text), col - 1 + width)
    out = "".join(render(c) for c in line_text[start:end]).rstrip("\r")
    return ("…" if start > 0 else "") + out + ("…" if end < len(line_text) else "")


def _severity(kind: str, ctx: str, cps: list[int], rtl_line: bool) -> str:
    code_like = ctx in (CODE, UNKNOWN)
    if kind == "unicode_tag":
        return "critical"
    if kind == "bidi_control":
        if ctx == PROSE:
            return "info" if rtl_line else "medium"
        return "high" if ctx == COMMENT else "critical"
    if kind == "bidi_mark":
        if rtl_line:
            return "info"
        return "high" if code_like else "medium" if ctx in (STRING, DOC_CODE) else "low"
    if kind == "zero_width":
        if code_like:
            return "critical"
        if cps == [0xFEFF] and ctx == STRING:
            return "medium"  # a literal BOM in a string is usually intentional (e.g. stripping a BOM)
        return "high" if ctx in (STRING, DOC_CODE) else "medium"
    if kind == "variation_selector":
        return "high" if len(cps) > 1 or code_like else "medium"
    if kind in ("invisible_format", "other_format"):
        if cps[0] == 0x00AD and ctx in (PROSE, MARKUP):
            return "info"
        return "high" if code_like else "medium" if ctx in (STRING, DOC_CODE) else "low"
    if kind == "private_use":
        return "high" if code_like else "low" if ctx == STRING else "medium"
    if kind == "noncharacter":
        return "high"
    if kind == "control_char":
        cp = cps[0]
        if cp == 0x0C:
            return "info"  # form feed: page separator in licenses and PEP 8
        if cp == 0x1B and ctx == STRING:
            return "low"
        if 0x80 <= cp <= 0x9F:
            return "high"
        return "high" if code_like else "medium"
    if kind == "line_separator":
        return "high" if ctx in (CODE, STRING, UNKNOWN) else "low"
    if kind == "space_homoglyph":
        return "high" if code_like else "low" if ctx in (STRING, DOC_CODE) else "info"
    return "medium"


def _texts(kind: str, ctx: str, fixable: bool, lang: str) -> tuple[str, str]:
    msg = f"{KIND_LABELS[lang].get(kind, kind)} {WHERE[lang].get(ctx, ctx)}."
    if fixable:
        rec = "rec_fixable"
    elif kind == "bidi_control":
        rec = "rec_bidi"
    elif kind == "unicode_tag":
        rec = "rec_tag"
    elif kind == "ai_artifact":
        rec = "rec_artifact"
    elif kind == "bom":
        rec = "rec_bom"
    elif ctx == CODE and kind in ("zero_width", "invisible_format", "other_format", "space_homoglyph", "mixed_script"):
        rec = "rec_identifier"
    elif ctx in (STRING, DOC_CODE):
        rec = "rec_string"
    elif kind == "space_homoglyph":
        rec = "rec_space"
    else:
        rec = "rec_manual"
    return msg, t(lang, rec)


def _parse_allow(line_text: str) -> tuple[bool, set[str]]:
    m = ALLOW_RE.search(line_text)
    if not m:
        return False, set()
    if not m.group(1):
        return True, set()
    return True, {tok.strip().upper() for tok in re.split(r"[,\s]+", m.group(1)) if tok.strip()}


def analyze_text(text: str, path: str, lang: str, opts: Options | None = None) -> list[Finding]:
    """`lang` is the source language (php, js, python...); the report language is opts.lang."""
    opts = opts or Options()
    ui = opts.lang
    cmap = ContextMap(text, lang)
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def locate(off: int) -> tuple[int, int, str]:
        ln = bisect.bisect_right(line_starts, off) - 1
        start = line_starts[ln]
        end = text.find("\n", start)
        line_text = text[start:] if end == -1 else text[start:end]
        return ln + 1, off - start + 1, line_text

    flag = chr(0x1F3F4)
    flags = rules.flag_sequence_indices(text) if flag in text else set()
    raw: list[tuple[int, int, str]] = []  # (offset, cp, kind)
    for m in SUSPECT_RE.finditer(text):
        i = m.start()
        cp = ord(text[i])
        kind = rules.classify(cp)
        if kind is None:
            continue
        if i == 0 and cp == 0xFEFF:
            raw.append((i, cp, "bom"))
            continue
        prev = text[i - 1] if i > 0 else None
        nxt = text[i + 1] if i + 1 < len(text) else None
        prev_base = None
        j = i - 1
        while j >= 0 and i - j <= 8:
            c = ord(text[j])
            if c in rules.EMOJI_GLUE or rules.is_variation_selector(c) or 0x1F3FB <= c <= 0x1F3FF:
                j -= 1
                continue
            prev_base = text[j]
            break
        if rules.legit_in_context(cp, prev, nxt, prev_base, i in flags):
            continue
        raw.append((i, cp, kind))

    findings: list[Finding] = []
    # Group contiguous runs of the same kind in the same context.
    k = 0
    while k < len(raw):
        off, cp, kind = raw[k]
        ctx = cmap.at(off)
        group = [(off, cp)]
        while k + 1 < len(raw) and raw[k + 1][0] == group[-1][0] + 1 and raw[k + 1][2] == kind \
                and cmap.at(raw[k + 1][0]) == ctx and kind != "bom":
            k += 1
            group.append((raw[k][0], raw[k][1]))
        k += 1
        if kind in opts.disabled_kinds:
            continue
        line, col, line_text = locate(off)
        cps = [g[1] for g in group]
        rtl_line = any(rules.is_rtl_letter(c) for c in line_text)
        decoded = None
        if kind == "unicode_tag":
            decoded = "".join(chr(c - 0xE0000) for c in cps if 0xE0020 <= c <= 0xE007E) or None
        if kind == "bom":
            sev, fixable, ctx = "info", False, "file_start"
        else:
            sev = _severity(kind, ctx, cps, rtl_line)
            fixable = (kind in FIXABLE_KINDS and ctx in SAFE_CONTEXTS
                       and not (kind.startswith("bidi") and rtl_line)
                       and not (cps[0] == 0x00AD and ctx == PROSE))
        msg, rec = _texts(kind, ctx, fixable, ui)
        if decoded:
            msg += t(ui, "decoded", value=decoded)
        findings.append(Finding(path, line, col, off, cps, [g[0] for g in group], kind, ctx, sev, fixable,
                                msg, rec, _snippet(line_text, col), decoded))

    # Mixed alphabets inside one word (homoglyphs: "paypal" written with U+0430, the Cyrillic "a").
    if "mixed_script" not in opts.disabled_kinds and not text.isascii():
        for m in WORD_RE.finditer(text):
            word = m.group()
            if word.isascii():
                continue
            scripts = {rules.script_of(c) for c in word} - {None}
            lookalike = [i for i, c in enumerate(word) if ord(c) in rules.LATIN_CONFUSABLE_LOOKALIKES]
            mixed = "latin" in scripts and bool(lookalike)
            wide_in_code = scripts == {"latin-fullwidth"} and cmap.at(m.start()) in (CODE, UNKNOWN)
            if not (mixed or wide_in_code):
                continue
            first = lookalike[0] if mixed else 0
            off = m.start() + first
            ctx = cmap.at(off)
            line, col, line_text = locate(off)
            sev = "high" if ctx in (CODE, UNKNOWN) else "medium"
            msg, rec = _texts("mixed_script", ctx, False, ui)
            msg += t(ui, "word", word=word, scripts=", ".join(sorted(scripts)))
            findings.append(Finding(path, line, col, off, [ord(word[first])], [off], "mixed_script", ctx, sev,
                                    False, msg, rec, _snippet(line_text, col)))

    # Text artifacts typical of AI assistants.
    if "ai_artifact" not in opts.disabled_kinds:
        for pattern, label in opts.artifact_patterns:
            label_text = ARTIFACT_LABELS[ui].get(label, label)
            for m in re.finditer(pattern, text, re.I):
                line, col, line_text = locate(m.start())
                ctx = cmap.at(m.start())
                _msg, rec = _texts("ai_artifact", ctx, False, ui)
                findings.append(Finding(path, line, col, m.start(), [], [], "ai_artifact", ctx, "low", False,
                                        f"{label_text}: {m.group()[:60]!r}.", rec, _snippet(line_text, col)))

    # Suppressions declared on the same line (gtaudit-allow[: U+200B, zero_width]).
    for f in findings:
        _, _, line_text = locate(f.offset)
        allowed, tokens = _parse_allow(line_text)
        if allowed and (not tokens or tokens & (set(f.codepoint_labels) | {f.kind.upper()})):
            f.suppressed = True
            f.suppressed_reason = "gtaudit-allow"

    findings.sort(key=lambda f: (f.line, f.column))
    return findings
