# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Classificação de pontos de código Unicode suspeitos.

Princípio: só caracteres de classes que não têm uso legítimo em código-fonte (ou que têm uso
legítimo apenas em contextos específicos) geram achados. Letras, acentos, pontuação e símbolos
visíveis — inclusive todo o português e emojis — nunca são tratados como problema.

As listas de pontos de código seguem o padrão Unicode (UAX #9, TUS cap. 23, UTS #39). A
organização das exceções legítimas (cola de emoji, juntores de escritas complexas, sequências de
bandeira) foi estudada a partir do projeto watermarks-remover (MIT); ver THIRD_PARTY_NOTICES.md.
"""

from __future__ import annotations

import unicodedata

# --- Classes -------------------------------------------------------------------------------------

# Controles bidirecionais. Overrides, embeddings e isolates reordenam a EXIBIÇÃO do texto sem
# mudar a ordem lógica: é o vetor "Trojan Source" (CVE-2021-42574).
BIDI_REORDER = frozenset({0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069})
# Marcas direcionais: invisíveis, legítimas em texto RTL, suspeitas em código.
BIDI_MARKS = frozenset({0x200E, 0x200F, 0x061C})

ZERO_WIDTH = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E})

INVISIBLE_FORMAT = frozenset({
    0x00AD,  # soft hyphen
    0x034F,  # combining grapheme joiner
    0x115F, 0x1160, 0x3164, 0xFFA0,  # preenchedores Hangul (invisíveis)
    0x17B4, 0x17B5,  # vogais inerentes khmer
    0x2061, 0x2062, 0x2063, 0x2064,  # operadores matemáticos invisíveis
    0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F,  # controles obsoletos
    0xFFF9, 0xFFFA, 0xFFFB,  # anotação interlinear
})

LINE_SEPARATORS = frozenset({0x2028, 0x2029, 0x0085})

SPACE_HOMOGLYPHS = frozenset({
    0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
    0x2008, 0x2009, 0x200A, 0x202F, 0x205F, 0x3000,
})

EMOJI_GLUE = frozenset({0x200D, 0xFE0E, 0xFE0F})
SCRIPT_JOINERS = frozenset({0x200C, 0x200D})
FLAG_TAGS = range(0xE0020, 0xE0080)

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
# Portuguese aliases accepted in options and .gtaudit.json (names used before v1.0.0).
SEVERITY_ALIASES = {"baixa": "low", "media": "medium", "média": "medium", "alta": "high", "critica": "critical", "crítica": "critical"}


def normalize_severity(value: str) -> str:
    v = str(value).strip().lower()
    v = SEVERITY_ALIASES.get(v, v)
    if v not in SEVERITY_RANK:
        raise ValueError(f"invalid severity {value!r} (use {', '.join(SEVERITIES)})")
    return v


def is_noncharacter(cp: int) -> bool:
    return 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE


def is_private_use(cp: int) -> bool:
    return 0xE000 <= cp <= 0xF8FF or 0xF0000 <= cp <= 0xFFFFD or 0x100000 <= cp <= 0x10FFFD


def is_variation_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF or cp in (0x180B, 0x180C, 0x180D, 0x180F)


def is_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def is_emoji_base(cp: int) -> bool:
    if 0x1F000 <= cp <= 0x1FAFF or 0x2190 <= cp <= 0x27BF or 0x2B00 <= cp <= 0x2BFF:
        return True
    if cp in (0x203C, 0x2049, 0x2139, 0x2934, 0x2935, 0x00A9, 0x00AE, 0x2122, 0x3030, 0x303D, 0x3297, 0x3299):
        return True
    return cp in (0x23, 0x2A) or 0x30 <= cp <= 0x39  # bases de keycap


def is_cjk(cp: int) -> bool:
    return 0x3400 <= cp <= 0x4DBF or 0x4E00 <= cp <= 0x9FFF or 0xF900 <= cp <= 0xFAFF or 0x20000 <= cp <= 0x323AF


def joining_script(ch: str | None) -> str | None:
    """Grupos de escrita em que ZWJ/ZWNJ são ortográficos."""
    if not ch:
        return None
    cp = ord(ch)
    for start, end, name in ((0x0600, 0x08FF, "arabe"), (0x0900, 0x0DFF, "indica"),
                             (0x0F00, 0x109F, "sul-asiatica"), (0x1780, 0x17FF, "khmer"),
                             (0x1800, 0x18AF, "mongol")):
        if start <= cp <= end and unicodedata.category(ch)[0] in "LM":
            return name
    return None


def is_rtl_letter(ch: str) -> bool:
    return unicodedata.bidirectional(ch) in ("R", "AL")


def classify(cp: int) -> str | None:
    """Classe bruta do ponto de código, sem olhar contexto. None = não suspeito."""
    if cp in (0x09, 0x0A, 0x0D) or 0x20 <= cp <= 0x7E:
        return None
    if cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F:
        return "line_separator" if cp == 0x85 else "control_char"
    if cp in BIDI_REORDER:
        return "bidi_control"
    if cp in BIDI_MARKS:
        return "bidi_mark"
    if cp == 0xFEFF:
        return "zero_width"  # BOM no início do arquivo é tratado à parte pelo analisador
    if cp in ZERO_WIDTH:
        return "zero_width"
    if is_tag(cp):
        return "unicode_tag"
    if is_variation_selector(cp):
        return "variation_selector"
    if cp in INVISIBLE_FORMAT:
        return "invisible_format"
    if cp in LINE_SEPARATORS:
        return "line_separator"
    if cp in SPACE_HOMOGLYPHS:
        return "space_homoglyph"
    if is_noncharacter(cp):
        return "noncharacter"
    if is_private_use(cp):
        return "private_use"
    if 0xFFF0 <= cp <= 0xFFF8 or cp == 0x2065 or 0xE01F0 <= cp <= 0xE0FFF:
        return "invisible_format"  # reservados ignoráveis por padrão
    if unicodedata.category(chr(cp)) == "Cf":
        return "other_format"
    return None


def legit_in_context(cp: int, prev: str | None, nxt: str | None, prev_base: str | None,
                     in_flag_sequence: bool) -> bool:
    """Usos legítimos de caracteres invisíveis: não geram achado."""
    if cp in (0xFE0E, 0xFE0F) and prev is not None and is_emoji_base(ord(prev)):
        return True
    if cp == 0x200D and prev_base is not None and nxt is not None \
            and is_emoji_base(ord(prev_base)) and is_emoji_base(ord(nxt)):
        return True
    if cp in SCRIPT_JOINERS:
        ps, ns = joining_script(prev), joining_script(nxt)
        if ps is not None and ps == ns:
            return True
    if is_variation_selector(cp) and prev is not None:
        pcp = ord(prev)
        if is_cjk(pcp) and (0xFE00 <= cp <= 0xFE0D or 0xE0100 <= cp <= 0xE01EF):
            return True
        if 0x1800 <= pcp <= 0x18AF and cp in (0x180B, 0x180C, 0x180D, 0x180F):
            return True
    if cp in FLAG_TAGS and in_flag_sequence:
        return True
    return False


def flag_sequence_indices(text: str) -> set[int]:
    """Índices de TAGs dentro de bandeiras completas (🏴 + tags + U+E007F)."""
    valid: set[int] = set()
    i = text.find("\U0001F3F4")
    while i != -1:
        j = i + 1
        while j < len(text) and 0xE0020 <= ord(text[j]) <= 0xE007E:
            j += 1
        if j > i + 1 and j < len(text) and ord(text[j]) == 0xE007F:
            valid.update(range(i + 1, j + 1))
        i = text.find("\U0001F3F4", i + 1)
    return valid


def char_name(cp: int) -> str:
    try:
        return unicodedata.name(chr(cp))
    except ValueError:
        return {0x09: "TAB", 0x0B: "LINE TABULATION", 0x0C: "FORM FEED", 0x1B: "ESCAPE",
                0x7F: "DELETE", 0x00: "NULL"}.get(cp, "SEM NOME (controle/reservado)")


# Letras cirílicas e gregas visualmente idênticas a letras latinas (subconjunto de UTS #39,
# confusables). Só elas indicam homóglifo quando aparecem misturadas a letras latinas; Σ, Δ, π, λ
# usados como notação matemática junto de palavras não são confundíveis e não geram achado.
LATIN_CONFUSABLE_LOOKALIKES = frozenset(
    # cirílico minúsculo: а в е һ і ј к м н о р с т у х ѕ ԁ ԛ ԝ ӏ
    [0x0430, 0x0432, 0x0435, 0x04BB, 0x0456, 0x0458, 0x043A, 0x043C, 0x043D, 0x043E, 0x0440, 0x0441,
     0x0442, 0x0443, 0x0445, 0x0455, 0x0501, 0x051B, 0x051D, 0x04CF]
    # cirílico maiúsculo: А В Е К М Н О Р С Т Х І Ј Ѕ Ү Һ Ԁ
    + [0x0410, 0x0412, 0x0415, 0x041A, 0x041C, 0x041D, 0x041E, 0x0420, 0x0421, 0x0422, 0x0425, 0x0406,
       0x0408, 0x0405, 0x04AE, 0x04BA, 0x0500]
    # grego: Α Β Ε Ζ Η Ι Κ Μ Ν Ο Ρ Τ Υ Χ ο ν ι
    + [0x0391, 0x0392, 0x0395, 0x0396, 0x0397, 0x0399, 0x039A, 0x039C, 0x039D, 0x039F, 0x03A1, 0x03A4,
       0x03A5, 0x03A7, 0x03BF, 0x03BD, 0x03B9]
)


def script_of(ch: str) -> str | None:
    """Alfabeto de uma letra, só para detectar mistura latino/cirílico/grego."""
    cp = ord(ch)
    if not unicodedata.category(ch).startswith("L"):
        return None
    if cp < 0x80 or 0x00C0 <= cp <= 0x024F or 0x1E00 <= cp <= 0x1EFF:
        return "latin"
    if 0xFF21 <= cp <= 0xFF5A:
        return "latin-fullwidth"
    if 0x0400 <= cp <= 0x052F:
        return "cyrillic"
    if 0x0370 <= cp <= 0x03FF:
        return "greek"
    return "other"
