# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Reports: human-readable (English or Portuguese) and JSON (pure ASCII, invisibles always escaped)."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .analyzer import Finding
from .files import Skipped
from .i18n import KIND_LABELS, SEVERITY_LABELS, t
from .rules import SEVERITIES, SEVERITY_RANK, char_name

MODE_KEYS = {"read-only": "mode_read", "fix-dry-run": "mode_dry", "fix-applied": "mode_applied",
             "git-meta": "mode_gitmeta"}


def summarize(findings: list[Finding]) -> dict:
    active = [f for f in findings if not f.suppressed]
    by_sev = Counter(f.severity for f in active)
    return {
        "total": len(active),
        "by_severity": {s: by_sev.get(s, 0) for s in reversed(SEVERITIES)},
        "by_kind": dict(Counter(f.kind for f in active).most_common()),
        "fixable": sum(1 for f in active if f.fixable),
        "suppressed": len(findings) - len(active),
    }


def worst_failing(findings: list[Finding], fail_on: str) -> bool:
    limit = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK[f.severity] >= limit for f in findings if not f.suppressed)


def skip_reason(s: Skipped, lang: str) -> str:
    return t(lang, s.reason_id, **s.detail)


def to_json(findings: list[Finding], scanned: int, skipped: list[Skipped], notes: list[str], *, mode: str,
            fail_on: str, exit_code: int, lang: str = "en", extra: dict | None = None,
            reproducible: bool = False) -> str:
    if reproducible:
        findings = sorted(findings, key=lambda f: (f.path, f.line, f.column, f.kind))
        skipped = sorted(skipped, key=lambda s: (s.display, s.reason_id))
    doc = {
        "tool": "gouveatech-code-audit",
        "version": __version__,
        **({} if reproducible else {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}),
        "mode": mode,
        "fail_on": fail_on,
        "exit_code": exit_code,
        "files_scanned": scanned,
        "files_skipped": [{"path": s.display, "reason_id": s.reason_id, "reason": skip_reason(s, lang)} for s in skipped],
        "notes": notes,
        "summary": summarize(findings),
        "findings": [f.to_dict(lang) for f in findings],
    }
    if extra:
        doc.update(extra)
    return json.dumps(doc, ensure_ascii=True, indent=2)


def to_human(findings: list[Finding], scanned: int, skipped: list[Skipped], notes: list[str], *, mode: str,
             fail_on: str, show_from: str, lang: str = "en", max_per_file: int = 200,
             scanned_key: str = "scanned") -> str:
    sev_label = SEVERITY_LABELS[lang]
    out: list[str] = [f"GouveaTech Code Audit {__version__} | {t(lang, MODE_KEYS.get(mode, mode))}", ""]
    show_rank = SEVERITY_RANK[show_from]
    visible = [f for f in findings if not f.suppressed and SEVERITY_RANK[f.severity] >= show_rank]
    per_file: Counter[str] = Counter()
    hidden_by_limit = 0
    for f in visible:
        per_file[f.path] += 1
        if per_file[f.path] > max_per_file:
            hidden_by_limit += 1
            continue
        labels = f.codepoint_labels
        cps = ", ".join(f"{lab} {char_name(int(lab[2:], 16))}" for lab in labels[:3]) or "-"
        if len(labels) > 3:
            cps += t(lang, "others", n=len(labels) - 3)
        count = len(f.offsets)
        rep = f" x{count}" if count > 1 else ""
        where = f"{f.path}:{f.line}:{f.column}" if f.line else f.path
        out.append(f"{where}  {sev_label[f.severity]}  [{f.kind}]{rep}  {cps}")
        out.append(f"    {f.message}")
        if f.snippet:
            out.append(f"    {t(lang, 'snippet')}: {f.snippet}")
        out.append(f"    {t(lang, 'recommendation')}: {f.recommendation}")
        out.append("")
    if hidden_by_limit:
        out.append(t(lang, "limit", n=hidden_by_limit, limit=max_per_file))
    s = summarize(findings)
    out.append(t(lang, "summary"))
    out.append("  " + t(lang, scanned_key, n=scanned))
    if skipped:
        reasons = Counter(t(lang, sk.reason_id, **{k: "" for k in sk.detail}).split(" (")[0] for sk in skipped)
        out.append("  " + t(lang, "skipped", n=len(skipped), detail=", ".join(f"{r}: {n}" for r, n in reasons.most_common())))
    sev_line = ", ".join(f"{sev_label[k]} {v}" for k, v in s["by_severity"].items())
    out.append("  " + t(lang, "findings", n=s["total"], detail=sev_line))
    if s["by_kind"]:
        out.append("  " + t(lang, "by_kind", detail=", ".join(f"{KIND_LABELS[lang].get(k, k)}: {v}" for k, v in s["by_kind"].items())))
    out.append("  " + t(lang, "fixable_line", fixable=s["fixable"], suppressed=s["suppressed"]))
    hidden = sum(1 for f in findings if not f.suppressed and SEVERITY_RANK[f.severity] < show_rank)
    if hidden:
        out.append("  " + t(lang, "hidden", sev=sev_label[show_from], n=hidden))
    out.append("  " + t(lang, "fail_from", sev=sev_label[fail_on]))
    for n in notes:
        out.append("  " + t(lang, "note", text=n))
    return "\n".join(out)
