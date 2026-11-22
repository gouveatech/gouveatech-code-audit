# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Regenerate the README screenshots (docs/images/*.svg) from a real run on the synthetic demo.

Usage: python scripts/render_demo.py
Everything happens in a temporary folder; only docs/images/ is written.
"""

from __future__ import annotations

import html
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"

BG, FG, DIM = "#0d1117", "#e6edf3", "#8b949e"
COLORS = {"CRITICAL": "#ff7b72", "HIGH": "#ffa657", "MEDIUM": "#e3b341", "LOW": "#79c0ff", "INFO": "#8b949e"}
CHAR_W, LINE_H, PAD, MAX_COLS = 8.4, 19, 18, 118


def run(*args: str, cwd: Path) -> str:
    env = dict(os.environ, GTAUDIT_LANG="en", PYTHONIOENCODING="utf-8")
    r = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "gtaudit.py"), *args], cwd=cwd,
                       capture_output=True, env=env)
    return r.stdout.decode("utf-8")


def esc(text: str) -> str:
    # XML-escape and keep the SVG source pure ASCII (non-ASCII as numeric references).
    return "".join(c if ord(c) < 128 else f"&#x{ord(c):X};" for c in html.escape(text, quote=False))


def color_for(line: str) -> str:
    for word, color in COLORS.items():
        if f"  {word}  " in line:
            return color
    if line.startswith("+") and not line.startswith("+++"):
        return "#7ee787"
    if line.startswith("-") and not line.startswith("---"):
        return "#ffa198"
    if line.startswith(("GouveaTech Code Audit", "$ ")):
        return "#d2a8ff"
    if line.strip().startswith(("snippet:", "recommendation:", "validated:")):
        return DIM
    return FG


def svg(lines: list[str], title: str) -> str:
    lines = [ln if len(ln) <= MAX_COLS else ln[: MAX_COLS - 1] + "…" for ln in lines]
    width = int(PAD * 2 + CHAR_W * MAX_COLS)
    height = int(PAD * 2 + 28 + LINE_H * len(lines))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{esc(title)}">',
           f'<rect width="100%" height="100%" rx="10" fill="{BG}"/>',
           '<circle cx="22" cy="18" r="6" fill="#ff5f56"/><circle cx="42" cy="18" r="6" fill="#ffbd2e"/><circle cx="62" cy="18" r="6" fill="#27c93f"/>',
           f'<text x="{width / 2:.0f}" y="22" fill="{DIM}" font-family="ui-monospace,SFMono-Regular,Consolas,Menlo,monospace" font-size="12" text-anchor="middle">{esc(title)}</text>',
           f'<g font-family="ui-monospace,SFMono-Regular,Consolas,Menlo,monospace" font-size="13.5" xml:space="preserve">']
    y = PAD + 28 + 12
    for ln in lines:
        out.append(f'<text x="{PAD}" y="{y}" fill="{color_for(ln)}" style="white-space:pre">{esc(ln)}</text>')
        y += LINE_H
    out.append("</g></svg>")
    return "\n".join(out) + "\n"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="gtaudit-demo-") as tmp:
        demo = Path(tmp) / "demo"
        subprocess.run([sys.executable, str(ROOT / "examples" / "make_demo.py"), str(demo)], check=True,
                       capture_output=True)
        scan = run("scan", ".", cwd=demo).rstrip("\n").splitlines()
        # Keep the screenshot compact: drop the long recommendation lines, keep everything else.
        scan = [ln for ln in scan if not ln.strip().startswith("recommendation:")]
        (OUT / "scan.svg").write_text(svg(["$ gtaudit scan ."] + scan, "gtaudit scan"), encoding="ascii")
        fix = run("fix", "billing.php", "NOTES.md", cwd=demo).rstrip("\n").splitlines()
        cut = next((i for i, ln in enumerate(fix) if ln.startswith("GouveaTech Code Audit")), len(fix))
        fix = fix[:cut] + ["(dry run: no file was modified; apply with: gtaudit fix --apply)"]
        (OUT / "fix.svg").write_text(svg(["$ gtaudit fix billing.php NOTES.md"] + fix, "gtaudit fix (dry run)"),
                                     encoding="ascii")
    print(f"written: {OUT / 'scan.svg'}, {OUT / 'fix.svg'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
