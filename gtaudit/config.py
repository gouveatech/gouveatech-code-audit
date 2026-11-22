# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Configuração (.gtaudit.json) e casamento de padrões de caminho."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .rules import normalize_severity

CONFIG_NAME = ".gtaudit.json"

DEFAULT_EXCLUDE_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "vendor", "bower_components", "__pycache__", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", ".next", ".nuxt", "target",
    ".cache", ".gradle", "Pods", ".terraform", "coverage", ".worktrees",
})
DEFAULT_EXCLUDE_FILES = ("*.min.js", "*.min.css", "*.map", "package-lock.json", "composer.lock", "yarn.lock",
                         "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "*.gtaudit-bak")
BINARY_EXT = frozenset("""
.png .jpg .jpeg .gif .webp .bmp .ico .tif .tiff .psd .ai .heic .avif .woff .woff2 .ttf .otf .eot .zip .gz .tgz
.bz2 .xz .7z .rar .tar .jar .war .apk .aab .ipa .exe .dll .so .dylib .bin .dat .class .pyc .pyo .o .obj .lib
.a .pdf .doc .docx .xls .xlsx .ppt .pptx .odt .ods .mp3 .mp4 .wav .ogg .flac .m4a .mov .avi .mkv .webm
.sqlite .sqlite3 .db .mdb .onnx .pt .pth .safetensors .gguf .keystore .jks .p12 .pfx .der .ico .icns
.bundle .pack .idx .msi .cab .iso .img
""".split())

DEFAULT_MAX_BYTES = 5 * 1024 * 1024


@dataclass
class AllowRule:
    path: str
    codepoints: frozenset[str] = frozenset()
    kinds: frozenset[str] = frozenset()
    reason: str = ""


@dataclass
class Config:
    exclude: list[str] = field(default_factory=list)
    use_default_excludes: bool = True
    max_file_bytes: int = DEFAULT_MAX_BYTES
    fail_on: str = "high"
    show_from: str = "low"
    disabled_kinds: frozenset[str] = frozenset()
    allow: list[AllowRule] = field(default_factory=list)
    artifact_patterns: list[tuple[str, str]] = field(default_factory=list)
    git: dict = field(default_factory=dict)  # política do git-meta (seção "git")
    source: str | None = None

    def excluded(self, rel: str) -> bool:
        rel = rel.replace("\\", "/")
        parts = rel.split("/")
        if self.use_default_excludes:
            if any(p in DEFAULT_EXCLUDE_DIRS for p in parts[:-1]):
                return True
            if any(match_path(rel, pat) for pat in DEFAULT_EXCLUDE_FILES):
                return True
        return any(match_path(rel, pat) for pat in self.exclude)

    def allowed(self, rel: str, codepoint_labels: list[str], kind: str) -> str | None:
        for rule in self.allow:
            if not match_path(rel.replace("\\", "/"), rule.path):
                continue
            if rule.kinds and kind not in rule.kinds:
                continue
            if rule.codepoints and not (set(codepoint_labels) & rule.codepoints):
                continue
            return rule.reason or "permitido em .gtaudit.json"
        return None


@lru_cache(maxsize=512)
def _glob_regex(pattern: str) -> re.Pattern:
    pat = pattern.replace("\\", "/").strip()
    anchored = pat.startswith("/")
    pat = pat.lstrip("/")
    if pat.endswith("/"):
        pat += "**"
    out = []
    i = 0
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pat.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        out.append("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c))
        i += 1
    body = "".join(out)
    if anchored or "/" in pattern.strip().rstrip("/"):
        return re.compile("^" + body + "$")
    return re.compile("^(?:.*/)?" + body + "(?:/.*)?$")


def match_path(rel: str, pattern: str) -> bool:
    return bool(_glob_regex(pattern).match(rel))


def load_config(root: Path, explicit: Path | None = None) -> Config:
    cfg = Config()
    path = explicit or (root / CONFIG_NAME)
    if not path.is_file():
        if explicit:
            raise FileNotFoundError(f"configuration file not found: {explicit}")
        return cfg
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    cfg.source = str(path)
    cfg.exclude = [str(x) for x in data.get("exclude", [])]
    cfg.use_default_excludes = bool(data.get("use_default_excludes", True))
    cfg.max_file_bytes = int(data.get("max_file_bytes", DEFAULT_MAX_BYTES))
    for key in ("fail_on", "show_from"):
        if key in data:
            try:
                setattr(cfg, key, normalize_severity(data[key]))
            except ValueError as exc:
                raise ValueError(f"{key} in {path}: {exc}")
    cfg.disabled_kinds = frozenset(data.get("disabled_kinds", []))
    for item in data.get("allow", []):
        cfg.allow.append(AllowRule(
            path=str(item["path"]),
            codepoints=frozenset(str(c).upper() for c in item.get("codepoints", [])),
            kinds=frozenset(item.get("kinds", [])),
            reason=str(item.get("reason", "")),
        ))
    git = data.get("git", {})
    if not isinstance(git, dict):
        raise ValueError(f"'git' in {path} must be an object")
    cfg.git = git
    for item in data.get("artifact_patterns", []):
        re.compile(item["pattern"])  # valida cedo
        cfg.artifact_patterns.append((item["pattern"], item.get("label", "Artefato configurado")))
    return cfg
