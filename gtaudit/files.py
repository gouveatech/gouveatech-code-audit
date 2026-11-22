# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Descoberta de arquivos (arquivo, diretório, repositório Git) e leitura somente-leitura."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .config import BINARY_EXT, DEFAULT_EXCLUDE_DIRS, Config
from .i18n import t


@dataclass
class Target:
    path: Path  # caminho no disco (para leitura e correção)
    display: str  # caminho relativo exibido no relatório
    rel: str  # caminho relativo à raiz (para exclusões)
    index_blob: bool = False  # True: conteúdo vem do índice do Git (modo --staged)


@dataclass
class Skipped:
    display: str
    reason_id: str  # chave estável (i18n): skip_binary, skip_not_utf8, skip_large...
    detail: dict = field(default_factory=dict)


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess:
    # Somente comandos de leitura do Git. Nunca altera configuração (safe.directory etc.).
    return subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=str(cwd), capture_output=True)


def git_toplevel(path: Path) -> Path | None:
    base = path if path.is_dir() else path.parent
    try:
        r = _git(["rev-parse", "--show-toplevel"], base)
    except FileNotFoundError:
        return None
    if r.returncode != 0:
        return None
    return Path(r.stdout.decode("utf-8").strip())


def _z(out: bytes) -> list[str]:
    return [p for p in out.decode("utf-8").split("\0") if p]


def _display(p: Path, base: Path) -> str:
    try:
        return p.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def collect(paths: list[Path], cfg: Config, *, use_gitignore: bool = True, base: Path | None = None,
            lang: str = "en") -> tuple[list[Target], list[Skipped], list[str]]:
    """Arquivos a analisar a partir de arquivos/diretórios informados."""
    base = base or Path.cwd()
    targets: list[Target] = []
    skipped: list[Skipped] = []
    notes: list[str] = []
    seen: set[str] = set()

    def add(p: Path, rel: str, explicit: bool = False) -> None:
        key = str(p.resolve()).lower()
        if key in seen:
            return
        seen.add(key)
        disp = _display(p, base)
        if not explicit and cfg.excluded(rel):
            return
        targets.append(Target(p, disp, rel))

    def rel_to(fp: Path, root: Path | None, fallback: str) -> str:
        if root is None:
            return fallback
        try:
            return fp.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return fallback

    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"path not found: {raw}")
        if p.is_file():
            add(p, rel_to(p, git_toplevel(p), p.name), explicit=True)
            continue
        top = git_toplevel(p) if use_gitignore else None
        if top is not None:
            r = _git(["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."], p)
            if r.returncode == 0:
                for rel in _z(r.stdout):
                    fp = p / rel
                    if fp.is_file():
                        add(fp, rel_to(fp, top, rel))
                continue
            notes.append(t(lang, "git_fallback", path=p, error=r.stderr.decode("utf-8", "replace").strip()[:160]))
        for dirpath, dirnames, filenames in os.walk(p):
            d = Path(dirpath)
            rel_dir = d.relative_to(p).as_posix()
            if cfg.use_default_excludes:
                dirnames[:] = sorted(x for x in dirnames if x not in DEFAULT_EXCLUDE_DIRS)
            else:
                dirnames[:] = sorted(dirnames)
            for fn in sorted(filenames):
                rel = fn if rel_dir == "." else f"{rel_dir}/{fn}"
                add(d / fn, rel)
    return targets, skipped, notes


def collect_git_changes(start: Path, cfg: Config, *, staged: bool, base: Path | None = None
                        ) -> tuple[list[Target], list[Skipped], list[str]]:
    """Arquivos alterados (working tree + não rastreados) ou somente os preparados (--staged)."""
    top = git_toplevel(start)
    if top is None:
        raise RuntimeError(f"{start} is not inside a Git repository")
    base = base or Path.cwd()
    has_head = _git(["rev-parse", "--verify", "-q", "HEAD"], top).returncode == 0
    if staged:
        r = _git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT"], top)
        names = _z(r.stdout)
    else:
        if has_head:
            r = _git(["diff", "HEAD", "--name-only", "-z", "--diff-filter=ACMRT"], top)
        else:
            r = _git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT"], top)
        names = _z(r.stdout)
        u = _git(["ls-files", "-z", "--others", "--exclude-standard"], top)
        names += [n for n in _z(u.stdout) if n not in names]
    if r.returncode != 0:
        raise RuntimeError("git diff failed: " + r.stderr.decode("utf-8", "replace").strip())
    targets = []
    for rel in names:
        if cfg.excluded(rel):
            continue
        fp = top / rel
        if not staged and not fp.is_file():
            continue
        targets.append(Target(fp, _display(fp, base), rel, index_blob=staged))
    return targets, [], []


def read_target(t: Target, cfg: Config) -> bytes | Skipped:
    """Lê o conteúdo em modo binário somente-leitura (ou do índice do Git)."""
    if Path(t.rel).suffix.lower() in BINARY_EXT:
        return Skipped(t.display, "skip_binary_ext")
    if t.index_blob:
        top = git_toplevel(t.path.parent if t.path.parent.exists() else Path.cwd())
        r = _git(["show", f":{t.rel}"], top or Path.cwd())
        if r.returncode != 0:
            return Skipped(t.display, "skip_index")
        data = r.stdout
    else:
        size = t.path.stat().st_size
        if size > cfg.max_file_bytes:
            return Skipped(t.display, "skip_large", {"size": size, "limit": cfg.max_file_bytes})
        with open(t.path, "rb") as fh:
            data = fh.read()
    if len(data) > cfg.max_file_bytes:
        return Skipped(t.display, "skip_large", {"size": len(data), "limit": cfg.max_file_bytes})
    return data
