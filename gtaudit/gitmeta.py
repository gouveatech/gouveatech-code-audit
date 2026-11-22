# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Read-only audit of Git commit metadata (`gtaudit git-meta`).

Checks, against an optional policy in the "git" section of .gtaudit.json:
unexpected authors/committers, co-author and Signed-off-by trailers, required signatures,
and invisible characters / hidden text inside commit messages.

Without a policy, identities are not judged: co-authors and sign-offs are only listed as
informational findings, because they are legitimate Git metadata. Only hidden characters in
messages are reported with their normal severity.
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .analyzer import Finding, Options, analyze_text, render
from .i18n import KIND_LABELS, WHERE, t

FIELD, RECORD = "\x1f", "\x1e"
LOG_FORMAT = "%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%G?%x1f%B%x1e"
TRAILER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)\s*:\s*(.+?)\s*$")
EMAIL_RE = re.compile(r"<([^<>\s]+)>")
WATCHED_TRAILERS = {"co-authored-by": "unauthorized_coauthor", "signed-off-by": "unauthorized_signoff"}


@dataclass
class Commit:
    sha: str
    author_name: str
    author_email: str
    committer_name: str
    committer_email: str
    signature: str  # %G?: G good, B bad, U unknown validity, X/Y expired, R revoked, E cannot check, N none
    message: str


@dataclass
class GitPolicy:
    configured: bool = False
    allowed_identities: list[str] = field(default_factory=list)
    allowed_committers: list[str] = field(default_factory=list)
    allowed_coauthors: list[str] | None = None
    allowed_signoffs: list[str] | None = None
    require_signed: bool = False

    @classmethod
    def from_config(cls, data: dict) -> "GitPolicy":
        if not data:
            return cls()

        def emails(key: str) -> list[str] | None:
            if key not in data:
                return None
            value = data[key]
            if not isinstance(value, list):
                raise ValueError(f"git.{key} must be a list")
            return [_email_pattern(str(v)) for v in value]

        return cls(
            configured=True,
            allowed_identities=emails("allowed_identities") or [],
            allowed_committers=emails("allowed_committers") or [],
            allowed_coauthors=emails("allowed_coauthors"),
            allowed_signoffs=emails("allowed_signoffs"),
            require_signed=bool(data.get("require_signed", False)),
        )


def _email_pattern(value: str) -> str:
    m = EMAIL_RE.search(value)
    return (m.group(1) if m else value).strip().lower()


def _matches(email: str, patterns: list[str]) -> bool:
    email = email.strip().lower()
    return any(fnmatch.fnmatchcase(email, p) for p in patterns)


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess:
    # Read-only Git commands only.
    return subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=str(cwd), capture_output=True)


def default_range(repo: Path) -> str:
    r = _git(["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"], repo)
    return "@{upstream}..HEAD" if r.returncode == 0 else "HEAD"


def read_commits(repo: Path, rev_range: str) -> list[Commit]:
    r = _git(["log", f"--format={LOG_FORMAT}", rev_range, "--"], repo)
    if r.returncode != 0:
        raise RuntimeError("git log failed: " + r.stderr.decode("utf-8", "replace").strip())
    commits = []
    for rec in r.stdout.decode("utf-8", "replace").split(RECORD):
        rec = rec.lstrip("\n")
        if not rec:
            continue
        parts = rec.split(FIELD, 6)
        if len(parts) == 7:
            commits.append(Commit(*parts))
    return commits


def commit_from_message_file(repo: Path, message_file: Path) -> Commit:
    """Commit being created (commit-msg hook): identities from `git var`, no signature yet."""
    text = message_file.read_text(encoding="utf-8", errors="replace")
    text = "\n".join(ln for ln in text.splitlines() if not ln.startswith("#"))

    def ident(var: str) -> tuple[str, str]:
        r = _git(["var", var], repo)
        raw = r.stdout.decode("utf-8", "replace").strip()
        m = re.match(r"^(.*?)\s*<([^>]*)>", raw)
        return (m.group(1), m.group(2)) if m else ("", "")

    an, ae = ident("GIT_AUTHOR_IDENT")
    cn, ce = ident("GIT_COMMITTER_IDENT")
    return Commit("(new commit)", an, ae, cn, ce, "", text)


def trailers(message: str) -> list[tuple[int, str, str]]:
    """(line number, key, value) of the trailer block: the last paragraph of the message."""
    lines = message.rstrip("\n").split("\n")
    end = len(lines)
    start = end
    while start > 0 and lines[start - 1].strip():
        start -= 1
    if start == 0:  # a one-paragraph message has no trailer block
        return []
    out = []
    for i in range(start, end):
        m = TRAILER_RE.match(lines[i])
        if m:
            out.append((i + 1, m.group(1), m.group(2)))
    return out


def _finding(commit: Commit, kind: str, severity: str, ctx: str, detail: str, ui: str, line: int = 0,
             snippet: str = "") -> Finding:
    label = KIND_LABELS[ui].get(kind, kind)
    msg = f"{label}: {detail}."
    rec = t(ui, "rec_git_" + kind)
    return Finding(f"commit {commit.sha[:12]}", line, 1 if line else 0, 0, [], [], kind, ctx, severity, False,
                   msg, rec, snippet)


def audit_commit(commit: Commit, policy: GitPolicy, opts: Options, check_signature: bool = True) -> list[Finding]:
    ui = opts.lang
    out: list[Finding] = []
    allowed = policy.allowed_identities
    if policy.configured and allowed:
        if not _matches(commit.author_email, allowed):
            out.append(_finding(commit, "unexpected_author", "high", "commit_metadata",
                                f"{commit.author_name} <{commit.author_email}>", ui))
        if commit.committer_email and not _matches(commit.committer_email, allowed + policy.allowed_committers):
            out.append(_finding(commit, "unexpected_committer", "high", "commit_metadata",
                                f"{commit.committer_name} <{commit.committer_email}>", ui))
    for line_no, key, value in trailers(commit.message):
        kind = WATCHED_TRAILERS.get(key.lower())
        if not kind:
            continue
        if policy.configured:
            extra = policy.allowed_coauthors if kind == "unauthorized_coauthor" else policy.allowed_signoffs
            if _matches(_email_pattern(value), list(extra or []) + allowed):
                continue  # authorized: nothing to report
            severity = "high"
        else:
            severity = "info"  # no policy: legitimate Git metadata, listed only
        out.append(_finding(commit, kind, severity, "commit_message", f"{key}: {value}", ui, line_no,
                            f"{key}: {value}"))
    if check_signature and commit.signature:
        sig = commit.signature
        if sig in ("B", "R"):
            out.append(_finding(commit, "bad_signature", "critical", "commit_metadata", f"%G?={sig}", ui))
        elif policy.require_signed and sig == "N":
            out.append(_finding(commit, "unsigned_commit", "high", "commit_metadata", "%G?=N", ui))
        elif policy.require_signed and sig in ("X", "Y"):
            out.append(_finding(commit, "unsigned_commit", "medium", "commit_metadata", f"%G?={sig} (expired)", ui))
        elif policy.require_signed and sig in ("E", "U"):
            out.append(_finding(commit, "unsigned_commit", "info", "commit_metadata",
                                f"%G?={sig} (cannot be verified locally)", ui))
    # Hidden characters and AI artifacts in the message, with the regular analyzer (prose rules).
    for f in analyze_text(commit.message, f"commit {commit.sha[:12]}", "doc", opts):
        f.context = "commit_message"
        f.fixable = False
        f.message = f"{KIND_LABELS[ui].get(f.kind, f.kind)} {WHERE[ui]['commit_message']}." + (
            t(ui, "decoded", value=f.decoded) if f.decoded else "")
        f.recommendation = t(ui, "rec_git_message")
        out.append(f)
    out.sort(key=lambda f: (f.line, f.column))
    return out


def audit(repo: Path, policy: GitPolicy, opts: Options, *, rev_range: str | None = None,
          message_file: Path | None = None) -> tuple[list[Finding], int, str]:
    if message_file is not None:
        commit = commit_from_message_file(repo, message_file)
        return audit_commit(commit, policy, opts, check_signature=False), 1, str(message_file)
    rng = rev_range or default_range(repo)
    commits = read_commits(repo, rng)
    findings: list[Finding] = []
    for c in commits:
        findings.extend(audit_commit(c, policy, opts))
    return findings, len(commits), rng


__all__ = ["GitPolicy", "Commit", "audit", "audit_commit", "trailers", "read_commits", "default_range", "render"]
