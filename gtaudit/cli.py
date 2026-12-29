# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Command line interface.

Exit codes: 0 no finding at or above the fail level | 1 findings at or above it |
2 usage/configuration error | 3 a fix was refused because it could not be proven safe.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import DEFAULT_ARTIFACT_PATTERNS, NotText, Options, analyze_text, decode_bytes
from .config import load_config
from .files import Skipped, collect, collect_git_changes, git_toplevel, read_target
from .fixer import UnsafeFix, apply_plan, default_backup_root, plan_fix, render_diff
from .i18n import resolve_lang, t
from .lexer import language_for
from .report import to_human, to_json, worst_failing
from .rules import normalize_severity

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNSAFE = 0, 1, 2, 3


def _severity_arg(value: str) -> str:
    try:
        return normalize_severity(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc))


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("paths", nargs="*", type=Path, help="files or directories (default: current directory)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--changed", action="store_true", help="only files changed in Git (including untracked)")
    g.add_argument("--staged", action="store_true", help="only staged files, read from the Git index")
    p.add_argument("--format", choices=["human", "json"], default="human")
    p.add_argument("--output", type=Path, help="write the report to this file instead of stdout")
    p.add_argument("--fail-on", type=_severity_arg, metavar="SEVERITY",
                   help="lowest severity that makes the exit code 1: info|low|medium|high|critical (default: high)")
    p.add_argument("--show-from", type=_severity_arg, metavar="SEVERITY",
                   help="lowest severity shown in the human report (default: low)")
    p.add_argument("--config", type=Path, help="configuration file (default: .gtaudit.json at the project root)")
    p.add_argument("--no-gitignore", action="store_true", help="do not use Git to honor .gitignore")
    p.add_argument("--no-default-excludes", action="store_true", help="also scan vendor, node_modules, dist...")
    p.add_argument("--max-bytes", type=int, help="maximum file size to analyze")
    p.add_argument("--lang", choices=["en", "pt"], help="report language (default: GTAUDIT_LANG or en)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gtaudit", description="GouveaTech Code Audit: invisible Unicode, "
                                     "Trojan Source controls, homoglyphs and AI text artifacts. Fully offline.")
    parser.add_argument("--version", action="version", version=f"gtaudit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="read-only audit")
    _common(scan)
    _reproducible_option(scan)
    fix = sub.add_parser("fix", help="show (and optionally apply) the safe fixes")
    _common(fix)
    fix.add_argument("--apply", action="store_true", help="apply the fixes shown (without it: dry run)")
    fix.add_argument("--yes", action="store_true", help="do not ask for interactive confirmation when applying")
    fix.add_argument("--backup-dir", type=Path, help="where to back up the originals (default: system temp)")
    meta = sub.add_parser("git-meta", help="read-only audit of Git commit metadata (authors, trailers, signatures, messages)")
    meta.add_argument("repo", nargs="?", type=Path, default=None, help="repository folder (default: current directory)")
    src = meta.add_mutually_exclusive_group()
    src.add_argument("--range", dest="rev_range", help="revision range, e.g. origin/main..HEAD (default: @{upstream}..HEAD, or HEAD)")
    src.add_argument("--message-file", type=Path, help="audit a commit message file (for a commit-msg hook)")
    meta.add_argument("--format", choices=["human", "json"], default="human")
    meta.add_argument("--output", type=Path, help="write the report to this file instead of stdout")
    meta.add_argument("--fail-on", type=_severity_arg, metavar="SEVERITY", help="lowest severity that makes the exit code 1 (default: high)")
    meta.add_argument("--show-from", type=_severity_arg, metavar="SEVERITY", help="lowest severity shown (default: low)")
    meta.add_argument("--config", type=Path, help="configuration file (default: .gtaudit.json at the repository root)")
    meta.add_argument("--lang", choices=["en", "pt"], help="report language (default: GTAUDIT_LANG or en)")
    _reproducible_option(meta)
    sub.add_parser("hook-path", help="print the path of the optional pre-commit hook (installs nothing)")
    return parser


def _reproducible_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--reproducible", action="store_true",
                        help="omit the timestamp and stabilize paths and ordering in JSON reports")


def _config_note(source: str, root: Path, lang: str, reproducible: bool) -> str:
    if reproducible:
        path = Path(source).resolve()
        try:
            source = path.relative_to(root.resolve()).as_posix()
        except ValueError:
            source = path.name
    return t(lang, "config_note", path=source)


def _emit_report(output: str, args, exit_code: int) -> int:
    try:
        if args.output and getattr(args, "reproducible", False):
            args.output.write_bytes((output + "\n").encode("utf-8"))
        elif args.output:
            args.output.write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
    except OSError as exc:
        print(f"gtaudit: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return exit_code


def _root_for(args) -> Path:
    first = args.paths[0] if args.paths else Path.cwd()
    top = git_toplevel(first)
    if top:
        return top
    return first if first.is_dir() else first.parent


def _apply_allow(cfg, rel: str, findings) -> None:
    for f in findings:
        reason = cfg.allowed(rel, f.codepoint_labels, f.kind)
        if reason and not f.suppressed:
            f.suppressed, f.suppressed_reason = True, reason


def run(argv: list[str] | None = None, *, confine_to: Path | None = None) -> int:
    try:
        sys.stdout.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    reproducible = getattr(args, "reproducible", False)
    if reproducible and args.format != "json":
        parser.error("--reproducible requires --format json")
    if args.command == "hook-path":
        print(Path(__file__).resolve().parent.parent / "hooks" / "pre-commit")
        return EXIT_OK
    lang = resolve_lang(args.lang)
    if args.command == "git-meta":
        return run_git_meta(args, lang)

    try:
        root = _root_for(args)
        cfg = load_config(root, args.config)
    except (OSError, ValueError, KeyError) as exc:
        print(t(lang, "config_error", error=exc), file=sys.stderr)
        return EXIT_USAGE
    if args.no_default_excludes:
        cfg.use_default_excludes = False
    if args.max_bytes:
        cfg.max_file_bytes = args.max_bytes
    fail_on = args.fail_on or cfg.fail_on
    show_from = args.show_from or cfg.show_from
    if args.command == "fix" and args.staged:
        print(t(lang, "fix_staged"), file=sys.stderr)
        return EXIT_USAGE

    try:
        if args.changed or args.staged:
            targets, skipped, notes = collect_git_changes(args.paths[0] if args.paths else Path.cwd(), cfg,
                                                          staged=args.staged)
        else:
            targets, skipped, notes = collect(args.paths or [Path.cwd()], cfg, use_gitignore=not args.no_gitignore,
                                              lang=lang)
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"gtaudit: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if cfg.source:
        notes.append(_config_note(cfg.source, root, lang, reproducible))

    opts = Options(disabled_kinds=cfg.disabled_kinds,
                   artifact_patterns=list(DEFAULT_ARTIFACT_PATTERNS) + cfg.artifact_patterns, lang=lang)
    findings = []
    contents: dict[str, tuple] = {}
    scanned = 0
    for target in targets:
        if confine_to is not None and not target.path.resolve().is_relative_to(confine_to):
            print("gtaudit: scan target outside the audit directory", file=sys.stderr)
            return EXIT_USAGE
        data = read_target(target, cfg)
        if isinstance(data, Skipped):
            skipped.append(data)
            continue
        try:
            text = decode_bytes(data).text
        except NotText as exc:
            skipped.append(Skipped(target.display, exc.reason_key))
            continue
        scanned += 1
        src_lang = language_for(target.rel)
        file_findings = analyze_text(text, target.display, src_lang, opts)
        _apply_allow(cfg, target.rel, file_findings)
        findings.extend(file_findings)
        contents[target.display] = (target, data, src_lang, file_findings)

    mode = "read-only"
    extra: dict = {}
    exit_code = EXIT_FINDINGS if worst_failing(findings, fail_on) else EXIT_OK
    fix_lines: list[str] = []
    if args.command == "fix":
        mode = "fix-dry-run"
        plans, refused = [], []
        for display, (target, data, src_lang, ff) in contents.items():
            try:
                plan = plan_fix(display, target.path, data, src_lang, ff, lang)
            except UnsafeFix as exc:
                refused.append({"path": display, "reason": exc.text(lang)})
                continue
            if plan:
                plans.append(plan)
        for plan in plans:
            fix_lines.append(render_diff(plan))
            fix_lines.extend(t(lang, "validated", text=v) for v in plan.validations)
            fix_lines.append("")
        for r in refused:
            fix_lines.append(t(lang, "refused", path=r["path"], reason=r["reason"]))
        if not plans:
            fix_lines.append(t(lang, "no_fixes"))
        applied = []
        if args.apply and plans:
            print("\n".join(fix_lines))
            fix_lines = []
            if not args.yes:
                if not sys.stdin.isatty():
                    print(t(lang, "need_yes"), file=sys.stderr)
                    return EXIT_USAGE
                answer = input(t(lang, "confirm", n=sum(len(p.removed) for p in plans), files=len(plans)))
                if answer.strip().lower() not in ("y", "yes", "s", "sim"):
                    print(t(lang, "nothing_changed"))
                    return EXIT_OK
            backup_root = args.backup_dir or default_backup_root()
            for plan in plans:
                try:
                    backup = apply_plan(plan, backup_root)
                    applied.append({"path": plan.display, "removed": len(plan.removed), "backup": str(backup)})
                except UnsafeFix as exc:
                    refused.append({"path": plan.display, "reason": exc.text(lang)})
            mode = "fix-applied"
            fix_lines.append(t(lang, "applied", n=len(applied), path=backup_root))
            # Re-analyze the final state for the report and the exit code.
            remaining = []
            for display, (target, _d, src_lang, ff) in contents.items():
                if any(a["path"] == display for a in applied):
                    with open(target.path, "rb") as fh:
                        ff = analyze_text(decode_bytes(fh.read()).text, display, src_lang, opts)
                    _apply_allow(cfg, target.rel, ff)
                remaining.extend(ff)
            findings = remaining
            exit_code = EXIT_FINDINGS if worst_failing(findings, fail_on) else EXIT_OK
        extra = {"fix": {"planned": [{"path": p.display, "removals": len(p.removed), "validations": p.validations}
                                     for p in plans], "refused": refused, "applied": applied}}
        if refused and exit_code == EXIT_OK:
            exit_code = EXIT_UNSAFE

    if args.format == "json":
        output = to_json(findings, scanned, skipped, notes, mode=mode, fail_on=fail_on, exit_code=exit_code,
                         lang=lang, extra=extra, reproducible=reproducible)
    else:
        output = to_human(findings, scanned, skipped, notes, mode=mode, fail_on=fail_on, show_from=show_from, lang=lang)
        if fix_lines:
            output = "\n".join(fix_lines) + "\n" + output
    return _emit_report(output, args, exit_code)


def run_git_meta(args, lang: str) -> int:
    from .gitmeta import GitPolicy, audit

    repo = args.repo or Path.cwd()
    top = git_toplevel(repo)
    if top is None:
        print(f"gtaudit: {repo} is not inside a Git repository", file=sys.stderr)
        return EXIT_USAGE
    try:
        cfg = load_config(top, args.config)
        policy = GitPolicy.from_config(cfg.git)
    except (OSError, ValueError, KeyError) as exc:
        print(t(lang, "config_error", error=exc), file=sys.stderr)
        return EXIT_USAGE
    fail_on = args.fail_on or cfg.fail_on
    show_from = args.show_from or cfg.show_from
    opts = Options(disabled_kinds=cfg.disabled_kinds,
                   artifact_patterns=list(DEFAULT_ARTIFACT_PATTERNS) + cfg.artifact_patterns, lang=lang)
    try:
        findings, count, rng = audit(top, policy, opts, rev_range=args.rev_range, message_file=args.message_file)
    except (RuntimeError, OSError) as exc:
        print(f"gtaudit: {exc}", file=sys.stderr)
        return EXIT_USAGE
    notes = [t(lang, "git_range", range=rng)]
    if not policy.configured:
        notes.append(t(lang, "git_no_policy"))
    if cfg.source:
        notes.append(_config_note(cfg.source, top, lang, args.reproducible))
    exit_code = EXIT_FINDINGS if worst_failing(findings, fail_on) else EXIT_OK
    if args.format == "json":
        output = to_json(findings, 0, [], notes, mode="git-meta", fail_on=fail_on, exit_code=exit_code, lang=lang,
                         extra={"commits_checked": count, "range": rng, "policy_configured": policy.configured},
                         reproducible=args.reproducible)
    else:
        output = to_human(findings, count, [], notes, mode="git-meta", fail_on=fail_on, show_from=show_from,
                          lang=lang, scanned_key="scanned_commits")
    return _emit_report(output, args, exit_code)


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)
    except KeyboardInterrupt:
        return 130
