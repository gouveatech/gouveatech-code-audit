# GouveaTech Code Audit

**Invisible characters. Visible risks.**

[English](README.md) | [Português (Brasil)](README.pt-BR.md)

[![CI](https://github.com/gouveatech/gouveatech-code-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/gouveatech/gouveatech-code-audit/actions/workflows/ci.yml)
![Python 3.9 to 3.14](https://img.shields.io/badge/python-3.9%E2%80%933.14-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Offline source code auditor for invisible Unicode characters, homoglyphs, Trojan Source risks and AI-generated text artifacts.

Code written or edited by people, AI coding agents, copy-paste from chat assistants or web pages can carry characters that **no reviewer can see**. They include zero-width spaces inside identifiers, bidirectional controls that make code display differently from how it executes, Cyrillic letters posing as Latin ones, hidden "tag" text that agents read as instructions, and tracking links left behind by assistants. GouveaTech Code Audit finds them, explains them in context, and fixes only what can be proven safe to fix.

![gtaudit scan output on the synthetic demo](docs/images/scan.svg)

## What it is, and what it is not

- **It is** a deterministic, local auditor of **characters and textual artifacts**. Every finding points to a file, line, column and Unicode code point.
- **It is not** an AI-text detector. It does **not** detect statistical watermarks (such as token-sampling schemes), and it does **not** claim that every piece of AI-generated code carries marks.
- **It does not** rewrite code to change how AI classifiers label it. It never promises that code becomes "undetectable", and it never touches Git history, authorship or legitimate provenance information.
- **It never sends anything anywhere.** No network access, no telemetry, no dependencies: just the Python standard library.

## Problems it solves

| Risk | Example | Why it matters |
|---|---|---|
| Invisible characters in code | `$tot`+U+200B+`al` | Two identifiers that look identical are different variables |
| Trojan Source (CVE-2021-42574) | U+202E, U+2066-2069 in strings and comments | The code you review is not the code that runs |
| Homoglyphs | <code>is&#x430;dmin</code> with a Cyrillic `а` | Look-alike names, spoofed checks, broken search |
| Hidden instructions | Unicode TAG characters (U+E0000 block) | Invisible text that AI agents read as a prompt |
| Control characters | BEL, NUL, C1 controls | Corrupted files, terminal tricks, mojibake |
| AI text artifacts | `utm_source=chatgpt.com`, `oaicite`, `【4†source】` | Residue of copy-pasted assistant output |

## Features

- **Context-aware severity.** The same invisible character is *critical* in an identifier, *high* inside a string and *medium* in a comment. A lightweight lexer recognizes code, strings, comments, markup, prose and documentation code samples in PHP, JS/TS, Python, CSS/SCSS, JSON, HTML/XML/SVG/Vue, Markdown, SQL, PowerShell, shell/YAML/INI, Go and C-like languages.
- **No noise from legitimate Unicode.** These are never reported:
  - accented letters, curly quotes and dashes;
  - whole non-Latin words (Russian, Greek, Chinese), and Σ/Δ/π used as notation;
  - emoji sequences: ZWJ families, VS16, keycaps, tag-sequence flags, skin tones;
  - orthographic ZWNJ/ZWJ in Persian and Indic scripts;
  - explicit ASCII escapes such as `"\u200B"`.
- **Decodes hidden TAG text**, so you can see what was smuggled in.
- **Read-only by default.** `fix` shows a diff first and changes only invisible characters in comments or prose, never strings, identifiers, regexes or markup.
- **Proves fixes are safe** before writing:
  - **Bytes:** only the planned characters leave, and encoding and BOM are preserved.
  - **Line endings:** identical (CRLF stays CRLF).
  - **Structure:** the same strings and comments.
  - **Language:** identical Python AST, identical JSON data, identical PHP tokens when `php` is available.
  - **Remaining findings:** every non-fixable finding is still present.
- **Git aware:**
  - honors `.gitignore`;
  - `--changed` audits modified and untracked files;
  - `--staged` reads the Git index;
  - an optional pre-commit hook starts in warning mode.
- **Git metadata audit (`git-meta`):** unexpected authors and committers, unauthorized `Co-authored-by` and `Signed-off-by`, required signatures, and hidden characters in commit messages.
- **Ready for CI and agents:** stable exit codes, ASCII-only JSON reports, and ready-made integrations for Claude Code, OpenAI Codex and Gemini CLI.
- **English and Brazilian Portuguese output:** `--lang en|pt` or `GTAUDIT_LANG`.

## Requirements

- Python 3.9 or newer, standard library only. The CI matrix runs 3.9 to 3.14 on Linux and Windows.
- Git (optional), for `.gitignore`, `--changed` and `--staged`.
- PHP (optional), so `fix` can prove that PHP tokens are unchanged.

## Installation

The project is not published on PyPI. Install it from GitHub, or run it straight from a clone.

```bash
# Option 1: isolated install with pipx (recommended)
pipx install git+https://github.com/gouveatech/gouveatech-code-audit@v1.1.0

# Option 2: inside a virtual environment
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install git+https://github.com/gouveatech/gouveatech-code-audit@v1.1.0

# Option 3: no installation at all
git clone https://github.com/gouveatech/gouveatech-code-audit.git
python gouveatech-code-audit/gtaudit.py scan path/to/project
```

## Usage

| Goal | Command |
|---|---|
| Audit the current directory (honors `.gitignore`) | `gtaudit scan` |
| Audit specific files or folders | `gtaudit scan src/ index.php` |
| Only changed files (including untracked) | `gtaudit scan --changed` |
| Only what is staged for commit (reads the index) | `gtaudit scan --staged` |
| JSON report for CI and agents | `gtaudit scan --format json --output gtaudit.json` |
| Also show informational findings | `gtaudit scan --show-from info` |
| Portuguese output | `gtaudit scan --lang pt` |
| Show safe fixes as a diff (writes nothing) | `gtaudit fix` |
| Apply the fixes shown | `gtaudit fix --apply` (asks first; `--yes` for automation) |
| Audit commit metadata (authors, co-authors, sign-offs, messages) | `gtaudit git-meta --range origin/main..HEAD` |

Without installation, use `python gtaudit.py` instead of `gtaudit`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above the fail level (default: `high`) |
| 1 | Findings at or above the fail level |
| 2 | Usage or configuration error |
| 3 | A fix was refused because it could not be proven safe |

### Read-only audit

`scan` opens files only for reading. The test suite checks this: SHA-256 hashes and modification times stay identical after `scan` and after a `fix` dry run.

Each finding reports:

- file, line and column (in code points, starting at 1);
- the code point and its Unicode name;
- the kind and context;
- the severity and a recommendation;
- a snippet in which invisible characters are shown as `⟦U+200B⟧`.

### Optional safe fixing

![gtaudit fix dry run](docs/images/fix.svg)

A fix is offered only when all three conditions hold:

1. the character belongs to a removable invisible class (zero-width, invisible formatting, TAG, stray variation selector, noncharacter, C0/C1 control, bidi control);
2. it sits in a **comment** or in **prose**;
3. the line has no right-to-left text, so legitimate bidi marks are kept.

Writes are atomic (temporary file plus `os.replace`). The original file is backed up first, to the system temp folder or to `--backup-dir`, and the result is read back and verified.

### Severity by context

| Kind | Code | String | Comment | Prose (.md/.txt) |
|---|---|---|---|---|
| `bidi_control` | critical | critical | high | medium (info on RTL lines) |
| `unicode_tag` (hidden text, decoded) | critical | critical | critical | critical |
| `zero_width` | critical | high (literal BOM: medium) | medium | medium |
| `invisible_format` (soft hyphen...) | high | medium | low | low (soft hyphen: info) |
| `control_char` | high | medium (ESC: low) | medium | medium (form feed: info) |
| `mixed_script` (homoglyph) | high | medium | medium | medium |
| `space_homoglyph` (NBSP...) | high | low | info | info |
| `private_use` | high | low | medium | medium |
| `ai_artifact` | low | low | low | low |
| `bom` at file start | info. Kept, because Windows PowerShell 5 needs it | | | |

## Configuration

Place a `.gtaudit.json` file at the project root. An example lives in [`examples/gtaudit.example.json`](examples/gtaudit.example.json).

```json
{
  "exclude": ["generated/", "docs/legacy/**"],
  "fail_on": "high",
  "show_from": "low",
  "allow": [
    {"path": "src/Text/Separator.php", "codepoints": ["U+200B"], "reason": "documented intentional separator"}
  ],
  "artifact_patterns": [{"pattern": "Generated by \\w+ AI", "label": "Generator signature"}]
}
```

- **Excluded by default:** `.git`, `vendor`, `node_modules`, `dist`, `build`, `__pycache__`, `.venv`, `.next`, `target`, `coverage`, minified files, source maps and lock files. Use `--no-default-excludes` to include them.
- **Skipped files:** binary files, non-UTF-8 files and files above the size limit. They are always listed with the reason; nothing is skipped silently.
- **Inline suppression:** add `gtaudit-allow` or `gtaudit-allow: U+200B` in a comment on the same line.

## Git integration

- **Before committing:** `gtaudit scan --changed`
- **In CI:** `gtaudit scan --format json --output gtaudit.json`. The exit code decides pass or fail.
- **Pre-commit hook:** optional, and never installed automatically. Create `.git/hooks/pre-commit` with:

  ```sh
  #!/bin/sh
  exec sh "/path/to/gouveatech-code-audit/hooks/pre-commit"
  ```

  The hook runs in **warning mode** by default: it shows the findings in staged files and lets the commit through. Set `GTAUDIT_HOOK_ENFORCE=1` to block commits, and `GTAUDIT_FAIL_ON` to choose the blocking severity.

## Git metadata audit (`git-meta`, since v1.1.0)

`gtaudit git-meta` is a separate, read-only audit of **commit metadata**. It never mixes these results with the character audit of your files.

```bash
gtaudit git-meta                          # default range: @{upstream}..HEAD, or HEAD if there is no upstream
gtaudit git-meta --range origin/main..HEAD
gtaudit git-meta --message-file .git/COMMIT_EDITMSG    # for a commit-msg hook
```

| Kind | When it is reported |
|---|---|
| `unexpected_author` / `unexpected_committer` | The author or committer email is not in `allowed_identities` (or `allowed_committers`) |
| `unauthorized_coauthor` | A `Co-authored-by:` trailer whose address is not allowed |
| `unauthorized_signoff` | A `Signed-off-by:` trailer whose address is not allowed |
| `unsigned_commit` / `bad_signature` | `require_signed` is on and the commit is unsigned or expired; a bad or revoked signature is always critical |
| any character kind | Invisible characters, hidden TAG text or AI artifacts **inside the commit message** |

The rules come from an optional `"git"` section in `.gtaudit.json`. Identities are email addresses or globs, and `Name <email>` is also accepted:

```json
{
  "git": {
    "allowed_identities": ["you@example.com", "*@your-company.com"],
    "allowed_committers": ["noreply@github.com"],
    "allowed_coauthors": [],
    "allowed_signoffs": [],
    "require_signed": false
  }
}
```

**Without a `"git"` section, identities are not judged.** Co-authors and sign-offs are legitimate Git metadata, so they are only listed as `info`, and only hidden characters in messages keep their normal severity.

The optional `hooks/commit-msg` hook checks each message before the commit exists. Like the pre-commit hook, it starts in warning mode, and `GTAUDIT_HOOK_ENFORCE=1` makes it block. In CI, run `gtaudit git-meta --range <base>..HEAD`.

The command only reads `git log` and `git var`. It never rewrites history, never changes configuration and never signs anything.

## AI agent integrations

There is one core (`gtaudit`), and every integration only invokes it.

| Agent | File | Install |
|---|---|---|
| Claude Code | [`SKILL.md`](SKILL.md) | Copy it to `~/.claude/skills/gouveatech-code-audit/SKILL.md` |
| OpenAI Codex | [`integrations/codex/`](integrations/codex/) | Copy `SKILL.md` to `~/.codex/skills/gouveatech-code-audit/`, or paste `AGENTS.snippet.md` into your `AGENTS.md` |
| Gemini CLI | [`integrations/gemini/`](integrations/gemini/) | Copy `commands/gtaudit.toml` to `~/.gemini/commands/` to get the `/gtaudit` command |

All integrations call the `gtaudit` command. If you run from a clone instead, replace it with `python /path/to/gtaudit.py`.

## Known limitations

- The context lexer is conservative and heuristic, not a full parser. Ambiguous constructs can be classified imprecisely: a JS regex right after `)`, nested template-literal interpolation, unusual PHP heredocs. This affects severity only, because fixes additionally require comment or prose context and are revalidated.
- After a fix, semantic validation exists for Python, JSON and PHP. JS/TS, CSS, SQL, shell and PowerShell get the structural lexer check only.
- Markdown is treated as prose. Fenced blocks and inline code are "documentation code" and are never fixed.
- Non-UTF-8 files (for example cp1252) are listed but not analyzed.
- Homoglyph detection covers the Cyrillic and Greek letters most easily confused with Latin (a subset of UTS #39), not every Unicode confusable.
- Statistical AI watermarks cannot be detected by character analysis and are out of scope.

## Security

- Fully offline. The only external programs it may run are `git` (read-only commands) and `php` (token comparison during `fix`).
- `scan` never writes. `fix --apply` writes only after showing the diff and proving the change safe, and keeps a backup.
- Decoded hidden text (`unicode_tag`) is shown as data and never executed. Agents using the tool are instructed to treat it as untrusted.
- To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Tests

```bash
python -m unittest discover -s tests -v
```

The 51 tests build their synthetic files and Git repositories in temporary folders. Special characters are generated with `chr()`, so the test sources stay clean, and CI also audits the project itself. The screenshots above are regenerated with `python scripts/render_demo.py` from the synthetic demo in [`examples/`](examples/).

## License and credits

- **License:** [MIT](LICENSE). Copyright (c) 2026 Angelo Gouvêa.
- **Prior art studied:** [watermarks-remover](https://github.com/guillaumemeyer/watermarks-remover) (MIT), as a reference for classifying invisible characters. No code was copied; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Standards:** Unicode UAX #9, UTS #39, TUS chapter 23, and the Trojan Source research (CVE-2021-42574).

## About GouveaTech

GouveaTech Code Audit is built and maintained by **GouveaTech**, a Brazilian software company. It is the tool we use to keep our own code clean and under our control, and we are sharing it with the community.

- GitHub: [github.com/gouveatech](https://github.com/gouveatech)
- Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
