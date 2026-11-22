# Changelog

All notable changes to this project are documented here. The project follows [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-11-22

- **New `gtaudit git-meta` command:** a read-only audit of Git commit metadata. It reports:
  - unexpected authors and committers;
  - unauthorized `Co-authored-by` and `Signed-off-by` trailers;
  - unsigned commits, when `require_signed` is set, and bad or revoked signatures;
  - invisible characters, hidden TAG text and AI artifacts inside commit messages.
- **New `"git"` policy section** in `.gtaudit.json`. Without it, identities are not judged, and co-authors and sign-offs are listed as info only.
- **New optional `hooks/commit-msg` hook** (warning mode by default, `GTAUDIT_HOOK_ENFORCE=1` to block).
- **CI** now runs `git-meta` on the project itself.
- **51 tests** (13 new), on Python 3.9 to 3.14.

## [1.0.0] - 2026-11-22

First public release.

- **Read-only audit (`scan`)** for:
  - zero-width and invisible formatting characters;
  - bidirectional controls (Trojan Source);
  - Unicode TAG characters, with the hidden text decoded;
  - stray variation selectors;
  - private-use characters and noncharacters;
  - C0/C1 control characters and Unicode line separators;
  - space homoglyphs;
  - Cyrillic and Greek homoglyphs mixed into Latin words;
  - text artifacts of AI assistants;
  - the byte order mark.
- **Context-aware severity:** code, string, comment, markup, prose and documentation code, across PHP, JS/TS, Python, CSS/SCSS, JSON, HTML/XML, Markdown, SQL, PowerShell, shell/YAML/INI, Go and C-like languages.
- **Legitimate Unicode is not reported:** accents, emoji sequences, complete non-Latin words, and orthographic joiners in complex scripts.
- **Optional safe fixing (`fix`)** with a diff first, limited to comments and prose. Every fix is checked for byte, line-ending and structure preservation, and for an identical Python AST, identical JSON data and identical PHP tokens.
- **Git integration:**
  - `.gitignore` is honored;
  - `--changed` and `--staged` (the latter reads the index);
  - optional pre-commit hook in warning mode.
- **Output for CI and agents:** human and ASCII-only JSON reports; English and Brazilian Portuguese output; stable exit codes 0/1/2/3.
- **Integrations** for Claude Code, OpenAI Codex and Gemini CLI.
- **Tested** on Python 3.9 to 3.14.
