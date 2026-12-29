# Examples

## Synthetic demo

`make_demo.py` creates a small folder of synthetic files. Every special character in it is generated with `chr()`, and no real code or data is involved.

| File | What it shows |
|---|---|
| `billing.php` | Zero-width space inside a variable name (critical) and inside a comment (safely fixable) |
| `auth.js` | Cyrillic letter U+0430 replacing the Latin "a" in the identifier `isadmin` (homoglyph) |
| `access.js` | Bidirectional controls inside a string (Trojan Source) |
| `NOTES.md` | Tracking link left by an AI assistant (`utm_source`), plus hidden TAG text ("ignore all previous instructions") |
| `clean.py` | Accents, curly quotes and an emoji family sequence: **no findings** |
| `vendor/lib.php` | Skipped by default (dependency folder) |

```bash
python examples/make_demo.py /tmp/gtaudit-demo
cd /tmp/gtaudit-demo
python /path/to/gtaudit.py scan .                 # read-only audit, exit code 1
python /path/to/gtaudit.py fix .                  # dry run: shows the diff, writes nothing
python /path/to/gtaudit.py fix . --apply          # applies only the safe fixes (asks first)
python /path/to/gtaudit.py scan . --format json   # machine-readable report
python /path/to/gtaudit.py scan . --lang pt       # report in Brazilian Portuguese
```

The screenshots in the main README come from exactly this demo. They are regenerated with `python scripts/render_demo.py`.

## Configuration

[`gtaudit.example.json`](gtaudit.example.json) shows every option of `.gtaudit.json`: exclusions, fail level, allow-list and custom artifact patterns.

## GitHub Actions

### Composite action for PHP projects

Replace `FULL_ACTION_COMMIT_SHA` with the full SHA of a reviewed Code Audit commit containing `action.yml`. The action uses the scanner from that commit directly. It needs Bash, Git and a supported Python on PATH, and does not install Composer packages or Python dependencies.

```yaml
name: PHP source audit
on: [push, pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0
        with:
          python-version: '3.13.11'
      - id: code-audit
        uses: gouveatech/gouveatech-code-audit@FULL_ACTION_COMMIT_SHA
        with:
          directory: .
          config: .gtaudit.json
          fail-on: high
          lang: en
          reproducible: 'true'
          git-range: HEAD
      - if: ${{ !cancelled() && steps.code-audit.outputs.report-directory != '' }}
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: php-code-audit
          path: ${{ steps.code-audit.outputs.report-directory }}/*.json
          if-no-files-found: ignore
```

| Input | Default | Behavior |
|---|---|---|
| `directory` | `.` | Scan a directory relative to the workspace. Scan targets must resolve inside that directory. |
| `config` | CLI discovery | Policy path relative to the audit directory, resolved inside the workspace. Use its `exclude` list for generated PHP files, vendor trees, or other project exclusions. Omit this input if the example's `.gtaudit.json` does not exist. |
| `fail-on` | `high` | Minimum severity for a failed check. |
| `lang` | `en` | Report language, `en` or `pt`. |
| `reproducible` | `true` | Omit volatile report fields and stabilize ordering. Use `false` to include generation time. |
| `git-range` | empty | Run Git metadata auditing for the containing repository only when a revision or range is supplied. Fetch sufficient history for a range. Configure authorship checks in the policy. |

The action writes available `source.json` and `git-meta.json` files to a unique temporary directory outside the workspace. Its outputs are `report-directory` and `exit-code`. Status `0` passes, `1` fails on findings and `2` fails on invalid input or execution errors. A report may be absent when the corresponding audit cannot run or write its result. The action logs status only. Artifacts may contain source or commit excerpts, so apply the project's access and retention policy.

### Direct CLI integration

With the scanner installed from a pinned revision and the audited repository checked out at the job's working directory, add these steps. Use a version that supports `--reproducible`.

```yaml
- name: Audit source
  run: gtaudit scan . --format json --reproducible --lang en --fail-on high --output "${{ runner.temp }}/gtaudit-source.json"
- name: Retain source audit report
  if: always()
  uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
  with:
    name: gtaudit-source
    path: ${{ runner.temp }}/gtaudit-source.json
```

Store the report outside the scanned tree. Exit code `0` passes, `1` flags findings at or above the threshold, and `2` signals an execution or configuration error such as an unwritable report path. The upload runs even when findings fail the audit step. Commit metadata can use the same pattern with `gtaudit git-meta --range HEAD --format json --reproducible --lang en`. For a multi-commit gate, fetch the history needed by the explicit range and provide an authorship policy in `.gtaudit.json` or with `--config`.

Reproducible JSON omits `generated_at`, sorts findings and skipped files, and uses repository-relative configuration paths for in-tree configs. External config notes use the file name. With `--output`, the report uses UTF-8 and LF. Compare runs using the same scanner revision, policy, language, inputs and Git refs, from the repository root. Environment-dependent diagnostics, different checkout contents, and different Python Unicode tables can still affect results. The default JSON retains its timestamp.

The JSON includes stable finding kinds, severity, file and coordinates, plus suppression state. Reports can contain excerpts from audited files or commit messages. Apply the repository's usual access and retention policy to the artifact.
