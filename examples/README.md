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

With the scanner installed from a pinned revision and the audited repository checked out at the job's working directory, add these steps. Use a version that supports `--reproducible`.

```yaml
- name: Audit source
  run: gtaudit scan . --format json --reproducible --lang en --fail-on high --output "${{ runner.temp }}/gtaudit-source.json"
- name: Retain source audit report
  if: always()
  uses: actions/upload-artifact@v4
  with:
    name: gtaudit-source
    path: ${{ runner.temp }}/gtaudit-source.json
```

Store the report outside the scanned tree. Exit code `0` passes, `1` flags findings at or above the threshold, and `2` signals an execution or configuration error such as an unwritable report path. The upload runs even when findings fail the audit step. Commit metadata can use the same pattern with `gtaudit git-meta --range HEAD --format json --reproducible --lang en`. For a multi-commit gate, fetch the history needed by the explicit range and provide an authorship policy in `.gtaudit.json` or with `--config`.

Reproducible JSON omits `generated_at`, sorts findings and skipped files, and uses repository-relative configuration paths for in-tree configs. External config notes use the file name. With `--output`, the report uses UTF-8 and LF. Compare runs using the same scanner revision, policy, language, inputs and Git refs, from the repository root. Environment-dependent diagnostics, different checkout contents, and different Python Unicode tables can still affect results. The default JSON retains its timestamp.

The JSON includes stable finding kinds, severity, file and coordinates, plus suppression state. Reports can contain excerpts from audited files or commit messages. Apply the repository's usual access and retention policy to the artifact.
