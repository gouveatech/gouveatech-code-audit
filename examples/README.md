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
