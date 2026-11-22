# Contributing

Thank you for helping improve GouveaTech Code Audit. Issues and pull requests are welcome, in English or Portuguese.

## Ground rules

- **No runtime dependencies.** The tool must keep running on the Python standard library alone (3.9+).
- **Read-only by default.** `scan` must never write. Any new fixing behavior must keep the safety proofs in `gtaudit/fixer.py`, and it must never alter strings, identifiers or regexes.
- **Offline.** No network access, no telemetry.
- **Out of scope:**
  - features that rewrite code to change how AI detectors classify it;
  - features that remove provenance information;
  - features that promise "undetectable" output.

## Development

```bash
python -m unittest discover -s tests -v      # all tests
python gtaudit.py scan . --show-from info    # the project must audit itself clean
python scripts/render_demo.py                # regenerate README screenshots if the output changed
```

When writing tests or sources that need special characters, build them with `chr()` (for example `chr(0x200B)`). Never paste the raw character: this is exactly the kind of invisible change this project exists to catch.

## Pull requests

1. Add or update tests for every behavior change, including false-positive cases for legitimate Unicode.
2. Keep machine-readable identifiers (kinds, severities, contexts, skip reasons) stable. They are part of the JSON contract.
3. Update `README.md` and `README.pt-BR.md` together.
4. Add a line to `CHANGELOG.md`.

By contributing, you agree that your contributions are licensed under the MIT License of this project.
