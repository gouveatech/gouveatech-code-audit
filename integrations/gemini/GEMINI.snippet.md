## Unicode audit (GouveaTech Code Audit)

After creating or modifying files, run this read-only command and report the high and critical findings:

    gtaudit scan --changed

Shortcut: `/gtaudit` (file `integrations/gemini/commands/gtaudit.toml`). Never run `gtaudit fix --apply` without an explicit request and without first showing the diff from `gtaudit fix`. Do not install hooks.
