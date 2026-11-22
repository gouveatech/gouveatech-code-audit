## Unicode audit (GouveaTech Code Audit)

When you finish a task that created or modified files, run this read-only command:

    gtaudit scan --changed

Report findings with severity high or critical, with file:line:column and the code point. Show fixes only as a diff (`gtaudit fix`). Apply them (`--apply --yes`) only when the user asks for it. Do not install hooks or change Git history or authorship.
