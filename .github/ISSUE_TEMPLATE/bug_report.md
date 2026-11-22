---
name: Bug report
about: A wrong finding, a missed character, or a fix that changed too much
labels: bug
---

**Version / OS / Python**: `gtaudit --version`, operating system, `python --version`

**What happened**

**What you expected**

**Minimal synthetic reproduction**
Build special characters with `chr()` (for example `chr(0x200B)`); please do not attach real code or secrets.

```python
open("sample.js", "w", encoding="utf-8").write("const a" + chr(0x200B) + " = 1;\n")
```

**Command and output** (`--format json` if possible)
