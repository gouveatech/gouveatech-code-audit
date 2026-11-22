# Third-party notices

GouveaTech Code Audit has **no runtime dependencies**. It uses only the Python standard library. The repository contains no vendored or copied third-party code.

## watermarks-remover (studied as a reference, no code copied)

- Repository: https://github.com/guillaumemeyer/watermarks-remover
- Commit studied: `5a62be6338d2812372b1da440e55c82922f97d53` (2026-11-01, `v0.7.0-43-g5a62be6`)
- License: MIT. Copyright (c) 2026 Guillaume Meyer and contributors

GouveaTech Code Audit is an independent implementation. No file or code fragment from the project above was incorporated. Its module `service/scripts/text_unicode.py` was studied as a reference for two things:

- how to organize invisible-character classes;
- which uses are legitimate: emoji glue (ZWJ, VS16), orthographic ZWNJ/ZWJ in complex scripts, variation selectors after CJK ideographs, and flag tag sequences.

Those lists describe facts of the Unicode Standard (UAX #9, TUS chapter 23, UTS #39). They were rewritten here with their own classification, context-aware severities and fixing rules.

The MIT notice of the reference project is reproduced below as a courtesy and for transparency:

```
MIT License

Copyright (c) 2026 Guillaume Meyer and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Standards consulted

- Unicode Standard Annex #9: Unicode Bidirectional Algorithm.
- Unicode Technical Standard #39: Unicode Security Mechanisms (confusables).
- The Unicode Standard, chapter 23: Special Areas and Format Characters.
- CVE-2021-42574 ("Trojan Source"). The bidirectional examples in the tests are synthetic.

## GitHub Actions used by the CI workflow (not distributed with the tool)

- `actions/checkout`: MIT License, GitHub, Inc.
- `actions/setup-python`: MIT License, GitHub, Inc.
