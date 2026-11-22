#!/usr/bin/env python3
# GouveaTech Code Audit
# Copyright (c) 2026 Angelo Gouvêa
# SPDX-License-Identifier: MIT
"""Ponto de entrada sem instalação: python gtaudit.py scan <caminho>."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gtaudit.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
