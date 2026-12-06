# -*- coding: utf-8 -*-
"""Поддельный scan_deps для тестов audit.py: всегда код 3 (проверку выполнить нельзя). Флаги "--offline", "--json", "--out"."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _fake import emit  # noqa: E402

emit("scan_deps", sys.argv[1], [], ["не проверено: зависимости, потому что нет lock-файла"],
     error="нет lock-файла: зависимости не проверить")
