# -*- coding: utf-8 -*-
"""Поддельный scan_live для тестов audit.py. Флаги "--url", "--project", "--owner-confirmed", "--admin-path",
"--json", "--out"."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _fake import emit  # noqa: E402

args = sys.argv[1:]
url = args[args.index("--url") + 1]
findings = [
    {"rule": "missing-csp", "level": "P2", "url": url + "/", "evidence": "нет Content-Security-Policy",
     "fix": "Задай CSP на хостинге.", "doc": "threats/06-headers.md#missing-csp"},
    {"rule": "tls-ok", "level": "INFO", "url": url, "evidence": "TLS 1.3"},
]
notes = [] if "--owner-confirmed" in args else ["не проверено: активные пробы, потому что владелец не подтвердил сайт"]
emit("scan_live", url, findings, notes)
