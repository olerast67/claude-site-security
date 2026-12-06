# -*- coding: utf-8 -*-
"""Поддельный scan_code для тестов audit.py. Понимает флаги "--no-history", "--offline", "--json", "--out"."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _fake import emit, variant  # noqa: E402

target = sys.argv[1]
v = variant()
findings = []
if v in ("a", "leak"):
    findings.append({"rule": "secret-in-code", "level": "P0", "file": "lib/config.ts", "line": 3,
                     "evidence": "sk-a…(108 симв.)", "fix": "Убери ключ из кода, отзови его и храни в переменной окружения сервера.",
                     "doc": "threats/01-secrets.md#secret-in-code"})
findings.append({"rule": "env-file-tracked", "level": "P1", "file": ".env", "line": 1,
                 "evidence": ".env под git", "fix": "Убери .env из git (git rm --cached .env) и добавь в .gitignore.",
                 "doc": "threats/01-secrets.md#env-file-tracked"})
for i in range(4):
    findings.append({"rule": "target-blank-noopener", "level": "P2", "file": f"src/page{i}.tsx", "line": 10 + i,
                     "evidence": "<a target=\"_blank\" href=\"https://x\">", "fix": "Добавь rel=\"noopener noreferrer\".",
                     "doc": "threats/05-xss.md#target-blank-noopener"})
findings.append({"rule": "big-file-skipped", "level": "INFO", "file": "public/video.mp4", "evidence": "больше 2 МБ"})
if v == "b":
    findings.append({"rule": "cookie-without-httponly", "level": "P1", "file": "app/api/login/route.ts", "line": 21,
                     "evidence": "cookies().set('session', token)", "fix": "Ставь cookie с httpOnly: true, secure: true, sameSite: 'lax'.",
                     "doc": "threats/03-auth.md#cookie-without-httponly"})
if v == "leak":
    raw = "sk-ant-api03-" + "FAKEFAKE" * 12
    findings.append({"rule": "leaky-evidence", "level": "P1", "file": "lib/ai.ts", "line": 7,
                     "evidence": f"const key = \"{raw}\"", "fix": "Проверка маскирования в audit.py."})
notes = ["не проверено: история git (флаг --no-history)"] if "--no-history" in sys.argv else []
emit("scan_code", target, findings, notes)
