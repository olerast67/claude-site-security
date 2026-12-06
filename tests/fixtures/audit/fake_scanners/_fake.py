# -*- coding: utf-8 -*-
"""Общая часть поддельных сканеров для тестов audit.py (не настоящие проверки).

Каждый поддельный сканер печатает заранее заданный отчёт в общем формате и пишет его в --out.
FAKE_SCAN_VARIANT: a (есть P0), b (P0 исправлен, новый P1), leak (сканер по ошибке печатает секрет целиком).
FAKE_SCAN_ARGV_LOG: префикс файлов <префикс>.<сканер>, куда дописывается argv каждого запуска (проверка переданных флагов)."""
import json
import os
import sys
from pathlib import Path


def emit(tool, target, findings, notes=(), code=None, error=None, status=None):
    args = sys.argv[1:]
    log = os.environ.get("FAKE_SCAN_ARGV_LOG")
    if log:  # у каждого сканера свой файл: сканеры идут параллельно
        with open(f"{log}.{tool}", "a", encoding="utf-8") as f:
            f.write(json.dumps({"tool": tool, "argv": args}, ensure_ascii=False) + "\n")
    counts = {lv: 0 for lv in ("P0", "P1", "P2", "INFO")}
    for f in findings:
        f.setdefault("tool", tool)
        counts[f["level"]] += 1
    rep = {"tool": tool, "version": 1, "target": target,
           "status": status or ("error" if error else ("findings" if counts["P0"] or counts["P1"] or counts["P2"] else "ok")),
           "counts": counts, "findings": findings, "metrics": {"files_scanned": 3}, "notes": list(notes)}
    if error:
        rep["error"] = error
    text = json.dumps(rep, ensure_ascii=False, indent=1)
    if "--out" in args:
        out = Path(args[args.index("--out") + 1])
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    if "--json" in args:
        sys.stdout.reconfigure(encoding="utf-8")
        print(text)
    if code is None:
        code = 3 if error else (1 if counts["P0"] else 0)
    sys.exit(code)


def variant():
    return os.environ.get("FAKE_SCAN_VARIANT", "a")
