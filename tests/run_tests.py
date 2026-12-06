# -*- coding: utf-8 -*-
"""Запуск всех тестов навыка: python tests/run_tests.py [-v] [--network]

Тесты, которым нужна сеть (реестры npm и PyPI, OSV, DNS), по умолчанию пропускаются:
они включаются флагом --network (переменная окружения SITE_SECURITY_NETWORK=1)."""
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == "__main__":
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except Exception:
            pass
    if "--network" in sys.argv:
        os.environ["SITE_SECURITY_NETWORK"] = "1"
        sys.argv.remove("--network")
    verbosity = 2 if "-v" in sys.argv else 1
    sys.path.insert(0, str(HERE.parent / "scripts"))
    suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_*.py", top_level_dir=str(HERE))
    result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
