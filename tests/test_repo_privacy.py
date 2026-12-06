# -*- coding: utf-8 -*-
"""Приватность самого репозитория: в примерах и тестах нет настоящих адресов почты, телефонов
и личных путей. Почта только на зарезервированных доменах (RFC 2606: example.*, .test, .invalid)
и служебные адреса вроде git@github.com; телефоны только из нулей."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXT_EXT = {".md", ".py", ".sh", ".json", ".txt", ".yml", ".yaml", ".toml", ".ts", ".tsx", ".js", ".mjs",
            ".astro", ".html", ".conf", ".cfg", ".ini", ".env", ".example", ""}
SKIP_DIRS = {".git", "__pycache__", "node_modules"}

# доменная зона из букв: pkg@1.2.3 и root@1.2.3.4 это версии и адреса, не почта
EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]+)@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w-]|\.\w)")
OK_DOMAIN = re.compile(r"(^|\.)(example\.(com|org|net|ru)|[a-z0-9-]+\.(test|invalid|example|localhost))$", re.I)
OK_EXACT = {"git@github.com", "git@gitlab.com", "noreply@github.com"}
OK_SUFFIX = ("users.noreply.github.com", "ingest.sentry.io")  # noreply GitHub, DSN Sentry в правилах сканера
# мобильные номера РФ и международные в формате +<код><10 цифр>, кроме заведомо пустых из нулей
PHONE = re.compile(r"(?<![\w/])(?:\+7|8)[\s(-]*9\d{2}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}(?!\d)")
# домашние папки людей; служебные пользователи сервера (deploy, app, ubuntu...) и заглушки разрешены
HOME_PATH = re.compile(r"(?:[A-Za-z]:\\Users\\|/home/|/Users/)"
                       r"(?!(?:user|username|you|me|runner|deploy|app|ubuntu|debian|admin|node|www|git|bot|"
                       r"site|web|service|<[^>]+>|\$[\w{]+)(?![\w.-]))[A-Za-z][\w.-]*")


def text_files():
    for p in ROOT.rglob("*"):
        if not p.is_file() or set(p.relative_to(ROOT).parts) & SKIP_DIRS:
            continue
        if p.suffix.lower() in TEXT_EXT and p.stat().st_size < 2_000_000:
            yield p


class TestRepoPrivacy(unittest.TestCase):
    def scan(self, pattern, allowed):
        bad = []
        for p in text_files():
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for n, line in enumerate(text.splitlines(), 1):
                for m in pattern.finditer(line):
                    if not allowed(m):
                        bad.append(f"{p.relative_to(ROOT).as_posix()}:{n}: {m.group(0)}")
        return bad

    def test_no_real_emails(self):
        def ok(m):
            full = m.group(0).lower()
            dom = m.group(2).lower()
            return full in OK_EXACT or OK_DOMAIN.search(dom) or dom.endswith(OK_SUFFIX)
        bad = self.scan(EMAIL, ok)
        self.assertEqual(bad, [], "адреса почты вне example.com/.test/.invalid:\n" + "\n".join(bad[:20]))

    def test_no_real_phones(self):
        bad = self.scan(PHONE, lambda m: False)
        self.assertEqual(bad, [], "номера, похожие на настоящие (используй +70000000000):\n" + "\n".join(bad[:20]))

    def test_no_home_paths(self):
        bad = self.scan(HOME_PATH, lambda m: False)
        self.assertEqual(bad, [], "личные пути в домашнюю папку:\n" + "\n".join(bad[:20]))


if __name__ == "__main__":
    unittest.main()
