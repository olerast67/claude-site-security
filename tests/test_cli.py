# -*- coding: utf-8 -*-
"""Общие проверки командной строки всех сканеров навыка.

1. --help у каждого скрипта (и у подкоманд audit.py) печатает справку и выходит с кодом 0.
2. Сканеры ничего не пишут в папку проекта: проект (вместе с .git) после прогона не меняется,
   даже если сканер запущен из самой папки проекта; отчёт по --out появляется только там, куда указали.
Сеть не нужна: scan_deps --offline, scan_live против локального http.server.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
SCRIPTS = SKILL / "scripts"
FIX = HERE / "fixtures"
PY_SCRIPTS = ("scan_code.py", "scan_deps.py", "scan_live.py", "server_audit_parse.py", "audit.py")


def run_py(script, *args, cwd=None, timeout=300):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    cp = subprocess.run([sys.executable, str(SCRIPTS / script), *map(str, args)], capture_output=True,
                        cwd=str(cwd) if cwd else None, env=env, timeout=timeout)
    return cp.returncode, cp.stdout.decode("utf-8", "replace"), cp.stderr.decode("utf-8", "replace")


def snapshot(root: Path):
    """Все файлы и папки проекта (включая .git): путь, размер, время изменения."""
    out = []
    for p in sorted(root.rglob("*")):
        st = p.stat()
        out.append((p.relative_to(root).as_posix(), p.is_dir(), 0 if p.is_dir() else st.st_size, st.st_mtime_ns))
    return out


class HelpTests(unittest.TestCase):
    def test_help_of_every_script(self):
        for script in PY_SCRIPTS:
            with self.subTest(script=script):
                code, out, err = run_py(script, "--help")
                self.assertEqual(code, 0, err)
                self.assertIn("usage:", out.lower())
                self.assertFalse(err.strip(), err)

    def test_help_of_audit_subcommands(self):
        for sub in ("detect", "run", "all", "merge", "history", "sites"):
            with self.subTest(sub=sub):
                code, out, err = run_py("audit.py", sub, "--help")
                self.assertEqual(code, 0, err)
                self.assertIn("usage:", out.lower())

    def test_help_of_server_audit_sh(self):
        from test_server_audit import BASH, bash_env
        if not BASH:
            self.skipTest("нет bash (Git Bash)")
        for flag in ("--help", "-h"):
            with tempfile.TemporaryDirectory() as td:
                cp = subprocess.run([BASH, str(SCRIPTS / "server_audit.sh"), flag], capture_output=True, cwd=td,
                                    env=bash_env(), timeout=60)
                out = cp.stdout.decode("utf-8", "replace")
                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertIn("server_audit.sh", out)
                self.assertIn("--help", out)
                self.assertNotIn("## meta", out, "справка не должна запускать проверки")
                self.assertEqual(list(Path(td).iterdir()), [])


class StyleTests(unittest.TestCase):
    def test_no_long_or_short_dashes(self):
        # тексты сканеров и данных идут в отчёт автору: без длинных и коротких тире
        files = sorted(SCRIPTS.glob("*.py")) + [SCRIPTS / "server_audit.sh"] + sorted((SKILL / "data").glob("*.json"))
        for f in files:
            text = f.read_text(encoding="utf-8")
            for i, line in enumerate(text.splitlines(), 1):
                for dash in ("—", "–"):
                    self.assertNotIn(dash, line, f"{f.name}:{i}")


class _Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"<html><body><a href='/about'>about</a></body></html>" if self.path in ("/", "/about") else b"nope"
        self.send_response(200 if body != b"nope" else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
    do_HEAD = do_GET


class NoWritesIntoProject(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="ss-cli-"))
        cls.proj = cls.tmp / "мой проект"
        shutil.copytree(FIX / "audit" / "next_sqlite_marked", cls.proj)
        shutil.copytree(FIX / "scan_deps" / "python_proj", cls.proj / "bot")
        (cls.proj / ".env").write_text("SESSION_SECRET=" + "q7" * 20 + "\n", encoding="utf-8")
        cls.git = shutil.which("git")
        if cls.git:
            g = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                 "-c", "core.autocrlf=false", "-C", str(cls.proj)]
            subprocess.run(g[:1] + ["init", "-q", str(cls.proj)], capture_output=True, check=True)
            subprocess.run(g + ["add", "-A"], capture_output=True, check=True)
            subprocess.run(g + ["commit", "-q", "-m", "init"], capture_output=True, check=True)
        cls.outside = cls.tmp / "отчёты"
        cls.outside.mkdir()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def assert_untouched(self, *calls):
        before = snapshot(self.proj)
        for script, args in calls:
            code, out, err = run_py(script, *args, cwd=self.proj)
            self.assertIn(code, (0, 1), f"{script} {args}: код {code}\n{err[-800:]}")
        self.assertEqual(snapshot(self.proj), before, "сканер изменил или создал файл в папке проекта")

    def test_scan_code(self):
        out = self.outside / "scan_code.json"
        self.assert_untouched(("scan_code.py", [".", "--json"]),
                              ("scan_code.py", [self.proj, "--out", out]),
                              ("scan_code.py", [self.proj, "--changed-only", "app/page.tsx", "--json"]))
        d = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(d["tool"], "scan_code")

    def test_scan_deps(self):
        out = self.outside / "scan_deps.json"
        self.assert_untouched(("scan_deps.py", [".", "--offline", "--json"]),
                              ("scan_deps.py", [self.proj, "--offline", "--out", out]))
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["tool"], "scan_deps")

    def test_scan_deps_out_inside_project_is_noted(self):
        # отчёт внутрь проекта кладётся только по явному --out, и об этом есть заметка
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "p"
            shutil.copytree(FIX / "scan_deps" / "safe_node", proj)
            code, out, err = run_py("scan_deps.py", proj, "--offline", "--json", "--out", proj / "deps.json")
            self.assertIn(code, (0, 1), err)
            self.assertTrue(any("внутри проекта" in n for n in json.loads(out)["notes"]))

    def test_scan_live_and_server_parse(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{httpd.server_address[1]}"
        out = self.outside / "scan_live.json"
        try:
            self.assert_untouched(
                ("scan_live.py", [url, "--no-ports", "--no-dns", "--delay", "0", "--max-requests", "60", "--json"]),
                ("scan_live.py", [url, "--no-ports", "--no-dns", "--delay", "0", "--max-requests", "60", "--out", out]),
                ("server_audit_parse.py", [FIX / "server_audit" / "sample_report.txt", "--json"]),
                ("server_audit_parse.py", [FIX / "server_audit" / "sample_report.txt",
                                           "--out", self.outside / "server_audit.json"]))
        finally:
            httpd.shutdown()
            httpd.server_close()
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["tool"], "scan_live")
        self.assertTrue((self.outside / "server_audit.json").is_file())

    def test_audit_detect(self):
        self.assert_untouched(("audit.py", ["detect", ".", "--json"]))


if __name__ == "__main__":
    unittest.main()
