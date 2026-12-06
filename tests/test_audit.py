# -*- coding: utf-8 -*-
"""Тесты audit.py: detect на синтетических фикстурах, run с поддельными сканерами (report.md, summary.json,
журнал, раздел изменений), флаги сканерам, сбой и таймаут сканера, маскирование секретов, sites, all, merge.

Все прогоны идут на временном DATA (SITE_SECURITY_DATA_DIR) и временной копии проекта в папке с кириллицей
и пробелами; настоящий ~/.claude/site-security-data не трогается. Сеть не нужна."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
FIX = HERE / "fixtures" / "audit"
FAKE = FIX / "fake_scanners"
AUDIT = SCRIPTS / "audit.py"
sys.path.insert(0, str(SCRIPTS))
import audit  # noqa: E402

FAKE_KEY = "sk-ant-api03-" + "FAKEFAKE" * 12  # как в fake_scanners/scan_code.py (вариант leak)


def ids(det):
    return {s["id"] for s in det["stacks"]}


def checklists(det):
    return [c["name"] for c in det["checklists"]]


def snapshot(root: Path):
    return sorted((p.relative_to(root).as_posix(), p.stat().st_size, p.stat().st_mtime_ns)
                  for p in root.rglob("*") if p.is_file())


class DetectTests(unittest.TestCase):
    def test_next_with_sqlite_and_marked(self):
        det = audit.detect(FIX / "next_sqlite_marked")
        self.assertTrue({"node", "nextjs", "react", "sqlite", "markdown"} <= ids(det), ids(det))
        # package-lock.json (sharp, stripe, multer) и README.md (stripe, sendInvoice, aiogram) не дают стеков
        for bad in ("payments", "uploads", "python", "aiogram", "static-html", "telegram-mini-app", "llm"):
            self.assertNotIn(bad, ids(det))
        self.assertEqual(checklists(det), ["all", "nextjs"])
        ev = next(s for s in det["stacks"] if s["id"] == "sqlite")["evidence"]
        self.assertTrue(any(e["file"] == "package.json" and e.get("line") == 12 for e in ev), ev)
        md_ev = next(s for s in det["stacks"] if s["id"] == "markdown")["evidence"]
        self.assertTrue(any(e["file"] == "app/page.tsx" and e.get("line") == 1 for e in md_ev), md_ev)

    def test_astro_static_with_actions_and_rsync(self):
        det = audit.detect(FIX / "astro_static")
        self.assertTrue({"node", "astro", "hosting-config", "github-actions", "deploy-ssh"} <= ids(det), ids(det))
        self.assertNotIn("nextjs", ids(det))
        self.assertEqual(checklists(det), ["all", "static-astro", "vps", "github"])

    def test_aiogram_bot_with_docker(self):
        det = audit.detect(FIX / "aiogram_docker")
        self.assertTrue({"python", "aiogram", "docker", "sqlite", "payments"} <= ids(det), ids(det))
        self.assertNotIn("node", ids(det))
        self.assertEqual(checklists(det), ["all", "python-backend", "telegram", "docker", "payments"])
        ev = next(s for s in det["stacks"] if s["id"] == "aiogram")["evidence"]
        self.assertTrue(any(e["file"] == "requirements.txt" and e.get("line") == 2 for e in ev), ev)

    def test_fastapi_with_anthropic(self):
        det = audit.detect(FIX / "fastapi_anthropic")
        self.assertTrue({"python", "fastapi", "llm"} <= ids(det), ids(det))
        # content-type = "text/markdown" в pyproject не значит, что проект рендерит markdown
        self.assertNotIn("markdown", ids(det))
        self.assertNotIn("uploads", ids(det))
        self.assertEqual(checklists(det), ["all", "python-backend", "llm"])

    def test_static_html_mini_app_web_serial(self):
        det = audit.detect(FIX / "static_tma_serial")
        self.assertTrue({"static-html", "telegram-mini-app", "web-serial"} <= ids(det), ids(det))
        self.assertNotIn("payments", ids(det))
        self.assertEqual(checklists(det), ["all", "static-astro", "telegram", "web-serial"])

    def test_every_stack_has_evidence_and_hint(self):
        for name in ("next_sqlite_marked", "astro_static", "aiogram_docker", "fastapi_anthropic", "static_tma_serial"):
            for s in audit.detect(FIX / name)["stacks"]:
                self.assertTrue(s["evidence"], (name, s["id"]))
                self.assertTrue(s["hint"], (name, s["id"]))
                self.assertNotIn("—", s["hint"])

    def test_detect_cli_json_on_cyrillic_path(self):
        tmp = Path(tempfile.mkdtemp(prefix="ssaudit-"))
        try:
            proj = tmp / "Проект с пробелом" / "мой бот"
            shutil.copytree(FIX / "aiogram_docker", proj)
            out = tmp / "отчёт" / "detect.json"
            cp = subprocess.run([sys.executable, str(AUDIT), "detect", str(proj), "--json", "--out", str(out)],
                                capture_output=True, text=True, encoding="utf-8", timeout=60)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            d = json.loads(cp.stdout)
            self.assertIn("aiogram", ids(d))
            self.assertIn("мой бот", d["target"])
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["target"], d["target"])
            cp = subprocess.run([sys.executable, str(AUDIT), "detect", str(proj)],
                                capture_output=True, text=True, encoding="utf-8", timeout=60)
            self.assertEqual(cp.returncode, 0)
            self.assertIn("references/checklists/telegram.md", cp.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_detect_missing_folder(self):
        cp = subprocess.run([sys.executable, str(AUDIT), "detect", str(FIX / "нет такой папки")],
                            capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(cp.returncode, 3)


class HelperTests(unittest.TestCase):
    def test_slugify(self):
        self.assertEqual(audit.slugify("Мой сайт_2"), "moy-sayt-2")
        self.assertEqual(audit.slugify("example_com"), "example-com")
        self.assertEqual(audit.slugify("ВИДЕО FLIPPER ZERO"), "video-flipper-zero")
        self.assertEqual(audit.slugify("!!!"), "project")

    def test_norm_domain(self):
        self.assertEqual(audit.norm_domain("https://Example.com/path?x=1"), "example.com")
        self.assertEqual(audit.norm_domain("example.com:8443"), "example.com")
        self.assertEqual(audit.norm_domain("пример.рф"), "пример.рф")
        self.assertEqual(audit.norm_domain("1.2.3.4"), "1.2.3.4")
        self.assertIsNone(audit.norm_domain("not a domain"))
        self.assertIsNone(audit.norm_domain("localhost"))

    def test_norm_url_accepts_local_dev_hosts(self):
        self.assertEqual(audit.norm_url("example.com"), ("https://example.com", None))
        self.assertEqual(audit.norm_url("http://localhost:8000")[0], "http://localhost:8000")
        self.assertEqual(audit.norm_url("http://[::1]:3000")[0], "http://[::1]:3000")
        self.assertTrue(audit.is_local_host(audit.url_host("http://127.0.0.1:5000/x")))
        self.assertFalse(audit.is_local_host(audit.url_host("https://example.com")))
        self.assertIsNone(audit.norm_url("ftp://example.com")[0])
        self.assertIsNone(audit.norm_url("bad host")[0])

    def test_scrub_masks_raw_secret_only(self):
        raw = "sk-ant-api03-" + "Q" * 95
        text, n = audit.scrub(f'const k = "{raw}"')
        self.assertEqual(n, 1)
        self.assertNotIn(raw, text)
        self.assertIn("sk-a…(108 симв.)", text)
        already = "sk-a…(108 симв.)"
        self.assertEqual(audit.scrub(already), (already, 0))
        self.assertEqual(audit.scrub("обычный текст без секретов")[1], 0)

    def test_finding_key(self):
        self.assertEqual(audit.finding_key({"tool": "scan_code", "rule": "r", "file": "a\\b.ts", "line": 3}),
                         "scan_code:r:a/b.ts")
        self.assertEqual(audit.finding_key({"tool": "scan_live", "rule": "r", "url": "https://x/"}),
                         "scan_live:r:https://x/")


class CliBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ssaudit-"))
        self.data = self.tmp / "данные аудита"
        self.proj = self.tmp / "Мои проекты" / "мой сайт"
        shutil.copytree(FIX / "next_sqlite_marked", self.proj)
        self.argv_log = self.tmp / "argv.jsonl"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cli(self, *args, variant="a", scanners=FAKE, extra_env=None, timeout=120, subproc=False):
        """audit.py с временным DATA и поддельными сканерами. По умолчанию в этом же процессе (быстрее:
        запуск Python на Windows с антивирусом стоит секунду), subproc=True: отдельный процесс, как из консоли."""
        env = {"SITE_SECURITY_DATA_DIR": str(self.data), "SITE_SECURITY_SCANNERS_DIR": str(scanners),
               "FAKE_SCAN_VARIANT": variant, "FAKE_SCAN_ARGV_LOG": str(self.argv_log), "PYTHONUTF8": "1"}
        if extra_env:
            env.update(extra_env)
        args = [str(a) for a in args]
        if subproc:
            full = os.environ.copy()
            full.pop("SITE_SECURITY_TIMEOUT", None)
            full.update(env)
            return subprocess.run([sys.executable, str(AUDIT), *args], capture_output=True, text=True,
                                  encoding="utf-8", env=full, timeout=timeout)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env):
            if "SITE_SECURITY_TIMEOUT" not in env:
                os.environ.pop("SITE_SECURITY_TIMEOUT", None)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = audit.main(args)
                except SystemExit as e:
                    code = e.code if isinstance(e.code, int) else 3
        return subprocess.CompletedProcess(args, code, out.getvalue(), err.getvalue())

    def run_json(self, *args, expect=None, **kw):
        cp = self.cli(*args, "--json", **kw)
        if expect is not None:
            self.assertEqual(cp.returncode, expect, cp.stdout[-2000:] + cp.stderr[-2000:])
        return json.loads(cp.stdout)

    def journal(self):
        p = self.data / "journal.jsonl"
        if not p.exists():
            return []
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]

    def argv_of(self, tool):
        p = Path(f"{self.argv_log}.{tool}")
        if not p.exists():
            return None
        rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
        return rows[-1]["argv"] if rows else None

    def clear_argv(self):
        for p in self.argv_log.parent.glob(self.argv_log.name + ".*"):
            p.unlink()


class RunTests(CliBase):
    def test_two_audits_report_journal_and_diff(self):
        s1 = self.run_json("run", self.proj, "--url", "https://example.com", expect=1)
        out1 = Path(s1["out"])
        self.assertTrue(audit.inside(out1, self.data / "audits" / "moy-sayt"), out1)
        self.assertFalse(audit.inside(out1, self.proj))
        self.assertTrue((out1 / "report.md").is_file())
        self.assertTrue((out1 / "summary.json").is_file())
        self.assertTrue((out1 / "scan_code.json").is_file())
        states = {r["tool"]: r["state"] for r in s1["runs"]}
        self.assertEqual(states, {"scan_code": "ok", "scan_deps": "not_checked", "scan_live": "ok"})
        self.assertEqual(s1["counts"], {"P0": 1, "P1": 1, "P2": 5, "INFO": 2})
        self.assertEqual(s1["exit_code"], 1)
        self.assertIn("nextjs", s1["stacks"])
        self.assertEqual([c["name"] for c in s1["checklists"]], ["all", "nextjs"])
        self.assertIsNone(s1["diff"])

        md = (out1 / "report.md").read_text(encoding="utf-8")
        for needle in ("# Аудит безопасности: moy-sayt", "## Счётчики", "| scan_code | готово | 1 | 1 | 4 | 1 |",
                       "НЕ ПРОВЕРЕНО: нет lock-файла", "## P0: прямая утечка", "**secret-in-code** (scan_code), `lib/config.ts:3`",
                       "Исправление: Убери ключ из кода", "**target-blank-noopener** (scan_code): 4 шт.", "и ещё 1",
                       "## INFO: справка (2)", "## Что не проверено", "не проверено: зависимости, потому что нет lock-файла",
                       "## Ручная проверка", "`references/checklists/nextjs.md`: nextjs", "не видят логику авторизации",
                       "Прошлых аудитов этого проекта в журнале нет", "**sqlite** (`package.json:12`)"):
            self.assertIn(needle, md)
        self.assertNotIn("—", md)
        self.assertEqual(json.loads((out1 / "summary.json").read_text(encoding="utf-8"))["counts"], s1["counts"])

        j = self.journal()
        self.assertEqual(len(j), 1)
        e = j[0]
        self.assertEqual(e["slug"], "moy-sayt")
        self.assertEqual(e["project"], audit.apath(self.proj).as_posix())
        self.assertEqual(e["url"], "https://example.com")
        self.assertIn("nextjs", e["stacks"])
        self.assertEqual(e["counts"]["P0"], 1)
        self.assertIn("scan_code:secret-in-code:lib/config.ts", e["keys"])
        self.assertIn("scan_live:missing-csp:https://example.com/", e["keys"])
        self.assertNotIn("scan_code:big-file-skipped:public/video.mp4", e["keys"])  # INFO в ключи не идёт

        s2 = self.run_json("run", self.proj, "--url", "https://example.com", variant="b", expect=4)
        self.assertIn("P1", s2["verdict"])  # P0 исправлен, но P1 остались: выпуск не разрешён
        out2 = Path(s2["out"])
        self.assertNotEqual(out1, out2)
        d = s2["diff"]
        self.assertEqual([x["key"] for x in d["new"]], ["scan_code:cookie-without-httponly:app/api/login/route.ts"])
        self.assertEqual([x["key"] for x in d["fixed"]], ["scan_code:secret-in-code:lib/config.ts"])
        self.assertEqual(d["fixed"][0]["level"], "P0")
        self.assertEqual(d["compared_tools"], ["scan_code", "scan_live"])
        md2 = (out2 / "report.md").read_text(encoding="utf-8")
        self.assertIn("## Изменения с прошлого аудита (", md2)
        self.assertIn("### Новые находки, регресс (1)", md2)
        self.assertIn("P1 `scan_code:cookie-without-httponly:app/api/login/route.ts`", md2)
        self.assertIn("### Исчезли, исправлено (1)", md2)
        self.assertIn("P0 `scan_code:secret-in-code:lib/config.ts`", md2)
        self.assertEqual(len(self.journal()), 2)

        cp = self.cli("history", self.proj)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("P0 1", cp.stdout)
        self.assertIn("P0 0", cp.stdout)
        self.assertIn("(2)", cp.stdout)
        h = json.loads(self.cli("history", self.proj, "--json").stdout)
        self.assertEqual(len(h["audits"]), 2)
        h = json.loads(self.cli("history", "example.com", "--json", "--limit", "1").stdout)
        self.assertEqual(len(h["audits"]), 1)

    def test_live_skipped_second_time_is_not_counted_as_fixed(self):
        self.run_json("run", self.proj, "--url", "https://example.com", expect=1)
        s2 = self.run_json("run", self.proj, "--url", "https://example.com", "--no-live", expect=1)
        d = s2["diff"]
        self.assertEqual(d["fixed"], [])
        self.assertEqual(d["new"], [])
        self.assertIn("scan_live", [x["tool"] for x in d["not_compared"]])
        live = next(r for r in s2["runs"] if r["tool"] == "scan_live")
        self.assertEqual((live["state"], live["reason"]), ("skipped", "пропущено флагом --no-live"))

    def test_changed_site_address_is_not_regression(self):
        self.run_json("run", self.proj, "--url", "https://example.com", expect=1)
        s2 = self.run_json("run", self.proj, "--url", "https://staging.example.com", expect=1)
        d = s2["diff"]
        self.assertEqual(d["url_changed"], {"prev": "https://example.com", "now": "https://staging.example.com"})
        self.assertFalse([x for x in d["new"] + d["fixed"] if x["key"].startswith("scan_live:")], d)
        md = (Path(s2["out"]) / "report.md").read_text(encoding="utf-8")
        self.assertIn("Адрес сайта сменился", md)

    def test_local_url_needs_no_sites_entry(self):
        s = self.run_json("run", self.proj, "--url", "http://localhost:8000", expect=1)
        self.assertFalse([n for n in s["notes"] if "sites.json" in n], s["notes"])
        s = self.run_json("run", self.proj, "--url", "https://example.com", expect=1)
        self.assertTrue([n for n in s["notes"] if "без --owner-confirmed" in n], s["notes"])

    def test_flags_passed_to_scanners(self):
        s = self.run_json("run", self.proj, "--url", "https://example.com", "--no-history", "--offline", expect=1)
        code_argv = self.argv_of("scan_code")
        self.assertIn("--no-history", code_argv)
        self.assertIn("--offline", code_argv)
        self.assertIn("--json", code_argv)
        self.assertEqual(Path(code_argv[code_argv.index("--out") + 1]).name, "scan_code.json")
        self.assertEqual(Path(code_argv[0]), audit.apath(self.proj))
        self.assertIn("--offline", self.argv_of("scan_deps"))
        self.assertIsNone(self.argv_of("scan_live"))
        live = next(r for r in s["runs"] if r["tool"] == "scan_live")
        self.assertEqual(live["state"], "skipped")
        self.assertIn("--offline", live["reason"])
        self.assertEqual(s["flags"], ["--no-history", "--offline"])

        self.clear_argv()
        s = self.run_json("run", self.proj, "--url", "example.com", "--owner-confirmed", "--no-deps", expect=1)
        live_argv = self.argv_of("scan_live")
        self.assertEqual(live_argv[live_argv.index("--url") + 1], "https://example.com")
        self.assertIn("--owner-confirmed", live_argv)
        self.assertEqual(Path(live_argv[live_argv.index("--project") + 1]), audit.apath(self.proj))
        self.assertIsNone(self.argv_of("scan_deps"))
        deps = next(r for r in s["runs"] if r["tool"] == "scan_deps")
        self.assertEqual((deps["state"], deps["reason"]), ("skipped", "пропущено флагом --no-deps"))
        self.assertNotIn("--no-history", self.argv_of("scan_code"))

        # --admin-path уходит в scan_live, а в флагах сводки и журнала остаётся без значения
        self.clear_argv()
        s = self.run_json("run", self.proj, "--url", "example.com", "--owner-confirmed", "--admin-path", "/hidden-door-42",
                          expect=1)
        live_argv = self.argv_of("scan_live")
        self.assertEqual(live_argv[live_argv.index("--admin-path") + 1], "/hidden-door-42")
        self.assertIn("--admin-path", s["flags"])
        self.assertNotIn("hidden-door-42", json.dumps(s["flags"]) + json.dumps(self.journal()[-1].get("flags", [])))

    def test_no_scanners_at_all_exit_3(self):
        empty = self.tmp / "пустая папка сканеров"
        empty.mkdir()
        s = self.run_json("run", self.proj, "--url", "https://example.com", scanners=empty, expect=3)
        self.assertEqual({r["state"] for r in s["runs"]}, {"missing"})
        md = (Path(s["out"]) / "report.md").read_text(encoding="utf-8")
        self.assertIn("скрипта scan_code.py ещё нет", md)
        self.assertIn("ни одна проверка не отработала", md)
        self.assertIn("## Ручная проверка", md)  # чек-листы нужны и без сканеров

    def test_some_scanners_missing(self):
        part = self.tmp / "сканеры"
        part.mkdir()
        for name in ("_fake.py", "scan_code.py"):
            shutil.copy(FAKE / name, part / name)
        s = self.run_json("run", self.proj, scanners=part, expect=1)
        states = {r["tool"]: r["state"] for r in s["runs"]}
        self.assertEqual(states, {"scan_code": "ok", "scan_deps": "missing", "scan_live": "skipped"})
        live = next(r for r in s["runs"] if r["tool"] == "scan_live")
        self.assertEqual(live["reason"], "не указан --url")

    def test_crash_and_timeout(self):
        bad = self.tmp / "плохие сканеры"
        bad.mkdir()
        (bad / "scan_code.py").write_text("raise RuntimeError('сканер упал')\n", encoding="utf-8")
        (bad / "scan_deps.py").write_text("import time\ntime.sleep(60)\n", encoding="utf-8")
        t0 = time.monotonic()
        s = self.run_json("run", self.proj, scanners=bad, extra_env={"SITE_SECURITY_TIMEOUT": "2"}, expect=3)
        self.assertLess(time.monotonic() - t0, 45)
        runs = {r["tool"]: r for r in s["runs"]}
        self.assertEqual(runs["scan_code"]["state"], "error")
        self.assertIn("RuntimeError", runs["scan_code"]["reason"])
        self.assertEqual(runs["scan_deps"]["state"], "timeout")
        self.assertIn("таймаут 2 с", runs["scan_deps"]["reason"])

    def test_raw_secret_from_scanner_is_masked(self):
        s = self.run_json("run", self.proj, variant="leak", expect=1)
        out = Path(s["out"])
        for f in (out / "summary.json", out / "report.md", out / "scan_code.json", out / "logs" / "scan_code.stdout.txt"):
            self.assertNotIn(FAKE_KEY, f.read_text(encoding="utf-8"), f)
        self.assertIn("sk-a…(", (out / "report.md").read_text(encoding="utf-8"))
        self.assertTrue(any("напечатал секрет целиком" in n for n in s["notes"]), s["notes"])

    def test_project_folder_untouched(self):
        before = snapshot(self.proj)
        self.cli("run", self.proj, "--url", "https://example.com")
        self.cli("detect", self.proj)
        self.assertEqual(snapshot(self.proj), before)

    def test_out_option_and_text_output(self):
        out = self.tmp / "отчёт с пробелом"
        cp = self.cli("run", self.proj, "--out", out, subproc=True)
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertTrue((out / "report.md").is_file())
        self.assertIn("есть P0, выкладывать нельзя", cp.stdout)
        self.assertIn("secret-in-code (scan_code)", cp.stdout)
        self.assertIn("Ручная проверка (обязательно)", cp.stdout)

    def test_url_only(self):
        s = self.run_json("run", "--url", "https://example.com", expect=0)
        self.assertEqual(s["slug"], "example-com")
        runs = {r["tool"]: r for r in s["runs"]}
        self.assertEqual(runs["scan_live"]["state"], "ok")
        self.assertEqual(runs["scan_code"]["reason"], "не указана папка проекта")
        self.assertEqual(self.journal()[-1]["project"], None)

    def test_history_of_unknown_or_removed_folder(self):
        cp = self.cli("history", self.tmp / "удалённая папка")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("Аудитов в журнале нет", cp.stdout)
        self.assertEqual(self.cli("history", "not a domain").returncode, 3)

    def test_bad_arguments_exit_3(self):
        self.assertEqual(self.cli("run").returncode, 3)
        self.assertEqual(self.cli("run", self.proj, "--url", "ftp://example.com").returncode, 3)
        self.assertEqual(self.cli("run", self.tmp / "нет папки").returncode, 3)
        self.assertEqual(self.cli("bogus").returncode, 3)
        self.assertEqual(self.cli(subproc=True).returncode, 3)


class SitesTests(CliBase):
    @unittest.skipUnless(os.name == "posix", "права 600/700 только на Linux и macOS")
    def test_data_is_private(self):
        self.data.mkdir(parents=True)
        self.data.chmod(0o755)
        cp = self.cli("sites", "add", "example.com", subproc=True)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(self.data.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.data / "sites.json").stat().st_mode & 0o777, 0o600)

    def test_add_list_remove(self):
        cp = self.cli("sites", "add", "https://Example.com/about", "--project", self.proj, "--note", "главный",
                      subproc=True)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        raw = json.loads((self.data / "sites.json").read_text(encoding="utf-8"))
        self.assertEqual(len(raw["sites"]), 1)
        site = raw["sites"][0]
        self.assertEqual(site["domain"], "example.com")
        self.assertEqual(site["project"], audit.apath(self.proj).as_posix())
        self.assertEqual(site["note"], "главный")
        with mock.patch.dict(os.environ, {"SITE_SECURITY_DATA_DIR": str(self.data)}):
            from _common import load_sites
            self.assertEqual([x["domain"] for x in load_sites()], ["example.com"])
            self.assertEqual([x["domain"] for x in audit.sites_load_safe()], ["example.com"])

        cp = self.cli("sites", "add", "example.com", "--note", "новая заметка")
        self.assertIn("обновлён", cp.stdout)
        raw = json.loads((self.data / "sites.json").read_text(encoding="utf-8"))
        self.assertEqual(len(raw["sites"]), 1)
        self.assertEqual(raw["sites"][0]["note"], "новая заметка")
        self.assertEqual(raw["sites"][0]["project"], audit.apath(self.proj).as_posix())

        self.assertEqual(self.cli("sites", "add", "пример.рф").returncode, 0)
        lst = json.loads(self.cli("sites", "list", "--json").stdout)
        self.assertEqual([x["domain"] for x in lst["sites"]], ["example.com", "пример.рф"])
        cp = self.cli("sites", "list")
        self.assertIn("пример.рф", cp.stdout)

        self.assertEqual(self.cli("sites", "remove", "EXAMPLE.COM").returncode, 0)
        lst = json.loads(self.cli("sites", "list", "--json").stdout)
        self.assertEqual([x["domain"] for x in lst["sites"]], ["пример.рф"])
        self.assertEqual(self.cli("sites", "remove", "nope.com").returncode, 3)
        self.assertEqual(self.cli("sites", "add", "not a domain").returncode, 3)

    def test_broken_sites_json_is_not_overwritten(self):
        self.data.mkdir(parents=True)
        p = self.data / "sites.json"
        p.write_text("{сломано", encoding="utf-8")
        self.assertEqual(self.cli("sites", "add", "example.com").returncode, 3)
        self.assertEqual(p.read_text(encoding="utf-8"), "{сломано")

    def test_run_suggests_url_from_sites(self):
        self.cli("sites", "add", "example.com", "--project", self.proj)
        s = self.run_json("run", self.proj, expect=1)
        self.assertTrue(any("--url https://example.com" in n for n in s["notes"]), s["notes"])


class AllTests(CliBase):
    def test_all_runs_every_site(self):
        self.cli("sites", "add", "example.com", "--project", self.proj)
        self.cli("sites", "add", "second.example", "--project", self.tmp / "нет такой папки")
        d = self.run_json("all", "--no-live", expect=1)
        by = {x["domain"]: x for x in d["sites"]}
        self.assertEqual(by["example.com"]["exit_code"], 1)
        self.assertTrue(Path(by["example.com"]["report"]).is_file())
        self.assertIn("scan_live", by["example.com"]["not_checked"])
        self.assertEqual(by["second.example"]["exit_code"], 3)
        self.assertIn("живая проверка выключена", by["second.example"]["error"])
        self.assertEqual(d["counts"]["P0"], 1)

        cp = self.cli("all", subproc=True)
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn("Сводка по своим сайтам (2)", cp.stdout)
        self.assertIn("second.example", cp.stdout)
        # у второго сайта нет папки, но живая проверка разрешена: идёт одна она
        self.assertIn("https://second.example", self.argv_of("scan_live"))

    def test_all_with_empty_list(self):
        self.assertEqual(self.cli("all").returncode, 3)


class ReleaseGateTests(unittest.TestCase):
    def test_release_code(self):
        rc = audit.release_code
        self.assertEqual(rc({"P0": 1, "P1": 0}, True), 1)
        self.assertEqual(rc({"P0": 0, "P1": 0}, False), 3)
        self.assertEqual(rc({"P0": 0, "P1": 2}, True), 4)
        self.assertEqual(rc({"P0": 0, "P1": 0}, True, ["server-action-no-auth"]), 4)
        self.assertEqual(rc({"P0": 0, "P1": 0, "P2": 5}, True), 0)
        self.assertIn("route-handler-no-auth", audit.REVIEW_RULES)


class MergeTests(CliBase):
    def test_merge_reports(self):
        s1 = self.run_json("run", self.proj, "--no-live", expect=1)
        code_json = Path(s1["out"]) / "scan_code.json"
        server = self.tmp / "server_audit.json"
        server.write_text(json.dumps({
            "tool": "server_audit", "status": "findings",
            "findings": [{"rule": "ssh-password-auth", "level": "P1", "host": "vps1",
                          "evidence": "PasswordAuthentication yes", "fix": "Выключи вход по паролю."}],
            "notes": ["не проверено: firewall, потому что нет вывода ufw"]}, ensure_ascii=False), encoding="utf-8")
        broken = self.tmp / "broken.json"
        broken.write_text("не json", encoding="utf-8")
        out = self.tmp / "свод"
        s = self.run_json("merge", code_json, server, broken, "--out", out, "--project", self.proj, expect=1)
        runs = {r["tool"]: r for r in s["runs"]}
        self.assertEqual(runs["scan_code"]["state"], "ok")
        self.assertEqual(runs["server_audit"]["state"], "ok")
        self.assertEqual(runs["broken"]["state"], "error")
        self.assertIn("nextjs", s["stacks"])
        md = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("**ssh-password-auth** (server_audit), `vps1`", md)
        self.assertIn("server_audit: не проверено: firewall", md)
        self.assertIn("## Изменения с прошлого аудита (", md)  # сравнение с run выше
        self.assertEqual(self.journal()[-1]["mode"], "merge")
        n = len(self.journal())
        self.run_json("merge", server, "--out", self.tmp / "свод2", "--project", self.proj, "--no-journal", expect=4)
        self.assertEqual(len(self.journal()), n)

    def test_merge_nothing_readable_exit_3(self):
        broken = self.tmp / "broken.json"
        broken.write_text("{", encoding="utf-8")
        s = self.run_json("merge", broken, "--out", self.tmp / "свод", expect=3)
        self.assertEqual(s["exit_code"], 3)


class ServerMergeTests(CliBase):
    """Режим «сервер»: server_audit.sh -> server_audit_parse.py -> audit.py merge (пункт 6 ревью)."""

    def setUp(self):
        super().setUp()
        import server_audit_parse
        text = (HERE / "fixtures" / "server_audit" / "sample_report.txt").read_text(encoding="utf-8")
        self.rep = server_audit_parse.build_report(text, "server.txt").to_dict()
        self.audit_dir = self.tmp / "audits" / "server-main" / "2026-10-06_1200"
        self.audit_dir.mkdir(parents=True)
        self.server_json = self.audit_dir / "server_audit.json"
        self.server_json.write_text(json.dumps(self.rep, ensure_ascii=False, indent=1), encoding="utf-8")
        # ключ журнала сервера: папки нет и создавать её не нужно
        self.server_key = self.tmp / "данные" / "servers" / "main"

    def merge(self, *files, expect=None, extra=()):
        return self.run_json("merge", *files, "--out", self.audit_dir, "--project", self.server_key, *extra,
                             expect=expect)

    def test_repeated_merge_into_same_folder_does_not_double(self):
        s1 = self.merge(self.server_json, expect=1)
        self.assertEqual(s1["counts"], self.rep["counts"])
        self.assertEqual(len(s1["findings"]), len(self.rep["findings"]))
        self.assertTrue((self.audit_dir / "summary.json").is_file())
        detect_json = self.audit_dir / "detect.json"
        detect_json.write_text(json.dumps({"tool": "detect", "stacks": [], "checklists": []}), encoding="utf-8")
        other = self.audit_dir / "заметки.json"
        other.write_text(json.dumps({"comment": "не отчёт"}, ensure_ascii=False), encoding="utf-8")

        # как merge "$D"/*.json: в списке уже есть summary.json прошлого merge, detect.json и чужой JSON
        files = sorted(self.audit_dir.glob("*.json"))
        self.assertIn(self.audit_dir / "summary.json", files)
        s2 = self.merge(*files, expect=1)
        self.assertEqual(s2["counts"], s1["counts"])
        self.assertEqual(len(s2["findings"]), len(s1["findings"]))
        self.assertEqual([r["tool"] for r in s2["runs"]], ["server_audit"])
        skipped = [n for n in s2["notes"] if "пропущены JSON" in n]
        self.assertEqual(len(skipped), 1, s2["notes"])
        for name in ("summary.json", "detect.json", "заметки.json"):
            self.assertIn(name, skipped[0])
        self.assertIn("сводка audit.py", skipped[0])
        self.assertIn("нет findings", skipped[0])
        self.assertIn("нет tool и findings", skipped[0])

        # третий раз шаблоном, который не раскрыла оболочка (PowerShell): результат тот же
        s3 = self.merge(str(self.audit_dir / "*.json"), expect=1)
        self.assertEqual(s3["counts"], s1["counts"])
        self.assertEqual([r["tool"] for r in s3["runs"]], ["server_audit"])

        # журнал и сравнение работают по пути сервера, хотя папки нет
        self.assertFalse(self.server_key.exists())
        j = self.journal()
        self.assertEqual(len(j), 3)
        self.assertEqual({e["project"] for e in j}, {audit.apath(self.server_key).as_posix()})
        self.assertEqual((s3["diff"]["new"], s3["diff"]["fixed"]), ([], []))
        self.assertEqual(s3["diff"]["compared_tools"], ["server_audit"])
        h = json.loads(self.cli("history", self.server_key, "--json").stdout)
        self.assertEqual(len(h["audits"]), 3)
        self.assertTrue(any("путь служит только ключом журнала" in n for n in s3["notes"]), s3["notes"])
        md = (self.audit_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn("### Новые находки, регресс (0)", md)
        self.assertNotIn("\u2014", md)

    def test_duplicate_findings_from_two_files_counted_once(self):
        copy = self.tmp / "копия" / "server_audit.json"
        copy.parent.mkdir()
        shutil.copy(self.server_json, copy)
        s = self.merge(self.server_json, copy, self.server_json, expect=1)
        self.assertEqual(s["counts"], self.rep["counts"])
        self.assertEqual(sum(sum((r["counts"] or {}).values()) for r in s["runs"]), len(self.rep["findings"]))
        notes = [n for n in s["notes"] if "повторов отброшено" in n]
        self.assertEqual(len(notes), 1, s["notes"])
        self.assertIn(f"отброшено: {len(self.rep['findings'])}", notes[0])
        self.assertEqual(len(s["runs"]), 2)  # один и тот же путь дважды берётся один раз

    def test_same_rule_on_two_servers_is_not_deduplicated(self):
        other = json.loads(json.dumps(self.rep))
        for f in other["findings"]:
            f["host"] = "vps-spb-2"
        other_json = self.tmp / "server_audit_spb.json"
        other_json.write_text(json.dumps(other, ensure_ascii=False), encoding="utf-8")
        s = self.merge(self.server_json, other_json, extra=("--no-journal",), expect=1)
        self.assertEqual(len(s["findings"]), 2 * len(self.rep["findings"]))
        self.assertFalse([n for n in s["notes"] if "повторов отброшено" in n], s["notes"])

    def test_dedupe_key(self):
        a = {"tool": "scan_code", "rule": "r", "file": "a\\b.ts", "line": 3, "evidence": "x"}
        self.assertEqual(audit.dedupe_key(a), audit.dedupe_key(dict(a, file="a/b.ts", fix="другой текст")))
        for change in ({"line": 4}, {"evidence": "y"}, {"rule": "q"}, {"tool": "scan_live"}, {"host": "h"}):
            self.assertNotEqual(audit.dedupe_key(a), audit.dedupe_key(dict(a, **change)), change)
        u = {"tool": "scan_live", "rule": "r", "url": "https://x/a"}
        self.assertNotEqual(audit.dedupe_key(u), audit.dedupe_key(dict(u, url="https://x/b")))

    def test_vps_and_docker_checklists_for_server_audit(self):
        self.assertTrue(any(f["rule"].startswith("docker-") for f in self.rep["findings"]))
        s = self.merge(self.server_json, expect=1)
        names = [c["name"] for c in s["checklists"]]
        self.assertEqual(names, ["all", "vps", "docker"])
        md = (self.audit_dir / "report.md").read_text(encoding="utf-8")
        manual = md.split("## Ручная проверка", 1)[1].split("## Файлы", 1)[0]
        self.assertIn("`references/checklists/vps.md`: отчёт server_audit", manual)
        self.assertIn("`references/checklists/docker.md`: находки docker в server_audit", manual)
        self.assertIn("после «да» автора", manual)
        cp = self.cli("merge", self.server_json, "--out", self.tmp / "текст", "--no-journal")
        self.assertIn("references/checklists/vps.md", cp.stdout)

        # без докер-находок только vps.md
        no_docker = dict(self.rep, findings=[f for f in self.rep["findings"] if not f["rule"].startswith("docker")])
        p = self.tmp / "server_audit_nodocker.json"
        p.write_text(json.dumps(no_docker, ensure_ascii=False), encoding="utf-8")
        s = self.run_json("merge", p, "--out", self.tmp / "свод2", "--no-journal", expect=1)
        self.assertEqual([c["name"] for c in s["checklists"]], ["all", "vps"])

        # обычный аудит проекта без отчёта сервера: vps.md не добавляется
        s = self.run_json("run", self.proj, "--no-live", expect=1)
        self.assertNotIn("vps", [c["name"] for c in s["checklists"]])

    def test_server_checklists_keep_detect_list_and_order(self):
        det = audit.checklists_for(["nextjs", "docker"])
        before = json.loads(json.dumps(det))
        runs = [{"tool": "server_audit", "report": {"tool": "server_audit", "findings": []}}]
        out = audit.server_checklists(det, runs, [{"tool": "server_audit", "rule": "docker-root-user"}])
        self.assertEqual([c["name"] for c in out], ["all", "nextjs", "vps", "docker"])
        self.assertEqual(next(c for c in out if c["name"] == "docker")["because"],
                         ["docker", "находки docker в server_audit"])
        self.assertTrue(all(c["exists"] for c in out))
        self.assertEqual(det, before)
        self.assertIs(audit.server_checklists(det, [{"tool": "scan_code"}], []), det)

    def test_manual_md_is_referenced_and_kept(self):
        s = self.merge(self.server_json, expect=1)
        self.assertIsNone(s["manual"])
        md = (self.audit_dir / "report.md").read_text(encoding="utf-8")
        self.assertNotIn("Итоги ручной проверки: manual.md", md)
        self.assertIn("Итоги писать в manual.md", md)
        manual = self.audit_dir / "manual.md"
        text = "# Ручная проверка: итоги\n\n- VPS-24: выполнено\n"
        manual.write_bytes(text.encode("utf-8"))
        stamp = manual.stat().st_mtime_ns

        s = self.merge(*sorted(self.audit_dir.glob("*.json")), expect=1)
        self.assertEqual(s["manual"], "manual.md")
        md = (self.audit_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn("- Итоги ручной проверки: manual.md", md)
        manual_part = md.split("## Ручная проверка", 1)[1]
        self.assertTrue(manual_part.lstrip("\n").startswith("Итоги ручной проверки: manual.md"), manual_part[:200])
        self.assertIn("`manual.md`: итоги ручной проверки", md)
        self.assertEqual(manual.read_bytes(), text.encode("utf-8"))
        self.assertEqual(manual.stat().st_mtime_ns, stamp)
        self.assertNotIn("manual.md", [Path(r["json"]).name for r in s["runs"]])

        # run в папку с manual.md тоже его не трогает и ссылается на него
        out = self.tmp / "аудит проекта"
        out.mkdir()
        (out / "manual.md").write_text("итоги", encoding="utf-8")
        cp = self.cli("run", self.proj, "--no-live", "--out", out)
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn("Итоги ручной проверки:", cp.stdout)
        self.assertIn("Итоги ручной проверки: manual.md", (out / "report.md").read_text(encoding="utf-8"))
        self.assertEqual((out / "manual.md").read_text(encoding="utf-8"), "итоги")

    def test_project_path_that_is_a_file_is_rejected(self):
        cp = self.cli("merge", self.server_json, "--out", self.tmp / "свод", "--project", self.server_json)
        self.assertEqual(cp.returncode, 3)
        self.assertIn("указывает на файл", cp.stderr)

    def test_merge_without_key_suggests_server_path(self):
        s = self.run_json("merge", self.server_json, "--out", self.tmp / "свод", expect=1)
        note = next(n for n in s["notes"] if "журнал не дописан" in n)
        self.assertIn("servers/<имя>", note)
        self.assertEqual(self.journal(), [])

    def test_only_non_scanner_json_gives_exit_3(self):
        s1 = self.merge(self.server_json, expect=1)
        s = self.run_json("merge", Path(s1["out"]) / "summary.json", "--out", self.tmp / "свод", "--no-journal",
                          expect=3)
        self.assertEqual(s["runs"], [])
        md = (self.tmp / "свод" / "report.md").read_text(encoding="utf-8")
        self.assertIn("НЕ ПРОВЕРЕНО: всё, отчётов сканеров нет", md)
        self.assertNotIn("все проверки отработали", md)

    def test_unmatched_pattern_is_noted(self):
        s = self.run_json("merge", self.server_json, str(self.tmp / "нет" / "*.json"), "--out", self.tmp / "свод",
                          "--no-journal", expect=1)
        self.assertTrue(any("по шаблону" in n and "файлов нет" in n for n in s["notes"]), s["notes"])


class ScanCodeBuildNoteTests(unittest.TestCase):
    def test_build_note_does_not_ask_to_build(self):
        # сборка запускает код проекта и пишет в его папку: заметка сканера не должна советовать её без согласия
        src = (SCRIPTS / "scan_code.py").read_text(encoding="utf-8")
        self.assertNotIn("npm run build) и повтори", src)
        self.assertNotIn("пересобери и повтори", src)
        self.assertIn("сборки нет: сверка сборки с .env не выполнена; собрать проект можно только с согласия автора", src)

    def test_no_build_note_in_report(self):
        tmp = Path(tempfile.mkdtemp(prefix="ssaudit-"))
        try:
            proj = tmp / "проект"
            (proj / "src").mkdir(parents=True)
            (proj / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
            out = tmp / "scan_code.json"
            cp = subprocess.run([sys.executable, str(SCRIPTS / "scan_code.py"), str(proj), "--no-history", "--json",
                                 "--out", str(out)], capture_output=True, text=True, encoding="utf-8", timeout=120)
            self.assertIn(cp.returncode, (0, 1), cp.stderr)
            notes = json.loads(out.read_text(encoding="utf-8"))["notes"]
            self.assertTrue(any(n.startswith("сборки нет: сверка сборки с .env не выполнена; собрать проект можно "
                                             "только с согласия автора") for n in notes), notes)
            self.assertFalse([n for n in notes if "npm run build" in n], notes)
            self.assertEqual(sorted(p.name for p in proj.rglob("*")), ["a.ts", "src"])  # сканер ничего не собрал
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
