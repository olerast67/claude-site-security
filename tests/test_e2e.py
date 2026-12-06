# -*- coding: utf-8 -*-
"""Сквозная проверка навыка на синтетических проектах (tests/e2e_fixtures.py), не на сайтах автора.

1. vuln_site: audit.py run --offline --no-live; по manifest (одна запись на посаженную уязвимость)
   найдены все P0, общий recall не ниже 90%; уровень находки должен совпасть с ожидаемым.
2. clean_site: тот же стек, всё исправлено: нет P0 и P1, код выхода 0.
3. Ни в одном файле аудита (summary.json, report.md, JSON сканеров, логи) нет синтетического ключа целиком.
4. Живой сценарий: http.server на 127.0.0.1 над папкой, где лежат .env, .git/HEAD и source map;
   audit.py run --url http://127.0.0.1:<порт> --no-deps находит exposed-env-file, exposed-git-dir и source-map-exposed.

Сеть не нужна. Нужен git (без него тест пропускается). Живой сценарий идёт около минуты: scan_live держит
паузу 0.4 с между запросами. SITE_SECURITY_E2E_KEEP=1 оставляет фикстуры и отчёты во временной папке.
"""
import functools
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
AUDIT = SKILL / "scripts" / "audit.py"
sys.path.insert(0, str(HERE))

import e2e_fixtures  # noqa: E402

RECALL_MIN = 0.9
KEEP = os.environ.get("SITE_SECURITY_E2E_KEEP") == "1"


def _rm_readonly(func, path, _exc):
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def audit_env(data_dir):
    env = dict(os.environ, SITE_SECURITY_DATA_DIR=str(data_dir), PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    for k in ("SITE_SECURITY_SCANNERS_DIR", "SITE_SECURITY_TIMEOUT"):
        env.pop(k, None)
    return env


def run_audit(args, out, data_dir, timeout=900):
    """audit.py run ... --out <out>: (код выхода, summary, {сканер: его JSON}, stderr)."""
    cp = subprocess.run([sys.executable, str(AUDIT), "run", *map(str, args), "--out", str(out)],
                        capture_output=True, env=audit_env(data_dir), timeout=timeout)
    err = cp.stderr.decode("utf-8", "replace")
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    scanners = {}
    for tool in ("scan_code", "scan_deps", "scan_live"):
        p = out / f"{tool}.json"
        if p.exists():
            scanners[tool] = json.loads(p.read_text(encoding="utf-8"))
    return cp.returncode, summary, scanners, err


def scanner_findings(scanners):
    out = []
    for tool, rep in scanners.items():
        for f in rep.get("findings", []):
            g = dict(f)
            g.setdefault("tool", rep.get("tool") or tool)
            out.append(g)
    return out


def match(entry, findings):
    """Находка, которая закрывает запись manifest: тот же сканер и правило, путь (подстрока или целиком),
    пакет (для scan_deps). Уровень сверяется отдельно."""
    for f in findings:
        if f.get("tool") != entry["tool"] or f.get("rule") != entry["rule"]:
            continue
        where = str(f.get("file") or f.get("url") or "").replace("\\", "/")
        if entry.get("exact") and where != entry["file"]:
            continue
        if not entry.get("exact") and entry["file"] not in where:
            continue
        if entry.get("package") and f.get("package") != entry["package"]:
            continue
        return f
    return None


def describe(f):
    where = f.get("file") or f.get("url") or "-"
    line = f":{f['line']}" if f.get("line") else ""
    return f"{f['level']} {f.get('tool')}/{f['rule']} {where}{line}: {(f.get('evidence') or '')[:90]}"


@unittest.skipUnless(shutil.which("git"), "нет git: фикстурам нужна история коммитов")
class ProjectsE2E(unittest.TestCase):
    """vuln_site и clean_site через audit.py run --offline --no-live."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="ssec_e2e_"))
        cls.fx = e2e_fixtures.build(cls.tmp / "fx")
        cls.data = cls.tmp / "data"
        cls.out_vuln = cls.tmp / "out_vuln"
        cls.out_clean = cls.tmp / "out_clean"
        cls.vuln = run_audit([cls.fx["vuln"], "--offline", "--no-live"], cls.out_vuln, cls.data)
        cls.clean = run_audit([cls.fx["clean"], "--offline", "--no-live"], cls.out_clean, cls.data)

    @classmethod
    def tearDownClass(cls):
        if KEEP:
            print(f"\n[e2e] фикстуры и отчёты оставлены: {cls.tmp}", file=sys.stderr)
            return
        shutil.rmtree(cls.tmp, onerror=_rm_readonly)

    def _ran(self, res, name):
        code, summary, scanners, err = res
        states = {r["tool"]: r["state"] for r in summary["runs"]}
        for tool in ("scan_code", "scan_deps"):
            self.assertEqual(states.get(tool), "ok", f"{name}: {tool} {states.get(tool)}; {summary['notes'][:5]} {err[-500:]}")
            self.assertIn(tool, scanners, f"{name}: нет {tool}.json")
        return code, summary, scanners

    # ---- vuln_site
    def test_vuln_scanners_ran_and_p0_exit(self):
        code, summary, _ = self._ran(self.vuln, "vuln_site")
        self.assertEqual(code, 1, "на vuln_site есть P0: код выхода 1")
        self.assertEqual(summary["exit_code"], 1)
        self.assertGreater(summary["counts"]["P0"], 0)

    def test_vuln_recall_by_manifest(self):
        _code, summary, scanners = self._ran(self.vuln, "vuln_site")
        findings = scanner_findings(scanners)
        manifest = json.loads((self.fx["base"] / "manifest.json").read_text(encoding="utf-8"))["vuln_site"]
        found, missed, wrong_level = [], [], []
        for e in manifest:
            f = match(e, findings)
            if f is None:
                missed.append(e)
            elif f["level"] != e["level"]:
                wrong_level.append((e, f))
            else:
                found.append(e)
        recall = len(found) / len(manifest)
        lines = [f"recall {len(found)}/{len(manifest)} = {recall:.0%}"]
        lines += [f"  пропуск: {e['level']} {e['tool']}/{e['rule']} {e['file']}: {e['what']}" for e in missed]
        lines += [f"  уровень: {e['tool']}/{e['rule']} {e['file']}: ждали {e['level']}, вышло {f['level']}"
                  for e, f in wrong_level]
        report = "\n".join(lines)
        p0_missed = [e for e in missed + [e for e, _f in wrong_level] if e["level"] == "P0"]
        self.assertFalse(p0_missed, "не найдены P0 из manifest:\n" + report)
        self.assertGreaterEqual(recall, RECALL_MIN, report)
        # находки из JSON сканеров попали в сводку audit.py
        keys = {(f.get("tool"), f["rule"], f.get("file")) for f in summary["findings"]}
        for e in found:
            f = match(e, findings)
            self.assertIn((f.get("tool"), f["rule"], f.get("file")), keys, f"нет в summary.json: {describe(f)}")

    def test_vuln_project_untouched(self):
        cp = subprocess.run(["git", "-C", str(self.fx["vuln"]), "status", "--porcelain", "--ignored=no"],
                            capture_output=True, timeout=60)
        self.assertEqual(cp.stdout.decode("utf-8", "replace").strip(), "", "аудит не должен ничего менять в проекте")
        self.assertFalse((self.fx["vuln"] / "summary.json").exists())

    # ---- clean_site
    def test_clean_no_p0_p1(self):
        code, summary, scanners = self._ran(self.clean, "clean_site")
        bad = [f for f in scanner_findings(scanners) + summary["findings"] if f["level"] in ("P0", "P1")]
        self.assertFalse(bad, "ложные P0/P1 на clean_site:\n" + "\n".join(sorted({describe(f) for f in bad})))
        self.assertEqual(code, 0)
        self.assertEqual(summary["counts"]["P0"] + summary["counts"]["P1"], 0)

    def test_clean_low_findings_are_known(self):
        """P2 и INFO на clean_site допустимы (известные перечислены в e2e_fixtures.CLEAN_ALLOWED_LOW), но их
        должно быть немного: новое шумное правило не должно засыпать исправленный проект."""
        _code, summary, _ = self._ran(self.clean, "clean_site")
        low = [f for f in summary["findings"] if f["level"] in ("P2", "INFO")]
        self.assertLessEqual(len(low), 8, "слишком много P2/INFO на чистом проекте:\n" + "\n".join(map(describe, low)))

    # ---- маски
    def test_no_raw_secret_in_audit_files(self):
        keys = e2e_fixtures.fake_keys()
        secrets = {k: v for k, v in keys.items() if k in ("ANTHROPIC", "OPENAI", "TG", "SESSION", "ADMIN_TOKEN",
                                                          "ANTHROPIC_CLEAN", "SESSION_CLEAN")}
        for out in (self.out_vuln, self.out_clean):
            for p in out.rglob("*"):
                if not p.is_file():
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
                for name, val in secrets.items():
                    self.assertNotIn(val, text, f"{name} целиком в {p.relative_to(self.tmp)}")

    def test_evidence_keeps_variable_name(self):
        # улика по секрету в unit-файле: имя переменной видно, значение замаскировано
        _code, _summary, scanners = self._ran(self.vuln, "vuln_site")
        f = match({"tool": "scan_code", "rule": "systemd-env-secret", "file": "deploy/shop-bot.service"},
                  scanner_findings(scanners))
        self.assertIsNotNone(f)
        self.assertIn("BOT_TOKEN=", f["evidence"])
        self.assertIn("симв.", f["evidence"])


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


class LiveE2E(unittest.TestCase):
    """Сборка с .env, .git и source map, которую отдаёт http.server на 127.0.0.1."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="ssec_e2e_live_"))
        cls.root = cls.tmp / "live_root"
        cls.root.mkdir()
        e2e_fixtures.build_live(cls.root, e2e_fixtures.fake_keys())
        handler = functools.partial(_QuietHandler, directory=str(cls.root))
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.out = cls.tmp / "out_live"
        try:
            cls.res = run_audit(["--url", cls.url, "--no-deps"], cls.out, cls.tmp / "data", timeout=600)
        finally:
            cls.srv.shutdown()
            cls.srv.server_close()

    @classmethod
    def tearDownClass(cls):
        if KEEP:
            print(f"\n[e2e] живой сценарий оставлен: {cls.tmp}", file=sys.stderr)
            return
        shutil.rmtree(cls.tmp, onerror=_rm_readonly)

    def test_exposed_files_found(self):
        code, summary, scanners, err = self.res
        states = {r["tool"]: r["state"] for r in summary["runs"]}
        self.assertEqual(states.get("scan_live"), "ok", f"{summary['notes'][:5]} {err[-500:]}")
        findings = scanner_findings(scanners)
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f["rule"], []).append(f)
        for rule, path in (("exposed-env-file", "/.env"), ("exposed-git-dir", "/.git/")):
            with self.subTest(rule=rule):
                hits = [f for f in by_rule.get(rule, []) if path in f.get("url", "")]
                self.assertTrue(hits, f"нет {rule}; есть: {sorted(by_rule)}")
                self.assertEqual(hits[0]["level"], "P0")
        maps = [f for f in by_rule.get("source-map-exposed", []) if f.get("url", "").endswith(".map")]
        self.assertTrue(maps, f"нет source-map-exposed; есть: {sorted(by_rule)}")
        self.assertEqual(code, 1)
        # ключ из отданного .env в отчёт целиком не попадает
        raw = e2e_fixtures.fake_keys()["ANTHROPIC"]
        for p in self.out.rglob("*"):
            if p.is_file():
                self.assertNotIn(raw, p.read_text(encoding="utf-8", errors="replace"), str(p))


if __name__ == "__main__":
    unittest.main()
