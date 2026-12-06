# -*- coding: utf-8 -*-
"""Тесты каталога правил references/rules.md и генератора scripts/gen_rules_md.py.

rules.md актуален (gen_rules_md.py --check), у каждого правила сканеров есть раздел «### <rule-id>»,
refs правил ведут на пункты references/threats, doc у находок сканеров указывает на существующий раздел
(по исходникам сканеров и по настоящим прогонам на фикстурах из tests/fixtures, без сети).
Запуск: python tests/run_tests.py  или  python -m unittest tests/test_rules_md.py -v
"""
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
SCRIPTS = SKILL / "scripts"
REFERENCES = SKILL / "references"
RULES_MD = REFERENCES / "rules.md"
GEN = SCRIPTS / "gen_rules_md.py"
FIXTURES = HERE / "fixtures"
for p in (str(SCRIPTS), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import gen_rules_md as gen  # noqa: E402
from _threats import threat_ids  # noqa: E402

TOOLS = [name for name, _script, _what, _where in gen.SCANNERS]
# сканеры, чьи исходники проверяются на ссылки doc и id находок
SCANNER_SOURCES = ["scan_code.py", "scan_deps.py", "scan_live.py", "server_audit_parse.py", "audit.py"]
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
LINK_RE = re.compile(r"\]\(#([^)\s]+)\)")
REF_LINE_RE = re.compile(r"^- \[(threats/[^\]]+\.md)\]\((threats/[^)]+\.md)\) \(([A-Z]{2,6}-\d{2,3}) · .+\)$")


def run_py(script, *args, timeout=300):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    cp = subprocess.run([sys.executable, str(script), *map(str, args)], capture_output=True, timeout=timeout,
                        env=env)
    return cp.returncode, cp.stdout.decode("utf-8", "replace"), cp.stderr.decode("utf-8", "replace")


def github_slug(text):
    """Якорь заголовка, как его строит GitHub: нижний регистр, без знаков препинания, пробелы в дефисы."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def parse_md(text):
    """Заголовки вне блоков кода и разделы третьего уровня: ([(уровень, текст)], {id: тело}, [повторы])."""
    heads, sections, dups = [], {}, []
    cur, fence = None, False
    for line in text.splitlines():
        if line.startswith("```"):
            fence = not fence
        m = None if fence else HEADING_RE.match(line)
        if m:
            level, title = len(m.group(1)), m.group(2)
            heads.append((level, title))
            cur = title if level == 3 else None
            if cur is not None:
                if cur in sections:
                    dups.append(cur)
                sections[cur] = []
            continue
        if cur is not None:
            sections[cur].append(line)
    return heads, {k: "\n".join(v) for k, v in sections.items()}, dups


_STATE = {}


def state():
    """Каталог сканеров и собранный текст rules.md: считаются один раз на весь прогон (сканеры запускаются
    подпроцессами, это несколько секунд)."""
    if not _STATE:
        catalog = gen.collect_catalog()
        threats, _warnings = gen.threat_index()
        generated, _w, broken = gen.build(catalog, threats)
        _STATE.update(catalog=catalog, threats=threats, generated=generated, broken=broken)
    return _STATE


class RulesMdBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        st = state()
        cls.catalog, cls.generated, cls.broken = st["catalog"], st["generated"], st["broken"]
        cls.text = RULES_MD.read_text(encoding="utf-8")
        cls.heads, cls.sections, cls.dups = parse_md(cls.text)
        cls.all_ids = {r["id"] for rules in cls.catalog.values() for r in rules}

    def assert_doc_ok(self, doc, where):
        self.assertTrue(doc, f"{where}: у находки нет doc")
        self.assertTrue(doc.startswith("rules.md#"), f"{where}: doc {doc} ведёт не в rules.md")
        anchor = doc[len("rules.md#"):]
        self.assertIn(anchor, self.sections, f"{where}: doc {doc}, а раздела «### {anchor}» в rules.md нет")


class Generator(RulesMdBase):
    def test_rules_md_up_to_date(self):
        self.assertEqual(self.broken, [], "битые ссылки в refs или doc правил")
        self.assertEqual(gen.read_current(RULES_MD), self.generated,
                         "rules.md устарел, запусти python scripts/gen_rules_md.py")
        rc, out, err = run_py(GEN, "--check")
        self.assertEqual(rc, 0, f"gen_rules_md.py --check: код {rc}\n{err}{out}")
        self.assertIn("актуален", out)
        self.assertNotIn("битая ссылка", err)

    def test_check_detects_stale_and_missing(self):
        td = Path(tempfile.mkdtemp(prefix="ss_rules_ "))
        self.addCleanup(shutil.rmtree, td, ignore_errors=True)
        stale = td / "старый rules.md"
        stale.write_text(self.generated.replace("### secret-in-code", "### secret-in-kode"), encoding="utf-8")
        code, msg = gen.check(stale, self.generated, [])
        self.assertEqual(code, 1, msg)
        self.assertIn("устарел", msg)
        code, msg = gen.check(td / "нет такого.md", self.generated, [])
        self.assertEqual(code, 1, msg)
        # запись даёт файл, который --check считает актуальным; CRLF (git autocrlf) не делает его устаревшим
        fresh = td / "свежий.md"
        gen.write(fresh, self.generated)
        code, msg = gen.check(fresh, self.generated, [])
        self.assertEqual(code, 0, msg)
        self.assertIn("актуален", msg)
        self.assertNotIn(b"\r\n", fresh.read_bytes())
        crlf = td / "crlf.md"
        crlf.write_bytes(self.generated.replace("\n", "\r\n").encode("utf-8"))
        self.assertEqual(gen.check(crlf, self.generated, [])[0], 0)
        # битая ссылка валит --check, даже если файл совпадает со сборкой
        code, msg = gen.check(fresh, self.generated, ["scan_code/x: в refs SEC-999"])
        self.assertEqual(code, 1, msg)

    def test_broken_refs_marked(self):
        threats, _w = gen.threat_index()
        cat = {t: [] for t in TOOLS}
        cat["scan_code"] = [
            {"id": "x-good", "level": "P1", "title": "t", "fix": "f", "refs": ["SEC-01"], "doc": "rules.md#x-good"},
            {"id": "x-bad", "level": "P2", "title": "t", "fix": "f", "refs": ["SEC-01", "SEC-999"],
             "doc": "rules.md#x-bad"},
            {"id": "x-doc", "level": "P2", "title": "t", "fix": "f", "refs": ["SEC-01"], "doc": "rules.md#nope"},
        ]
        cat["scan_live"] = [
            {"id": "x-good", "level": "P0", "title": "t2", "fix": "f2", "refs": ["BR-01"], "doc": "rules.md#x-good"},
        ]
        text, _warnings, broken = gen.build(cat, threats)
        self.assertTrue(any("x-bad" in b and "SEC-999" in b for b in broken), broken)
        self.assertTrue(any("x-doc" in b and "rules.md#nope" in b for b in broken), broken)
        self.assertFalse(any("x-good" in b for b in broken), broken)
        _h, sec, dups = parse_md(text)
        self.assertEqual(dups, [])
        self.assertIn("`SEC-999`: **битая ссылка**", sec["x-bad"])
        self.assertIn("[threats/01-secrets.md](threats/01-secrets.md) (SEC-01 · ", sec["x-bad"])
        # общий id у двух сканеров: один раздел, тексты обоих, refs объединены
        self.assertIn("`scan_code` (P1), `scan_live` (P0)", sec["x-good"])
        self.assertIn("(BR-01 · ", sec["x-good"])
        self.assertEqual(text.count("### x-good"), 1)

    def test_escape_and_words(self):
        self.assertEqual(gen._escape_plain("security-ok: <rule-id>: <почему>"), "security-ok: \\<rule-id>: <почему>")
        self.assertEqual(gen._escape_plain("allow_origins __proto__ *.db `x` [a]"),
                         "allow_origins \\_\\_proto\\_\\_ \\*.db \\`x\\` \\[a]")
        self.assertEqual(gen._escape_plain("a <"), "a <")
        self.assertEqual(gen._escape_heading("/order/<token> и `<b>`"), "/order/\\<token> и `<b>`")
        for n, word in ((1, "правило"), (22, "правила"), (65, "правил"), (111, "правил"), (251, "правило"),
                        (424, "правила"), (12, "правил")):
            self.assertEqual(gen._rules_word(n), f"{n} {word}")
        self.assertEqual(gen._level_phrase({"level": "P0", "levels": ["P0", "P1", "P2"]}), "P0 (бывает P1 или P2)")
        self.assertEqual(gen._level_phrase({"level": "P2"}), "P2")


class Sections(RulesMdBase):
    def test_every_rule_has_section(self):
        self.assertEqual(self.dups, [], "раздел правила повторяется")
        self.assertGreater(len(self.all_ids), 300)
        for tool, rules in self.catalog.items():
            for r in rules:
                self.assertIn(r["id"], self.sections, f"{tool}: у правила {r['id']} нет раздела в rules.md")
                body = self.sections[r["id"]]
                self.assertIn(f"`{tool}`", body, f"раздел {r['id']} не называет сканер {tool}")
                self.assertIn("**Что ловит:**", body)
                self.assertIn("**Как исправить:**", body)
                self.assertIn("**Подробно:**", body)

    def test_no_orphan_sections(self):
        self.assertEqual(sorted(set(self.sections) - self.all_ids), [], "раздел без правила в сканерах")

    def test_anchors(self):
        slugs = [github_slug(t) for _lv, t in self.heads]
        self.assertEqual(sorted({s for s in slugs if slugs.count(s) > 1}), [], "повторяются якоря заголовков")
        for rid in self.all_ids:
            self.assertEqual(github_slug(rid), rid, f"якорь заголовка «### {rid}» не совпадёт с id")
        for tool in TOOLS:
            self.assertIn(tool, slugs, f"нет части сканера ## {tool}")
        bad = sorted({a for a in LINK_RE.findall(self.text) if a not in slugs})
        self.assertEqual(bad, [], "ссылки оглавления на несуществующие заголовки")
        toc = self.text.split("## Оглавление", 1)[1].split(f"\n## {TOOLS[0]}\n", 1)[0]
        for tool, rules in self.catalog.items():
            for r in rules:
                self.assertIn(f"[{r['id']}](#{r['id']})", toc, f"{r['id']} нет в оглавлении")

    def test_no_long_dashes(self):
        # стиль автора: без длинных и коротких тире (ни во введении, ни в текстах правил и названиях пунктов)
        for i, line in enumerate(self.text.splitlines(), 1):
            self.assertNotRegex(line, "[—–]", f"тире в rules.md, строка {i}")


class Refs(RulesMdBase):
    def test_refs_exist_in_threats(self):
        known = threat_ids()
        self.assertGreater(len(known), 200)
        bad = sorted(f"{tool}/{r['id']}: {ref}" for tool, rules in self.catalog.items() for r in rules
                     for ref in r["refs"] if ref not in known)
        self.assertEqual(bad, [], "refs ссылаются на несуществующие пункты references/threats")
        empty = sorted(f"{tool}/{r['id']}" for tool, rules in self.catalog.items() for r in rules if not r["refs"])
        self.assertEqual(empty, [], "правила без refs")

    def test_section_links_match_refs(self):
        files = {}
        for tool, rules in self.catalog.items():
            for r in rules:
                body = self.sections[r["id"]]
                self.assertNotIn("битая ссылка", body, r["id"])
                listed = []
                for line in body.splitlines():
                    m = REF_LINE_RE.match(line)
                    if not m:
                        continue
                    path, target, ref = m.groups()
                    self.assertEqual(path, target, line)
                    if path not in files:
                        files[path] = (REFERENCES / path).read_text(encoding="utf-8")
                    self.assertRegex(files[path], rf"(?m)^###\s+{re.escape(ref)}\s*·",
                                     f"{r['id']}: {ref} не найден в {path}")
                    listed.append(ref)
                for ref in r["refs"]:
                    self.assertIn(ref, listed, f"{tool}/{r['id']}: {ref} не попал в «Подробно»")

    def test_catalog_doc_points_to_section(self):
        for tool, rules in self.catalog.items():
            for r in rules:
                self.assertEqual(r["doc"], "rules.md#" + r["id"], f"{tool}/{r['id']}")
                self.assert_doc_ok(r["doc"], f"{tool}/{r['id']}")


class FindingDocs(RulesMdBase):
    DOC_LITERALS = [
        re.compile(r"rules\.md#([a-z0-9][a-z0-9-]*)"),
        re.compile(r"\{DOC\}#([a-z0-9][a-z0-9-]*)"),
        re.compile(r"\b_doc\(\s*[\"']([a-z0-9][a-z0-9-]*)[\"']\s*\)"),
        re.compile(r"\bdoc_for\(\s*[\"']([a-z0-9][a-z0-9-]*)[\"']\s*\)"),
        re.compile(r"\bDOC\s*\+\s*[\"']([a-z0-9][a-z0-9-]*)[\"']"),
    ]
    EMIT_RE = re.compile(r"\b(?:r|self\.r|report|rep|self)\.(?:add|emit)\(\s*[\"']([a-z0-9][a-z0-9-]*)[\"']\s*,")
    SHELL_FND_RE = re.compile(r"(?m)^\s*fnd\s+([a-z0-9][a-z0-9-]*)\s+(?:P0|P1|P2|INFO)\b")

    def test_doc_literals_in_sources(self):
        found = {}
        for name in SCANNER_SOURCES:
            src = (SCRIPTS / name).read_text(encoding="utf-8")
            for rx in self.DOC_LITERALS:
                for rid in rx.findall(src):
                    found.setdefault(rid, name)
        self.assertGreater(len(found), 40, "регэкспы не нашли ссылок doc в исходниках")
        for rid, name in sorted(found.items()):
            self.assert_doc_ok("rules.md#" + rid, name)

    def test_emitted_rule_ids_in_sources(self):
        # doc у находки по умолчанию rules.md#<rule>: id каждой находки должен иметь раздел
        found = {}
        for name in SCANNER_SOURCES:
            for rid in self.EMIT_RE.findall((SCRIPTS / name).read_text(encoding="utf-8")):
                found.setdefault(rid, name)
        shell = self.SHELL_FND_RE.findall((SCRIPTS / "server_audit.sh").read_text(encoding="utf-8"))
        self.assertGreater(len(set(shell)), 30, "не нашлись находки fnd в server_audit.sh")
        for rid in shell:
            found.setdefault(rid, "server_audit.sh")
        self.assertGreater(len(found), 80)
        for rid, name in sorted(found.items()):
            self.assert_doc_ok("rules.md#" + rid, f"{name}: находка {rid}")

    def check_report(self, data, where):
        tool = data.get("tool")
        self.assertIn(tool, TOOLS, where)
        for f in data["findings"]:
            self.assert_doc_ok(f.get("doc"), f"{where}: {f['rule']}")
            self.assertEqual(f["doc"], "rules.md#" + f["rule"], f"{where}: {f}")
            self.assertIn(f"`{tool}`", self.sections[f["rule"]], f"{where}: раздел {f['rule']} не про {tool}")
        return len(data["findings"])

    def test_findings_on_fixtures(self):
        runs = [
            ("scan_code.py", FIXTURES, "--json", "--no-history"),
            ("scan_deps.py", FIXTURES / "scan_deps", "--offline", "--json"),
            ("server_audit_parse.py", FIXTURES / "server_audit" / "sample_report.txt", "--json"),
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(runs)) as ex:
            results = list(ex.map(lambda run: run_py(SCRIPTS / run[0], *run[1:]), runs))
        total = 0
        for run, (rc, out, err) in zip(runs, results):
            self.assertIn(rc, (0, 1), f"{run[0]}: код {rc}\n{err}")
            total += self.check_report(json.loads(out), run[0])
        self.assertGreater(total, 50, "на фикстурах слишком мало находок для проверки doc")

    def test_findings_live_local_site(self):
        from test_scan_live import LocalSite, run_scan  # локальный http.server на 127.0.0.1, без сети
        routes = {
            "/": {"body": "<html><body><a href='/order/tok1234567890abc'>заказ</a>"
                          "<script src='https://cdn.jsdelivr.net/npm/x@1/x.js'></script></body></html>",
                  "headers": {"X-Powered-By": "Next.js",
                              "Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
                              "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}},
            "/order/tok1234567890abc": {"body": "<html><body><script src='https://mc.yandex.ru/metrika/tag.js'>"
                                                "</script></body></html>"},
            "/.git/HEAD": {"body": "ref: refs/heads/main\n", "ctype": "text/plain"},
            "/.env": {"body": "APP_MODE=test\nDB_URL=postgres://x\n", "ctype": "text/plain"},
        }
        with LocalSite(routes, cookies=["session=abc; Path=/"]) as url:
            r = run_scan(url)
        n = self.check_report(r.to_dict(), "scan_live")
        self.assertGreater(n, 8)


if __name__ == "__main__":
    unittest.main()
