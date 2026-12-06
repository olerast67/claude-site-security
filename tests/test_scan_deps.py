# -*- coding: utf-8 -*-
"""Тесты scan_deps.py.

Запуск: python tests/run_tests.py            (без сети)
        python tests/run_tests.py --network  (плюс реальные запросы к OSV, npm и PyPI)
        python tests/test_scan_deps.py -v
"""
import argparse
import datetime as dt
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
SCRIPTS = HERE.parent / "scripts"
DATA = HERE.parent / "data"
FIX = HERE / "fixtures" / "scan_deps"
sys.path.insert(0, str(SCRIPTS))

import scan_deps as sd  # noqa: E402

NETWORK = os.environ.get("SITE_SECURITY_NETWORK") == "1"


def run_cli(*args):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    cp = subprocess.run([sys.executable, str(SCRIPTS / "scan_deps.py"), *map(str, args)],
                        capture_output=True, env=env, timeout=300)
    return cp.returncode, cp.stdout.decode("utf-8"), cp.stderr.decode("utf-8", "replace")


def scan_json(path, *flags):
    code, out, err = run_cli(path, "--json", *flags)
    try:
        return code, json.loads(out)
    except ValueError:
        raise AssertionError(f"не JSON (код {code}): {out[:500]} {err[:500]}")


def rules(report, rule, package=None):
    return [f for f in report["findings"] if f["rule"] == rule and (package is None or f.get("package") == package)]


def args_ns(**kw):
    base = dict(offline=True, no_osv=False, no_registry=False, prod_only=False, time_limit=30, json=False, out=None)
    base.update(kw)
    return argparse.Namespace(**base)


def snapshot(root):
    return sorted((p.relative_to(root).as_posix(), p.stat().st_size, p.stat().st_mtime_ns)
                  for p in Path(root).rglob("*"))


class FakeNet:
    """Подмена сети: словарь url -> (status, data); POST на querybatch отвечает по функции."""

    def __init__(self, routes, batch=None):
        self.routes = routes
        self.batch = batch
        self.calls = []

    def fetch(self, url, data=None, max_bytes=None):
        self.calls.append(url)
        if data is not None and self.batch:
            return 200, self.batch(data)
        return self.routes.get(url, (404, None))


# ------------------------------------------------------------------------------------------------------------
class TestVersions(unittest.TestCase):
    def test_semver_order(self):
        seq = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
               "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0", "2.0.0"]
        keys = [sd.semver_key(v) for v in seq]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(sd.vcmp("15.2.3", "15.2.10", "npm"), -1)
        self.assertEqual(sd.vcmp("v1.2.3", "1.2.3", "npm"), 0)
        self.assertIsNone(sd.semver_key("latest"))

    def test_pep440_order(self):
        seq = ["1.0.dev0", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.1", "2!0.1"]
        keys = [sd.pep440_key(v) for v in seq]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(sd.vcmp("1.0", "1.0.0", "PyPI"), 0)
        self.assertEqual(sd.vcmp("2.32.4", "2.32.10", "PyPI"), -1)
        self.assertEqual(sd.vcmp("0.0.20", "0.0.3", "PyPI"), 1)

    def test_in_range(self):
        self.assertTrue(sd.in_range("15.1.0", ">=15.0.0 <15.2.3", "npm"))
        self.assertFalse(sd.in_range("15.2.3", ">=15.0.0 <15.2.3", "npm"))
        self.assertTrue(sd.in_range("19.2.0", "=19.2.0", "npm"))
        self.assertFalse(sd.in_range("19.2.1", "=19.2.0", "npm"))
        self.assertTrue(sd.in_range("15.6.0-canary.10", ">=15.6.0-canary.0 <15.6.0-canary.61", "npm"))
        self.assertFalse(sd.in_range("15.6.0", ">=15.6.0-canary.0 <15.6.0-canary.61", "npm"))
        self.assertTrue(sd.in_range("5.15.6", "<=5.15.6", "npm"))
        self.assertTrue(sd.in_range("3.1.4", ">= 3.0.0, <= 3.1.4", "PyPI"))
        self.assertFalse(sd.in_range("abc", "<1.0.0", "npm"))

    def test_npm_spec(self):
        self.assertEqual(sd.npm_spec_info("15.1.0"), ("15.1.0", "15.1.0"))
        self.assertEqual(sd.npm_spec_info("^14.2.0"), (None, "14.2.0"))
        self.assertEqual(sd.npm_spec_info("~1.2"), (None, "1.2.0"))
        self.assertEqual(sd.npm_spec_info(">=18"), (None, "18.0.0"))
        self.assertEqual(sd.npm_spec_info("20.x || 18.x"), (None, "18.0.0"))
        self.assertEqual(sd.npm_spec_info("1.2.3 - 2.0.0"), (None, "1.2.3"))
        self.assertEqual(sd.npm_spec_info("*"), (None, None))
        self.assertEqual(sd.npm_spec_info("<16"), (None, None))

    def test_cvss3(self):
        self.assertEqual(sd.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"), 9.1)
        self.assertEqual(sd.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(sd.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"), 7.5)
        self.assertEqual(sd.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"), 5.3)
        self.assertIsNone(sd.cvss3_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))

    def test_levels(self):
        self.assertEqual(sd.vuln_level("CRITICAL", None, False), "P0")
        self.assertEqual(sd.vuln_level("CRITICAL", None, True), "P1")
        self.assertEqual(sd.vuln_level("HIGH", 9.1, False), "P0")
        self.assertEqual(sd.vuln_level("HIGH", 7.5, False), "P1")
        self.assertEqual(sd.vuln_level("MODERATE", None, False), "P2")
        self.assertEqual(sd.vuln_level("LOW", None, False), "INFO")
        self.assertEqual(sd.vuln_level("UNKNOWN", None, False), "P2")

    def test_distance(self):
        self.assertEqual(sd.osa_distance("reqeusts", "requests"), 1)
        self.assertEqual(sd.osa_distance("expresss", "express"), 1)
        self.assertEqual(sd.osa_distance("abc", "xyzabc"), 3)
        self.assertEqual(sd.osa_distance("react", "react"), 0)


# ------------------------------------------------------------------------------------------------------------
class TestParsers(unittest.TestCase):
    def test_package_lock_v3(self):
        p = sd.parse_package_lock((FIX / "next_vuln" / "package-lock.json").read_text(encoding="utf-8"))
        names = {e["name"]: e for e in p["entries"]}
        self.assertEqual(p["version"], 3)
        self.assertEqual(names["next"]["version"], "15.1.0")
        self.assertTrue(names["astro"]["dev"])
        self.assertFalse(names["next"]["dev"])
        self.assertTrue(names["evil-postinstall"]["install_script"])
        self.assertIn("node_modules/next", p["keys"])
        self.assertEqual(len(p["entries"]), 10)

    def test_package_lock_v1(self):
        text = json.dumps({"lockfileVersion": 1, "dependencies": {
            "next": {"version": "12.3.0", "dependencies": {"styled-jsx": {"version": "5.0.7"}}},
            "eslint": {"version": "8.0.0", "dev": True},
            "local": {"version": "file:../local"}}})
        p = sd.parse_package_lock(text)
        got = {(e["name"], e["version"], e["dev"]) for e in p["entries"]}
        self.assertEqual(got, {("next", "12.3.0", False), ("styled-jsx", "5.0.7", False), ("eslint", "8.0.0", True)})

    def test_pnpm(self):
        v9 = ("lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      next:\n        specifier: 15.1.0\n"
              "        version: 15.1.0(react@19.0.0)\n\npackages:\n  '@next/env@15.1.0':\n    resolution: {integrity: sha512-x}\n"
              "  next@15.1.0:\n    resolution: {integrity: sha512-y}\n    engines: {node: '>=18'}\n\nsnapshots:\n"
              "  next@15.1.0(react@19.0.0):\n    dependencies:\n      '@next/env': 15.1.0\n")
        got = {(e["name"], e["version"]) for e in sd.parse_pnpm_lock(v9)}
        self.assertEqual(got, {("@next/env", "15.1.0"), ("next", "15.1.0")})
        v6 = ("lockfileVersion: '6.0'\npackages:\n  /next@14.2.3(react@18.2.0):\n    resolution: {integrity: sha512-a}\n"
              "    dev: false\n  /@swc/core@1.5.0:\n    resolution: {integrity: sha512-b}\n    requiresBuild: true\n    dev: true\n")
        e6 = {e["name"]: e for e in sd.parse_pnpm_lock(v6)}
        self.assertEqual(e6["next"]["version"], "14.2.3")
        self.assertFalse(e6["next"]["dev"])
        self.assertTrue(e6["@swc/core"]["dev"])
        self.assertTrue(e6["@swc/core"]["install_script"])
        v5 = ("lockfileVersion: 5.4\npackages:\n  /react/18.2.0:\n    dev: false\n"
              "  /@babel/core/7.24.0_supports-color@5.5.0:\n    dev: true\n")
        got5 = {(e["name"], e["version"]) for e in sd.parse_pnpm_lock(v5)}
        self.assertEqual(got5, {("react", "18.2.0"), ("@babel/core", "7.24.0")})

    def test_yarn(self):
        v1 = ('# yarn lockfile v1\n\n\n"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.24.0"\n'
              '  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.0.tgz#abc"\n\nlodash@^4.17.21:\n'
              '  version "4.17.21"\n')
        self.assertEqual({(e["name"], e["version"]) for e in sd.parse_yarn_lock(v1)},
                         {("@babel/core", "7.24.0"), ("lodash", "4.17.21")})
        berry = ('__metadata:\n  version: 8\n  cacheKey: 10\n\n"next@npm:15.1.0":\n  version: 15.1.0\n'
                 '  resolution: "next@npm:15.1.0"\n\n"my-app@workspace:.":\n  version: 0.0.0-use.local\n\n'
                 '"alias@npm:real-pkg@^1.0.0":\n  version: 1.2.0\n')
        self.assertEqual({(e["name"], e["version"]) for e in sd.parse_yarn_lock(berry)},
                         {("next", "15.1.0"), ("real-pkg", "1.2.0")})

    def test_bun(self):
        text = ('{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": {\n      "name": "app",\n      "dependencies": {\n'
                '        "next": "15.1.0",\n      },\n    },\n  },\n  "packages": {\n'
                '    "next": ["next@15.1.0", "", { "dependencies": { "@next/env": "15.1.0" } }, "sha512-x"],\n'
                '    "@next/env": ["@next/env@15.1.0", "", {}, "sha512-y"],\n    "app2": ["app2@workspace:packages/app2"],\n  }\n}\n')
        self.assertEqual({(e["name"], e["version"]) for e in sd.parse_bun_lock(text)},
                         {("next", "15.1.0"), ("@next/env", "15.1.0")})

    def test_uv_lock(self):
        entries = sd.parse_toml_lock((FIX / "python_proj" / "uv.lock").read_text(encoding="utf-8"), "uv.lock")
        got = {e["name"]: e["version"] for e in entries}
        self.assertEqual(got["pillow"], "10.1.0")
        self.assertEqual(got["python-multipart"], "0.0.20")
        self.assertNotIn("py-fixture", got)       # сам проект (editable) не пакет из реестра
        self.assertEqual(len(got), 6)

    def test_poetry_and_pdm_lock(self):
        entries = sd.parse_toml_lock((FIX / "poetry_proj" / "poetry.lock").read_text(encoding="utf-8"), "poetry.lock")
        got = {e["name"]: e for e in entries}
        self.assertEqual(got["jinja2"]["version"], "3.1.6")     # имя нормализовано по PEP 503
        self.assertTrue(got["pytest"]["dev"])
        self.assertFalse(got["requests"]["dev"])
        self.assertFalse(got["urllib3"]["dev"])                 # старый формат category = "main"
        pdm = ('[metadata]\ngroups = ["default", "dev"]\n\n[[package]]\nname = "fastapi"\nversion = "0.115.0"\n'
               'groups = ["default"]\n\n[[package]]\nname = "pytest"\nversion = "8.3.0"\ngroups = ["dev"]\n')
        got = {e["name"]: e["dev"] for e in sd.parse_toml_lock(pdm, "pdm.lock")}
        self.assertEqual(got, {"fastapi": False, "pytest": True})

    def test_pipfile_lock(self):
        text = json.dumps({"_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]},
                           "default": {"requests": {"version": "==2.31.0"}, "localpkg": {"path": "."}},
                           "develop": {"pytest": {"version": "==8.3.0"}}})
        entries, urls = sd.parse_pipfile_lock(text)
        self.assertEqual({(e["name"], e["version"], e["dev"]) for e in entries},
                         {("requests", "2.31.0", False), ("pytest", "8.3.0", True)})
        self.assertEqual(urls, ["https://pypi.org/simple"])

    def test_requirements(self):
        text = ("# comment\n-r base.txt\n-c constraints.txt\n--index-url https://pypi.org/simple\n"
                "--extra-index-url=https://x.example/simple\nDjango==5.0.1 \\\n    --hash=sha256:abc\n"
                "fastapi[all]>=0.110,<1 ; python_version >= '3.10'\nuvicorn~=0.30\npydantic==2.*\nclick===8.1.7\n"
                "-e .\ngit+https://github.com/org/lib.git@0123456789abcdef0123456789abcdef01234567#egg=lib\n"
                "mylib @ https://example.org/mylib-1.0.tar.gz\nrequests  # inline comment\n")
        p = sd.parse_requirements(text)
        reqs = {r["name"]: r for r in p["reqs"] if r["name"]}
        self.assertEqual(reqs["django"]["version"], "5.0.1")
        self.assertEqual(reqs["click"]["version"], "8.1.7")
        self.assertIsNone(reqs["fastapi"]["version"])
        self.assertIsNone(reqs["pydantic"]["version"])     # ==2.* не закрепление
        self.assertIsNone(reqs["uvicorn"]["version"])
        self.assertTrue(reqs["lib"]["pinned"])              # git с полным SHA
        self.assertFalse(reqs["mylib"]["pinned"])
        self.assertIsNone(reqs["requests"]["version"])
        self.assertEqual({(k, v) for k, v, _ in p["refs"]}, {("r", "base.txt"), ("c", "constraints.txt")})
        self.assertEqual({o["opt"] for o in p["options"]}, {"--index-url", "--extra-index-url"})
        self.assertEqual(reqs["django"]["line"], 6)

    def test_pyproject_deps(self):
        data = sd.toml_loads((FIX / "python_proj" / "pyproject.toml").read_text(encoding="utf-8"))
        got = {n: (dev, ver) for n, _, dev, ver, _ in sd.pyproject_deps(data)}
        self.assertEqual(got, {"fastapi": (False, None), "pillow": (False, "10.1.0"), "aiogram": (False, None),
                               "pytest": (True, None)})
        data = sd.toml_loads((FIX / "poetry_proj" / "pyproject.toml").read_text(encoding="utf-8"))
        got = {n: (dev, ver) for n, _, dev, ver, _ in sd.pyproject_deps(data)}
        self.assertEqual(got, {"requests": (False, "2.31.0"), "jinja2": (False, None), "pytest": (True, None)})

    def test_split_image(self):
        self.assertEqual(sd.split_image("node:22-alpine@sha256:abc"), ("node", "22-alpine", "sha256:abc"))
        self.assertEqual(sd.split_image("localhost:5000/app"), ("localhost:5000/app", None, None))
        self.assertEqual(sd.split_image("ghcr.io/org/img:1.2"), ("ghcr.io/org/img", "1.2", None))
        self.assertEqual(sd.node_major_from_text("lts/iron"), 20)
        self.assertEqual(sd.node_major_from_text("v18.17.0"), 18)
        self.assertIsNone(sd.node_major_from_text("lts/*"))

    def test_suppression_previous_line(self):
        text = "a\n# security-ok: unpinned-deps: dev-сервер\nuvicorn\n"
        self.assertEqual(sd.is_suppressed(text, text.index("uvicorn"), "unpinned-deps"), (True, "dev-сервер"))
        self.assertEqual(sd.is_suppressed(text, text.index("uvicorn"), "other-rule"), (False, None))
        text2 = "x\nuvicorn  # security-ok: unpinned-deps\n"
        self.assertTrue(sd.is_suppressed(text2, text2.index("uvicorn"), "unpinned-deps")[0])


# ------------------------------------------------------------------------------------------------------------
class TestOsvHelpers(unittest.TestCase):
    REC = {"id": "GHSA-test-0001", "aliases": ["CVE-2099-0001"], "summary": "Test bypass",
           "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
           "affected": [{"package": {"ecosystem": "npm", "name": "next"},
                         "ranges": [{"type": "SEMVER", "events": [{"introduced": "14.0.0"}, {"fixed": "14.2.25"},
                                                                   {"introduced": "15.0.0"}, {"fixed": "15.2.3"}]}]}]}

    def test_osv_info(self):
        info = sd.osv_info(self.REC, "npm", "next", "15.1.0")
        self.assertEqual(info["severity"], "CRITICAL")
        self.assertEqual(info["cvss"], 9.1)
        self.assertEqual(info["fixed"], "15.2.3")
        self.assertEqual(sd.osv_info(self.REC, "npm", "next", "14.1.0")["fixed"], "14.2.25")
        self.assertFalse(info["malicious"])
        mal = sd.osv_info({"id": "MAL-2099-1", "summary": "Malicious code in x"}, "npm", "x", "1.0.0")
        self.assertTrue(mal["malicious"])
        gh = sd.osv_info({"id": "GHSA-x", "database_specific": {"severity": "MODERATE"}}, "PyPI", "x", "1.0")
        self.assertEqual(gh["severity"], "MODERATE")

    def test_merge(self):
        known = {"id": "CVE-2099-0001", "aliases": ["GHSA-test-0001"], "severity": "HIGH", "cvss": None,
                 "title": "т", "title_ru": "русский заголовок", "fixed": "15.2.3", "malicious": False, "source": "known_vulns"}
        osv = sd.osv_info(self.REC, "npm", "next", "15.1.0")
        other = dict(osv, id="GHSA-other", aliases=[])
        groups = sd.merge_vulns([known, osv, other])
        self.assertEqual(len(groups), 2)
        g = [x for x in groups if x["id"] == "CVE-2099-0001"][0]
        self.assertEqual(g["severity"], "CRITICAL")
        self.assertEqual(g["title_ru"], "русский заголовок")
        self.assertIn("GHSA-test-0001", g["aliases"])
        self.assertEqual(g["source"], "known_vulns+osv")

    def test_external_parsers(self):
        osv_out = json.dumps({"results": [{"source": {"path": "x/package-lock.json"}, "packages": [
            {"package": {"name": "next", "version": "15.1.0", "ecosystem": "npm"}, "vulnerabilities": [self.REC]}]}]})
        res = sd.parse_osv_scanner(osv_out)
        self.assertEqual(res[("npm", "next", "15.1.0")][0]["source"], "osv-scanner")
        pa_out = json.dumps({"dependencies": [{"name": "Jinja2", "version": "3.1.4", "vulns": [
            {"id": "GHSA-q2x7-8rv6-6q7h", "fix_versions": ["3.1.5"], "aliases": ["CVE-2024-56326"], "description": "x"}]}]})
        res = sd.parse_pip_audit(pa_out)
        self.assertEqual(res[("PyPI", "jinja2", "3.1.4")][0]["fixed"], "3.1.5")
        with self.assertRaises(ValueError):
            sd.parse_osv_scanner("не json")

    def test_external_scanners_used_if_installed(self):
        sc = sd.Scanner(FIX / "next_vuln", args_ns(offline=False))
        out = json.dumps({"results": [{"packages": [
            {"package": {"name": "next", "version": "15.1.0", "ecosystem": "npm"}, "vulnerabilities": [self.REC]}]}]})
        old_which, old_run = sd.which, sd.run
        calls = []
        try:
            sd.which = lambda n: "osv-scanner.exe" if n == "osv-scanner" else None
            sd.run = lambda cmd, cwd=None, timeout=120: (calls.append(cmd) or (1, out, ""))
            hits = {}
            sc.external_scanners(hits, [("npm", "next", "15.1.0")])
        finally:
            sd.which, sd.run = old_which, old_run
        self.assertEqual(calls[0][0], "osv-scanner.exe")
        self.assertEqual(hits[("npm", "next", "15.1.0")][0]["id"], "GHSA-test-0001")


# ------------------------------------------------------------------------------------------------------------
class TestData(unittest.TestCase):
    def test_known_vulns_integrity(self):
        data = json.loads((DATA / "known_vulns.json").read_text(encoding="utf-8"))
        self.assertIn("updated", data)
        need = {"package", "ecosystem", "id", "title_ru", "level", "affected", "fixed", "source"}
        for rec in data["vulns"]:
            with self.subTest(rec=rec["id"] + " " + rec["package"]):
                self.assertTrue(need <= set(rec), need - set(rec))
                self.assertIn(rec["ecosystem"], ("npm", "PyPI"))
                self.assertIn(rec["level"], ("P0", "P1", "P2", "INFO"))
                self.assertTrue(rec["source"].startswith(("https://github.com/advisories/GHSA-", "https://osv.dev/vulnerability/")))
                self.assertEqual(len(rec["affected"]), len(rec["fixed"]))
                self.assertNotIn("—", rec["title_ru"])
                self.assertNotIn("–", rec["title_ru"])
                expect = {"CRITICAL": "P0", "HIGH": "P1", "MODERATE": "P2", "LOW": "INFO"}[rec["severity"]]
                self.assertEqual(rec["level"], expect)
                for rng, fx in zip(rec["affected"], rec["fixed"]):
                    for part in rng.split():
                        bound = part.lstrip("<>=")
                        self.assertIsNotNone(sd.vkey(bound, rec["ecosystem"]), part)
                    if fx:
                        self.assertIsNotNone(sd.vkey(fx, rec["ecosystem"]), fx)
                        self.assertFalse(sd.in_range(fx, rng, rec["ecosystem"]), f"{fx} внутри {rng}")

    def test_known_vulns_coverage(self):
        data = json.loads((DATA / "known_vulns.json").read_text(encoding="utf-8"))
        have = {(r["package"], r["id"]) for r in data["vulns"]} | \
               {(r["package"], a) for r in data["vulns"] for a in r.get("aliases", [])}
        for pkg, vid in [("next", "CVE-2025-29927"), ("next", "GHSA-9qr9-h5gf-34mp"),
                         ("react-server-dom-webpack", "CVE-2025-55182"), ("react-server-dom-turbopack", "CVE-2025-55182"),
                         ("react-server-dom-parcel", "CVE-2025-55182"), ("react-server-dom-webpack", "CVE-2025-55184"),
                         ("react-server-dom-webpack", "CVE-2026-23864"), ("astro", "GHSA-26w7-cxv4-gfx2"),
                         ("vite", "CVE-2025-30208"), ("sharp", "GHSA-54xq-cgqr-rpm3"), ("starlette", "CVE-2024-47874"),
                         ("fastapi", "CVE-2021-32677"), ("jinja2", "CVE-2024-56326"), ("pillow", "CVE-2023-50447"),
                         ("requests", "CVE-2024-47081"), ("urllib3", "CVE-2025-66471"), ("chalk", "MAL-2025-46969")]:
            self.assertIn((pkg, vid), have)
        m = sd.known_matches(sd.index_known(data), "npm", "next", "15.2.2")
        self.assertIn("CVE-2025-29927", [x["id"] for x in m])
        m = sd.known_matches(sd.index_known(data), "npm", "next", "15.2.3")
        self.assertNotIn("CVE-2025-29927", [x["id"] for x in m])
        # сверка с GitHub Advisory 2026-10-06: RCE в next/og ImageResponse и падение @astrojs/node
        self.assertGreaterEqual(data["updated"], "2026-10-06")
        self.assertIn(("next", "GHSA-vcvr-r3jv-pc5j"), have)
        self.assertIn(("@astrojs/node", "GHSA-qh8j-hqjv-7m4x"), have)
        idx = sd.index_known(data)
        self.assertIn("CVE-2026-94545", [x["id"] for x in sd.known_matches(idx, "npm", "next", "16.3.5")])
        self.assertNotIn("CVE-2026-94545", [x["id"] for x in sd.known_matches(idx, "npm", "next", "16.3.6")])
        self.assertNotIn("CVE-2026-94545", [x["id"] for x in sd.known_matches(idx, "npm", "next", "16.1.9")])
        self.assertIn("CVE-2026-102984", [x["id"] for x in sd.known_matches(idx, "npm", "@astrojs/node", "11.1.2")])
        self.assertNotIn("CVE-2026-102984", [x["id"] for x in sd.known_matches(idx, "npm", "@astrojs/node", "11.1.3")])

    def test_popular_and_allowlist(self):
        pop = json.loads((DATA / "popular_packages.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(pop["npm"]), 300)
        self.assertGreaterEqual(len(pop["pypi"]), 200)
        for n in ("react", "next", "express", "lodash", "vite", "astro"):
            self.assertIn(n, pop["npm"])
        for n in ("requests", "django", "fastapi", "aiogram", "pillow"):
            self.assertIn(n, pop["pypi"])
        allow = {p["name"] for p in json.loads((DATA / "install_script_allowlist.json").read_text(encoding="utf-8"))["packages"]}
        for n in ("esbuild", "sharp", "better-sqlite3", "@swc/core", "fsevents", "core-js", "protobufjs", "bcrypt",
                  "canvas", "puppeteer", "playwright", "prisma", "@prisma/engines", "@parcel/watcher", "unrs-resolver",
                  "lefthook", "husky"):
            self.assertIn(n, allow)

    def test_no_long_dashes_in_script(self):
        src = (SCRIPTS / "scan_deps.py").read_text(encoding="utf-8")
        self.assertNotIn("—", src)
        self.assertNotIn("–", src)

    def test_rules_catalog(self):
        ids = {r[0] for r in sd.RULES}
        for want in ("malicious-package", "vulnerable-dependency", "fresh-version", "package-not-found",
                     "action-not-pinned", "framework-outdated"):
            self.assertIn(want, ids)
        from _threats import threat_ids
        known = threat_ids()  # пункты справочника references/threats
        for rid, level, title, refs, fix in sd.RULES:
            self.assertIn(level, ("P0", "P1", "P2", "INFO"))
            self.assertTrue(title and fix, rid)
            self.assertNotIn("—", title + fix)
            self.assertNotIn("–", title + fix)
            self.assertTrue(refs, f"{rid} без refs")
            for ref in refs:
                self.assertIn(ref, known, f"{rid} ссылается на несуществующий {ref}")
        # каждое правило, которое умеет эмитить сканер, есть в каталоге
        emitted = set(re.findall(r'self\.add\(\s*"([a-z0-9-]+)"', (SCRIPTS / "scan_deps.py").read_text(encoding="utf-8")))
        self.assertTrue(emitted <= ids, f"нет в каталоге: {sorted(emitted - ids)}")

    def test_list_rules_cli(self):
        code, out, err = run_cli("--list-rules", "--json")
        self.assertEqual(code, 0, err)
        d = json.loads(out)
        self.assertEqual(d["tool"], "scan_deps")
        self.assertTrue(any(r["id"] == "fresh-version" for r in d["rules"]))
        for r in d["rules"]:
            self.assertIn(r["level"], ("P0", "P1", "P2", "INFO"))
            self.assertIsInstance(r["refs"], list)
            self.assertTrue(r["refs"], r["id"])
            self.assertEqual(r["doc"], "rules.md#" + r["id"])


# ------------------------------------------------------------------------------------------------------------
class TestTyposquat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sc = sd.Scanner(FIX / "typos", args_ns())

    def test_hits(self):
        self.assertEqual(self.sc.typosquat("reqeusts", "PyPI")[0], "requests")
        self.assertEqual(self.sc.typosquat("djnago", "PyPI")[0], "django")
        self.assertEqual(self.sc.typosquat("expresss", "npm")[0], "express")
        self.assertEqual(self.sc.typosquat("lodahs", "npm")[0], "lodash")
        self.assertEqual(self.sc.typosquat("@typs/node", "npm")[0], "@types/node")

    def test_no_false_positives(self):
        for n in ("react", "preact", "lucide-react", "clsx", "zod", "next", "nuxt", "sass-loader", "vitest",
                  "@types/nodee", "@radix-ui/react-dialog", "my-company-internal-lib"):
            self.assertIsNone(self.sc.typosquat(n, "npm"), n)
        for n in ("requests", "fastapi", "Pillow", "python_multipart", "aiogram", "my-bot"):
            self.assertIsNone(self.sc.typosquat(n, "PyPI"), n)


# ------------------------------------------------------------------------------------------------------------
class TestScanOffline(unittest.TestCase):
    def test_next_vuln(self):
        code, rep = scan_json(FIX / "next_vuln", "--offline")
        self.assertEqual(code, 1)
        nxt = rules(rep, "vulnerable-dependency", "next")
        self.assertEqual(len(nxt), 1)
        self.assertEqual(nxt[0]["level"], "P0")
        self.assertEqual(nxt[0]["file"], "package-lock.json")
        self.assertIsNotNone(nxt[0]["line"])
        ids = [v["id"] for v in nxt[0]["vulns"]]
        self.assertIn("CVE-2025-29927", ids)
        self.assertIn("GHSA-9qr9-h5gf-34mp", ids)
        self.assertIn("15.5.24", nxt[0]["fix"])
        self.assertEqual(rules(rep, "vulnerable-dependency", "react-server-dom-webpack")[0]["level"], "P0")
        self.assertEqual(rules(rep, "vulnerable-dependency", "astro")[0]["level"], "P1")    # dev: CRITICAL -> P1
        self.assertEqual(rules(rep, "vulnerable-dependency", "vite")[0]["level"], "P1")
        self.assertEqual(rules(rep, "vulnerable-dependency", "sharp")[0]["level"], "P1")
        self.assertEqual(rules(rep, "malicious-package", "chalk")[0]["level"], "P0")
        inst = rules(rep, "install-script")
        self.assertEqual([f["evidence"].split(":")[0] for f in inst], ["evil-postinstall@1.0.0"])
        allowed = rules(rep, "install-script-allowed")[0]
        self.assertIn("esbuild@0.25.0", allowed["evidence"])
        self.assertIn("sharp@0.34.0", allowed["evidence"])
        self.assertFalse(rules(rep, "vulnerable-dependency", "react"))
        self.assertFalse(rules(rep, "no-lockfile"))
        self.assertFalse(rules(rep, "framework-outdated"))
        self.assertEqual(rep["metrics"]["packages_total"], 10)
        self.assertEqual(rep["metrics"]["direct_deps"], 7)
        self.assertEqual(rep["metrics"]["osv_queries"], 0)
        self.assertTrue(any("--offline" in n for n in rep["notes"]))
        for f in rep["findings"]:
            self.assertTrue(f["doc"].startswith("rules.md#"))
            self.assertEqual(f["doc"], "rules.md#" + f["rule"])
            self.assertLessEqual(len(f.get("evidence", "")), 160)
            self.assertTrue(f.get("fix"))

    def test_prod_only(self):
        code, rep = scan_json(FIX / "next_vuln", "--offline", "--prod-only")
        self.assertEqual(code, 1)
        self.assertFalse(rules(rep, "vulnerable-dependency", "astro"))
        self.assertFalse(rules(rep, "vulnerable-dependency", "vite"))
        self.assertTrue(rules(rep, "vulnerable-dependency", "next"))
        self.assertTrue(rules(rep, "install-script"))       # скрипты проверяются у всех

    def test_no_lock(self):
        code, rep = scan_json(FIX / "no_lock", "--offline")
        self.assertEqual(code, 0)
        self.assertEqual(rules(rep, "no-lockfile")[0]["level"], "P1")
        rng = rules(rep, "vulnerable-range", "next")
        self.assertEqual(rng[0]["level"], "P2")
        self.assertEqual({f["evidence"].split(" ")[0] for f in rules(rep, "framework-outdated")}, {"next", "react"})
        self.assertEqual(rules(rep, "node-engine-outdated")[0]["level"], "P2")

    def test_safe_node_no_findings(self):
        code, rep = scan_json(FIX / "safe_node", "--offline")
        self.assertEqual(code, 0)
        self.assertEqual({k: rep["counts"][k] for k in ("P0", "P1", "P2")}, {"P0": 0, "P1": 0, "P2": 0},
                         [f["rule"] + " " + f.get("evidence", "") for f in rep["findings"]])
        self.assertEqual(rep["status"], "ok")

    def test_python(self):
        code, rep = scan_json(FIX / "python_proj", "--offline")
        self.assertEqual(code, 1)
        self.assertEqual(rules(rep, "vulnerable-dependency", "pillow")[0]["level"], "P0")
        self.assertEqual(rules(rep, "vulnerable-dependency", "pillow")[0]["file"], "uv.lock")
        star = rules(rep, "vulnerable-dependency", "starlette")
        self.assertEqual({f["file"] for f in star}, {"requirements.txt", "uv.lock"})
        self.assertTrue(all(f["level"] == "P1" for f in star))
        self.assertEqual(rules(rep, "vulnerable-dependency", "jinja2")[0]["level"], "P2")
        self.assertFalse(rules(rep, "vulnerable-dependency", "requests"))
        self.assertFalse(rules(rep, "vulnerable-dependency", "aiogram"))
        unp = rules(rep, "unpinned-deps")
        self.assertEqual(len(unp), 1)
        self.assertIn("fastapi", unp[0]["evidence"])
        self.assertNotIn("uvicorn", unp[0]["evidence"])     # подавлено комментарием security-ok
        self.assertEqual(rep["metrics"]["suppressed"], 1)
        self.assertEqual(rules(rep, "pip-extra-index-url")[0]["line"], 2)
        typo = rules(rep, "possible-typosquat")
        self.assertEqual(len(typo), 1)
        self.assertIn("reqeusts", typo[0]["evidence"])

    def test_poetry(self):
        code, rep = scan_json(FIX / "poetry_proj", "--offline")
        self.assertEqual(code, 0)
        self.assertEqual(rules(rep, "vulnerable-dependency", "urllib3")[0]["level"], "P1")
        self.assertEqual(rules(rep, "vulnerable-dependency", "requests")[0]["level"], "P2")
        self.assertFalse(rules(rep, "vulnerable-dependency", "jinja2"))
        self.assertFalse(rules(rep, "unpinned-deps"))       # есть poetry.lock

    def test_ci_docker(self):
        code, rep = scan_json(FIX / "ci_docker", "--offline")
        self.assertEqual(code, 0)
        p2 = [f["evidence"] for f in rules(rep, "action-not-pinned") if f["level"] == "P2"]
        self.assertEqual(sorted(p2), ["uses: quoted-org/quoted-action@v2", "uses: some-org/deploy-action@main"])
        info = [f for f in rules(rep, "action-not-pinned") if f["level"] == "INFO"]
        self.assertIn("actions/checkout@v4", info[0]["evidence"])
        self.assertEqual([f["evidence"] for f in rules(rep, "action-docker-unpinned")], ["uses: docker://alpine:3.19"])
        imgs = sorted(f["evidence"] for f in rules(rep, "base-image-unpinned"))
        self.assertEqual(imgs, ["FROM nginx:latest", "FROM python (без тега)", "image: redis (без тега)"])
        rt = sorted(f["file"] for f in rules(rep, "runtime-outdated"))
        self.assertEqual(rt, [".nvmrc", "Dockerfile", "Dockerfile"])
        self.assertEqual(rep["metrics"]["suppressed"], 1)
        self.assertTrue(any("${BASE_IMAGE}" in n for n in rep["notes"]))
        self.assertFalse(any("other-org" in f.get("evidence", "") for f in rep["findings"]))
        self.assertFalse(any("postgres" in f.get("evidence", "") for f in rep["findings"]))

    def test_typos_fixture(self):
        code, rep = scan_json(FIX / "typos", "--offline")
        got = {f["evidence"].split(" ")[0] for f in rules(rep, "possible-typosquat")}
        self.assertEqual(got, {"reqeusts", "djnago", "expresss", "lodahs", "@typs/node"})
        self.assertFalse(rules(rep, "lockfile-out-of-sync"))

    def test_cyrillic_path_out_and_readonly(self):
        tmp = Path(tempfile.mkdtemp(prefix="scan deps "))
        try:
            proj = tmp / "мой проект с пробелами"
            shutil.copytree(FIX / "next_vuln", proj)
            before = snapshot(proj)
            out = tmp / "отчёты" / "зависимости.json"
            code, text, err = run_cli(proj, "--offline", "--out", out)
            self.assertEqual(code, 1, err)
            self.assertIn("есть P0, выкладывать нельзя", text)
            self.assertIn("malicious-package", text)
            rep = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(rep["tool"], "scan_deps")
            self.assertTrue(rep["target"].endswith("мой проект с пробелами"))
            self.assertEqual(snapshot(proj), before)   # в папке проекта ничего не появилось и не изменилось
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cli_errors_and_empty(self):
        code, _, err = run_cli(FIX / "next_vuln", "--bad-flag")
        self.assertEqual(code, 3)
        code, rep = scan_json(FIX / "нет такой папки")
        self.assertEqual(code, 3)
        self.assertEqual(rep["status"], "error")
        tmp = Path(tempfile.mkdtemp())
        try:
            code, rep = scan_json(tmp, "--offline")
            self.assertEqual(code, 0)
            self.assertEqual(rep["status"], "not_checked")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------------------
class TestFakeNetwork(unittest.TestCase):
    """Логика OSV и реестров на подменённой сети (без интернета)."""

    def test_osv_flow(self):
        rec = dict(TestOsvHelpers.REC, id="GHSA-fake-0001", aliases=["CVE-2025-29927"])
        low = {"id": "GHSA-fake-low", "summary": "low one", "database_specific": {"severity": "LOW"},
               "affected": [{"package": {"ecosystem": "npm", "name": "react"},
                             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "19.0.1"}]}]}]}

        def batch(body):
            res = []
            for q in body["queries"]:
                name = q["package"]["name"]
                res.append({"vulns": [{"id": "GHSA-fake-0001"}]} if name == "next" else
                           {"vulns": [{"id": "GHSA-fake-low"}]} if name == "react" else {})
            return {"results": res}
        net = FakeNet({sd.OSV_VULN + "GHSA-fake-0001": (200, rec), sd.OSV_VULN + "GHSA-fake-low": (200, low)}, batch)
        sc = sd.Scanner(FIX / "next_vuln", args_ns(offline=False, no_registry=True))
        sc.net = net
        old = sd.which
        sd.which = lambda n: None
        try:
            rep = sc.run().to_dict()
        finally:
            sd.which = old
        nxt = rules(rep, "vulnerable-dependency", "next")[0]
        ids = [v["id"] for v in nxt["vulns"]]
        self.assertEqual(ids.count("CVE-2025-29927"), 1)          # known_vulns и OSV склеены по псевдониму
        self.assertEqual(rules(rep, "vulnerable-dependency", "react")[0]["level"], "INFO")
        self.assertEqual(rep["metrics"]["osv_queries"], 3)       # 1 querybatch + 2 детали

    def test_registry_flow(self):
        today = dt.date.today()
        fresh = (today - dt.timedelta(days=5)).isoformat() + "T10:00:00.000Z"
        routes = {
            sd.NPM_DL + "expresss": (404, None), sd.NPM_REG + "expresss": (404, None),
            sd.NPM_DL + "lodahs": (200, {"downloads": 3}),
            sd.NPM_REG + "lodahs": (200, {"versions": {"4.17.21": {}}, "time": {"created": fresh}}),
            sd.NPM_DL + "@typs/node": (200, {"downloads": 20000}),
            sd.NPM_REG + "@typs%2Fnode": (200, {"versions": {"1": {}}, "time": {"created": "2015-01-01T00:00:00Z"}}),
            sd.NPM_DL + "@types/nodee": (200, {"downloads": 0}),
            sd.NPM_REG + "@types%2Fnodee": (200, {"time": {"unpublished": {"time": "2020-01-01"}}}),
            sd.PYPI_JSON.format("reqeusts"): (404, None),
            sd.PYPI_JSON.format("djnago"): (200, {"releases": {"5.0.1": [{"upload_time_iso_8601": fresh}]}}),
        }
        sc = sd.Scanner(FIX / "typos", args_ns(offline=False, no_osv=True))
        sc.net = FakeNet(routes)
        rep = sc.run().to_dict()
        nf = {f["evidence"].split(":")[0] for f in rules(rep, "package-not-found")}
        self.assertEqual(nf, {"expresss", "reqeusts", "@types/nodee"})
        self.assertIn("похоже на express", rules(rep, "package-not-found")[0]["evidence"] + " ".join(
            f["evidence"] for f in rules(rep, "package-not-found")))
        new = {f["evidence"].split(":")[0] for f in rules(rep, "package-too-new")}
        self.assertEqual(new, {"lodahs", "djnago"})
        self.assertEqual([f["evidence"].split(":")[0] for f in rules(rep, "package-low-downloads")], ["lodahs"])
        typo = {f["evidence"].split(" ")[0] for f in rules(rep, "possible-typosquat")}
        self.assertEqual(typo, {"lodahs", "djnago"})     # @typs/node: 20000 скачиваний, подозрение снято
        self.assertEqual(rep["metrics"]["registry_checked"], 6)


    def test_private_scope_not_sent_to_public_registry(self):
        sc = sd.Scanner(FIX / "private_scope", args_ns(offline=False, no_osv=True))
        net = FakeNet({sd.NPM_DL + "some-native": (200, {"downloads": 100000})})
        sc.net = net
        rep = sc.run().to_dict()
        self.assertFalse([u for u in net.calls if "mycorp" in u], net.calls)
        self.assertFalse(rules(rep, "package-not-found"))
        self.assertTrue(any("@mycorp" in n for n in rep["notes"]))
        self.assertEqual(rules(rep, "install-script")[0]["level"], "INFO")      # ignore-scripts=true
        bad = rules(rep, "insecure-registry-url")
        self.assertEqual((bad[0]["file"], bad[0]["line"], bad[0]["level"]), (".npmrc", 4, "P1"))
        conf = sd.parse_npmrc("; x\n@a:registry=https://r/\nignore-scripts = true\n")
        self.assertEqual(conf["scopes"], {"@a": "https://r/"})
        self.assertTrue(conf["ignore_scripts"])

    def test_known_vulns_age(self):
        self.assertEqual(sd.known_age_days("2026-10-06", dt.date(2026, 12, 7)), 62)
        self.assertIsNone(sd.known_age_days("?"))
        self.assertEqual((sd.NEW_PACKAGE_DAYS, sd.FRESH_VERSION_DAYS), (90, 7))

    def test_fresh_version_quarantine(self):
        now = dt.datetime.now(dt.timezone.utc)
        fresh = (now - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        old = "2025-01-01T00:00:00.000Z"
        # безопасный проект safe_node: direct-версии next 16.3.6 (свежая), остальные старые
        packument = {
            "next": {"versions": {"16.3.6": {}}, "time": {"created": old, "16.3.6": fresh}},
            "react": {"versions": {"19.2.8": {}}, "time": {"created": old, "19.2.8": old}},
            "react-dom": {"versions": {"19.2.8": {}}, "time": {"created": old, "19.2.8": old}},
            "lucide-react": {"versions": {"0.500.0": {}}, "time": {"created": old, "0.500.0": old}},
            "clsx": {"versions": {"2.1.1": {}}, "time": {"created": old, "2.1.1": old}},
        }
        routes = {}
        for name, doc in packument.items():
            routes[sd.NPM_REG + name] = (200, doc)
            routes[sd.NPM_DL + name] = (200, {"downloads": 100000})
        sc = sd.Scanner(FIX / "safe_node", args_ns(offline=False, no_osv=True))
        sc.net = FakeNet(routes)
        rep = sc.run().to_dict()
        fv = rules(rep, "fresh-version")
        self.assertEqual([f["package"] for f in fv], ["next"])
        self.assertEqual(fv[0]["level"], "P2")
        self.assertIn("16.3.6", fv[0]["evidence"])
        self.assertEqual(fv[0]["doc"], "rules.md#fresh-version")

    def test_fresh_version_pypi(self):
        # Python-бот: версия из == опубликована вчера (P2), старая версия и версия 2.0 против релиза 2.0.0 без находки
        now = dt.datetime.now(dt.timezone.utc)
        fresh = (now - dt.timedelta(hours=20)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        old = "2025-01-01T00:00:00.000000Z"
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "requirements.txt").write_text("aiogram==3.99.0\nrequests==2.32.4\npillow==12.0\n", encoding="utf-8")
            Path(tmp, "uv.lock").write_text("version = 1\n", encoding="utf-8")
            routes = {
                sd.PYPI_JSON.format("aiogram"): (200, {"releases": {
                    "3.98.0": [{"upload_time_iso_8601": old}],
                    "3.99.0": [{"upload_time_iso_8601": fresh}, {"upload_time_iso_8601": fresh}]}}),
                sd.PYPI_JSON.format("requests"): (200, {"releases": {"2.32.4": [{"upload_time_iso_8601": old}]}}),
                sd.PYPI_JSON.format("pillow"): (200, {"releases": {"12.0.0": [{"upload_time_iso_8601": old}]}}),
            }
            sc = sd.Scanner(Path(tmp), args_ns(offline=False, no_osv=True))
            sc.net = FakeNet(routes)
            rep = sc.run().to_dict()
        fv = rules(rep, "fresh-version")
        self.assertEqual([(f["package"], f["version"], f["ecosystem"]) for f in fv], [("aiogram", "3.99.0", "PyPI")])
        self.assertEqual((fv[0]["file"], fv[0]["line"], fv[0]["level"]), ("requirements.txt", 1, "P2"))
        self.assertEqual(fv[0]["doc"], "rules.md#fresh-version")
        self.assertEqual(rep["metrics"].get("fresh_checked"), 3)

    def test_fresh_version_offline_skipped(self):
        # офлайн: карантин свежих версий не проверяется
        code, rep = scan_json(FIX / "safe_node", "--offline")
        self.assertEqual(code, 0)
        self.assertFalse(rules(rep, "fresh-version"))


# ------------------------------------------------------------------------------------------------------------
@unittest.skipUnless(NETWORK, "сетевые тесты: SITE_SECURITY_NETWORK=1")
class TestNetwork(unittest.TestCase):
    def test_osv_real(self):
        code, rep = scan_json(FIX / "next_vuln", "--no-registry")
        self.assertEqual(code, 1)
        nxt = rules(rep, "vulnerable-dependency", "next")[0]
        ids = {v["id"] for v in nxt["vulns"]}
        self.assertTrue(ids & {"CVE-2025-29927", "GHSA-f82v-jwr5-mffw"})
        self.assertGreater(len(ids), 10)
        self.assertGreater(rep["metrics"]["osv_queries"], 1)
        self.assertFalse(any(n.startswith("не проверено: база OSV") for n in rep["notes"]), rep["notes"])

    def test_npm_registry_real(self):
        sc = sd.Scanner(FIX / "typos", args_ns(offline=False))
        self.assertTrue(sc.npm_registry("left-pad")["exists"])
        self.assertIs(sc.npm_registry("site-security-nonexistent-pkg-zz9q")["exists"], False)
        self.assertIs(sc.npm_registry("@typs/node")["exists"], False)

    def test_pypi_registry_real(self):
        sc = sd.Scanner(FIX / "typos", args_ns(offline=False))
        res = sc.pypi_registry("requests")
        self.assertTrue(res["exists"])
        self.assertLess(res["created"], dt.date(2012, 1, 1))
        self.assertIs(sc.pypi_registry("site-security-nonexistent-pkg-zz9q")["exists"], False)

    def test_full_online_typos(self):
        code, rep = scan_json(FIX / "typos")
        flagged = {f["evidence"].split(":")[0].split(" ")[0] for f in rep["findings"]
                   if f["rule"] in ("package-not-found", "possible-typosquat", "malicious-package", "package-too-new")}
        self.assertIn("reqeusts", flagged)
        self.assertIn("expresss", flagged)
        self.assertGreater(rep["metrics"]["registry_checked"], 0)


if __name__ == "__main__":
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8")
        except Exception:
            pass
    unittest.main()
