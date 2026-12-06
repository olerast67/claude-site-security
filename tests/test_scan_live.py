# -*- coding: utf-8 -*-
"""Тесты scan_live.py.

Юнит-тесты чистых функций (TLS, CSP, куки, CORS, сигнатуры, soft-404, SPF/DMARC, захват,
открытый редирект) идут без сети. Интеграция поднимает http.server в потоке на 127.0.0.1
на случайном порту с фикстурами и проверяет и срабатывание, и отсутствие ложных находок.
Сетевой тест DNS для example.com включается переменной окружения SITE_SECURITY_NETWORK=1.
"""
import io
import json
import os
import re
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))

import scan_live as sl  # noqa: E402
from _common import Report  # noqa: E402

NETWORK = os.environ.get("SITE_SECURITY_NETWORK") == "1"
# Фейковый секрет собираем из кусков (без слов-заглушек вроде fake/example внутри самого токена,
# иначе фильтр placeholders в сканере справедливо его отсеет). Повтор 'A' явно показывает подделку.
FAKE_ANTHROPIC = "sk-ant-" + "api03-" + ("A" * 100)


class FakeDNS:
    """Подмена socket.getaddrinfo: имя -> IP из словаря, IP-литералы как есть, остальное gaierror."""

    def __init__(self, table):
        self.table = table
        self.orig = sl.socket.getaddrinfo

    def __call__(self, host, port, *a, **k):
        if sl.is_ip(str(host)):
            return self.orig(host, port, *a, **k)
        if host in self.table:
            return [(2, 1, 6, "", (self.table[host], port or 0))]
        raise sl.socket.gaierror("no such host")

    def __enter__(self):
        sl.socket.getaddrinfo = self
        return self

    def __exit__(self, *exc):
        sl.socket.getaddrinfo = self.orig


class TestFetcherScope(unittest.TestCase):
    """Сканер не уходит с проверяемого сайта: редирект, <script src> и .map на чужой хост не запрашиваются."""

    def fetcher(self, target, **kw):
        return sl.Fetcher(1, 0, 10, Report("t", "x"), target_host=target, **kw)

    def test_local_target_stays_local(self):
        f = self.fetcher("127.0.0.1")
        self.assertTrue(f.host_allowed("127.0.0.1")[0])
        self.assertTrue(f.host_allowed("localhost")[0])
        self.assertFalse(f.host_allowed("example.org")[0])
        self.assertFalse(f.host_allowed("169.254.169.254")[0])

    def test_domain_target_blocks_foreign_and_ip(self):
        with FakeDNS({"example.com": "93.184.215.14"}):
            f = self.fetcher("example.com")
            self.assertTrue(f.host_allowed("example.com")[0])
            self.assertFalse(f.host_allowed("evil.example")[0])
            self.assertFalse(f.host_allowed("169.254.169.254")[0])
            self.assertFalse(f.host_allowed("127.0.0.1")[0])

    def test_subdomain_on_internal_address_blocked(self):
        with FakeDNS({"example.com": "93.184.215.14", "www.example.com": "93.184.215.14",
                      "int.example.com": "10.0.0.5"}):
            f = self.fetcher("example.com")
            self.assertFalse(f.host_allowed("int.example.com")[0])
            self.assertTrue(f.host_allowed("www.example.com")[0])

    def test_target_itself_on_internal_address_blocked(self):
        # DNS rebinding: имя своего сайта указывает на адрес внутренней сети
        with FakeDNS({"example.com": "192.168.1.1"}):
            ok, why = self.fetcher("example.com").host_allowed("example.com")
            self.assertFalse(ok)
            self.assertIn("--allow-internal", why)
            self.assertTrue(self.fetcher("example.com", allow_internal=True).host_allowed("example.com")[0])
        with FakeDNS({"example.com": "::ffff:127.0.0.1"}):
            self.assertFalse(self.fetcher("example.com").host_allowed("example.com")[0])

    def test_shared_hosting_neighbours_are_foreign(self):
        with FakeDNS({"alice.github.io": "185.199.108.153", "bob.github.io": "185.199.108.153",
                      "app.vercel.app": "76.76.21.21", "evil.vercel.app": "76.76.21.21"}):
            self.assertFalse(self.fetcher("alice.github.io").host_allowed("bob.github.io")[0])
            self.assertFalse(self.fetcher("app.vercel.app").host_allowed("evil.vercel.app")[0])

    def test_scope_is_site_and_subdomains(self):
        self.assertTrue(sl.same_site("cdn.example.com", "www.example.com"))
        self.assertTrue(sl.same_site("example.com", "www.example.com"))
        self.assertTrue(sl.same_site("a.b.example.com", "example.com"))
        self.assertFalse(sl.same_site("example.com", "blog.example.com"))
        self.assertFalse(sl.same_site("shop.example.com", "blog.example.com"))
        self.assertFalse(sl.same_site("notexample.com", "example.com"))
        self.assertFalse(sl.same_site("example.com.evil.org", "example.com"))

    def test_connection_goes_to_pinned_address(self):
        # первый ответ DNS проверен и запомнен; смена ответа на внутренний адрес не меняет, куда идёт запрос
        seen = {}

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                seen["host"] = self.headers.get("Host")
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        try:
            dns = FakeDNS({"site.example": "127.0.0.1"})
            with dns:
                f = self.fetcher("site.example", allow_internal=True)
                self.assertTrue(f.host_allowed("site.example")[0])
                dns.table["site.example"] = "203.0.113.7"  # сменился ответ DNS
                r = f.request("GET", f"http://site.example:{port}/")
            self.assertIsNotNone(r, f.report.notes)
            self.assertEqual(r.status, 200)
            self.assertEqual(seen["host"], f"site.example:{port}")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_request_to_foreign_host_not_sent(self):
        f = self.fetcher("127.0.0.1")
        self.assertIsNone(f.request("GET", "http://169.254.169.254/latest/meta-data/"))
        self.assertEqual(f.count, 0)
        self.assertTrue(any("не выполнен" in n for n in f.report.notes), f.report.notes)

    def test_subdomain_takeover_check_stays_on_site(self):
        calls = []
        orig = sl.doh_query
        sl.doh_query = lambda name, qtype, timeout: calls.append(name) or None
        try:
            f = self.fetcher("example.com")
            rep = f.report
            args = type("A", (), {"timeout": 1})()
            sl.check_subdomains(["evil.org", "10.0.0.1", "example.com.evil.org"], args, {}, rep, f, "example.com")
        finally:
            sl.doh_query = orig
        self.assertEqual(calls, [])
        self.assertEqual(f.count, 0)
        self.assertEqual(sum("пропущен" in n for n in rep.notes), 3, rep.notes)


# --------------------------------------------------------------------------- #
# Чистые функции
# --------------------------------------------------------------------------- #
class TestPure(unittest.TestCase):
    def test_host_kind(self):
        self.assertEqual(sl.host_kind("localhost"), "local")
        self.assertEqual(sl.host_kind("127.0.0.1"), "local")
        self.assertEqual(sl.host_kind("::1"), "local")
        self.assertEqual(sl.host_kind("app.localhost"), "local")
        self.assertEqual(sl.host_kind("my.test"), "local")
        self.assertEqual(sl.host_kind("example.com"), "domain")
        self.assertEqual(sl.host_kind("8.8.8.8"), "ip")

    def test_ownership(self):
        sites = [{"domain": "example.com"}]
        self.assertTrue(sl.ownership_allowed("example.com", False, sites)[0])
        self.assertTrue(sl.ownership_allowed("blog.example.com", False, sites)[0])
        self.assertFalse(sl.ownership_allowed("evil.com", False, sites)[0])
        self.assertTrue(sl.ownership_allowed("evil.com", True, sites)[0])
        self.assertTrue(sl.ownership_allowed("localhost", False, [])[0])
        # владение поддоменом не даёт права на родительский домен и соседей
        sub = [{"domain": "blog.example.com"}]
        self.assertFalse(sl.ownership_allowed("example.com", False, sub)[0])
        self.assertFalse(sl.ownership_allowed("shop.example.com", False, sub)[0])
        self.assertTrue(sl.ownership_allowed("example.com", False, [{"domain": "www.example.com"}])[0])

    def test_registrable(self):
        self.assertEqual(sl.registrable("blog.example.com"), "example.com")
        self.assertEqual(sl.registrable("example.com"), "example.com")
        self.assertEqual(sl.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(sl.registrable("alice.github.io"), "alice.github.io")
        self.assertEqual(sl.registrable("x.app.vercel.app"), "app.vercel.app")
        self.assertEqual(sl.registrable("shop.example.msk.ru"), "example.msk.ru")

    def test_cert_expiry(self):
        now = time.time()
        soon = time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(now + 10 * 86400))
        self.assertLess(sl.parse_cert_expiry(soon, now), 11)
        self.assertGreater(sl.parse_cert_expiry(soon, now), 9)
        past = time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(now - 5 * 86400))
        self.assertLess(sl.parse_cert_expiry(past, now), 0)
        self.assertIsNone(sl.parse_cert_expiry("не дата", now))

    def test_cert_hostname(self):
        self.assertTrue(sl.host_matches_cert("example.com", ["example.com"]))
        self.assertTrue(sl.host_matches_cert("www.example.com", ["*.example.com"]))
        self.assertFalse(sl.host_matches_cert("a.b.example.com", ["*.example.com"]))
        self.assertFalse(sl.host_matches_cert("evil.com", ["example.com"]))

    def test_classify_cert_error(self):
        self.assertEqual(sl.classify_cert_error("certificate has expired"), "cert-expired")
        self.assertEqual(sl.classify_cert_error("hostname 'x' doesn't match"), "cert-hostname-mismatch")
        self.assertEqual(sl.classify_cert_error("self signed certificate"), "cert-untrusted")

    def test_parse_csp(self):
        csp = sl.parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'")
        self.assertEqual(csp["default-src"], ["'self'"])
        self.assertIn("'unsafe-inline'", csp["script-src"])
        self.assertEqual(csp["object-src"], ["'none'"])

    def test_eval_csp_unsafe_inline(self):
        rules = [r[0] for r in sl.eval_csp(sl.parse_csp("script-src 'self' 'unsafe-inline'"))]
        self.assertIn("csp-unsafe-inline", rules)
        # с nonce уже не находка
        rules2 = [r[0] for r in sl.eval_csp(sl.parse_csp("script-src 'self' 'unsafe-inline' 'nonce-abc'; object-src 'none'; base-uri 'self'"))]
        self.assertNotIn("csp-unsafe-inline", rules2)

    def test_eval_csp_wildcard(self):
        rules = [r[0] for r in sl.eval_csp(sl.parse_csp("script-src * "))]
        self.assertIn("csp-wildcard-script", rules)

    def test_eval_csp_clean(self):
        rules = [r[0] for r in sl.eval_csp(sl.parse_csp(
            "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'self'"))]
        self.assertEqual(rules, [])

    def test_security_headers_missing(self):
        rules = [r[0] for r in sl.eval_security_headers({}, True)]
        for want in ("no-hsts", "no-csp", "no-clickjacking-protection", "no-nosniff", "no-referrer-policy"):
            self.assertIn(want, rules)

    def test_security_headers_version(self):
        rules = [r[0] for r in sl.eval_security_headers({"x-powered-by": "Express"}, True)]
        self.assertIn("version-disclosure", rules)
        rules2 = [r[0] for r in sl.eval_security_headers({"server": "nginx/1.24.0"}, True)]
        self.assertIn("version-disclosure", rules2)

    def test_parse_set_cookie(self):
        c = sl.parse_set_cookie("sid=abc123; Path=/; HttpOnly; Secure; SameSite=Lax")
        self.assertEqual(c["name"], "sid")
        self.assertIn("httponly", c["attrs"])
        self.assertIn("secure", c["attrs"])
        self.assertEqual(c["attrs"]["samesite"], "Lax")

    def test_eval_cookie(self):
        markers = ["session", "sid", "auth", "token"]
        c = sl.parse_set_cookie("sessionid=SECRET; Path=/")
        rules = [r[0] for r in sl.eval_cookie(c, True, markers)]
        self.assertIn("cookie-no-secure", rules)
        self.assertIn("cookie-no-httponly", rules)
        self.assertIn("cookie-no-samesite", rules)
        # значение куки не должно попасть в evidence
        for _, _, ev in sl.eval_cookie(c, True, markers):
            self.assertNotIn("SECRET", ev)

    def test_eval_cookie_clean(self):
        markers = ["session", "sid"]
        c = sl.parse_set_cookie("sid=x; Secure; HttpOnly; SameSite=Lax")
        self.assertEqual(sl.eval_cookie(c, True, markers), [])

    def test_eval_cookie_samesite_none(self):
        markers = ["session"]
        c = sl.parse_set_cookie("a=b; SameSite=None")
        rules = [r[0] for r in sl.eval_cookie(c, True, markers)]
        self.assertIn("cookie-samesite-none-insecure", rules)

    def test_eval_cors(self):
        self.assertEqual(sl.eval_cors(
            {"access-control-allow-origin": "https://evil.example",
             "access-control-allow-credentials": "true"}, "https://evil.example")[0],
            "cors-reflect-credentials")
        self.assertEqual(sl.eval_cors(
            {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"},
            "https://evil.example")[0], "cors-wildcard-credentials")
        self.assertEqual(sl.eval_cors({"access-control-allow-origin": "null"}, "https://evil.example")[0],
                         "cors-null-origin")
        self.assertIsNone(sl.eval_cors({"access-control-allow-origin": "https://example.com"}, "https://evil.example"))
        self.assertIsNone(sl.eval_cors({}, "https://evil.example"))

    def test_sig_match(self):
        self.assertTrue(sl.sig_match({"kind": "regex", "value": "^ref:"}, b"ref: refs/heads/main"))
        self.assertTrue(sl.sig_match({"kind": "contains", "value": "[core]"}, b"[core]\n\trepo=x"))
        self.assertTrue(sl.sig_match({"kind": "prefix", "value": "SQLite format 3"}, b"SQLite format 3\x00rest"))
        self.assertTrue(sl.sig_match({"kind": "hexprefix", "value": "504b0304"}, b"PK\x03\x04zip"))
        self.assertTrue(sl.sig_match({"kind": "envlines"}, b"API_KEY=abc\nDB=1"))
        self.assertFalse(sl.sig_match({"kind": "envlines"}, b"<html>no env here</html>"))
        self.assertTrue(sl.sig_match({"kind": "any", "value": [
            {"kind": "contains", "value": "CREATE TABLE"}, {"kind": "contains", "value": "INSERT INTO"}]},
            b"INSERT INTO users VALUES(1)"))

    def test_soft404(self):
        base = [sl.body_fingerprint(200, b"not found page here")]
        self.assertTrue(sl.is_soft404(sl.body_fingerprint(200, b"not found page here"), base))
        self.assertFalse(sl.is_soft404(sl.body_fingerprint(200, b"SQLite format 3\x00" + b"x" * 500), base))

    def test_spf(self):
        self.assertIsNone(sl.eval_spf(["v=spf1 include:_spf.google.com -all"]))
        self.assertEqual(sl.eval_spf([])[0], "no-spf")
        self.assertEqual(sl.eval_spf(["v=spf1 +all"])[0], "spf-plusall")
        self.assertEqual(sl.eval_spf(["v=spf1 ~all"])[0], "spf-softall")

    def test_dmarc(self):
        self.assertIsNone(sl.eval_dmarc(["v=DMARC1; p=reject"]))
        self.assertEqual(sl.eval_dmarc([])[0], "no-dmarc")
        self.assertEqual(sl.eval_dmarc(["v=DMARC1; p=none"])[0], "dmarc-none")

    def test_takeover(self):
        svc = {"github.io": ["There isn't a GitHub Pages site here"]}
        self.assertIsNotNone(sl.detect_takeover(["user.github.io"], svc, False, "There isn't a GitHub Pages site here"))
        self.assertIsNotNone(sl.detect_takeover(["user.github.io"], svc, True, ""))
        self.assertIsNone(sl.detect_takeover(["user.github.io"], svc, False, "нормальный сайт"))

    def test_open_redirect_target(self):
        self.assertTrue(sl.open_redirect_target("https://example.org/", "example.org"))
        self.assertTrue(sl.open_redirect_target("//example.org/x", "example.org"))
        self.assertTrue(sl.open_redirect_target("/\\example.org", "example.org"))
        self.assertFalse(sl.open_redirect_target("/local/path", "example.org"))
        self.assertFalse(sl.open_redirect_target("https://example.com/", "example.org"))

    def test_scan_js_secrets_masks(self):
        patterns = {"patterns": [{"id": "anthropic-api-key", "level": "P0", "name": "ключ Anthropic",
                                  "regex": r"\bsk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_\-]{20,}"}],
                    "placeholders": ["your", "example", "xxx"]}
        r = Report("t", "x")
        sl.scan_js_secrets("https://x/app.js", "const k='" + FAKE_ANTHROPIC + "'", r, patterns)
        self.assertEqual(len(r.findings), 1)
        self.assertEqual(r.findings[0]["rule"], "secret-in-served-js")
        # полный ключ не должен утечь в отчёт
        self.assertNotIn(FAKE_ANTHROPIC, json.dumps(r.to_dict(), ensure_ascii=False))

    def test_scan_js_secrets_placeholder(self):
        patterns = {"patterns": [{"id": "generic", "level": "P0", "name": "x", "regex": r"KEY-[A-Za-z]+"}],
                    "placeholders": ["example"]}
        r = Report("t", "x")
        sl.scan_js_secrets("https://x/app.js", "KEY-exampleValue", r, patterns)
        self.assertEqual(len(r.findings), 0)


# --------------------------------------------------------------------------- #
# Интеграция: локальный http.server
# --------------------------------------------------------------------------- #
def make_handler(routes, cookies=None, headers_map=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, body=b"", ctype="text/html; charset=utf-8", extra=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            extra = dict(headers_map or {})
            for c in (cookies or []):
                extra.setdefault("Set-Cookie", c)  # только одна кука в тесте
            if path in routes:
                spec = routes[path]
                body = spec["body"] if isinstance(spec["body"], bytes) else spec["body"].encode("utf-8")
                self._send(spec.get("status", 200), body, spec.get("ctype", "text/html; charset=utf-8"),
                           {**extra, **spec.get("headers", {})})
            else:
                self._send(404, b"<html><body>404 not found unique</body></html>", extra=extra)

        do_HEAD = do_GET

        def do_OPTIONS(self):
            self._send(200, b"", extra={"Allow": "GET,HEAD,OPTIONS"})

    return H


class LocalSite:
    def __init__(self, routes, cookies=None, headers_map=None):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(routes, cookies, headers_map))
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.port}"

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


def run_scan(url, **overrides):
    """Прогнать scan() против локального сайта, вернуть Report. По умолчанию всё быстрое и без сети."""
    class Args:
        pass
    a = Args()
    a.url = url
    a.json = False
    a.out = None
    a.owner_confirmed = True
    a.pages = overrides.get("pages", 5)
    a.delay = 0.0
    a.max_requests = overrides.get("max_requests", 200)
    a.timeout = 5.0
    a.no_probe = overrides.get("no_probe", False)
    a.no_ports = overrides.get("no_ports", True)
    a.no_dns = overrides.get("no_dns", True)
    a.subdomains = []
    a.insecure_localhost = True
    a.admin_path = overrides.get("admin_path", "")
    probes = sl.load_data("live_probes.json")
    patterns = sl.load_data("secret_patterns.json")
    r = Report("scan_live", url)
    sl.scan(url, a, r, probes, patterns)
    return r


def rules_of(report):
    return {f["rule"] for f in report.findings}


class TestIntegration(unittest.TestCase):
    def test_exposed_git_and_env(self):
        routes = {
            "/": {"body": "<html><body><h1>дом</h1></body></html>"},
            "/.git/HEAD": {"body": "ref: refs/heads/main\n", "ctype": "text/plain"},
            "/.env": {"body": "SECRET_KEY=FAKEFAKEabc123\nDB_URL=postgres://x\n", "ctype": "text/plain"},
        }
        with LocalSite(routes) as url:
            r = run_scan(url)
        rules = rules_of(r)
        self.assertIn("exposed-git-dir", rules)
        self.assertIn("exposed-env-file", rules)
        # секрет из .env не должен утечь целиком (в .env мы не сканируем секреты, но проверим отсутствие в отчёте)
        self.assertNotIn("FAKEFAKEabc123", json.dumps(r.to_dict(), ensure_ascii=False))

    def test_no_false_positive_catchall_200(self):
        # сайт отдаёт одну и ту же страницу на любой путь: служебных находок быть не должно
        catch = "<html><body>всегда одно и то же, тут ничего секретного</body></html>"

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = catch.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            do_HEAD = do_GET

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            r = run_scan(f"http://127.0.0.1:{port}", pages=1)
        finally:
            httpd.shutdown()
            httpd.server_close()
        rules = rules_of(r)
        for bad in ("exposed-git-dir", "exposed-env-file", "exposed-database", "exposed-backup",
                    "exposed-sql-dump", "dir-listing"):
            self.assertNotIn(bad, rules, f"ложное срабатывание {bad} на сайте, отдающем 200 на всё")

    def test_headers_csp_unsafe_inline(self):
        routes = {"/": {"body": "<html><body>x</body></html>",
                        "headers": {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}}}
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1, no_probe=True)
        self.assertIn("csp-unsafe-inline", rules_of(r))

    def test_cookies_no_flags(self):
        routes = {"/": {"body": "<html><body>x</body></html>"}}
        with LocalSite(routes, cookies=["sessionid=abc; Path=/"]) as url:
            r = run_scan(url, pages=1, no_probe=True)
        rules = rules_of(r)
        self.assertIn("cookie-no-httponly", rules)
        self.assertIn("cookie-no-samesite", rules)
        # значение куки не в отчёте
        self.assertNotIn("abc", "".join(f.get("evidence", "").replace("Set-Cookie", "") for f in r.findings))

    def test_cors_reflect(self):
        routes = {"/": {"body": "<html><body>x</body></html>",
                        "headers": {"Access-Control-Allow-Origin": "https://evil.example",
                                    "Access-Control-Allow-Credentials": "true"}}}
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1, no_probe=True)
        self.assertIn("cors-reflect-credentials", rules_of(r))
        self.assertEqual(r.exit_code(), 1)  # P0 -> код 1

    def test_dir_listing(self):
        routes = {
            "/": {"body": "<html><body><a href='/uploads/'>u</a></body></html>"},
            "/uploads/": {"body": "<html><head><title>Index of /uploads</title></head><body>Index of /uploads</body></html>"},
        }
        with LocalSite(routes) as url:
            r = run_scan(url)
        self.assertIn("dir-listing", rules_of(r))

    def test_js_secret_and_sourcemap(self):
        js = "var k = '" + FAKE_ANTHROPIC + "';\n//# sourceMappingURL=app.js.map\n"
        smap = json.dumps({"version": 3, "sources": ["/app/api/route.ts"],
                           "sourcesContent": ["use server\nconst x=process.env.SECRET"], "mappings": "AAAA"})
        routes = {
            "/": {"body": "<html><body><script src='/app.js'></script></body></html>"},
            "/app.js": {"body": js, "ctype": "application/javascript"},
            "/app.js.map": {"body": smap, "ctype": "application/json"},
        }
        with LocalSite(routes) as url:
            r = run_scan(url, no_probe=True)
        rules = rules_of(r)
        self.assertIn("secret-in-served-js", rules)
        self.assertIn("source-map-exposed", rules)
        self.assertNotIn(FAKE_ANTHROPIC, json.dumps(r.to_dict(), ensure_ascii=False))

    def test_form_on_http(self):
        routes = {"/": {"body": "<html><body><form action='http://elsewhere.example/submit'>"
                                "<input type='password' name='p'></form></body></html>"}}
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1, no_probe=True)
        rules = rules_of(r)
        self.assertIn("form-insecure-action", rules)
        self.assertIn("password-on-http", rules)  # страница по http
        self.assertIn("form-third-party", rules)

    def test_ownership_refusal_cli(self):
        # чужой домен без --owner-confirmed: код 3
        code = _run_cli(["https://not-mine-xyz.example", "--no-ports", "--no-dns"])
        self.assertEqual(code, 3)

    def test_analytics_and_referrer_on_private_page(self):
        order = ("<html><body><h1>заказ</h1>"
                 "<script src='https://mc.yandex.ru/metrika/tag.js'></script></body></html>")
        routes = {
            "/": {"body": "<html><body><a href='/order/tok1234567890abc'>заказ</a></body></html>"},
            "/order/tok1234567890abc": {"body": order},
        }
        with LocalSite(routes) as url:
            r = run_scan(url, no_probe=True)
        rules = rules_of(r)
        self.assertIn("analytics-on-private-page", rules)
        self.assertIn("private-page-referrer", rules)

    def test_private_page_clean_no_findings(self):
        # личная страница с токеном, но с no-referrer и без счётчиков: находок нет
        routes = {
            "/": {"body": "<html><body><a href='/order/tok1234567890abc'>заказ</a></body></html>"},
            "/order/tok1234567890abc": {"body": "<html><body>заказ без счётчиков</body></html>",
                                        "headers": {"Referrer-Policy": "no-referrer"}},
        }
        with LocalSite(routes) as url:
            r = run_scan(url, no_probe=True)
        rules = rules_of(r)
        self.assertNotIn("analytics-on-private-page", rules)
        self.assertNotIn("private-page-referrer", rules)

    def test_api_personal_data(self):
        routes = {
            "/": {"body": "<html><body>дом</body></html>"},
            "/api/": {"body": '{"user":"user","email":"a@example.com","phone":"+70000000000"}',
                      "ctype": "application/json"},
        }
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1)
        self.assertIn("api-personal-data", rules_of(r))

    def test_sitemap_private_page(self):
        sm = ("<?xml version='1.0'?><urlset><url><loc>http://x/</loc></url>"
              "<url><loc>http://x/order/abc123</loc></url></urlset>")
        routes = {"/": {"body": "<html><body>дом</body></html>"},
                  "/sitemap.xml": {"body": sm, "ctype": "application/xml"}}
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1)
        self.assertIn("sitemap-private-page", rules_of(r))

    def test_tma_frame_ancestors(self):
        tma = "<html><head><script src='https://telegram.org/js/telegram-web-app.js'></script></head><body>mini app</body></html>"
        routes = {"/": {"body": tma}}
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1, no_probe=True)
        self.assertIn("tma-frame-ancestors", rules_of(r))
        # с frame-ancestors telegram находки нет
        routes2 = {"/": {"body": tma, "headers": {
            "Content-Security-Policy": "frame-ancestors https://web.telegram.org https://telegram.org"}}}
        with LocalSite(routes2) as url:
            r2 = run_scan(url, pages=1, no_probe=True)
        self.assertNotIn("tma-frame-ancestors", rules_of(r2))

    def test_robots_admin_path(self):
        routes = {"/": {"body": "<html><body>дом</body></html>"},
                  "/robots.txt": {"body": "User-agent: *\nDisallow: /secret-admin\n", "ctype": "text/plain"}}
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1, admin_path="/secret-admin")
        rules = rules_of(r)
        self.assertIn("robots-admin-path", rules)
        self.assertIn("robots-disallow", rules)

    def test_middleware_subrequest_bypass(self):
        header = "x-middleware-subrequest"

        def make(status_plain, status_with_header):
            class H(BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass

                def do_GET(self):
                    if self.path.split("?", 1)[0] == "/admin":
                        st = status_with_header if self.headers.get(header) else status_plain
                        body = b"<html>admin panel secret</html>" if st == 200 else b"redirect"
                        self.send_response(st)
                        if st in (301, 302, 307):
                            self.send_header("Location", "/login")
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        if self.command != "HEAD":
                            self.wfile.write(body)
                    else:
                        body = b"<html><body>home</body></html>"
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        if self.command != "HEAD":
                            self.wfile.write(body)
                do_HEAD = do_GET
            return H

        # уязвимо: без заголовка 401, с заголовком 200
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make(401, 200))
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            r = run_scan(f"http://127.0.0.1:{port}", pages=1)
        finally:
            httpd.shutdown()
            httpd.server_close()
        self.assertIn("middleware-subrequest-bypass", rules_of(r))
        self.assertEqual(r.exit_code(), 1)

        # не уязвимо: 401 в обоих случаях (заголовок ничего не даёт)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make(401, 401))
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            r2 = run_scan(f"http://127.0.0.1:{port}", pages=1)
        finally:
            httpd.shutdown()
            httpd.server_close()
        self.assertNotIn("middleware-subrequest-bypass", rules_of(r2))

    def _mw_site(self, admin_with_header, other_with_header=b"<html><body>404</body></html>",
                 other_status=404):
        """/admin: без заголовка 307 на /login, с заголовком 200 и admin_with_header."""
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                hdr = self.headers.get("x-middleware-subrequest")
                st, body = 200, b"<html><body>home</body></html>"
                if path == "/admin":
                    st, body = (200, admin_with_header) if hdr else (307, b"")
                elif path == "/login":
                    body = b"<html><form><input name=u><input type=password name=p></form></html>"
                elif path != "/":
                    st, body = (other_status, other_with_header) if hdr else (404, b"nope")
                self.send_response(st)
                if st == 307:
                    self.send_header("Location", "/login")
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            return run_scan(f"http://127.0.0.1:{httpd.server_address[1]}", pages=1)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_middleware_bypass_needs_content(self):
        hits = lambda r: [f for f in r.findings if f["rule"] == "middleware-subrequest-bypass"]
        # 200 с той же формой входа: защита сработала, находки нет
        r = self._mw_site(b"<html><form><input type=password name=p></form></html>")
        self.assertEqual(hits(r), [])
        # SPA отдаёт одну оболочку на любой адрес: только подозрение P1
        shell = b"<html><div id=root></div><script src=/app.js></script></html>"
        r = self._mw_site(shell, other_with_header=shell, other_status=200)
        self.assertEqual([h["level"] for h in hits(r)], ["P1"])
        # отдельное содержимое админки: P0
        r = self._mw_site(b"<html><h1>Orders</h1><table><tr><td>order 1</td></tr></table></html>")
        self.assertEqual([h["level"] for h in hits(r)], ["P0"])

    def test_decompress_bomb_is_capped(self):
        import gzip as _gz
        bomb = _gz.compress(b"A" * 50_000_000)
        self.assertLess(len(bomb), 100_000)
        out = sl.Fetcher._decompress(bomb, {"content-encoding": "gzip"}, 1000)
        self.assertLessEqual(len(out), 1001)
        import zlib as _z
        self.assertEqual(sl.Fetcher._decompress(_z.compress(b"abc"), {"content-encoding": "deflate"}, 1000), b"abc")
        raw = _z.compressobj(wbits=-_z.MAX_WBITS)
        rawdef = raw.compress(b"xyz") + raw.flush()
        self.assertEqual(sl.Fetcher._decompress(rawdef, {"content-encoding": "deflate"}, 1000), b"xyz")

    def test_no_cache_is_not_private(self):
        class R:
            url = "https://example.com/account"
            headers = {"cache-control": "no-cache"}

            def get_all(self, n):
                return ["sid=1; HttpOnly"]
        rep = Report("t", "x")
        sl.check_private_cacheable(R(), {"private_paths": ["/account"]}, rep)
        self.assertEqual([f["rule"] for f in rep.findings], ["private-cacheable"])
        R.headers = {"cache-control": "private, no-cache"}
        rep2 = Report("t", "x")
        sl.check_private_cacheable(R(), {"private_paths": ["/account"]}, rep2)
        self.assertEqual(rep2.findings, [])

    def test_analytics_on_unlinked_private_pages(self):
        # на /admin и /account нет ссылок с главной: сканер запрашивает их сам и находит счётчики
        metrika = "<script src='https://mc.yandex.ru/metrika/tag.js'></script>"
        routes = {
            "/": {"body": "<html><body>дом</body></html>"},
            "/admin": {"body": "<html><body><form>вход в админку</form>" + metrika + "</body></html>"},
            "/account": {"body": "<html><body>кабинет<script src='https://top-fwz1.mail.ru/js/code.js'></script>"
                                 "</body></html>"},
        }
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1)
        urls = {f["url"].rsplit("/", 1)[-1] for f in r.findings if f["rule"] == "analytics-on-private-page"}
        self.assertEqual(urls, {"admin", "account"})

    def test_analytics_on_admin_path(self):
        # адрес админки из --admin-path тоже личный: счётчик на нём сливает секретный адрес
        routes = {
            "/": {"body": "<html><body>дом</body></html>"},
            "/hidden-door-42": {"body": "<html><body>вход<script src='https://mc.yandex.ru/metrika/tag.js'>"
                                        "</script></body></html>"},
        }
        with LocalSite(routes) as url:
            r = run_scan(url, pages=1, admin_path="hidden-door-42/")
            r_without = run_scan(url, pages=1)
        hits = [f for f in r.findings if f["rule"] == "analytics-on-private-page"]
        self.assertEqual([f["url"].rsplit("/", 1)[-1] for f in hits], ["hidden-door-42"])
        self.assertEqual(hits[0]["level"], "P1")
        self.assertNotIn("analytics-on-private-page", rules_of(r_without))

    def test_private_probe_no_false_positive(self):
        # сайт отдаёт главную со счётчиком на любой адрес (SPA, try_files): /admin и /account не личные страницы
        home = b"<html><body>landing<script src='https://mc.yandex.ru/metrika/tag.js'></script></body></html>"

        class CatchAll(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(home)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(home)
            do_HEAD = do_GET

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), CatchAll)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            r = run_scan(f"http://127.0.0.1:{httpd.server_address[1]}", pages=1)
        finally:
            httpd.shutdown()
            httpd.server_close()
        self.assertNotIn("analytics-on-private-page", rules_of(r))
        # редирект /account на главную со счётчиком тоже не находка: последняя страница не личная
        routes = {"/": {"body": "<html><body>дом<script src='https://mc.yandex.ru/metrika/tag.js'></script></body></html>"},
                  "/account": {"status": 302, "body": "", "headers": {"Location": "/"}}}
        with LocalSite(routes) as url:
            r2 = run_scan(url, pages=1)
        self.assertNotIn("analytics-on-private-page", rules_of(r2))

    def test_private_probe_does_not_follow_foreign_redirect(self):
        # /account ведёт на вход у чужого сервиса (другой origin): туда сканер не ходит
        hits = []

        class Foreign(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hits.append(self.path)
                body = b"<html><script src='https://mc.yandex.ru/metrika/tag.js'></script></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        foreign = ThreadingHTTPServer(("127.0.0.1", 0), Foreign)
        threading.Thread(target=foreign.serve_forever, daemon=True).start()
        try:
            target = f"http://127.0.0.1:{foreign.server_address[1]}/account/login"
            routes = {"/": {"body": "<html><body>дом</body></html>"},
                      "/account": {"status": 302, "body": "", "headers": {"Location": target}}}
            with LocalSite(routes) as url:
                r = run_scan(url, pages=1)
        finally:
            foreign.shutdown()
            foreign.server_close()
        self.assertEqual(hits, [])
        self.assertNotIn("analytics-on-private-page", rules_of(r))

    def test_middleware_header_variants_and_admin_path(self):
        # уязвимо только значение src/middleware (Next.js с файлом в src/), закрытый путь задан --admin-path
        def handler(accepted):
            class H(BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass

                def do_GET(self):
                    path = self.path.split("?", 1)[0]
                    if path == "/hidden-door-42":
                        ok = self.headers.get("x-middleware-subrequest") == accepted
                        body = b"<html>admin panel</html>" if ok else b"login"
                        self.send_response(200 if ok else 307)
                        if not ok:
                            self.send_header("Location", "/login")
                    else:
                        body = b"<html><body>home</body></html>"
                        self.send_response(200 if path == "/" else 404)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                do_HEAD = do_GET
            return H

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler("src/middleware"))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            r = run_scan(url, pages=1, admin_path="/hidden-door-42")
            r_no_admin = run_scan(url, pages=1)
            r_no_probe = run_scan(url, pages=1, admin_path="/hidden-door-42", no_probe=True)
        finally:
            httpd.shutdown()
            httpd.server_close()
        hits = [f for f in r.findings if f["rule"] == "middleware-subrequest-bypass"]
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0]["url"].endswith("/hidden-door-42"))
        self.assertIn("src/middleware", hits[0]["evidence"])
        self.assertEqual(r.exit_code(), 1)
        self.assertNotIn("middleware-subrequest-bypass", rules_of(r_no_admin))
        self.assertNotIn("middleware-subrequest-bypass", rules_of(r_no_probe))
        self.assertTrue(any("x-middleware-subrequest" in n and "--no-probe" in n for n in r_no_probe.notes))

    def test_findings_have_doc(self):
        # у каждой находки ссылка на каталог правил rules.md#<rule-id>
        routes = {
            "/": {"body": "<html><body><a href='/order/tok1234567890abc'>заказ</a>"
                          "<script src='https://cdn.jsdelivr.net/npm/x@1/x.js'></script></body></html>",
                  "headers": {"X-Powered-By": "Next.js"}},
            "/order/tok1234567890abc": {"body": "<html><body><script src='https://mc.yandex.ru/metrika/tag.js'>"
                                                "</script></body></html>"},
            "/.git/HEAD": {"body": "ref: refs/heads/main\n", "ctype": "text/plain"},
        }
        with LocalSite(routes, cookies=["session=abc; Path=/"]) as url:
            r = run_scan(url)
        self.assertGreater(len(r.findings), 5)
        for f in r.findings:
            self.assertEqual(f.get("doc"), "rules.md#" + f["rule"], f)
        cat = {c["id"] for c in sl.rules_catalog(sl.load_data("live_probes.json"))}
        self.assertEqual(sorted({f["rule"] for f in r.findings} - cat), [], "находка с правилом не из каталога")

    def test_list_rules_catalog(self):
        probes = sl.load_data("live_probes.json")
        cat = sl.rules_catalog(probes)
        ids = {r["id"] for r in cat}
        for want in ("middleware-subrequest-bypass", "analytics-on-private-page", "api-personal-data",
                     "exposed-git-dir", "cors-reflect-credentials", "secret-in-served-js"):
            self.assertIn(want, ids)
        for r in cat:
            self.assertIn(r["level"], ("P0", "P1", "P2", "INFO"))
            self.assertTrue(r["title"])
            self.assertTrue(r["fix"], r["id"])
            self.assertIsInstance(r["refs"], list)
            self.assertNotIn("—", r["title"] + r["fix"])
            self.assertNotIn("–", r["title"] + r["fix"])
        # refs не пустые и ссылаются на пункты справочника references/threats; doc ведёт в rules.md
        from _threats import threat_ids
        known = threat_ids()
        for r in cat:
            self.assertTrue(r["refs"], f"{r['id']} без refs")
            self.assertEqual(r["doc"], "rules.md#" + r["id"])
            for ref in r["refs"]:
                self.assertIn(ref, known, f"{r['id']} ссылается на несуществующий {ref}")

    def test_list_rules_cli(self):
        code = _run_cli(["--list-rules", "--json"])
        self.assertEqual(code, 0)


def _run_cli(argv):
    import contextlib
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            sl.main(argv)
    except SystemExit as e:
        return e.code
    return 0


# --------------------------------------------------------------------------- #
# Сетевой тест DNS (только при SITE_SECURITY_NETWORK=1)
# --------------------------------------------------------------------------- #
class TestNetworkDNS(unittest.TestCase):
    @unittest.skipUnless(NETWORK, "сетевой тест: включается SITE_SECURITY_NETWORK=1")
    def test_doh_example_com(self):
        data = sl.doh_query("example.com", "A", 10)
        self.assertIsNotNone(data)
        self.assertIn("Status", data)
        # у example.com есть A-запись
        self.assertTrue(any(a.get("type") == 1 for a in data.get("Answer", [])))


if __name__ == "__main__":
    unittest.main(verbosity=2)
