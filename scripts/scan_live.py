# -*- coding: utf-8 -*-
"""scan_live.py - пассивная проверка защищённости ЖИВОГО сайта владельца.

Никаких атак: только обычные GET/HEAD/OPTIONS, TCP-подключение к портам без отправки данных,
DNS-запросы через DNS-over-HTTPS. Никакого перебора паролей, фаззинга, отправки форм. Сайт и
сервер не меняются: только чтение. Отчёты только в --out, в проект и на сервер ничего не пишется.

Запуск:
  python scan_live.py https://example.com
  python scan_live.py https://example.com --json --out live.json
  python scan_live.py https://example.com --owner-confirmed --no-ports
  python scan_live.py http://127.0.0.1:8000 --insecure-localhost
  python scan_live.py https://example.com --subdomains blog.example.com,shop.example.com

Флаги:
  --json                 напечатать JSON-отчёт
  --out FILE             сохранить JSON-отчёт в файл (в проект ничего не пишется)
  --owner-confirmed      подтвердить, что сайт мой (иначе домен должен быть в sites.json)
  --admin-path PATH      адрес админки (например /secret-admin): проверка обхода через x-middleware-subrequest,
                         счётчиков на странице входа и утечки адреса в robots.txt
  --list-rules [--json]  показать каталог правил (id, level, title, refs, fix, doc) и выйти
  --pages N              сколько внутренних страниц обойти (по умолчанию 5)
  --delay SEC            пауза между запросами (0.4)
  --max-requests N       предел числа HTTP-запросов к сайту (120)
  --timeout SEC          таймаут одного запроса (10)
  --no-probe             не дёргать служебные пути (на сервере с fail2ban это снижает риск бана)
  --no-ports             не проверять открытые порты
  --no-dns               не проверять записи DNS (SPF, DMARC, CAA, захват поддоменов)
  --subdomains a,b       поддомены для проверки захвата (dangling CNAME)
  --insecure-localhost   не проверять сертификат для localhost (самоподписанный dev-TLS)

Защита владельца: домен должен быть в ~/.claude/site-security-data/sites.json (load_sites)
или передан --owner-confirmed. localhost, 127.0.0.1, ::1, *.localhost, *.test разрешены всегда.
Иначе код выхода 3 и понятное сообщение.

Коды выхода: 0 нет P0, 1 есть P0, 3 проверку выполнить нельзя (чужой домен, битый URL).

Правила (rule id : уровень : что ловит):
  cert-expired            P0  сертификат просрочен
  cert-hostname-mismatch  P0  сертификат не на этот хост
  cert-untrusted          P1  сертификат не проходит проверку (самоподписанный, неизвестный CA)
  cert-expiring           P1/P2  до конца срока < 14 дней (P1) или < 30 (P2)
  old-tls                 P1  сервер принимает TLS 1.1 (или ниже)
  weak-tls-version        P1  согласован протокол ниже TLS 1.2
  no-https-redirect       P1  http:// отдаёт страницу без редиректа на https
  no-hsts / weak-hsts     P1/P2 нет HSTS / max-age < 180 дней
  no-csp                  P1  нет Content-Security-Policy
  csp-unsafe-inline       P1  script-src/default-src с 'unsafe-inline' без nonce/sha256/strict-dynamic
  csp-unsafe-eval         P2  'unsafe-eval'
  csp-wildcard-script     P1  * или https: в script-src
  csp-no-object-src       P2  нет object-src 'none' (и default-src не 'none'/'self')
  csp-no-base-uri         P2  нет base-uri
  csp-report-only         P2  CSP только в режиме Report-Only
  no-clickjacking-protection P1 нет X-Frame-Options и нет frame-ancestors
  no-nosniff              P2  нет X-Content-Type-Options: nosniff
  no-referrer-policy      P2  нет Referrer-Policy (unsafe-url: P1)
  no-permissions-policy   INFO нет Permissions-Policy
  version-disclosure      P2  X-Powered-By или Server с версией
  cookie-no-secure        P1  кука без Secure на https
  cookie-no-httponly      P1  сессионная кука без HttpOnly
  cookie-no-samesite      P2  кука без SameSite
  cookie-samesite-none-insecure P1 SameSite=None без Secure
  cookie-broad-domain     P2  сессионная кука с Domain=.родительский
  cors-reflect-credentials P0 ACAO отражает чужой Origin при ACAC true
  cors-wildcard-credentials P1 ACAO * при ACAC true
  cors-null-origin        P1  ACAO null
  exposed-*               по live_probes.json (служебные файлы)
  dir-listing             P1  открытый листинг каталога
  secret-in-served-js     P0/P1/P2 секрет в отдаваемом JS (по secret_patterns.json, mask)
  source-map-exposed      P2/P1 доступна .map (P1, если в ней серверные пути/use server)
  mixed-content           P1/P2 http-ресурсы на https-странице (script/iframe/css: P1, img/media: P2)
  third-party-scripts     INFO список внешних origin скриптов
  missing-sri             P1  скрипт с CDN без integrity
  yandex-webvisor         INFO Яндекс Метрика с записью ввода в формы
  form-insecure-action    P1  форма отправляется на http://
  password-on-http        P0  поле пароля на странице без https
  form-third-party        P1  форма шлёт данные на чужой домен (152-ФЗ для иностранных сервисов)
  error-disclosure        P1  стектрейс/отладка в теле ответа
  reflected-input         P1  <> из запроса вернулись без экранирования
  open-redirect           P1  редирект на чужой домен через параметр
  trace-enabled           P2  разрешён метод TRACE
  exposed-db-port         P0  открыт порт базы/кэша (3306, 5432, 6379, 9200, 11211, 27017)
  exposed-dev-port        P1  открыт dev/служебный порт (3000, 8080, 2019 и т.п.)
  ssh-port-open/...       INFO/P1 прочие порты (21, 22, 23, 25, 8443)
  no-spf / spf-plusall / spf-softall   P1/P0/P2  SPF
  no-dmarc / dmarc-none   P1/P2 DMARC
  no-caa                  P2  нет записи CAA
  dnssec                  INFO есть ли DNSSEC
  mx-records / mail-info  INFO почтовые записи
  subdomain-takeover      P0  висячий CNAME на внешний сервис (можно перехватить)
  private-cacheable       P2  личная страница/ответ с кукой без Cache-Control private/no-store
  no-security-txt         INFO нет /.well-known/security.txt
  robots-disallow         INFO строки Disallow из robots.txt (карта скрытых адресов)
  robots-admin-path       P2  robots.txt раскрывает адрес админки из --admin-path
  http-versions           INFO HTTP/2, HTTP/3 (по Alt-Svc)
  middleware-subrequest-bypass P0 обход авторизации через x-middleware-subrequest (CVE-2025-29927) на /admin
                              и адресе из --admin-path (варианты значения заголовка для Next.js 12-15)
  analytics-on-private-page P1 счётчик (Метрика, Top.Mail.ru, GA, GTM и т.п.) на /order/, /account, /admin
                              и адресе из --admin-path (страницы из обхода и прямой запрос /account, /admin)
  private-page-referrer   P1  страница с токеном в пути без Referrer-Policy: no-referrer
  sitemap-private-page    P2  личные пути (/order, /account) в sitemap.xml
  api-personal-data       P1  открытый /api отдаёт JSON с email/phone (только обнаружение, без перебора)
  tma-frame-ancestors     P2  Telegram Mini App без CSP frame-ancestors для telegram

Нестандартные функции (нет в _common.py, определены здесь): host_kind, ownership_allowed,
parse_cert_expiry, classify_cert_error, parse_csp, eval_security_headers, parse_set_cookie,
eval_cookie, eval_cors, sig_match, is_soft404, eval_spf, eval_dmarc, detect_takeover,
open_redirect_target, has_reflection, Fetcher, doh_query, tcp_open.
Только стандартная библиотека Python 3.10+.
"""
import gzip
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (ArgumentParser, Report, load_data, load_sites, mask,  # noqa: E402
                     setup_utf8)

UA = "site-security-audit/1.0 (owner self-check)"
SIX_MONTHS = 15552000  # 180 суток, минимум для HSTS max-age
# значения x-middleware-subrequest для CVE-2025-29927: пятикратный повтор имени для новых версий Next.js,
# одно имя для старых (references/threats/02-auth.md, AUTH-04)
MIDDLEWARE_SUBREQUEST_VALUES = (
    "middleware:middleware:middleware:middleware:middleware",
    "src/middleware:src/middleware:src/middleware:src/middleware:src/middleware",
    "middleware",
    "src/middleware",
    "pages/_middleware",
)
JS_MAX_BYTES = 5_000_000
PAGE_MAX_BYTES = 1_500_000
PROBE_MAX_BYTES = 262_144


# --------------------------------------------------------------------------- #
# Разбор адреса и проверка владельца
# --------------------------------------------------------------------------- #
def split_host(url: str):
    """(scheme, host, port) из URL. Порт None, если не указан явно."""
    p = urllib.parse.urlsplit(url)
    host = p.hostname or ""
    return (p.scheme or "").lower(), host.lower(), p.port


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def host_kind(host: str) -> str:
    """'local' (localhost/127.0.0.1/::1/*.localhost/*.test), 'ip', 'domain'."""
    h = host.strip("[]").lower()
    if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return "local"
    if h.endswith(".localhost") or h.endswith(".test"):
        return "local"
    if is_ip(h):
        if h.startswith("127.") or h == "::1":
            return "local"
        return "ip"
    return "domain"


# Суффиксы, под которыми сайты разных владельцев: alice.github.io и bob.github.io это два сайта.
# Список неполный (полный Public Suffix List в навык не входит), поэтому область запросов сканера
# от него не зависит: см. same_site(). registrable() нужен только для корня DNS и чужих форм.
SHARED_SUFFIXES = frozenset("""
github.io gitlab.io bitbucket.io pages.dev workers.dev vercel.app now.sh netlify.app
herokuapp.com onrender.com fly.dev railway.app up.railway.app web.app firebaseapp.com
appspot.com azurewebsites.net azurestaticapps.net cloudfront.net amplifyapp.com replit.app
repl.co replit.dev glitch.me surge.sh deno.dev ngrok.io ngrok-free.app ngrok.app
trycloudflare.com lovable.app bolt.new netlify.com webflow.io wixsite.com tilda.ws
myshopify.com blogspot.com wordpress.com supabase.co streamlit.app hf.space
msk.ru spb.ru com.ru net.ru org.ru pp.ru co.uk org.uk ac.uk gov.uk com.au net.au org.au
co.jp ne.jp com.br com.tr com.ua co.il co.nz co.za com.cn com.tw com.mx co.in
""".split())


def registrable(host: str) -> str:
    """Регистрируемая часть домена по упрощённому списку суффиксов (SHARED_SUFFIXES)."""
    h = host.strip(".").lower()
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    for n in (3, 2):
        if len(parts) > n and ".".join(parts[-n:]) in SHARED_SUFFIXES:
            return ".".join(parts[-(n + 1):])
    two = {"co", "com", "net", "org", "gov", "edu", "ac", "pp"}
    if parts[-2] in two:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def same_site(host: str, target: str) -> bool:
    """host это сам проверяемый сайт или его поддомен. www.example.com охватывает example.com.

    Владение example.com даёт право смотреть его поддомены, обратное неверно: с цели
    blog.example.com сканер не ходит на example.com и соседние поддомены.
    """
    h = (host or "").strip("[]").strip(".").lower()
    t = (target or "").strip("[]").strip(".").lower()
    if not h or not t:
        return False
    base = t[4:] if t.startswith("www.") and t.count(".") >= 2 else t
    return h == t or h == base or h.endswith("." + base)


def _internal_ip(ip: str) -> bool:
    a = ipaddress.ip_address(ip.split("%")[0])
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
            or a.is_multicast or a.is_unspecified)


def ownership_allowed(host: str, owner_confirmed: bool, sites):
    """(разрешено, причина/None). Свои сайты берутся из sites.json (load_sites)."""
    kind = host_kind(host)
    if kind == "local":
        return True, "локальный адрес"
    if owner_confirmed:
        return True, "--owner-confirmed"
    domains = []
    for s in sites:
        if isinstance(s, dict) and s.get("domain"):
            domains.append(str(s["domain"]).lower().strip())
    for d in domains:
        d = d.strip(".")
        # свой домен и его поддомены; запись www.example.com охватывает example.com.
        # Обратного правила нет: владелец blog.example.com не обязательно владеет example.com.
        if host == d or host.endswith("." + d) or (d.startswith("www.") and host == d[4:]):
            return True, f"домен из sites.json: {d}"
    return False, None


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #
def parse_cert_expiry(not_after: str, now: float | None = None):
    """Сколько суток осталось до notAfter ('Sep 30 12:00:00 2026 GMT'). None, если не разобрать."""
    if now is None:
        now = time.time()
    try:
        exp = ssl.cert_time_to_seconds(not_after)
    except (ValueError, TypeError):
        return None
    return (exp - now) / 86400.0


def cert_hostnames(cert: dict):
    """Список имён из SAN и CN сертификата."""
    names = []
    for typ, val in cert.get("subjectAltName", ()):
        if typ.lower() == "dns":
            names.append(val.lower())
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                names.append(v.lower())
    return names


def host_matches_cert(host: str, names) -> bool:
    """Хост совпадает с именем сертификата (с учётом *.example.com)."""
    host = host.lower().strip(".")
    for n in names:
        n = n.lower().strip(".")
        if n == host:
            return True
        if n.startswith("*."):
            base = n[2:]
            if host.endswith("." + base) and host.count(".") == base.count(".") + 1:
                return True
    return False


def classify_cert_error(message: str) -> str:
    """Правило по тексту ошибки проверки сертификата."""
    m = (message or "").lower()
    if "expired" in m or "not yet valid" in m:
        return "cert-expired"
    if "hostname mismatch" in m or "doesn't match" in m or "does not match" in m or "no. of san" in m:
        return "cert-hostname-mismatch"
    return "cert-untrusted"


# --------------------------------------------------------------------------- #
# Заголовки безопасности и CSP
# --------------------------------------------------------------------------- #
def parse_csp(value: str) -> dict:
    """CSP в словарь: имя-директивы (lower) -> список источников. Директивы через ';', источники через пробел."""
    out = {}
    for part in value.split(";"):
        toks = part.split()
        if not toks:
            continue
        out[toks[0].lower()] = toks[1:]
    return out


def _csp_effective(csp: dict, name: str):
    """script-src или, если его нет, default-src (fallback по спецификации CSP)."""
    if name in csp:
        return csp[name]
    if "default-src" in csp:
        return csp["default-src"]
    return None


def eval_csp(csp: dict):
    """Список (rule, level, note) по разобранному CSP."""
    out = []
    script = _csp_effective(csp, "script-src")
    if script is not None:
        low = [s.lower() for s in script]
        has_nonce = any(s.startswith("'nonce-") or s.startswith("'sha256-") or s.startswith("'sha384-")
                        or s.startswith("'sha512-") or s == "'strict-dynamic'" for s in low)
        if "'unsafe-inline'" in low and not has_nonce:
            out.append(("csp-unsafe-inline", "P1", "script-src разрешает 'unsafe-inline' без nonce/sha256/strict-dynamic"))
        if "'unsafe-eval'" in low:
            out.append(("csp-unsafe-eval", "P2", "script-src разрешает 'unsafe-eval'"))
        for src in low:
            if src == "*" or src == "https:" or src == "http:":
                out.append(("csp-wildcard-script", "P1", f"script-src содержит широкий источник {src}"))
                break
    # object-src
    obj = csp.get("object-src")
    default = [s.lower() for s in csp.get("default-src", [])]
    obj_ok = (obj is not None and [s.lower() for s in obj] == ["'none'"]) or \
             (obj is None and default in (["'none'"], ["'self'"]))
    if not obj_ok:
        out.append(("csp-no-object-src", "P2", "нет object-src 'none': можно внедрить flash/plugin"))
    if "base-uri" not in csp:
        out.append(("csp-no-base-uri", "P2", "нет base-uri: можно подменить базовый адрес страницы"))
    return out


def _hdr(headers: dict, name: str):
    return headers.get(name.lower())


def eval_security_headers(headers: dict, is_https: bool):
    """Список (rule, level, evidence, fix) по заголовкам одной страницы.
    headers: словарь lower-имя -> значение (последнее). Проверки #3 из спецификации."""
    out = []

    def add(rule, level, evidence="", fix=""):
        out.append((rule, level, evidence, fix))

    # HSTS
    if is_https:
        hsts = _hdr(headers, "strict-transport-security")
        if not hsts:
            add("no-hsts", "P1", "нет Strict-Transport-Security",
                "включи HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains")
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            if m and int(m.group(1)) < SIX_MONTHS:
                add("weak-hsts", "P2", f"HSTS max-age={m.group(1)} (меньше 180 суток)",
                    "подними max-age HSTS минимум до 15552000 (180 суток)")

    # CSP
    csp_val = _hdr(headers, "content-security-policy")
    csp_ro = _hdr(headers, "content-security-policy-report-only")
    if not csp_val:
        if csp_ro:
            add("csp-report-only", "P2", "CSP только в режиме Report-Only (не защищает)",
                "переведи CSP из Report-Only в рабочий Content-Security-Policy")
        else:
            add("no-csp", "P1", "нет Content-Security-Policy",
                "добавь CSP: default-src 'self'; object-src 'none'; base-uri 'self'")
    else:
        for rule, level, note in eval_csp(parse_csp(csp_val)):
            add(rule, level, note, "ужесточи CSP: nonce вместо 'unsafe-inline', object-src 'none', base-uri 'self'")

    # Clickjacking
    xfo = _hdr(headers, "x-frame-options")
    frame_anc = False
    if csp_val:
        frame_anc = "frame-ancestors" in parse_csp(csp_val)
    if not xfo and not frame_anc:
        add("no-clickjacking-protection", "P1", "нет X-Frame-Options и нет frame-ancestors",
            "добавь X-Frame-Options: DENY или CSP frame-ancestors 'none'")

    # nosniff
    xcto = _hdr(headers, "x-content-type-options")
    if not xcto or "nosniff" not in xcto.lower():
        add("no-nosniff", "P2", "нет X-Content-Type-Options: nosniff",
            "добавь заголовок X-Content-Type-Options: nosniff")

    # Referrer-Policy
    ref = _hdr(headers, "referrer-policy")
    if not ref:
        add("no-referrer-policy", "P2", "нет Referrer-Policy",
            "добавь Referrer-Policy: strict-origin-when-cross-origin")
    elif "unsafe-url" in ref.lower():
        add("no-referrer-policy", "P1", "Referrer-Policy: unsafe-url (адреса утекают на чужие сайты)",
            "смени Referrer-Policy на strict-origin-when-cross-origin")

    # Permissions-Policy
    if not _hdr(headers, "permissions-policy") and not _hdr(headers, "feature-policy"):
        add("no-permissions-policy", "INFO", "нет Permissions-Policy",
            "по желанию добавь Permissions-Policy (камера, микрофон, геолокация)")

    # Раскрытие версий
    xpb = _hdr(headers, "x-powered-by")
    server = _hdr(headers, "server")
    if xpb:
        add("version-disclosure", "P2", f"X-Powered-By: {xpb[:80]}",
            "убери X-Powered-By на сервере/в приложении")
    elif server and re.search(r"\d+\.\d+", server):
        add("version-disclosure", "P2", f"Server: {server[:80]}",
            "спрячь версию в заголовке Server (server_tokens off / скрыть версию)")

    return out


# --------------------------------------------------------------------------- #
# Куки
# --------------------------------------------------------------------------- #
def parse_set_cookie(value: str) -> dict:
    """Один заголовок Set-Cookie в словарь. name/value и атрибуты (secure, httponly, samesite, domain, path).
    Значение куки в отчёт не выводится."""
    parts = [p.strip() for p in value.split(";")]
    out = {"attrs": {}}
    if parts and "=" in parts[0]:
        name = parts[0].split("=", 1)[0].strip()
        out["name"] = name
    else:
        out["name"] = parts[0] if parts else ""
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            out["attrs"][k.strip().lower()] = v.strip()
        else:
            out["attrs"][p.strip().lower()] = True
    return out


def is_session_cookie(name: str, markers) -> bool:
    n = (name or "").lower()
    return any(m in n for m in markers)


def eval_cookie(cookie: dict, is_https: bool, session_markers):
    """Список (rule, level, evidence) по одной куке. Имя куки в evidence, значение никогда."""
    out = []
    name = cookie.get("name", "")
    attrs = cookie.get("attrs", {})
    secure = "secure" in attrs
    httponly = "httponly" in attrs
    samesite = str(attrs.get("samesite", "")).lower() if "samesite" in attrs else ""
    session = is_session_cookie(name, session_markers)
    if is_https and not secure:
        out.append(("cookie-no-secure", "P1", f"кука {name} без Secure на https"))
    if session and not httponly:
        out.append(("cookie-no-httponly", "P1", f"сессионная кука {name} без HttpOnly (доступна из JS)"))
    if not samesite:
        out.append(("cookie-no-samesite", "P2", f"кука {name} без SameSite"))
    elif samesite == "none" and not secure:
        out.append(("cookie-samesite-none-insecure", "P1", f"кука {name} SameSite=None без Secure"))
    dom = attrs.get("domain")
    if session and isinstance(dom, str) and dom.startswith("."):
        out.append(("cookie-broad-domain", "P2", f"сессионная кука {name} с Domain={dom} (шире нужного)"))
    return out


# --------------------------------------------------------------------------- #
# CORS
# --------------------------------------------------------------------------- #
def eval_cors(headers: dict, probe_origin: str):
    """(rule, level, evidence) или None. probe_origin: Origin, который отправили (https://evil.example)."""
    acao = _hdr(headers, "access-control-allow-origin")
    acac = _hdr(headers, "access-control-allow-credentials")
    if not acao:
        return None
    creds = bool(acac) and acac.strip().lower() == "true"
    evil_host = urllib.parse.urlsplit(probe_origin).hostname or probe_origin
    acao_s = acao.strip()
    if acao_s.lower() == "null":
        return ("cors-null-origin", "P1", "Access-Control-Allow-Origin: null")
    if evil_host and evil_host in acao_s and creds:
        return ("cors-reflect-credentials", "P0",
                f"CORS отражает чужой Origin ({acao_s[:60]}) при credentials=true")
    if acao_s == "*" and creds:
        return ("cors-wildcard-credentials", "P1", "Access-Control-Allow-Origin: * при credentials=true")
    return None


# --------------------------------------------------------------------------- #
# Сигнатуры служебных файлов и soft-404
# --------------------------------------------------------------------------- #
_ENV_LINE = re.compile(rb"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S")


def sig_match(sig, body: bytes) -> bool:
    """Проверка сигнатуры по телу ответа. Виды: regex/contains/prefix (latin-1), hexprefix/hexcontains
    (сырые байты), envlines, any/all."""
    if sig is None:
        return True
    kind = sig.get("kind")
    if kind == "any":
        return any(sig_match(s, body) for s in sig.get("value", []))
    if kind == "all":
        return all(sig_match(s, body) for s in sig.get("value", []))
    if kind == "envlines":
        return bool(_ENV_LINE.search(body))
    if kind in ("hexprefix", "hexcontains"):
        try:
            needle = bytes.fromhex(sig["value"])
        except ValueError:
            return False
        return body.startswith(needle) if kind == "hexprefix" else (needle in body)
    text = body.decode("latin-1", "replace")
    val = sig.get("value", "")
    if kind == "contains":
        return val in text
    if kind == "prefix":
        return text.startswith(val)
    if kind == "regex":
        try:
            return re.search(val, text) is not None
        except re.error:
            return False
    return False


def body_fingerprint(status: int, body: bytes):
    return (status, len(body), hashlib.sha1(body).hexdigest())


def is_soft404(fp, baselines):
    """Ответ неотличим от «страницы 404, отдающей 200». fp: (status, len, hash)."""
    status, length, h = fp
    for bs, bl, bh in baselines:
        if status == bs and (h == bh or abs(length - bl) < 48):
            return True
    return False


# --------------------------------------------------------------------------- #
# Открытый редирект, отражение ввода
# --------------------------------------------------------------------------- #
def open_redirect_target(location: str, probe_host: str) -> bool:
    """Location ведёт на чужой хост probe_host (пример example.org)."""
    if not location:
        return False
    loc = location.strip()
    # //example.org и https://example.org и /\example.org
    norm = loc.replace("\\", "/")
    m = re.match(r"^(?:https?:)?//([^/?#]+)", norm)
    if m:
        host = m.group(1).split("@")[-1].lower()
        return host == probe_host or host.endswith("." + probe_host)
    return False


def has_reflection(marker: str, body_text: str) -> bool:
    """Маркер с угловыми скобками вернулся без экранирования (нет &lt;/&gt;)."""
    if marker in body_text:
        return True
    return False


# --------------------------------------------------------------------------- #
# DNS: SPF, DMARC
# --------------------------------------------------------------------------- #
def eval_spf(txt_records):
    """(rule, level, evidence) или None по TXT-записям корня."""
    spf = [t for t in txt_records if t.lower().startswith("v=spf1")]
    if not spf:
        return ("no-spf", "P1", "нет SPF-записи: письма от вашего домена легко подделать")
    rec = spf[0]
    m = re.search(r"([~+?\-])all\b", rec)
    if m:
        q = m.group(1)
        if q == "+":
            return ("spf-plusall", "P0", "SPF заканчивается +all: разрешена отправка с любого сервера")
        if q in "~?":
            return ("spf-softall", "P2", f"SPF мягкий ({q}all): подделку не отклоняют, только помечают")
        return None
    return ("spf-softall", "P2", "в SPF нет механизма all: политика не задана")


def eval_dmarc(txt_records):
    d = [t for t in txt_records if t.lower().startswith("v=dmarc1")]
    if not d:
        return ("no-dmarc", "P1", "нет DMARC: нет политики против подделки писем")
    if re.search(r"\bp\s*=\s*none\b", d[0], re.I):
        return ("dmarc-none", "P2", "DMARC p=none: подделки только отслеживаются, но не блокируются")
    return None


def detect_takeover(cname_targets, takeover_services, nxdomain: bool, body_text: str):
    """(service, reason) или None. cname_targets: цепочка CNAME. Захват, если цель указывает на внешний
    сервис, а сам сервис отвечает «сайта нет» или цель NXDOMAIN."""
    for target in cname_targets:
        t = target.lower().strip(".")
        for svc, sigs in takeover_services.items():
            if svc in t:
                if nxdomain:
                    return (svc, "цель CNAME не существует (NXDOMAIN)")
                for s in sigs:
                    if s.lower() in body_text.lower():
                        return (svc, f"сервис отвечает: {s[:60]}")
    return None


# --------------------------------------------------------------------------- #
# HTTP-клиент с ручным следованием редиректам
# --------------------------------------------------------------------------- #
class Resp:
    __slots__ = ("status", "reason", "headers", "hlist", "body", "url", "version", "content_type")

    def __init__(self, status, reason, hlist, body, url, version):
        self.status = status
        self.reason = reason
        self.hlist = hlist  # список (name, value) как пришли, дубликаты сохранены
        self.headers = {}
        for k, v in hlist:
            self.headers[k.lower()] = v  # последнее значение
        self.body = body
        self.url = url
        self.version = version
        self.content_type = self.headers.get("content-type", "")

    def get_all(self, name):
        nl = name.lower()
        return [v for k, v in self.hlist if k.lower() == nl]

    def is_html(self):
        return "text/html" in self.content_type.lower() or self.content_type == ""


class _PinnedHTTP(http.client.HTTPConnection):
    """HTTP-соединение на заранее проверенный IP; Host остаётся именем сайта."""

    def __init__(self, host, port, ip, **kw):
        super().__init__(host, port, **kw)
        self._ip = ip

    def connect(self):
        if not self._ip:
            return super().connect()
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS на проверенный IP: сертификат и SNI проверяются по имени сайта."""

    def __init__(self, host, port, ip, **kw):
        super().__init__(host, port, **kw)
        self._ip = ip

    def connect(self):
        if not self._ip:
            return super().connect()
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class Fetcher:
    """HTTP-клиент только на чтение: счётчик запросов, пауза, предел, ручные редиректы."""

    def __init__(self, timeout, delay, max_requests, report, insecure_localhost=False, target_host=None,
                 allow_internal=False):
        self.timeout = timeout
        self.delay = delay
        self.max_requests = max_requests
        self.report = report
        self.insecure_localhost = insecure_localhost
        # Запросы идут только к проверяемому сайту: редирект, <script src> или sourceMappingURL
        # на чужой хост или внутренний адрес не выполняются (правило «только свои ресурсы»).
        self.target_host = (target_host or "").strip("[]").lower() or None
        self.allow_internal = allow_internal
        self._host_cache = {}
        # host -> IP, проверенный при первом обращении. Соединение идёт на этот IP, а не на
        # новый ответ DNS: так имя не может между запросами переключиться на внутренний адрес
        # (DNS rebinding).
        self._pinned = {}
        self.count = 0
        self._stopped = False
        self._first = True

    def budget_left(self):
        return self.count < self.max_requests

    def _note_stop(self):
        if not self._stopped:
            self.report.note(f"достигнут предел запросов (--max-requests={self.max_requests}): часть проверок пропущена")
            self._stopped = True

    def host_allowed(self, host):
        """(разрешено, причина). Без target_host ограничений нет.

        Локальная цель: только локальные адреса. IP-адрес: только он сам. Домен: сам сайт и его
        поддомены (same_site), и каждое имя, включая саму цель, должно указывать на внешний адрес.
        """
        h = (host or "").strip("[]").lower()
        t = self.target_host
        if not t:
            return True, None
        if h in self._host_cache:
            return self._host_cache[h]
        res = (True, None)
        kind = host_kind(t)
        if kind == "local":
            if host_kind(h) != "local":
                res = (False, "чужой хост при проверке локального сайта")
        elif kind == "ip":
            if h != t:
                res = (False, "чужой хост")
        elif is_ip(h) or not same_site(h, t):
            res = (False, "чужой хост")
        else:
            res = self._pin(h)
        self._host_cache[h] = res
        return res

    def _pin(self, h):
        """Разрешить имя один раз, проверить все адреса и запомнить первый для соединения."""
        try:
            ips = [ai[4][0] for ai in socket.getaddrinfo(h, None)]
        except (socket.gaierror, UnicodeError, OSError) as e:
            return False, f"имя не разрешается ({type(e).__name__})"
        if not ips:
            return False, "имя не разрешается"
        if not self.allow_internal:
            for ip in ips:
                try:
                    bad = _internal_ip(ip)
                except ValueError:
                    bad = True
                if bad:
                    return False, (f"{h} указывает на внутренний адрес {ip}; если это твой сервер "
                                   f"во внутренней сети, запусти с --allow-internal")
        self._pinned[h] = ips[0]
        return True, None

    def address(self, host):
        """Проверенный IP для host (или None, если host не проверялся или не домен)."""
        h = (host or "").strip("[]").lower()
        self.host_allowed(h)
        return self._pinned.get(h)

    def request(self, method, url, extra_headers=None, max_bytes=PAGE_MAX_BYTES):
        """Один запрос без следования редиректу. None, если исчерпан лимит, хост чужой или ошибка сети (с note)."""
        ok, why = self.host_allowed(urllib.parse.urlsplit(url).hostname)
        if not ok:
            self.report.note(f"не проверено: запрос {method} {url[:120]} не выполнен ({why}): сканер ходит только на проверяемый сайт")
            return None
        if not self.budget_left():
            self._note_stop()
            return None
        if not self._first and self.delay > 0:
            time.sleep(self.delay)
        self._first = False
        self.count += 1
        parts = urllib.parse.urlsplit(url)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        headers = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "gzip, deflate",
                   "Connection": "close"}
        if extra_headers:
            headers.update(extra_headers)
        conn = None
        try:
            ip = self._pinned.get((host or "").lower())
            if scheme == "https":
                if self.insecure_localhost and host_kind(host or "") == "local":
                    # security-ok: tls-python-unverified: только localhost по флагу --insecure-localhost
                    ctx = ssl._create_unverified_context()
                else:
                    ctx = ssl.create_default_context()
                conn = _PinnedHTTPS(host, port, ip, timeout=self.timeout, context=ctx)
            else:
                conn = _PinnedHTTP(host, port, ip, timeout=self.timeout)
            conn.request(method, path, headers=headers)
            r = conn.getresponse()
            raw = r.read(max_bytes + 1)
            hlist = r.getheaders()
            version = r.version  # 10 или 11
            body = self._decompress(raw, dict((k.lower(), v) for k, v in hlist), max_bytes)
            return Resp(r.status, r.reason, hlist, body, url, version)
        except (socket.timeout, ssl.SSLError, http.client.HTTPException, ConnectionError,
                socket.gaierror, OSError) as e:
            self.report.note(f"не проверено: запрос {method} {url} не удался ({type(e).__name__}: {str(e)[:80]})")
            return None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    @staticmethod
    def _decompress(raw, headers, max_out=PAGE_MAX_BYTES):
        """Распаковка gzip/deflate не больше max_out байт: 10 КБ сжатого ответа могут
        развернуться в гигабайты (zip-бомба), поэтому результат режется на лимите."""
        enc = (headers.get("content-encoding") or "").lower()
        if "gzip" in enc:
            wbits_list = (16 + zlib.MAX_WBITS,)
        elif "deflate" in enc:
            wbits_list = (zlib.MAX_WBITS, -zlib.MAX_WBITS)
        else:
            return raw
        for wbits in wbits_list:
            try:
                d = zlib.decompressobj(wbits)
                return d.decompress(raw, max_out + 1)[:max_out + 1]
            except zlib.error:
                continue
        return raw

    def chain(self, url, method="GET", max_redirects=5, max_bytes=PAGE_MAX_BYTES, extra_headers=None):
        """Список Resp по цепочке редиректов (следуем вручную, чтобы видеть заголовки каждого шага)."""
        hops = []
        cur = url
        for _ in range(max_redirects + 1):
            r = self.request(method, cur, extra_headers=extra_headers, max_bytes=max_bytes)
            if r is None:
                break
            hops.append(r)
            if r.status in (301, 302, 303, 307, 308):
                loc = r.headers.get("location")
                if not loc:
                    break
                cur = urllib.parse.urljoin(cur, loc)
                continue
            break
        return hops


# --------------------------------------------------------------------------- #
# DNS-over-HTTPS и TCP-порт
# --------------------------------------------------------------------------- #
def doh_query(name, qtype, timeout):
    """DoH JSON (Cloudflare, запасной Google). Возвращает dict или None."""
    bases = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")
    for base in bases:
        url = base + "?name=" + urllib.parse.quote(name) + "&type=" + str(qtype)
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            continue
    return None


def doh_answers(data, qtype_num):
    """Список data-строк ответов нужного типа (кавычки TXT снимаются, склейка кусков)."""
    out = []
    if not data:
        return out
    for a in data.get("Answer", []):
        if a.get("type") == qtype_num:
            val = a.get("data", "")
            if isinstance(val, str):
                # TXT приходит в кавычках, иногда несколькими кусками "abc" "def"
                if val.startswith('"'):
                    val = "".join(re.findall(r'"([^"]*)"', val))
                out.append(val)
    return out


def tcp_open(host, port, timeout=2.0) -> bool:
    """TCP connect без отправки данных. True, если порт принимает соединение."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# Разбор HTML: ссылки, скрипты, формы, смешанный контент
# --------------------------------------------------------------------------- #
_A_HREF = re.compile(r"<a\b[^>]*?\bhref\s*=\s*(['\"])(.*?)\1", re.I | re.S)
_SCRIPT_SRC = re.compile(r"<script\b([^>]*?)>", re.I | re.S)
_ATTR = re.compile(r"(\w[\w-]*)\s*=\s*(['\"])(.*?)\2", re.S)
_FORM = re.compile(r"<form\b(.*?)</form>", re.I | re.S)
_INPUT = re.compile(r"<input\b([^>]*)>", re.I | re.S)
_HTTP_RES = re.compile(r"<(script|iframe|img|audio|video|source|link)\b([^>]*)>", re.I | re.S)
_SM_URL = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)")


def attrs_of(s: str) -> dict:
    return {m.group(1).lower(): m.group(3) for m in _ATTR.finditer(s)}


def extract_links(base_url, html):
    out = []
    for m in _A_HREF.finditer(html):
        href = m.group(2).strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        out.append(urllib.parse.urljoin(base_url, href))
    return out


def extract_scripts(base_url, html):
    """Список (src_url_or_None, attrs) для каждого <script>."""
    out = []
    for m in _SCRIPT_SRC.finditer(html):
        a = attrs_of(m.group(1))
        src = a.get("src")
        out.append((urllib.parse.urljoin(base_url, src) if src else None, a))
    return out


def same_origin(u1, u2):
    a = urllib.parse.urlsplit(u1)
    b = urllib.parse.urlsplit(u2)
    return (a.scheme, a.hostname, a.port or (443 if a.scheme == "https" else 80)) == \
           (b.scheme, b.hostname, b.port or (443 if b.scheme == "https" else 80))


# --------------------------------------------------------------------------- #
# Основная проверка
# --------------------------------------------------------------------------- #
def scan(url, args, report, probes, secret_patterns):
    setup = {}
    scheme, host, port = split_host(url)
    is_https = scheme == "https"
    metrics = {"requests": 0, "pages": 0, "scripts_checked": 0}
    t0 = time.time()

    fetch = Fetcher(args.timeout, args.delay, args.max_requests, report,
                    insecure_localhost=args.insecure_localhost, target_host=host,
                    allow_internal=getattr(args, "allow_internal", False))
    ok, why = fetch.host_allowed(host)
    if not ok:
        report.fail(f"проверка {host} остановлена: {why}")
        return
    addr = fetch.address(host) or host

    if host_kind(host) != "local":
        report.note("на сервере с fail2ban перебор путей может забанить IP владельца; для снижения запусти с --no-probe")

    session_markers = probes.get("session_cookie_markers", [])
    seen_cookies = {}  # name -> True (чтобы не дублировать)
    tma_seen = {"done": False}  # frame-ancestors Telegram Mini App: один раз на весь обход

    # ---- 1. TLS ----
    if is_https:
        check_tls(host, port or 443, report, args, setup, addr=addr)

    # ---- 2. http:// без редиректа на https ----
    if is_https:
        check_http_redirect(host, fetch, report)
    elif host_kind(host) != "local":
        report.add("no-https", "P1", url=url, evidence="сайт открыт по http:// без TLS",
                   fix="поставь бесплатный сертификат Let's Encrypt и включи https",
                   doc=_doc("no-https"))

    # ---- Обход страниц (краулер того же origin) ----
    origin = f"{scheme}://{host}" + (f":{port}" if port else "")
    to_visit = [url]
    visited = set()
    pages = []
    while to_visit and len(pages) < max(1, args.pages):
        cur = to_visit.pop(0)
        if cur in visited:
            continue
        visited.add(cur)
        hops = fetch.chain(cur, max_bytes=PAGE_MAX_BYTES)
        if not hops:
            continue
        # заголовки/куки на каждом шаге редиректа
        for hop in hops:
            collect_cookies(hop, is_https, session_markers, seen_cookies, report)
        final = hops[-1]
        if not final.is_html():
            continue
        pages.append((final.url, final))
        metrics["pages"] += 1
        html = final.body.decode("utf-8", "replace")
        # заголовки безопасности только на HTML-страницах
        page_https = final.url.lower().startswith("https")
        for rule, level, ev, fix in eval_security_headers(final.headers, page_https):
            report.add(rule, level, url=final.url, evidence=ev, fix=fix, doc=_doc(rule))
        # приватные страницы и кэш
        check_private_cacheable(final, probes, report)
        # личные страницы: счётчики и Referrer-Policy на страницах с токеном
        check_private_page(final, html, probes, report, getattr(args, "admin_path", "") or "")
        # Telegram Mini App: frame-ancestors
        check_tma_frame_ancestors(final, html, report, tma_seen)
        # смешанный контент, скрипты, формы
        check_mixed_and_scripts(final.url, html, page_https, probes, report, metrics, fetch, secret_patterns)
        check_forms(final.url, html, page_https, probes, report)
        # новые ссылки того же origin
        for link in extract_links(final.url, html):
            if same_origin(origin + "/", link) and link not in visited and link not in to_visit:
                to_visit.append(link)

    # ---- 5. CORS и признак ПДн в /api ----
    check_cors(origin, fetch, report)

    # ---- 6. Служебные файлы, обход middleware, личные страницы ----
    # Порядок по важности: служебные файлы и обход авторизации (P0) раньше остального,
    # чтобы предел --max-requests не съел их на большом сайте.
    if not args.no_probe:
        admin_path = getattr(args, "admin_path", "") or ""
        check_service_files(origin, fetch, probes, report)
        # обход middleware через x-middleware-subrequest (CVE-2025-29927) на /admin и --admin-path
        check_middleware_subrequest(origin, admin_path, fetch, report)
        # счётчики на /account, /admin и --admin-path, даже если на них нет ссылок
        check_private_probes(origin, admin_path, fetch, probes, report, visited)
        check_sitemap_private(origin, fetch, probes, report)
        check_dir_listing(origin, fetch, probes, report)
        check_robots_security(origin, fetch, report, admin_path)
    else:
        report.note("не проверено: служебные файлы, листинг каталогов, обход через x-middleware-subrequest "
                    "и счётчики на /account, /admin и адресе админки пропущены (--no-probe)")

    # ---- 12. Раскрытие ошибок ----
    if not args.no_probe:
        check_error_disclosure(origin, fetch, probes, report)
        # ---- 13. Открытый редирект ----
        check_open_redirect(origin, fetch, probes, report)

    # ---- 14. Методы ----
    check_methods(origin, fetch, report)

    # ---- 18. HTTP-версии ----
    check_http_versions(pages, report)

    # ---- 15. Порты ----
    if args.no_ports:
        report.note("не проверено: открытые порты пропущены (--no-ports)")
    elif host_kind(host) == "local":
        report.note("не проверено: проверка портов пропущена для локального адреса")
    else:
        check_ports(host, probes, report, addr=addr)

    # ---- 16. DNS ----
    if args.no_dns:
        report.note("не проверено: записи DNS пропущены (--no-dns)")
    elif host_kind(host) in ("ip", "local"):
        report.note("не проверено: DNS-записи не проверяются для адреса без домена")
    else:
        check_dns(host, args, probes, report)
        if args.subdomains:
            check_subdomains(args.subdomains, args, probes, report, fetch, host)

    metrics["requests"] = fetch.count
    metrics["elapsed_s"] = round(time.time() - t0, 2)
    for k, v in metrics.items():
        report.metric(k, v)
    if not pages:
        report.note("не проверено: не удалось загрузить ни одной HTML-страницы (заголовки, куки, формы)")


def _doc(rule):
    """Ссылка на общий каталог правил rules.md по id правила."""
    return f"rules.md#{rule}"


# --------------------------------------------------------------------------- #
# Каталог правил: id -> уровень, русское название, refs (пункты исследования), fix.
# refs связывают правило с пунктами справочника references/threats/*.md (SEC-*, AUTH-*, AI-* и т.п.),
# rules.md собирает gen_rules_md.py.
# Уровень здесь основной; часть правил в отчёте может подниматься/опускаться (см. код).
# Правила проверки отдаваемых файлов и портов берутся из live_probes.json (rules_catalog).
# --------------------------------------------------------------------------- #
RULES = [
    ("cert-expired", "P0", "TLS: сертификат просрочен", ["INF-22", "MON-01"], "перевыпусти сертификат немедленно (Let's Encrypt, автопродление certbot)"),
    ("cert-hostname-mismatch", "P0", "TLS: сертификат выдан не на этот хост", ["INF-22"], "поставь сертификат, выданный на этот домен"),
    ("cert-untrusted", "P1", "TLS: сертификат не проходит проверку доверия", ["INF-22"], "поставь сертификат доверенного УЦ (Let's Encrypt)"),
    ("cert-expiring", "P1", "TLS: сертификат скоро истекает", ["INF-22", "MON-01", "INF-15"], "продли сертификат и настрой автопродление"),
    ("old-tls", "P1", "TLS: сервер принимает устаревший TLS 1.0/1.1", ["INF-22"], "отключи TLS 1.0/1.1, оставь только TLS 1.2 и 1.3"),
    ("weak-tls-version", "P1", "TLS: согласован протокол ниже TLS 1.2", ["INF-22"], "отключи протоколы ниже TLS 1.2 в конфиге сервера"),
    ("no-https", "P1", "Сайт открыт по http:// без TLS", ["BR-07", "INF-22"], "поставь сертификат Let's Encrypt и включи https"),
    ("no-https-redirect", "P1", "http:// не перенаправляется на https", ["BR-07", "INF-20"], "настрой 301-редирект с http на https"),
    ("no-hsts", "P1", "Нет заголовка HSTS", ["AI-14", "BR-07", "INF-20"], "включи HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("weak-hsts", "P2", "HSTS с коротким max-age (меньше 180 суток)", ["BR-07", "INF-20"], "подними max-age HSTS минимум до 15552000 (180 суток)"),
    ("no-csp", "P1", "Нет Content-Security-Policy", ["AI-09", "INJ-02", "BR-01", "BR-03"], "добавь CSP: default-src 'self'; object-src 'none'; base-uri 'self'"),
    ("csp-unsafe-inline", "P1", "CSP: script-src с 'unsafe-inline' без nonce/hash", ["AI-09", "INJ-02", "BR-01", "INJ-33"], "используй nonce вместо 'unsafe-inline' в script-src"),
    ("csp-unsafe-eval", "P2", "CSP: script-src с 'unsafe-eval'", ["AI-09", "BR-05"], "убери 'unsafe-eval' из script-src"),
    ("csp-wildcard-script", "P1", "CSP: script-src с широким источником (* или https:)", ["AI-09", "SUP-11", "BR-05"], "перечисли конкретные источники или используй nonce/strict-dynamic"),
    ("csp-no-object-src", "P2", "CSP: нет object-src 'none'", ["AI-09", "BR-05"], "добавь object-src 'none' в CSP"),
    ("csp-no-base-uri", "P2", "CSP: нет base-uri", ["AI-09", "BR-05"], "добавь base-uri 'self' в CSP"),
    ("csp-report-only", "P2", "CSP только в режиме Report-Only", ["AI-09", "BR-06"], "переведи CSP из Report-Only в рабочий Content-Security-Policy"),
    ("no-clickjacking-protection", "P1", "Нет X-Frame-Options и нет frame-ancestors", ["AUTH-18", "BR-08"], "добавь X-Frame-Options: DENY или CSP frame-ancestors 'none'"),
    ("no-nosniff", "P2", "Нет X-Content-Type-Options: nosniff", ["BR-09", "INF-20"], "добавь заголовок X-Content-Type-Options: nosniff"),
    ("no-referrer-policy", "P2", "Нет или небезопасный Referrer-Policy", ["SEC-22", "AUTH-23", "PRIV-15", "BR-10"], "добавь Referrer-Policy: strict-origin-when-cross-origin"),
    ("no-permissions-policy", "INFO", "Нет Permissions-Policy", ["BR-11"], "по желанию добавь Permissions-Policy (камера, микрофон, геолокация)"),
    ("version-disclosure", "P2", "Раскрытие версии сервера или фреймворка", ["SUP-01", "BR-13"], "убери X-Powered-By и спрячь версию в заголовке Server"),
    ("cookie-no-secure", "P1", "Кука без Secure на https", ["AUTH-14", "BR-14"], "добавь флаг Secure всем кукам на https"),
    ("cookie-no-httponly", "P1", "Сессионная кука без HttpOnly", ["AUTH-14", "BR-14"], "добавь HttpOnly сессионным кукам (недоступны из JS)"),
    ("cookie-no-samesite", "P2", "Кука без SameSite", ["AUTH-14", "BR-14"], "задай SameSite=Lax (или Strict) кукам"),
    ("cookie-samesite-none-insecure", "P1", "Кука SameSite=None без Secure", ["AUTH-14", "AUTH-20", "BR-14"], "SameSite=None допустим только вместе с Secure"),
    ("cookie-broad-domain", "P2", "Сессионная кука с широким Domain", ["AUTH-14", "BR-14"], "не расширяй Domain у сессионной куки на родительский домен"),
    ("cors-reflect-credentials", "P0", "CORS отражает чужой Origin при credentials=true", ["AI-11", "BR-18"], "не отражай Origin: белый список доменов, без credentials с ним вместе"),
    ("cors-wildcard-credentials", "P1", "CORS: ACAO=* при credentials=true", ["AI-11", "BR-18"], "не сочетай Access-Control-Allow-Origin: * с credentials"),
    ("cors-null-origin", "P1", "CORS: ACAO=null", ["AI-11", "BR-18"], "не разрешай Origin null в CORS"),
    ("dir-listing", "P1", "Открытый листинг каталога", ["AI-14", "INF-17"], "выключи автолистинг каталогов (autoindex off)"),
    ("secret-in-served-js", "P0", "Секрет в отдаваемом клиенту JS", ["SEC-01", "SEC-04", "AI-01", "AI-25", "BR-20"], "убери секрет из клиентского JS: перенеси вызов на сервер и смени ключ"),
    ("source-map-exposed", "P2", "Доступна карта исходников (.map)", ["SEC-06", "AI-14", "AI-15", "BR-13"], "не выкладывай .map в прод (убери sourcemap или закрой доступ)"),
    ("mixed-content", "P1", "Смешанный контент: http-ресурсы на https-странице", ["BR-27"], "грузи ресурсы по https"),
    ("third-party-scripts", "INFO", "Внешние скрипты на странице", ["PRIV-04", "SUP-11"], "проверь, что каждому внешнему скрипту можно доверять"),
    ("missing-sri", "P1", "Скрипт с CDN без integrity (SRI)", ["SUP-11", "BR-22"], "добавь integrity (SRI) и crossorigin к скриптам с CDN"),
    ("yandex-webvisor", "INFO", "Яндекс Метрика с записью ввода в формы", ["PRIV-04", "PRIV-19", "BR-23"], "отключи запись полей форм в Вебвизоре или предупреди в политике"),
    ("form-insecure-action", "P1", "Форма отправляется на http://", ["BR-27"], "смени action формы на https"),
    ("password-on-http", "P0", "Поле пароля на странице без https", ["BR-07", "BR-27"], "переведи страницу с формой пароля на https"),
    ("form-third-party", "P1", "Форма шлёт данные на чужой домен (152-ФЗ)", ["PRIV-03"], "собирай персональные данные на своём домене и сервере"),
    ("error-disclosure", "P1", "Стектрейс или отладка в теле ответа", ["AI-15", "MON-03", "BR-28"], "выключи режим отладки в проде, отдавай общую страницу ошибки"),
    ("reflected-input", "P1", "Ввод вернулся в ответ без экранирования", ["INJ-02"], "экранируй пользовательский ввод в HTML (защита от XSS)"),
    ("open-redirect", "P1", "Открытый редирект на чужой домен через параметр", ["INJ-19", "LNK-01", "BR-29", "AUTH-28"], "разрешай редирект только на свой домен (белый список)"),
    ("trace-enabled", "P2", "Разрешён метод TRACE", ["BR-28"], "запрети TRACE на сервере (TraceEnable off)"),
    ("exposed-db-port", "P0", "Открыт порт базы или кэша", ["SUP-19", "AI-12", "INF-09"], "закрой порт БД фаерволом, слушай только 127.0.0.1"),
    ("exposed-dev-port", "P1", "Открыт dev или служебный порт", ["SUP-19", "ABU-03", "DOS-05", "INF-05"], "закрой dev-порт фаерволом, наружу только 443 через реверс-прокси"),
    ("exposed-ftp-port", "P1", "Открыт порт FTP (пароли открытым текстом)", ["SUP-19"], "закрой FTP (21), используй SFTP"),
    ("exposed-telnet-port", "P1", "Открыт порт Telnet", ["SUP-19"], "закрой Telnet (23): устаревший открытый протокол"),
    ("ssh-port-open", "INFO", "Открыт порт SSH", ["SUP-19"], "держи вход по ключу, отключи пароль, поставь fail2ban"),
    ("smtp-port-open", "INFO", "Открыт порт SMTP", ["SUP-19", "INF-26"], "проверь, что это не открытый релей"),
    ("alt-https-port-open", "INFO", "Открыт альтернативный HTTPS-порт", ["SUP-19"], "проверь валидность сертификата, не забытый ли это сервис"),
    ("no-spf", "P1", "Нет SPF-записи (письма легко подделать)", ["INF-26"], "настрой SPF: v=spf1 ... -all"),
    ("spf-plusall", "P0", "SPF заканчивается +all (отправка с любого сервера)", ["INF-26"], "убери +all из SPF, поставь -all"),
    ("spf-softall", "P2", "SPF мягкий (~all/?all)", ["INF-26"], "ужесточи SPF до -all"),
    ("no-dmarc", "P1", "Нет DMARC-записи", ["INF-26"], "настрой DMARC: v=DMARC1; p=quarantine (или reject)"),
    ("dmarc-none", "P2", "DMARC p=none (подделки не блокируются)", ["INF-26"], "переведи DMARC на p=quarantine или reject"),
    ("no-caa", "P2", "Нет записи CAA", ["INF-22"], "добавь CAA-запись, разреши выпуск только своему УЦ"),
    ("dnssec", "INFO", "Состояние DNSSEC", ["INF-25"], "по желанию включи DNSSEC у регистратора"),
    ("mail-info", "INFO", "Почтовые записи MX (справочно)", ["PRIV-05"], "справочно: домен принимает почту, важны SPF/DMARC"),
    ("subdomain-takeover", "P0", "Висячий CNAME на внешний сервис (захват поддомена)", ["INF-24"], "убери CNAME или верни ресурс на сервис"),
    ("private-cacheable", "P2", "Личная страница без Cache-Control private/no-store", ["PRIV-15", "AUTH-23", "BR-26"], "добавь Cache-Control: private, no-store личным страницам"),
    ("no-security-txt", "INFO", "Нет /.well-known/security.txt", ["BR-30"], "по желанию добавь security.txt с контактом"),
    ("robots-disallow", "INFO", "robots.txt раскрывает скрытые адреса", ["ABU-05", "BR-30"], "помни: robots.txt публичен, не прячь им приватное"),
    ("robots-admin-path", "P2", "robots.txt раскрывает адрес админки", ["ABU-05", "AUTH-13", "BR-30"], "убери адрес админки из robots.txt: он публичен"),
    ("http-versions", "INFO", "Поддержка HTTP/2 и HTTP/3", ["INF-04"], "по желанию включи HTTP/2 и HTTP/3 для скорости"),
    ("middleware-subrequest-bypass", "P0", "Обход авторизации через x-middleware-subrequest (CVE-2025-29927)", ["AUTH-04", "SUP-02"], "обнови Next.js до пропатченной версии и режь заголовок x-middleware-subrequest на прокси"),
    ("analytics-on-private-page", "P1", "Счётчик аналитики на личной странице (заказ, кабинет, админка)", ["PRIV-15", "AUTH-23", "AUTH-13", "BR-10", "BR-23"], "убери сторонние счётчики со страниц заказа, кабинета и админки"),
    ("private-page-referrer", "P1", "Личная страница с токеном без Referrer-Policy: no-referrer", ["AUTH-23", "SEC-22", "PRIV-15", "PAY-08", "BR-10"], "добавь Referrer-Policy: no-referrer страницам с токеном в пути"),
    ("sitemap-private-page", "P2", "Личные страницы попали в sitemap.xml", ["PRIV-15"], "убери /order, /account и подобные пути из sitemap.xml"),
    ("api-personal-data", "P1", "Ответ /api без авторизации содержит email/phone", ["PRIV-15", "AUTH-06", "AI-03"], "закрой /api авторизацией: персональные данные не должны отдаваться без входа"),
    ("tma-frame-ancestors", "P2", "Telegram Mini App без frame-ancestors для telegram", ["AUTH-18", "AUTH-20", "BR-08", "AI-34"], "задай CSP frame-ancestors для telegram и проверяй подпись initData на сервере"),
]


def rules_catalog(probes):
    """Полный каталог правил scan_live: RULES + правила из live_probes.json (файлы, порты)."""
    by_id = {}
    order = []
    for rid, level, title, refs, fix in RULES:
        by_id[rid] = {"id": rid, "level": level, "title": title, "refs": list(refs), "fix": fix, "doc": _doc(rid)}
        order.append(rid)
    # правила отдаваемых служебных файлов: id, уровень, название (name), fix из JSON
    file_refs = {
        "exposed-git-dir": ["SEC-11", "PRIV-02", "AI-14", "INF-18"],
        "exposed-env-file": ["SEC-11", "SEC-03", "AI-14", "INF-18"],
        "exposed-env-example": ["SEC-07"],
        "exposed-dsstore": ["AI-14"],
        "exposed-htpasswd": ["SEC-11"],
        "exposed-htaccess": ["SEC-11"],
        "exposed-npmrc": ["SUP-16"],
        "exposed-claude-config": ["SEC-15"],
        "exposed-internal-doc": ["SEC-20"],
        "exposed-deploy-config": ["SEC-11", "SEC-08"],
        "exposed-sftp-config": ["SEC-11"],
        "exposed-idea-config": ["SEC-20"],
        "exposed-vcs-dir": ["SEC-11", "PRIV-02", "INF-18"],
        "exposed-package-json": ["SUP-01"],
        "exposed-composer-json": ["SUP-01"],
        "exposed-backup": ["SEC-11", "PRIV-02", "BAK-03", "AI-14", "INF-18"],
        "exposed-database": ["PRIV-02", "BAK-03", "AI-14", "INF-18"],
        "exposed-sql-dump": ["PRIV-02", "BAK-03", "AI-14", "INF-18"],
        "exposed-private-key": ["SEC-11"],
        "exposed-wpconfig": ["SEC-11"],
        "exposed-server-info": ["AI-15", "BR-28"],
        "exposed-db-admin": ["AI-15"],
    }
    for item in probes.get("service_files", []):
        rid = item["rule"]
        if rid in by_id:
            continue
        by_id[rid] = {"id": rid, "level": item.get("level", "P1"),
                      "title": item.get("name", rid), "refs": file_refs.get(rid, ["SEC-11"]),
                      "fix": item.get("fix", ""), "doc": _doc(rid)}
        order.append(rid)
    for item in probes.get("ports", []):
        rid = item["rule"]
        if rid in by_id:
            continue
        by_id[rid] = {"id": rid, "level": item.get("level", "P1"),
                      "title": item.get("name", rid), "refs": ["SUP-19"], "fix": item.get("fix", ""),
                      "doc": _doc(rid)}
        order.append(rid)
    return [by_id[r] for r in order]


# ---- TLS ----
def check_tls(host, port, report, args, setup, addr=None):
    now = time.time()
    insecure = args.insecure_localhost and host_kind(host) == "local"
    # 1) проверяющее рукопожатие: срок и доверие
    try:
        ctx = ssl.create_default_context()
        if insecure:
            # security-ok: tls-python-unverified: только localhost по флагу --insecure-localhost
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # security-ok: tls-python-unverified: localhost
        with socket.create_connection((addr or host, port), timeout=args.timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                proto = ss.version()
        setup["tls_proto"] = proto
        if proto and proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            report.add("weak-tls-version", "P1", url=f"https://{host}",
                       evidence=f"согласован устаревший протокол {proto}",
                       fix="отключи протоколы ниже TLS 1.2 в конфиге сервера", doc=_doc("weak-tls-version"))
        if cert and not insecure:
            days = parse_cert_expiry(cert.get("notAfter", ""), now)
            if days is not None:
                if days < 0:
                    report.add("cert-expired", "P0", url=f"https://{host}",
                               evidence=f"сертификат просрочен на {abs(int(days))} дн.",
                               fix="перевыпусти сертификат немедленно (Let's Encrypt, автопродление certbot)",
                               doc=_doc("cert-expired"))
                elif days < 14:
                    report.add("cert-expiring", "P1", url=f"https://{host}",
                               evidence=f"до конца сертификата {int(days)} дн.",
                               fix="продли сертификат сейчас и настрой автопродление", doc=_doc("cert-expiring"))
                elif days < 30:
                    report.add("cert-expiring", "P2", url=f"https://{host}",
                               evidence=f"до конца сертификата {int(days)} дн.",
                               fix="настрой автопродление сертификата", doc=_doc("cert-expiring"))
    except ssl.SSLCertVerificationError as e:
        rule = classify_cert_error(getattr(e, "verify_message", "") or str(e))
        level = "P0" if rule in ("cert-expired", "cert-hostname-mismatch") else "P1"
        fix = {"cert-expired": "перевыпусти сертификат немедленно",
               "cert-hostname-mismatch": "поставь сертификат, выданный на этот домен",
               "cert-untrusted": "поставь сертификат доверенного УЦ (Let's Encrypt)"}[rule]
        report.add(rule, level, url=f"https://{host}",
                   evidence=f"проверка сертификата не прошла: {str(e)[:90]}", fix=fix, doc=_doc(rule))
        report.note("не проверено: срок действия сертификата (рукопожатие с проверкой не прошло)")
    except (socket.timeout, OSError) as e:
        report.note(f"не проверено: TLS на {host}:{port} ({type(e).__name__}: {str(e)[:70]})")
        return
    # 2) активная проверка старого протокола TLS 1.1
    check_old_tls(host, port, report, args.timeout, addr=addr)


def check_old_tls(host, port, report, timeout, addr=None):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # security-ok: tls-python-unverified: проба старого TLS, данные не передаются
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # security-ok: tls-python-unverified: проба старого TLS
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        except (ValueError, OSError):
            report.note("не проверено: приём TLS 1.1 (локальный OpenSSL не умеет ограничить версию до TLS 1.1)")
            return
        with socket.create_connection((addr or host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                proto = ss.version()
        report.add("old-tls", "P1", url=f"https://{host}",
                   evidence=f"сервер принял устаревший {proto}",
                   fix="отключи TLS 1.0/1.1 в конфиге сервера, оставь только TLS 1.2 и 1.3", doc=_doc("old-tls"))
    except ssl.SSLError as e:
        msg = str(e).lower()
        if "no protocols available" in msg or "unsupported protocol" in msg or "version too low" in msg:
            report.note("не проверено: приём TLS 1.1 (локальный OpenSSL собран без TLS 1.1)")
        # иначе сервер отклонил TLS 1.1: это хорошо, находки нет
    except (socket.timeout, OSError):
        report.note("не проверено: приём TLS 1.1 (соединение не удалось)")


# ---- http redirect ----
def check_http_redirect(host, fetch, report):
    hops = fetch.chain(f"http://{host}/", max_redirects=3, max_bytes=PROBE_MAX_BYTES)
    if not hops:
        return
    first = hops[0]
    if first.status in (301, 302, 303, 307, 308):
        loc = first.headers.get("location", "")
        target = urllib.parse.urljoin(f"http://{host}/", loc)
        if not target.lower().startswith("https"):
            report.add("no-https-redirect", "P1", url=f"http://{host}/",
                       evidence=f"редирект ведёт не на https: {loc[:80]}",
                       fix="перенаправляй весь http-трафик на https (301 на https://)", doc=_doc("no-https-redirect"))
    elif first.status == 200:
        report.add("no-https-redirect", "P1", url=f"http://{host}/",
                   evidence="http:// отдаёт страницу без редиректа на https",
                   fix="настрой 301-редирект с http на https", doc=_doc("no-https-redirect"))


# ---- куки ----
def collect_cookies(resp, is_https, markers, seen, report):
    page_https = resp.url.lower().startswith("https")
    for raw in resp.get_all("set-cookie"):
        cookie = parse_set_cookie(raw)
        name = cookie.get("name", "")
        for rule, level, ev in eval_cookie(cookie, page_https, markers):
            key = (rule, name)
            if key in seen:
                continue
            seen[key] = True
            report.add(rule, level, url=resp.url, evidence=ev,
                       fix=_cookie_fix(rule), doc=_doc(rule))


def _cookie_fix(rule):
    return {
        "cookie-no-secure": "добавь флаг Secure всем кукам на https",
        "cookie-no-httponly": "добавь HttpOnly сессионным кукам (недоступны из JS)",
        "cookie-no-samesite": "задай SameSite=Lax (или Strict) кукам",
        "cookie-samesite-none-insecure": "SameSite=None допустим только вместе с Secure",
        "cookie-broad-domain": "не расширяй Domain у сессионной куки на родительский домен",
    }.get(rule, "проверь флаги куки")


# ---- CORS ----
# Признаки полей персональных данных в JSON-ответе /api (только обнаружение, без перебора).
_PII_FIELD = re.compile(r'"(e-?mail|phone|tel|telephone|мail|почта|телефон)"\s*:\s*"[^"]', re.I)


def check_cors(origin, fetch, report):
    evil = "https://evil.example"
    targets = ["/", "/api/", "/api/health"]
    for path in targets:
        url = origin.rstrip("/") + path
        r = fetch.request("GET", url, extra_headers={"Origin": evil}, max_bytes=PROBE_MAX_BYTES)
        if r is None:
            continue
        if path != "/" and r.status == 404:
            continue
        res = eval_cors(r.headers, evil)
        if res:
            rule, level, ev = res
            report.add(rule, level, url=url, evidence=ev,
                       fix="не отражай Origin: задай белый список доменов и не ставь credentials с ним вместе",
                       doc=_doc(rule))
        # признак ПДн в открытом /api: только на уже запрошенном ответе, без перебора id
        if path.startswith("/api") and r.status == 200 and "json" in (r.content_type or "").lower():
            body = r.body.decode("utf-8", "replace")
            m = _PII_FIELD.search(body)
            if m:
                report.add("api-personal-data", "P1", url=url,
                           evidence=f"открытый {path} отдаёт JSON с полем {m.group(1).lower()} (персональные данные без входа)",
                           fix="закрой /api авторизацией: персональные данные не должны отдаваться без входа",
                           doc=_doc("api-personal-data"))


# ---- служебные файлы ----
def check_service_files(origin, fetch, probes, report):
    base = origin.rstrip("/")
    # базовая линия soft-404
    baselines = []
    import random
    import string
    for _ in range(2):
        rnd = "/" + "".join(random.choice(string.ascii_lowercase) for _ in range(16)) + ".nope"
        r = fetch.request("GET", base + rnd, max_bytes=PROBE_MAX_BYTES)
        if r is not None:
            baselines.append(body_fingerprint(r.status, r.body))
    for item in probes.get("service_files", []):
        path = item["path"]
        r = fetch.request("GET", base + path, max_bytes=PROBE_MAX_BYTES)
        if r is None:
            continue
        if r.status != 200:
            continue
        fp = body_fingerprint(r.status, r.body)
        if is_soft404(fp, baselines):
            continue
        if not sig_match(item.get("sig"), r.body):
            continue
        report.add(item["rule"], item["level"], url=base + path,
                   evidence=f"{item['name']}: сервер отдаёт файл (200, сигнатура совпала)",
                   fix=item["fix"], doc=_doc(item["rule"]))


def check_dir_listing(origin, fetch, probes, report):
    base = origin.rstrip("/")
    dl = probes.get("dir_listing", {})
    sigs = dl.get("signatures", [])
    for path in dl.get("paths", []):
        r = fetch.request("GET", base + path, max_bytes=PROBE_MAX_BYTES)
        if r is None or r.status != 200:
            continue
        text = r.body.decode("latin-1", "replace")
        if any(s in text for s in sigs):
            report.add("dir-listing", "P1", url=base + path,
                       evidence=f"открытый листинг каталога {path}",
                       fix="выключи автолистинг каталогов (autoindex off / отключи file_server browse)",
                       doc=_doc("dir-listing"))


def check_robots_security(origin, fetch, report, admin_path=""):
    base = origin.rstrip("/")
    r = fetch.request("GET", base + "/.well-known/security.txt", max_bytes=PROBE_MAX_BYTES)
    if r is None or r.status != 200 or "contact" not in r.body.decode("latin-1", "replace").lower():
        report.add("no-security-txt", "INFO", url=base + "/.well-known/security.txt",
                   evidence="нет security.txt (куда писать о найденной уязвимости)",
                   fix="по желанию добавь /.well-known/security.txt с контактом", doc=_doc("no-security-txt"))
    rr = fetch.request("GET", base + "/robots.txt", max_bytes=PROBE_MAX_BYTES)
    if rr is not None and rr.status == 200:
        text = rr.body.decode("utf-8", "replace")
        dis = [ln.split(":", 1)[1].strip() for ln in text.splitlines()
               if ln.lower().startswith("disallow:") and ln.split(":", 1)[1].strip()]
        if dis:
            sample = ", ".join(dis[:8])
            report.add("robots-disallow", "INFO", url=base + "/robots.txt",
                       evidence=f"Disallow ({len(dis)}): {sample}",
                       fix="помни: robots.txt публичен и подсказывает скрытые адреса, не прячь им приватное",
                       doc=_doc("robots-disallow"))
            ap = _norm_admin_path(admin_path)
            if ap and any(ap.rstrip("/") in ("/" + d.lstrip("/")).rstrip("/") or ap.rstrip("/") in d for d in dis):
                report.add("robots-admin-path", "P2", url=base + "/robots.txt",
                           evidence=f"robots.txt раскрывает адрес админки ({ap}): секретный путь перестаёт быть секретным",
                           fix="убери адрес админки из robots.txt: он публичен",
                           doc=_doc("robots-admin-path"))


# ---- смешанный контент, сторонние скрипты, секреты в JS, source maps ----
def check_mixed_and_scripts(page_url, html, page_https, probes, report, metrics, fetch, secret_patterns):
    origin_host = urllib.parse.urlsplit(page_url).hostname or ""
    cdn_hosts = probes.get("cdn_hosts", [])
    # смешанный контент
    if page_https:
        for m in _HTTP_RES.finditer(html):
            tag = m.group(1).lower()
            a = attrs_of(m.group(2))
            ref = a.get("src") or (a.get("href") if tag == "link" else None)
            if not ref or not ref.lower().startswith("http://"):
                continue
            if tag == "link" and "stylesheet" not in (a.get("rel", "").lower()):
                continue
            if tag in ("script", "iframe", "link"):
                report.add("mixed-content", "P1", url=page_url, evidence=f"http-ресурс <{tag}>: {ref[:90]}",
                           fix="грузи ресурсы по https (смени http:// на https:// или //)", doc=_doc("mixed-content"))
            else:
                report.add("mixed-content", "P2", url=page_url, evidence=f"http-ресурс <{tag}>: {ref[:90]}",
                           fix="грузи картинки и медиа по https", doc=_doc("mixed-content"))

    # скрипты
    third = set()
    js_urls = []
    for src, a in extract_scripts(page_url, html):
        if src is None:
            continue
        sh = urllib.parse.urlsplit(src).hostname or ""
        if sh and sh != origin_host:
            third.add(sh)
            is_cdn = any(c in sh for c in cdn_hosts)
            if is_cdn and "integrity" not in a:
                report.add("missing-sri", "P1", url=page_url, evidence=f"скрипт с CDN без integrity: {src[:90]}",
                           fix="добавь integrity (SRI) и crossorigin к скриптам с CDN", doc=_doc("missing-sri"))
            if "mc.yandex.ru" in sh or "metrika.yandex" in sh:
                report.add("yandex-webvisor", "INFO", url=page_url,
                           evidence="Яндекс Метрика: при включённом Вебвизоре записывается ввод в формы",
                           fix="если включён Вебвизор, отключи запись полей форм или предупреди в политике",
                           doc=_doc("yandex-webvisor"))
        else:
            js_urls.append(src)
    if third:
        report.add("third-party-scripts", "INFO", url=page_url,
                   evidence="внешние скрипты: " + ", ".join(sorted(third))[:140],
                   fix="проверь, что каждому внешнему скрипту можно доверять (он выполняется на странице)",
                   doc=_doc("third-party-scripts"))

    # секреты и source maps в своих JS (до 20 файлов на весь обход)
    for src in js_urls:
        if metrics["scripts_checked"] >= 20:
            report.note("не проверено: часть JS-файлов пропущена (лимит 20 файлов на обход)")
            break
        r = fetch.request("GET", src, max_bytes=JS_MAX_BYTES)
        if r is None:
            continue
        metrics["scripts_checked"] += 1
        text = r.body.decode("utf-8", "replace")
        scan_js_secrets(src, text, report, secret_patterns)
        check_source_map(src, text, fetch, probes, report)


def scan_js_secrets(src, text, report, secret_patterns):
    placeholders = [p.lower() for p in secret_patterns.get("placeholders", [])]
    for pat in secret_patterns.get("patterns", []):
        try:
            rx = re.compile(pat["regex"])
        except re.error:
            continue
        for m in rx.finditer(text):
            val = m.group(0)
            low = val.lower()
            if any(ph in low for ph in placeholders):
                continue
            level = "P0" if pat.get("level") == "P0" else pat.get("level", "P1")
            report.add("secret-in-served-js", level, url=src, evidence=f"{pat['name']}: {mask(val)}",
                       fix="убери секрет из клиентского JS: перенеси вызов на сервер и смени ключ",
                       doc=_doc("secret-in-served-js"))
            break  # одного совпадения на шаблон достаточно


def check_source_map(src, text, fetch, probes, report):
    m = _SM_URL.search(text)
    if not m:
        return
    ref = m.group(1).strip()
    if ref.startswith("data:"):
        return
    map_url = urllib.parse.urljoin(src, ref)
    r = fetch.request("GET", map_url, max_bytes=JS_MAX_BYTES)
    if r is None or r.status != 200:
        return
    body = r.body.decode("utf-8", "replace")
    if '"version"' not in body and '"mappings"' not in body:
        return
    level, ev = "P2", "доступна карта исходников (.map): виден исходный код клиента"
    markers = probes.get("map_server_markers", [])
    if '"sourcescontent"' in body.lower() and any(mk.lower() in body.lower() for mk in markers):
        level, ev = "P1", "в .map виден серверный код (sourcesContent с серверными путями или use server)"
    report.add("source-map-exposed", level, url=map_url, evidence=ev,
               fix="не выкладывай .map в прод (убери sourcemap или закрой доступ к .map)",
               doc=_doc("source-map-exposed"))


# ---- формы ----
def check_forms(page_url, html, page_https, probes, report):
    page_host = urllib.parse.urlsplit(page_url).hostname or ""
    page_reg = registrable(page_host)
    foreign = probes.get("third_party_form_hosts", [])
    for m in _FORM.finditer(html):
        inner = m.group(1)
        # атрибуты открывающего тега формы (всё до первого '>')
        open_tag = re.match(r"([^>]*)>", inner)
        fattrs = attrs_of(open_tag.group(1)) if open_tag else {}
        action = fattrs.get("action", "").strip()
        has_password = bool(re.search(r"type\s*=\s*['\"]?password", inner, re.I))
        if has_password and not page_https:
            report.add("password-on-http", "P0", url=page_url,
                       evidence="поле пароля на странице без https",
                       fix="переведи страницу с формой пароля на https", doc=_doc("password-on-http"))
        if not action:
            continue
        if action.lower().startswith("http://"):
            report.add("form-insecure-action", "P1", url=page_url, evidence=f"форма отправляется на http: {action[:80]}",
                       fix="смени action формы на https", doc=_doc("form-insecure-action"))
        abs_action = urllib.parse.urljoin(page_url, action)
        ah = urllib.parse.urlsplit(abs_action).hostname or ""
        if ah and registrable(ah) != page_reg:
            is_foreign = any(f in ah for f in foreign)
            note = " (иностранный сервис форм: первичный сбор ПДн россиян в зарубежную базу нарушает 152-ФЗ)" if is_foreign else ""
            report.add("form-third-party", "P1", url=page_url,
                       evidence=f"форма шлёт данные на чужой домен {ah}{note}"[:160],
                       fix="собирай персональные данные на своём домене и сервере (152-ФЗ, ст. 18)",
                       doc=_doc("form-third-party"))


# ---- раскрытие ошибок ----
def check_error_disclosure(origin, fetch, probes, report):
    base = origin.rstrip("/")
    sigs = probes.get("error_signatures", [])
    marker = "sslq7x9z"  # неотражаемая метка + угловые скобки
    probes_paths = [f"/{marker}%27%22%3C%3E", f"/?__debug=1&q={marker}%3C%3E"]
    for pp in probes_paths:
        r = fetch.request("GET", base + pp, max_bytes=PAGE_MAX_BYTES)
        if r is None:
            continue
        text = r.body.decode("utf-8", "replace")
        hit = next((s for s in sigs if s in text), None)
        if hit:
            report.add("error-disclosure", "P1", url=base + pp,
                       evidence=f"в ответе видна отладка/стектрейс: {hit[:60]}",
                       fix="выключи режим отладки в проде (DEBUG=False), отдавай общую страницу ошибки",
                       doc=_doc("error-disclosure"))
        if has_reflection(marker + "<>", text) or (marker in text and "<>" in text and "&lt;" not in text):
            report.add("reflected-input", "P1", url=base + pp,
                       evidence="символы <> из адреса вернулись в ответ без экранирования",
                       fix="экранируй пользовательский ввод в HTML (защита от XSS)", doc=_doc("reflected-input"))


# ---- открытый редирект ----
def check_open_redirect(origin, fetch, probes, report):
    base = origin.rstrip("/")
    params = probes.get("redirect_params", [])
    paths = probes.get("redirect_paths", ["/"])
    probe_host = probes.get("redirect_probe_host", "example.org")
    target = f"https://{probe_host}/"
    budget = 20
    used = 0
    for path in paths:
        for param in params:
            if used >= budget:
                report.note("не проверено: часть проверок открытого редиректа пропущена (лимит 20 запросов)")
                return
            q = urllib.parse.urlencode({param: target})
            url = base + path + ("&" if "?" in path else "?") + q
            r = fetch.request("GET", url, max_bytes=PROBE_MAX_BYTES)
            used += 1
            if r is None:
                continue
            if r.status in (301, 302, 303, 307, 308):
                loc = r.headers.get("location", "")
                if open_redirect_target(loc, probe_host):
                    report.add("open-redirect", "P1", url=url,
                               evidence=f"параметр {param} уводит на чужой домен: {loc[:80]}",
                               fix="разрешай редирект только на свой домен (белый список путей)",
                               doc=_doc("open-redirect"))
                    return


# ---- методы ----
def check_methods(origin, fetch, report):
    base = origin.rstrip("/")
    r = fetch.request("TRACE", base + "/", max_bytes=PROBE_MAX_BYTES)
    if r is not None and r.status == 200 and "trace" in r.body.decode("latin-1", "replace").lower()[:200]:
        report.add("trace-enabled", "P2", url=base + "/", evidence="метод TRACE разрешён",
                   fix="запрети TRACE на сервере (TraceEnable off / deny в конфиге)", doc=_doc("trace-enabled"))


# ---- HTTP-версии ----
def check_http_versions(pages, report):
    if not pages:
        return
    _, resp = pages[0]
    alt = resp.headers.get("alt-svc", "")
    parts = []
    if "h3" in alt:
        parts.append("HTTP/3")
    if "h2" in alt or resp.version == 20:
        parts.append("HTTP/2")
    report.add("http-versions", "INFO", url=resp.url,
               evidence=("поддержка: " + ", ".join(parts)) if parts else "HTTP/2 и HTTP/3 не обнаружены (клиент HTTP/1.1)",
               fix="по желанию включи HTTP/2 и HTTP/3 для скорости", doc=_doc("http-versions"))
    report.note("HTTP/2 напрямую не проверяется (клиент работает по HTTP/1.1), вывод только по Alt-Svc")


# ---- приватный кэш ----
def check_private_cacheable(resp, probes, report):
    path = urllib.parse.urlsplit(resp.url).path.lower()
    private_paths = probes.get("private_paths", [])
    has_cookie = bool(resp.get_all("set-cookie"))
    sensitive = has_cookie or any(p in path for p in private_paths)
    if not sensitive:
        return
    cc = (resp.headers.get("cache-control") or "").lower()
    # no-cache разрешает общему кешу хранить ответ (только с перепроверкой), поэтому не считается защитой
    ok = any(v in cc for v in probes.get("cache_ok_values", ["private", "no-store"]))
    if not ok:
        report.add("private-cacheable", "P2", url=resp.url,
                   evidence="личный ответ (кука/личный путь) без Cache-Control: private/no-store",
                   fix="добавь Cache-Control: private, no-store личным страницам и ответам с кукой",
                   doc=_doc("private-cacheable"))


# ---- личные страницы: счётчики и Referrer-Policy ----
_ANALYTICS_HOSTS = ("mc.yandex.ru", "mc.yandex.com", "metrika.yandex", "top-fwz1.mail.ru", "counter.yadro.ru",
                    "vk.com/rtrg", "google-analytics.com", "googletagmanager.com", "connect.facebook.net",
                    "static.cloudflareinsights.com")
# личные страницы, на которые обычно нет ссылок: запрашиваются напрямую (live_probes.json: private_probe_paths)
_PRIVATE_PROBE_PATHS = ("/account", "/admin")
_TOKEN_SEG = re.compile(r"/(?:order|orders|invoice|receipt|pay|payment)/[^/?#]{6,}", re.I)


def _referrer_safe(headers):
    ref = (headers.get("referrer-policy") or "").lower()
    return "no-referrer" in ref or "strict-origin" in ref or "same-origin" in ref


def _norm_admin_path(admin_path):
    """Адрес админки из --admin-path в виде /путь без хвостового слэша ('' если не задан)."""
    ap = (admin_path or "").strip()
    if not ap:
        return ""
    ap = urllib.parse.urlsplit(ap).path if "://" in ap else ap
    ap = "/" + ap.strip("/")
    return "" if ap == "/" else ap


def _private_paths(probes, admin_path=""):
    """Личные пути из live_probes.json плюс адрес админки из --admin-path (в нижнем регистре)."""
    paths = [p.lower() for p in probes.get("private_paths", [])]
    ap = _norm_admin_path(admin_path).lower()
    if ap and ap not in paths:
        paths.append(ap)
    return paths


def check_private_page(resp, html, probes, report, admin_path=""):
    """Счётчики аналитики на личных страницах (P1) и утечка токена через Referer (P1).
    Личные пути берутся из private_paths и --admin-path; страница с токеном в пути должна закрывать Referer."""
    path = urllib.parse.urlsplit(resp.url).path
    low = path.lower()
    is_private = any(p in low for p in _private_paths(probes, admin_path))
    if not is_private:
        return
    # счётчики на личных страницах
    hit = next((h for h in _ANALYTICS_HOSTS if h in html), None)
    if hit:
        report.add("analytics-on-private-page", "P1", url=resp.url,
                   evidence=f"на личной странице {path} подключён счётчик {hit}: адрес и данные утекают аналитике",
                   fix="убери сторонние счётчики со страниц заказа, кабинета и админки",
                   doc=_doc("analytics-on-private-page"))
    # токен в пути и незакрытый Referer
    if _TOKEN_SEG.search(path) and not _referrer_safe(resp.headers):
        report.add("private-page-referrer", "P1", url=resp.url,
                   evidence=f"страница с токеном в пути ({path}) без Referrer-Policy: no-referrer: токен утечёт в Referer",
                   fix="добавь Referrer-Policy: no-referrer страницам с токеном в пути",
                   doc=_doc("private-page-referrer"))


# ---- Telegram Mini App: frame-ancestors ----
_TMA_MARK = re.compile(r"telegram-web-app\.js|Telegram\.WebApp|tgWebApp", re.I)


def check_tma_frame_ancestors(resp, html, report, tma_seen):
    if tma_seen.get("done"):
        return
    if not _TMA_MARK.search(html):
        return
    tma_seen["done"] = True
    csp = resp.headers.get("content-security-policy") or ""
    fa = parse_csp(csp).get("frame-ancestors") if csp else None
    ok = fa is not None and any("telegram" in s.lower() or "t.me" in s.lower() for s in fa)
    if not ok:
        report.add("tma-frame-ancestors", "P2", url=resp.url,
                   evidence="страница похожа на Telegram Mini App, но CSP frame-ancestors не ограничивает встраивание telegram",
                   fix="задай CSP frame-ancestors для telegram и проверяй подпись initData на сервере",
                   doc=_doc("tma-frame-ancestors"))


# ---- обход middleware через x-middleware-subrequest ----
def check_middleware_subrequest(origin, admin_path, fetch, report):
    """CVE-2025-29927: заголовок x-middleware-subrequest пропускает middleware Next.js.
    Проверяем закрытые пути: если без заголовка редирект/401/403, а с ним 200, это обход (P0)."""
    base = origin.rstrip("/")
    paths = ["/admin"]
    ap = _norm_admin_path(admin_path)
    if ap and ap not in paths:
        paths.append(ap)
    for path in paths:
        plain = fetch.request("GET", base + path, max_bytes=PROBE_MAX_BYTES)
        if plain is None:
            continue
        # интересны только реально закрытые пути (редирект на вход или 401/403)
        if plain.status not in (301, 302, 303, 307, 308, 401, 403):
            continue
        for value in MIDDLEWARE_SUBREQUEST_VALUES:
            hdr = {"x-middleware-subrequest": value}
            withh = fetch.request("GET", base + path, extra_headers=hdr, max_bytes=PROBE_MAX_BYTES)
            if withh is None:
                break
            if withh.status != 200:
                continue
            verdict = _bypass_verdict(base, plain, withh, hdr, fetch)
            if verdict is None:
                break
            level, why = verdict
            fix = "обнови Next.js до пропатченной версии и режь заголовок x-middleware-subrequest на прокси"
            if level == "P1":
                fix += "; сначала открой адрес с этим заголовком сам и проверь, видны ли закрытые данные"
            report.add("middleware-subrequest-bypass", level, url=base + path,
                       evidence=f"{path}: без заголовка {plain.status}, с x-middleware-subrequest: {value} 200, {why}",
                       fix=fix, doc=_doc("middleware-subrequest-bypass"))
            break


_PASSWORD_INPUT = re.compile(rb"<input\b[^>]*type\s*=\s*['\"]?password", re.I)


def _bypass_verdict(base, plain, withh, hdr, fetch):
    """Чем считать 200 с x-middleware-subrequest: (уровень, пояснение) или None, если это не обход.

    Статус 200 сам по себе ничего не доказывает: приложение может отдать с ним ту же страницу входа
    или общую оболочку SPA на любой адрес. P0 ставится, когда ответ отличается и от страницы входа,
    и от ответа на несуществующий адрес с тем же заголовком; иначе P1 с просьбой проверить вручную.
    """
    body = withh.body or b""
    if _PASSWORD_INPUT.search(body):
        return None  # с заголовком отдали форму входа: защита сработала
    fp = hashlib.sha1(body.strip()).hexdigest()
    # страница, куда без заголовка отправлял редирект (обычно вход)
    loc = plain.headers.get("location") if plain.status in (301, 302, 303, 307, 308) else None
    if loc:
        target = urllib.parse.urljoin(base + "/", loc)
        if same_origin(base + "/", target):
            login = fetch.request("GET", target, max_bytes=PROBE_MAX_BYTES)
            if login is not None and login.status == 200 and fp == hashlib.sha1(login.body.strip()).hexdigest():
                return None
    import random
    import string
    rnd = "/" + "".join(random.choice(string.ascii_lowercase) for _ in range(16)) + "-nope"
    other = fetch.request("GET", base + rnd, extra_headers=hdr, max_bytes=PROBE_MAX_BYTES)
    if other is None:
        return "P1", "проверить отличие от обычного ответа не удалось (подозрение на обход, CVE-2025-29927)"
    if other.status == 200 and fp == hashlib.sha1(other.body.strip()).hexdigest():
        return "P1", ("тот же ответ сайт отдаёт на любой адрес, закрытое содержимое не подтверждено "
                      "(подозрение на обход, CVE-2025-29927)")
    return "P0", "ответ отличается от страницы входа и от несуществующего адреса (обход авторизации, CVE-2025-29927)"


def check_private_probes(origin, admin_path, fetch, probes, report, visited=()):
    """Счётчики на личных страницах, на которые обычно нет ссылок: /account, /admin и адрес из --admin-path.
    Страница запрашивается напрямую, редиректы только внутри сайта. Проверяется последняя страница цепочки,
    если она сама личная (редирект /admin на главную не в счёт) и отличается от ответа на несуществующий путь
    (сайт, который на любой адрес отдаёт главную, ложной находки не даёт)."""
    base = origin.rstrip("/")
    paths = list(probes.get("private_probe_paths", _PRIVATE_PROBE_PATHS))
    ap = _norm_admin_path(admin_path)
    if ap and ap not in paths:
        paths.append(ap)
    baselines = None
    for path in paths:
        url = base + path
        if url in visited or url + "/" in visited:
            continue
        # редиректы вручную и только внутри сайта: на чужой хост (вход через внешний сервис) запрос не идёт
        final = None
        cur = url
        for _ in range(4):
            final = fetch.request("GET", cur, max_bytes=PAGE_MAX_BYTES)
            if final is None or final.status not in (301, 302, 303, 307, 308):
                break
            nxt = urllib.parse.urljoin(cur, final.headers.get("location") or "")
            if not final.headers.get("location") or not same_origin(origin + "/", nxt):
                final = None
                break
            cur = nxt
        if final is None or final.status != 200 or not final.is_html() or final.url in visited:
            continue
        if baselines is None:
            import random
            import string
            rnd = "/" + "".join(random.choice(string.ascii_lowercase) for _ in range(16)) + "-nope"
            r = fetch.request("GET", base + rnd, max_bytes=PAGE_MAX_BYTES)
            baselines = [body_fingerprint(r.status, r.body)] if r is not None else []
        if is_soft404(body_fingerprint(final.status, final.body), baselines):
            continue
        check_private_page(final, final.body.decode("utf-8", "replace"), probes, report, admin_path)


# ---- личные страницы в sitemap ----
def check_sitemap_private(origin, fetch, probes, report):
    base = origin.rstrip("/")
    r = fetch.request("GET", base + "/sitemap.xml", max_bytes=PAGE_MAX_BYTES)
    if r is None or r.status != 200:
        return
    ctype = (r.content_type or "").lower()
    if "xml" not in ctype and "sitemap" not in r.body[:200].decode("latin-1", "replace").lower():
        return
    text = r.body.decode("utf-8", "replace")
    private_paths = probes.get("private_paths", [])
    hits = []
    for m in re.finditer(r"<loc>\s*([^<\s]+)\s*</loc>", text, re.I):
        loc = m.group(1)
        p = urllib.parse.urlsplit(loc).path.lower()
        for pp in private_paths:
            if pp in p and pp not in [h[1] for h in hits]:
                hits.append((loc, pp))
                break
        if len(hits) >= 5:
            break
    if hits:
        sample = ", ".join(sorted({h[1] for h in hits}))
        report.add("sitemap-private-page", "P2", url=base + "/sitemap.xml",
                   evidence=f"в sitemap.xml есть личные пути ({sample}): они попадут в индекс поисковиков",
                   fix="убери /order, /account и подобные пути из sitemap.xml",
                   doc=_doc("sitemap-private-page"))


# ---- порты ----
def check_ports(host, probes, report, addr=None):
    for item in probes.get("ports", []):
        port = item["port"]
        if tcp_open(addr or host, port, timeout=2.0):
            report.add(item["rule"], item["level"], url=f"{host}:{port}",
                       evidence=f"открыт порт {port} ({item['name']})", fix=item["fix"],
                       doc=_doc(item["rule"]))


# ---- DNS ----
def check_dns(host, args, probes, report):
    root = registrable(host)
    # SPF, DMARC, CAA, DNSSEC, MX через TXT/CAA/MX
    txt = doh_query(root, "TXT", args.timeout)
    if txt is None:
        report.note(f"не проверено: DNS-записи домена {root} (DoH-запрос не удался)")
        return
    txts = doh_answers(txt, 16)
    res = eval_spf(txts)
    if res:
        rule, level, ev = res
        report.add(rule, level, url=root, evidence=ev, fix="настрой SPF: v=spf1 ... -all", doc=_doc(rule))
    dmarc = doh_query("_dmarc." + root, "TXT", args.timeout)
    dres = eval_dmarc(doh_answers(dmarc, 16)) if dmarc is not None else None
    if dres:
        rule, level, ev = dres
        report.add(rule, level, url="_dmarc." + root, evidence=ev,
                   fix="настрой DMARC: v=DMARC1; p=quarantine (или reject); rua=mailto:...", doc=_doc(rule))
    caa = doh_query(root, "CAA", args.timeout)
    if caa is not None and not doh_answers(caa, 257):
        report.add("no-caa", "P2", url=root, evidence="нет записи CAA (кто может выпускать сертификаты)",
                   fix="добавь CAA-запись, разреши выпуск только своему УЦ (например letsencrypt.org)",
                   doc=_doc("no-caa"))
    if txt.get("AD"):
        report.add("dnssec", "INFO", url=root, evidence="DNSSEC включён (ответ подписан, флаг AD)",
                   fix="хорошо: DNSSEC защищает от подмены DNS", doc=_doc("dnssec"))
    else:
        report.add("dnssec", "INFO", url=root, evidence="DNSSEC не обнаружен (ответ без флага AD)",
                   fix="по желанию включи DNSSEC у регистратора/DNS-провайдера", doc=_doc("dnssec"))
    mx = doh_query(root, "MX", args.timeout)
    mxs = doh_answers(mx, 15) if mx is not None else []
    if mxs:
        report.add("mail-info", "INFO", url=root, evidence="MX: " + ", ".join(mxs)[:120],
                   fix="справочно: домен принимает почту, значит SPF/DMARC особенно важны",
                   doc=_doc("mail-info"))


def check_subdomains(subdomains, args, probes, report, fetch, target):
    """Висячие CNAME. Только поддомены проверяемого сайта; страница запрашивается через Fetcher
    (один запрос без редиректов, проверка адреса, общий предел запросов)."""
    services = probes.get("takeover_services", {})
    for sub in subdomains:
        sub = sub.strip().strip(".").lower()
        if not sub:
            continue
        if is_ip(sub) or not same_site(sub, target):
            report.note(f"не проверено: {sub} пропущен, это не поддомен проверяемого сайта {target}")
            continue
        cn = doh_query(sub, "CNAME", args.timeout)
        cname_targets = doh_answers(cn, 5) if cn is not None else []
        if not cname_targets:
            # цель могла быть в цепочке A/AAAA-ответа с CNAME
            if cn is None:
                report.note(f"не проверено: захват поддомена {sub} (DoH-запрос не удался)")
            continue
        # проверить, существует ли цель
        target = cname_targets[-1].strip(".")
        a = doh_query(target, "A", args.timeout)
        nxdomain = bool(a) and a.get("Status") == 3
        body_text = ""
        if not nxdomain:
            r = fetch.request("GET", f"http://{sub}/", max_bytes=65536)
            if r is not None:
                body_text = r.body[:65536].decode("utf-8", "replace")
        det = detect_takeover(cname_targets, services, nxdomain, body_text)
        if det:
            svc, reason = det
            report.add("subdomain-takeover", "P0", url=f"http://{sub}/",
                       evidence=f"висячий CNAME на {svc}: {reason}",
                       fix=f"убери CNAME {sub} или верни ресурс на {svc}: иначе поддомен перехватят",
                       doc=_doc("subdomain-takeover"))


# --------------------------------------------------------------------------- #
def build_parser():
    p = ArgumentParser(prog="scan_live.py", description="Пассивная проверка живого сайта владельца.")
    p.add_argument("url", nargs="?", help="адрес сайта, например https://example.com")
    p.add_argument("--json", action="store_true", help="печать JSON-отчёта")
    p.add_argument("--out", help="сохранить JSON-отчёт в файл")
    p.add_argument("--owner-confirmed", action="store_true", help="подтвердить, что сайт мой")
    p.add_argument("--admin-path", default="", help="адрес админки для проверки обхода авторизации (например /secret-admin)")
    p.add_argument("--pages", type=int, default=5, help="сколько внутренних страниц обойти")
    p.add_argument("--delay", type=float, default=0.4, help="пауза между запросами, сек")
    p.add_argument("--max-requests", type=int, default=120, help="предел HTTP-запросов")
    p.add_argument("--timeout", type=float, default=10.0, help="таймаут запроса, сек")
    p.add_argument("--no-probe", action="store_true", help="не дёргать служебные пути")
    p.add_argument("--no-ports", action="store_true", help="не проверять порты")
    p.add_argument("--no-dns", action="store_true", help="не проверять DNS")
    p.add_argument("--subdomains", default="", help="поддомены для проверки захвата через запятую")
    p.add_argument("--insecure-localhost", action="store_true", help="не проверять сертификат для localhost")
    p.add_argument("--allow-internal", action="store_true",
                   help="домен сайта указывает на адрес внутренней сети (свой сервер в локальной сети)")
    p.add_argument("--list-rules", action="store_true", help="показать все правила (id, уровень, refs, fix) и выйти")
    return p


def print_rules(as_json):
    """Каталог правил scan_live для сборки rules.md: id, level, title, refs, fix, doc."""
    try:
        probes = load_data("live_probes.json")
    except Exception:
        probes = {}
    cat = rules_catalog(probes)
    if as_json:
        print(json.dumps({"tool": "scan_live", "rules": cat}, ensure_ascii=False, indent=1))
    else:
        for r in cat:
            print(f"{r['level']:<4} {r['id']:<30} {r['title']}  [{', '.join(r['refs'])}]")


def main(argv=None):
    setup_utf8()
    args = build_parser().parse_args(argv)
    if args.list_rules:
        print_rules(args.json)
        sys.exit(0)
    if not args.url:
        build_parser().error("нужен адрес сайта (url) или флаг --list-rules")
    args.subdomains = [s for s in (args.subdomains or "").split(",") if s.strip()]

    scheme, host, port = split_host(args.url)
    if scheme not in ("http", "https") or not host:
        r = Report("scan_live", args.url)
        r.fail(f"это не похоже на адрес сайта: {args.url} (нужно http:// или https://)")
        r.finish(as_json=args.json, out=args.out)
        return

    allowed, why = ownership_allowed(host, args.owner_confirmed, load_sites())
    report = Report("scan_live", args.url)
    if not allowed:
        report.fail(
            f"домен {host} не в списке своих сайтов. Проверять чужие сайты нельзя. "
            f"Добавь его: python audit.py sites add {host}, или запусти с флагом --owner-confirmed, "
            f"если это твой сайт. localhost, 127.0.0.1, ::1, *.localhost, *.test разрешены всегда.")
        report.finish(as_json=args.json, out=args.out)
        return
    report.note(f"владелец подтверждён ({why})")

    try:
        probes = load_data("live_probes.json")
    except Exception as e:
        report.fail(f"не удалось прочитать data/live_probes.json: {e}")
        report.finish(as_json=args.json, out=args.out)
        return
    try:
        secret_patterns = load_data("secret_patterns.json")
    except Exception:
        secret_patterns = {"patterns": [], "placeholders": []}
        report.note("не проверено: секреты в JS (не удалось прочитать secret_patterns.json)")

    scan(args.url, args, report, probes, secret_patterns)
    report.finish(as_json=args.json, out=args.out)


if __name__ == "__main__":
    main()
