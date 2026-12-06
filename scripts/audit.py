# -*- coding: utf-8 -*-
"""audit.py - оркестратор навыка site-security: стек проекта, запуск сканеров, сводный отчёт,
журнал аудитов и список своих сайтов.

Запуск:
  python audit.py detect <папка> [--json] [--out FILE]
      распознать стек по файлам проекта (с уликами: файл и строка) и выдать список чек-листов
      references/checklists/<имя>.md, которые Claude обязан пройти вручную.
  python audit.py run [<папка>] [--url URL] [--out DIR] [--no-deps] [--no-history] [--no-live]
                      [--owner-confirmed] [--offline] [--admin-path PATH] [--json]
      запустить соседние scan_code.py, scan_deps.py и (если есть --url) scan_live.py, потом detect,
      собрать report.md и summary.json, дописать журнал и сравнить с прошлым аудитом.
      Без папки (только --url) идёт одна живая проверка. --admin-path передаётся в scan_live.py
      (обход через x-middleware-subrequest и счётчики на адресе админки); в флагах журнала он без значения.
  python audit.py history <папка|домен> [--limit N] [--json]
      прошлые аудиты проекта (или сайта) из журнала.
  python audit.py sites list [--json]
  python audit.py sites add <домен> [--project <папка>] [--note TEXT]
  python audit.py sites remove <домен>
      список своих сайтов: DATA/sites.json, его читает load_sites() в scan_live.py (проверка владельца).
  python audit.py all [--offline] [--no-live] [--no-deps] [--no-history] [--owner-confirmed] [--out DIR] [--json]
      run для каждого сайта из sites.json (папка проекта и https://<домен>), общая сводка.
  python audit.py merge <file.json ...> [--out DIR] [--project <папка>] [--url URL] [--no-journal] [--json]
      свести готовые JSON-отчёты (сканеры запускались по отдельности, например server_audit_parse.py)
      в тот же report.md и summary.json. Берутся только отчёты сканеров (есть поля tool и findings):
      summary.json прошлого run или merge, detect.json и прочие JSON пропускаются с заметкой, поэтому
      merge <DIR>/*.json можно повторять. Шаблон с * или ? раскрывается сам (в PowerShell тоже).
      Одинаковые находки (сканер, правило, файл или адрес, хост, строка, улика) берутся один раз.
      --project: папка проекта для detect и ключ журнала. Папки может не быть: тогда путь служит только
      ключом журнала (history и «Изменения» работают), detect не запускается. Для сервера:
      --project ~/.claude/site-security-data/servers/<имя>, создавать папку не нужно.
      Есть отчёт server_audit: в ручную проверку добавляется vps.md, при находках docker-* ещё docker.md.
      Итоги ручной проверки пишутся в manual.md в папке отчёта: audit.py его не трогает, а report.md
      ссылается на него («Итоги ручной проверки: manual.md»).

Примеры:
  python audit.py detect "D:/sites/example_com"
  python audit.py run "D:/sites/example_com" --url https://example.com
  python audit.py run "D:/sites/helper" --no-live --offline
  python audit.py sites add example.com --project "D:/sites/example_com" --note "главный сайт"
  python audit.py all --no-live
  python audit.py merge a/scan_code.json a/server_audit.json --out a --project "D:/sites/example_com"
  python audit.py merge "$D/server_audit.json" --out "$D" --project ~/.claude/site-security-data/servers/main

Куда пишет (в папку проекта не пишет никогда, только читает её):
  DATA = переменная окружения SITE_SECURITY_DATA_DIR, иначе ~/.claude/site-security-data
  DIR  = --out, иначе DATA/audits/<slug проекта>/<ГГГГ-ММ-ДД_ЧЧММ> (при совпадении добавляется _2, _3)
    report.md           сводка на русском: шапка, счётчики, изменения с прошлого аудита, P0 и P1 списком,
                        P2 по правилам, INFO кратко, что не проверено, ручная проверка по чек-листам
                        (перезаписывается при повторном run или merge в эту папку)
    manual.md           итоги ручной проверки пишет Claude; audit.py его не создаёт и не перезаписывает
    summary.json        всё то же в JSON (findings всех сканеров, runs, stacks, checklists, diff)
    <сканер>.json       отчёт каждого сканера (флаги --json --out)
    logs/<сканер>.*.txt stdout и stderr сканера
  DATA/journal.jsonl    строка на каждый аудит: date, project, slug, url, stacks, counts, keys, levels, tools, out
  DATA/sites.json       {"sites": [{"domain": "example.com", "project": "D:/sites/example_com", "note": "..."}]}

Сканеры ищутся рядом с audit.py; переменная окружения SITE_SECURITY_SCANNERS_DIR подменяет папку
(для тестов). SITE_SECURITY_TIMEOUT=<секунды> заменяет все таймауты (для тестов).
Таймауты: scan_code 300 с, scan_deps 300 с, scan_live 600 с; по таймауту дерево процесса снимается.
Флаг сканеру передаётся, только если он есть в исходнике сканера; иначе в notes пишется, что флаг не
передан (а scan_deps без поддержки --offline в режиме --offline не запускается).

Состояния проверок в сводке: готово; НЕ ПРОВЕРЕНО (скрипта ещё нет, пропущено флагом, код 3,
сбой без JSON, таймаут). Ключ находки для журнала: "сканер:правило:файл_или_url" (без номера строки,
только P0, P1, P2). Сравнение с прошлым аудитом того же проекта идёт только по сканерам, которые
отработали оба раза; если адрес сайта сменился, находки по адресам не сравниваются.
--url без схемы получает https://; локальные адреса (localhost, 127.x, ::1, *.localhost, *.test) принимаются.

Правил-находок у audit.py нет: находки приходят от сканеров. Сам audit.py пишет состояния сканеров и
notes, а улики всех находок ещё раз прогоняет через шаблоны секретов (data/secret_patterns.json): если
сканер напечатал секрет целиком, в сводке и в файлах DIR он маскируется через mask().

Распознаваемые стеки (detect): node, nextjs, react, astro, vite, static-html, node-server, python,
fastapi, flask, django, aiogram, python-telegram-bot, telebot, telegram-userbot, telegraf, grammy,
node-telegram-bot-api, telegram-mini-app, docker, sqlite, postgres, supabase, firebase, payments, llm,
auth, uploads, markdown, github-actions, github-repo, caddy, nginx, systemd, pm2, deploy-ssh,
hosting-config, web-serial, webusb, web-bluetooth.
Чек-листы: all, nextjs, static-astro, python-backend, telegram, vps, docker, payments, llm, github,
uploads, web-serial.

Коды выхода: run, merge, all: 1 есть P0; 3 ни один сканер не отработал (или ошибка аргументов, папки нет);
иначе 0. detect, history, sites: 0 готово, 3 выполнить нельзя.
"""
import datetime as dt
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (BUILD_DIRS, LEVELS, SKIP_DIRS, ArgumentParser, Report, data_root,  # noqa: E402
                     line_of, load_data, mask, private_files, read_text, setup_utf8, skill_root)

TOOL = "audit"
VERSION = 1
HERE = Path(__file__).resolve().parent

SCANNERS = (
    {"tool": "scan_code", "script": "scan_code.py", "timeout": 300, "needs": "project"},
    {"tool": "scan_deps", "script": "scan_deps.py", "timeout": 300, "needs": "project"},
    {"tool": "scan_live", "script": "scan_live.py", "timeout": 600, "needs": "url"},
)
STATE_RU = {
    "ok": "готово",
    "not_checked": "НЕ ПРОВЕРЕНО",
    "missing": "НЕ ПРОВЕРЕНО: скрипта нет",
    "skipped": "НЕ ПРОВЕРЕНО: не запускалась",
    "error": "НЕ ПРОВЕРЕНО: сбой",
    "timeout": "НЕ ПРОВЕРЕНО: таймаут",
}


def run_reason(r) -> str:
    """Почему проверка не отработала, одной фразой (для сводки, заметок и таблицы)."""
    reason = r.get("reason") or STATE_RU.get(r["state"], r["state"])
    if r["state"] == "error" and not reason.startswith("сбой"):
        reason = "сбой, " + reason
    return reason


LEVEL_TITLE = {
    "P0": "P0: прямая утечка или захват, выкладывать нельзя",
    "P1": "P1: серьёзно",
    "P2": "P2: ослабление защиты и гигиена",
    "INFO": "INFO: справка",
}
LEVEL_ORDER = {lv: i for i, lv in enumerate(LEVELS)}
CHECKLIST_ORDER = ("all", "nextjs", "static-astro", "python-backend", "telegram", "vps", "docker",
                   "payments", "llm", "github", "uploads", "web-serial")
# Итоги ручной проверки: файл в папке отчёта, его пишет Claude. audit.py только ссылается на него.
MANUAL_MD = "manual.md"

# ---------------------------------------------------------------------------------------------
# Пути и мелочи
# ---------------------------------------------------------------------------------------------


def data_dir() -> Path:
    """DATA: SITE_SECURITY_DATA_DIR, иначе data_root() из _common (~/.claude/site-security-data)."""
    env = os.environ.get("SITE_SECURITY_DATA_DIR", "").strip()
    return Path(env) if env else data_root()


def scanners_dir() -> Path:
    env = os.environ.get("SITE_SECURITY_SCANNERS_DIR", "").strip()
    return Path(env) if env else HERE


def _timeout(default: int) -> int:
    env = os.environ.get("SITE_SECURITY_TIMEOUT", "").strip()
    if env:
        try:
            return max(1, int(float(env)))
        except ValueError:
            pass
    return default


def posix(p) -> str:
    return Path(p).as_posix()


def apath(p) -> Path:
    """Абсолютный путь без раскрытия ссылок (resolve() на Windows уводит в перенаправленные папки)."""
    return Path(os.path.abspath(str(p)))


def clip(s, n=160) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 3] + "..."


TRANSLIT = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh", "з": "z",
    "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r",
    "с": "s", "т": "t", "у": "u", "ф": "f", "х": "h", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya", "і": "i", "ї": "yi", "є": "ye", "ґ": "g",
}


def slugify(name: str, fallback="project") -> str:
    """Имя папки латиницей, цифрами и дефисами: «Мой сайт_2» -> moy-sayt-2."""
    s = "".join(TRANSLIT.get(ch, ch) for ch in str(name).lower())
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s[:60].strip("-") or fallback


def project_slug(project, url) -> str:
    if project is not None:
        return slugify(Path(project).name or Path(project).drive.rstrip(":"))
    host = norm_domain(url or "") or url_host(url) or "site"
    return slugify(host, "site")


def unique_dir(base: Path) -> Path:
    if not base.exists():
        return base
    for i in range(2, 1000):
        cand = base.with_name(f"{base.name}_{i}")
        if not cand.exists():
            return cand
    return base


def inside(child, parent) -> bool:
    try:
        Path(child).resolve().relative_to(Path(parent).resolve())
        return True
    except ValueError:
        return False


def norm_domain(text: str):
    """«https://Example.com/path» -> «example.com»; None, если это не домен и не IPv4."""
    s = str(text or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", s)
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    s = s.rsplit("@", 1)[-1]
    s = re.sub(r":\d+$", "", s).rstrip(".")
    if not s:
        return None
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", s):
        return s
    try:
        idna = s.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z0-9\-]{2,63}", idna):
        return None
    return s


def norm_url(text: str):
    """Адрес для живой проверки: добавляет https://, если схемы нет. (адрес, ошибка)."""
    s = str(text or "").strip()
    if not s:
        return None, None
    if not re.match(r"^https?://", s, re.I):
        if "://" in s:
            return None, f"поддерживаются только http:// и https://: {s}"
        s = "https://" + s
    if not norm_domain(s) and not is_local_host(url_host(s)):
        return None, f"не похоже на адрес сайта: {text}"
    return s, None


LOCAL_HOST_RE = re.compile(r"localhost|127(?:\.\d{1,3}){3}|::1|.+\.localhost|.+\.test")


def url_host(url) -> str:
    """Хост адреса без порта и без проверки: «http://[::1]:8000/x» -> «::1»."""
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", str(url or "").strip().lower())
    s = re.split(r"[/?#]", s, maxsplit=1)[0].rsplit("@", 1)[-1]
    if s.startswith("["):
        return s[1:s.find("]")] if "]" in s else s[1:]
    return re.sub(r":\d+$", "", s).rstrip(".")


def is_local_host(host) -> bool:
    """Локальный адрес разработки (scan_live проверяет его без подтверждения владельца)."""
    return bool(LOCAL_HOST_RE.fullmatch(host or ""))


def md_code(s) -> str:
    """Строка как inline-код Markdown: улики с сайта не превращаются в разметку."""
    s = " ".join(str(s).split())
    run = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (run + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def md_cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


# ---------------------------------------------------------------------------------------------
# Маскирование секретов в уликах (страховка на случай, если сканер напечатал секрет целиком)
# ---------------------------------------------------------------------------------------------

_SECRET_RES = None


def _secret_res():
    global _SECRET_RES
    if _SECRET_RES is None:
        res = []
        try:
            for p in load_data("secret_patterns.json").get("patterns", []):
                if p.get("id") == "private-key":  # строка «BEGIN PRIVATE KEY» в улике сама не секрет
                    continue
                try:
                    res.append(re.compile(p["regex"]))
                except (re.error, KeyError, TypeError):
                    pass
        except Exception:
            pass
        _SECRET_RES = res
    return _SECRET_RES


def scrub(text):
    """(текст с замаскированными секретами, число замен). Уже замаскированное не трогается."""
    if not isinstance(text, str) or not text:
        return text, 0
    count = 0

    def rep(m):
        nonlocal count
        s = m.group(0)
        if "…" in s or "***" in s or "${" in s or "<" in s:
            return s
        count += 1
        return mask(s)

    for rx in _secret_res():
        text = rx.sub(rep, text)
    return text, count


def scrub_file(path: Path) -> int:
    """Маскирует секреты в своём файле внутри DIR (отчёт сканера, лог). Возвращает число замен."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    new, n = scrub(raw)
    if n:
        try:
            path.write_text(new, encoding="utf-8")
        except OSError:
            pass
    return n


# ---------------------------------------------------------------------------------------------
# detect: стек проекта
# ---------------------------------------------------------------------------------------------

BOT_HINT = "токен только в переменных окружения, админ-команды по списку user id, вебхук с secret_token, лимит на команды"
DEVICE_HINT = "доступ к устройству только после жеста пользователя, данные с устройства не вставляются как HTML, строгий CSP, страница только по HTTPS"

# id: (название, на что смотреть вручную)
STACKS = {
    "node": ("Node.js-проект", "секреты только в окружении сервера, .env в .gitignore, npm audit перед выкладкой"),
    "nextjs": ("Next.js", "каждый Server Action и route handler сам проверяет сессию и права (middleware не защита), в NEXT_PUBLIC_ нет секретов, серверный код не попадает в клиентские компоненты"),
    "react": ("React", "нет dangerouslySetInnerHTML с чужими данными, секреты не попадают в бандл"),
    "astro": ("Astro", "в выкладку не попадают исходники, .map и черновики, у внешних скриптов SRI, CSP задан на хостинге"),
    "vite": ("Vite", "переменные VITE_ видны всем: секретов в них нет, sourcemap в боевой сборке выключены"),
    "static-html": ("статический HTML", "заголовки безопасности на хостинге, внешние скрипты с SRI, формы не шлют данные на чужие адреса"),
    "node-server": ("свой сервер на Node", "CORS не * при cookie, лимит размера тела запроса, заголовки безопасности, ошибки без стека наружу"),
    "python": ("Python", "секреты из окружения, зависимости закреплены, отладка выключена в бою"),
    "fastapi": ("FastAPI", "зависимость авторизации на каждом закрытом маршруте, /docs и /openapi.json закрыты в бою, CORS не *, модели без лишних полей"),
    "flask": ("Flask", "debug выключен в бою, SECRET_KEY из окружения, CSRF для форм, send_file без путей от пользователя"),
    "django": ("Django", "DEBUG=False, ALLOWED_HOSTS задан, SECRET_KEY из окружения, админка с сильным паролем и не по умолчанию"),
    "aiogram": ("бот на aiogram", BOT_HINT),
    "python-telegram-bot": ("бот на python-telegram-bot", BOT_HINT),
    "telebot": ("бот на pyTelegramBotAPI", BOT_HINT),
    "telegram-userbot": ("юзербот Telethon или Pyrogram", "файл .session даёт полный доступ к аккаунту: не в git, не в образе, права только владельцу"),
    "telegraf": ("бот на Telegraf", BOT_HINT),
    "grammy": ("бот на grammY", BOT_HINT),
    "node-telegram-bot-api": ("бот на node-telegram-bot-api", BOT_HINT),
    "telegram-mini-app": ("Telegram Mini App", "initData проверяется на сервере подписью (HMAC от токена бота) и по auth_date, initDataUnsafe не даёт никаких прав"),
    "docker": ("Docker", "контейнер не от root, порты базы и админок только на 127.0.0.1, .env и .git не копируются в образ (.dockerignore)"),
    "sqlite": ("SQLite", "файл базы вне веб-корня и вне git, запросы только с параметрами, бэкапы не в public"),
    "postgres": ("PostgreSQL", "запросы с параметрами, пользователь приложения без суперправ, порт 5432 закрыт снаружи"),
    "supabase": ("Supabase", "RLS включён на каждой таблице, ключ service_role только на сервере"),
    "firebase": ("Firebase", "правила Firestore и Storage не открыты всем (нет allow read, write: if true)"),
    "payments": ("приём оплаты", "оплата подтверждается только подписанным уведомлением платёжки или запросом к ней с сервера, сумма берётся с сервера, повторное уведомление не начисляет дважды"),
    "llm": ("нейросеть по API", "ключ только на сервере, лимит запросов и расходов на пользователя, защита от prompt injection, ответ модели не вставляется как HTML"),
    "auth": ("своя авторизация", "хэш паролей scrypt, argon2 или bcrypt, лимит попыток входа и кодов, cookie HttpOnly, Secure и SameSite, проверка владельца объекта в каждом запросе"),
    "uploads": ("загрузка файлов", "лимит размера, тип по содержимому, случайные имена, файлы вне веб-корня, svg и html не отдаются как страница"),
    "markdown": ("рендер Markdown", "сырой HTML выключен или очищен (DOMPurify, bleach), ссылки javascript: запрещены"),
    "github-actions": ("GitHub Actions", "минимальные permissions, секреты не печатаются в лог, pull_request_target без запуска чужого кода, actions закреплены по SHA"),
    "github-repo": ("репозиторий на GitHub", "публичный ли репозиторий, включены secret scanning и push protection, в истории нет секретов"),
    "caddy": ("Caddy", "заголовки безопасности, закрыт доступ к .git, .env и бэкапам, админ-API Caddy не наружу"),
    "nginx": ("nginx", "заголовки безопасности, закрыт доступ к .git, .env и бэкапам, server_tokens off"),
    "systemd": ("службы systemd", "служба не от root, секреты в EnvironmentFile с правами только владельцу"),
    "pm2": ("pm2", "процесс не от root, секреты не в ecosystem-файле под git"),
    "deploy-ssh": ("выкладка по SSH", "вход только по ключу, пароль и вход root выключены, ключ выкладки с минимальными правами"),
    "hosting-config": ("настройки хостинга", "заголовки безопасности (CSP, HSTS, X-Content-Type-Options) заданы в конфиге хостинга"),
    "web-serial": ("Web Serial", DEVICE_HINT),
    "webusb": ("WebUSB", DEVICE_HINT),
    "web-bluetooth": ("Web Bluetooth", DEVICE_HINT),
}

NPM_EXACT = {
    "next": ["nextjs"], "react": ["react"], "react-dom": ["react"], "astro": ["astro"], "vite": ["vite"],
    "express": ["node-server"], "fastify": ["node-server"], "koa": ["node-server"], "hono": ["node-server"],
    "@hono/node-server": ["node-server"], "@nestjs/core": ["node-server"], "h3": ["node-server"],
    "elysia": ["node-server"],
    "telegraf": ["telegraf"], "grammy": ["grammy"], "node-telegram-bot-api": ["node-telegram-bot-api"],
    "better-sqlite3": ["sqlite"], "sqlite3": ["sqlite"], "sqlite": ["sqlite"], "@libsql/client": ["sqlite"],
    "libsql": ["sqlite"], "node:sqlite": ["sqlite"], "bun:sqlite": ["sqlite"], "sql.js": ["sqlite"],
    "pg": ["postgres"], "postgres": ["postgres"], "@neondatabase/serverless": ["postgres"],
    "@vercel/postgres": ["postgres"], "pg-promise": ["postgres"],
    "stripe": ["payments"], "@stripe/stripe-js": ["payments"], "@stripe/react-stripe-js": ["payments"],
    "@a2seven/yoo-checkout": ["payments"], "yookassa": ["payments"], "robokassa": ["payments"],
    "node-robokassa": ["payments"], "cloudpayments": ["payments"],
    "@anthropic-ai/sdk": ["llm"], "@anthropic-ai/claude-agent-sdk": ["llm"], "openai": ["llm"],
    "langchain": ["llm"], "ollama": ["llm"], "ai": ["llm"], "@google/generative-ai": ["llm"],
    "@google/genai": ["llm"], "groq-sdk": ["llm"], "@mistralai/mistralai": ["llm"], "cohere-ai": ["llm"],
    "next-auth": ["auth"], "lucia": ["auth"], "better-auth": ["auth"], "bcrypt": ["auth"], "bcryptjs": ["auth"],
    "argon2": ["auth"], "@node-rs/argon2": ["auth"], "@node-rs/bcrypt": ["auth"], "jsonwebtoken": ["auth"],
    "jose": ["auth"], "otplib": ["auth"], "speakeasy": ["auth"], "iron-session": ["auth"], "passport": ["auth"],
    "@supabase/ssr": ["auth", "supabase"], "@supabase/supabase-js": ["supabase"],
    "firebase": ["firebase"], "firebase-admin": ["firebase"],
    "sharp": ["uploads"], "multer": ["uploads"], "formidable": ["uploads"], "busboy": ["uploads"],
    "@fastify/multipart": ["uploads"], "uploadthing": ["uploads"], "express-fileupload": ["uploads"],
    "react-dropzone": ["uploads"], "filepond": ["uploads"],
    "marked": ["markdown"], "markdown-it": ["markdown"], "remark": ["markdown"], "react-markdown": ["markdown"],
    "showdown": ["markdown"], "micromark": ["markdown"], "markdown-to-jsx": ["markdown"],
    "snarkdown": ["markdown"], "rehype-raw": ["markdown"],
}
NPM_PREFIX = (
    ("@langchain/", ["llm"]), ("@ai-sdk/", ["llm"]), ("@openrouter/", ["llm"]), ("@clerk/", ["auth"]),
    ("@auth/", ["auth"]), ("@lucia-auth/", ["auth"]), ("@otplib/", ["auth"]), ("passport-", ["auth"]),
    ("@supabase/auth-", ["auth", "supabase"]), ("@uploadthing/", ["uploads"]), ("@grammyjs/", ["grammy"]),
    ("@twa-dev/", ["telegram-mini-app"]), ("@telegram-apps/", ["telegram-mini-app"]),
    ("@tma.js/", ["telegram-mini-app"]), ("@vkruglikov/react-telegram-web-app", ["telegram-mini-app"]),
    ("remark-", ["markdown"]), ("@firebase/", ["firebase"]), ("@yookassa/", ["payments"]),
)

PY_PKG = {
    "fastapi": ["fastapi"], "flask": ["flask"], "django": ["django"], "aiogram": ["aiogram"],
    "python-telegram-bot": ["python-telegram-bot"], "pytelegrambotapi": ["telebot"],
    "telethon": ["telegram-userbot"], "pyrogram": ["telegram-userbot"],
    "anthropic": ["llm"], "openai": ["llm"], "langchain": ["llm"], "ollama": ["llm"], "litellm": ["llm"],
    "google-generativeai": ["llm"], "google-genai": ["llm"], "groq": ["llm"], "mistralai": ["llm"],
    "stripe": ["payments"], "yookassa": ["payments"], "cloudpayments": ["payments"],
    "aiosqlite": ["sqlite"], "psycopg": ["postgres"], "psycopg2": ["postgres"], "psycopg2-binary": ["postgres"],
    "psycopg-binary": ["postgres"], "asyncpg": ["postgres"],
    "pyjwt": ["auth"], "python-jose": ["auth"], "passlib": ["auth"], "bcrypt": ["auth"], "argon2-cffi": ["auth"],
    "pyotp": ["auth"], "authlib": ["auth"], "flask-login": ["auth"], "fastapi-users": ["auth"],
    "django-allauth": ["auth"],
    "mistune": ["markdown"], "markdown": ["markdown"], "markdown2": ["markdown"], "markdown-it-py": ["markdown"],
    "python-multipart": ["uploads"], "supabase": ["supabase"], "firebase-admin": ["firebase"],
}
PY_PKG_PREFIX = (("langchain-", ["llm"]),)
PY_MOD = {
    "fastapi": ["fastapi"], "flask": ["flask"], "django": ["django"], "aiogram": ["aiogram"],
    "telegram": ["python-telegram-bot"], "telebot": ["telebot"], "telethon": ["telegram-userbot"],
    "pyrogram": ["telegram-userbot"], "anthropic": ["llm"], "openai": ["llm"], "ollama": ["llm"],
    "litellm": ["llm"], "groq": ["llm"], "mistralai": ["llm"], "stripe": ["payments"], "yookassa": ["payments"],
    "aiosqlite": ["sqlite"], "sqlite3": ["sqlite"], "psycopg": ["postgres"], "psycopg2": ["postgres"],
    "asyncpg": ["postgres"], "jwt": ["auth"], "jose": ["auth"], "passlib": ["auth"], "bcrypt": ["auth"],
    "argon2": ["auth"], "pyotp": ["auth"], "authlib": ["auth"], "flask_login": ["auth"],
    "fastapi_users": ["auth"], "mistune": ["markdown"], "markdown": ["markdown"], "markdown2": ["markdown"],
    "markdown_it": ["markdown"], "multipart": ["uploads"], "python_multipart": ["uploads"],
    "supabase": ["supabase"], "firebase_admin": ["firebase"],
}

JS_EXTS = {"js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "vue", "svelte", "astro"}
HTML_EXTS = {"html", "htm"}
CODE_EXTS = JS_EXTS | HTML_EXTS | {"py"}
CONF_EXTS = {"yml", "yaml", "toml", "ini", "cfg", "conf", "json", "jsonc", "properties"}
SHELL_EXTS = {"sh", "bash", "ps1", "bat", "cmd"}
LOCK_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "uv.lock",
              "npm-shrinkwrap.json", "composer.lock", "cargo.lock", "bun.lock"}
PY_DEP_NAMES = {"pyproject.toml", "pipfile", "setup.py", "setup.cfg", "environment.yml", "environment.yaml"}
MAX_WALK = 40000
MAX_READ = 6000
MAX_READ_BYTES = 1_000_000
MAX_EVIDENCE = 5

# (стек, регулярка, в каких файлах: code, conf, env, shell)
CONTENT_RULES = [
    ("telegram-mini-app", r"telegram-web-app\.js|\bTelegram\.WebApp\b|\binitDataUnsafe\b", {"code"}),
    ("payments", r"\b(?:sendInvoice|send_invoice|answerPreCheckoutQuery|answer_pre_checkout_query|pre_checkout_query"
                 r"|PreCheckoutQuery|successful_payment|createInvoiceLink|create_invoice_link)\b", {"code"}),
    ("payments", r"(?i)\bcurrency\s*[:=]\s*[\"']XTR[\"']", {"code"}),
    ("payments", r"(?i)\brobokassa|\byoo?kassa|cloudpayments|\btribute\.tg\b|\bTRIBUTE_[A-Z_]+"
                 r"|js\.stripe\.com|api\.stripe\.com", {"code", "conf", "env"}),
    ("llm", r"api\.anthropic\.com|api\.openai\.com|openrouter\.ai/api|(?:localhost|127\.0\.0\.1):11434"
            r"|generativelanguage\.googleapis\.com"
            r"|\b(?:ANTHROPIC|OPENAI|OPENROUTER|GROQ|MISTRAL|GEMINI|DEEPSEEK)_API_KEY\b", {"code", "conf", "env"}),
    ("auth", r"\bcrypto\.scrypt|\bscryptSync\b|\bhashlib\.scrypt\b|(?i:\btotp\b)|\b(?:verifyOtp|verify_otp|generateOtp"
             r"|generate_otp|sendOtp|send_otp|otp_code|otpCode)\b|\bsupabase\.auth\.|\bgetServerSession\s*\("
             r"|\bNextAuth\s*\(", {"code"}),
    ("uploads", r"\bUploadFile\b|\brequest\.files\b|\bFileStorage\b|type=[\"']file[\"']|multipart/form-data", {"code"}),
    ("markdown", r"/npm/marked\b|\bmarked(?:\.min)?\.js\b|markdown-it(?:\.min)?\.js", {"code"}),
    ("web-serial", r"\bnavigator\.serial\b", {"code"}),
    ("webusb", r"\bnavigator\.usb\b", {"code"}),
    ("web-bluetooth", r"\bnavigator\.bluetooth\b", {"code"}),
    ("postgres", r"\bpostgres(?:ql)?(?:\+\w+)?://", {"code", "conf", "env"}),
    ("sqlite", r"\bsqlite(?:\+\w+)?:///|\bsqlite3\.connect\s*\(", {"code", "conf", "env"}),
    ("supabase", r"\.supabase\.co\b|\bSUPABASE_URL\b", {"code", "conf", "env"}),
    ("firebase", r"firebaseio\.com|\bfirebaseConfig\b", {"code"}),
    ("deploy-ssh", r"\b(?:rsync|scp)\b[^\n]{0,200}?[\w.\-]+@[\w.\-]+:|\bssh\s+(?:-\S+\s+)*[\w.\-]+@[\w.\-]+",
     {"shell", "conf"}),
]
_CONTENT_RES = [(sid, re.compile(rx), kinds) for sid, rx, kinds in CONTENT_RULES]
JS_IMPORT_RE = re.compile(r"""(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|^[ \t]*import\s+)["']([^"'\s]+)["']""", re.M)
PY_IMPORT_RE = re.compile(r"^[ \t]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b|import[ \t]+([A-Za-z_][\w.]*"
                          r"(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*)*))", re.M)
REQ_LINE_RE = re.compile(r"^[ \t]*-?[ \t]*([A-Za-z0-9][A-Za-z0-9._\-]*)", re.M)
PYPROJ_DEP_RE = re.compile(r"""["']\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(?=[<>=!~;@"'\s,])""")
TOML_KEY_RE = re.compile(r"^[ \t]*([A-Za-z0-9][A-Za-z0-9._\-]*)[ \t]*=[ \t]*[\"'{]", re.M)
FORMDATA_RE = re.compile(r"\.formData\s*\(")
FILE_TYPE_RE = re.compile(r"\binstanceof\s+File\b|\bas\s+File\b|:\s*File\b|type=[\"']file[\"']")


def npm_stacks(name: str):
    if name in NPM_EXACT:
        return NPM_EXACT[name]
    for pre, ids in NPM_PREFIX:
        if name.startswith(pre):
            return ids
    return []


def py_pkg_stacks(name: str):
    n = re.sub(r"[-_.]+", "-", name.lower())
    if n in PY_PKG:
        return PY_PKG[n]
    for pre, ids in PY_PKG_PREFIX:
        if n.startswith(pre):
            return ids
    return []


def py_mod_stacks(mod: str):
    top = mod.split(".")[0].lower()
    if top.startswith("langchain"):
        return ["llm"]
    if mod.startswith(("google.generativeai", "google.genai")):
        return ["llm"]
    return PY_MOD.get(top, [])


def js_pkg(spec: str):
    if spec.startswith((".", "/", "~", "#", "$", "http:", "https:", "data:", "virtual:", "astro:")):
        return None
    if spec.startswith(("node:", "bun:")):
        return spec
    parts = spec.split("/")
    if spec.startswith("@"):
        return "/".join(parts[:2]) if len(parts) >= 2 else None
    return parts[0]


def _file_kinds(name_l: str, ext: str):
    kinds = set()
    if ext in CODE_EXTS:
        kinds.add("code")
    if ext in CONF_EXTS:
        kinds.add("conf")
    if name_l.startswith(".env"):
        kinds.add("env")
    if ext in SHELL_EXTS or name_l == "makefile":
        kinds.add("shell")
    return kinds


def checklists_for(stack_ids):
    """Какие чек-листы пройти вручную и из-за каких стеков."""
    ids = set(stack_ids)
    why = {"all": ["всегда"]}

    def add(name, reason):
        lst = why.setdefault(name, [])
        if reason not in lst:
            lst.append(reason)

    if "nextjs" in ids:
        add("nextjs", "nextjs")
    for s in ("astro", "static-html"):
        if s in ids:
            add("static-astro", s)
    if "nextjs" not in ids:
        for s in ("vite", "react", "hosting-config"):
            if s in ids:
                add("static-astro", s)
    for s in ("python", "fastapi", "flask", "django", "aiogram", "python-telegram-bot", "telebot", "telegram-userbot"):
        if s in ids:
            add("python-backend", s)
    for s in ("aiogram", "python-telegram-bot", "telebot", "telegram-userbot", "telegraf", "grammy",
              "node-telegram-bot-api", "telegram-mini-app"):
        if s in ids:
            add("telegram", s)
    for s in ("caddy", "nginx", "systemd", "pm2", "deploy-ssh"):
        if s in ids:
            add("vps", s)
    if "docker" in ids:
        add("docker", "docker")
    if "payments" in ids:
        add("payments", "payments")
    if "llm" in ids:
        add("llm", "llm")
        if "markdown" in ids:
            add("llm", "markdown")
    for s in ("github-actions", "github-repo"):
        if s in ids:
            add("github", s)
    if "uploads" in ids:
        add("uploads", "uploads")
    for s in ("web-serial", "webusb", "web-bluetooth"):
        if s in ids:
            add("web-serial", s)
    for s in ("node", "node-server", "sqlite", "postgres", "supabase", "firebase", "auth", "markdown"):
        if s in ids:
            add("all", s)
    return _checklist_list(why)


def _checklist_list(why):
    """{имя: [причины]} -> список чек-листов в порядке CHECKLIST_ORDER."""
    out = []
    for name in CHECKLIST_ORDER:
        if name in why:
            path = f"references/checklists/{name}.md"
            out.append({"name": name, "path": path, "exists": (skill_root() / path).is_file(), "because": list(why[name])})
    return out


SERVER_TOOL = "server_audit"


def server_checklists(checklists, runs, findings):
    """Есть отчёт server_audit: в ручную проверку добавляется vps.md, при находках docker-* ещё docker.md.
    Возвращает новый список (исходный, он же detect["checklists"], не меняется)."""
    tools = {r.get("tool") for r in runs} | {(r.get("report") or {}).get("tool") for r in runs}
    tools |= {f.get("tool") for f in findings}
    if SERVER_TOOL not in tools:
        return checklists
    why = {c["name"]: list(c.get("because") or []) for c in checklists}

    def add(name, reason):
        lst = why.setdefault(name, [])
        if reason not in lst:
            lst.append(reason)

    add("vps", "отчёт server_audit")
    if any(f.get("tool") == SERVER_TOOL and str(f.get("rule", "")).startswith("docker") for f in findings):
        add("docker", "находки docker в server_audit")
    return _checklist_list(why)


def detect(root) -> dict:
    """Стек проекта по файлам. Только чтение."""
    root = Path(root)
    found = {}
    notes = []

    def add(sid, file, line=None, text=None):
        lst = found.setdefault(sid, [])
        if len(lst) >= MAX_EVIDENCE:
            return
        ev = {"file": file}
        if line:
            ev["line"] = line
        if text:
            ev["text"] = clip(scrub(str(text))[0], 100)
        if not any(e.get("file") == file and e.get("line") == line for e in lst):
            lst.append(ev)

    files = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d not in BUILD_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            files.append((os.path.relpath(p, root).replace(os.sep, "/"), p))
        if len(files) >= MAX_WALK:
            truncated = True
            break
    if truncated:
        notes.append(f"не проверено: стек распознан по первым {MAX_WALK} файлам, остальные не просмотрены")

    read_count = 0
    read_skipped = 0
    html_files = []
    for relp, p in files:
        name_l = p.name.lower()
        ext = p.suffix.lower().lstrip(".")
        depth = relp.count("/")

        # --- по именам файлов ---
        if name_l == "package.json":
            _detect_package_json(p, relp, add, notes, is_root=(depth == 0))
        if (name_l.startswith("requirements") and ext == "txt") or name_l in PY_DEP_NAMES:
            _detect_py_deps(p, relp, name_l, add)
            add("python", relp)
        if depth == 0 and ext == "py":
            add("python", relp)
        if name_l == "manage.py":
            add("django", relp)
        if name_l in ("next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs"):
            add("nextjs", relp)
        if re.fullmatch(r"astro\.config\.(?:mjs|js|ts|cjs|mts)", name_l):
            add("astro", relp)
        if re.fullmatch(r"vite\.config\.(?:mjs|js|ts|cjs|mts)", name_l):
            add("vite", relp)
        if (name_l == "dockerfile" or name_l.startswith("dockerfile.") or name_l.endswith(".dockerfile")
                or re.fullmatch(r"(?:docker-)?compose(?:[.\-][\w.\-]+)?\.ya?ml", name_l)):
            add("docker", relp)
        if name_l == "caddyfile" or name_l.startswith("caddyfile.") or name_l.endswith(".caddyfile"):
            add("caddy", relp)
        if name_l == "nginx.conf":
            add("nginx", relp)
        if re.fullmatch(r"ecosystem\.config\.(?:js|cjs|mjs|json)", name_l):
            add("pm2", relp)
        if "/.github/workflows/" in "/" + relp and ext in ("yml", "yaml"):
            add("github-actions", relp)
        if name_l in ("vercel.json", "netlify.toml", "_headers", "wrangler.toml", "wrangler.json", "wrangler.jsonc",
                      "firebase.json", "staticwebapp.config.json"):
            add("hosting-config", relp)
            if name_l == "firebase.json":
                add("firebase", relp)
        if ext in ("sqlite", "sqlite3", "db3") or (ext == "db" and name_l not in ("thumbs.db",)):
            add("sqlite", relp, text="файл базы в папке проекта")
        if name_l in ("marked.min.js", "marked.js", "markdown-it.min.js", "markdown-it.js", "showdown.min.js"):
            add("markdown", relp)
        if ext in HTML_EXTS:
            html_files.append(relp)

        # --- по содержимому ---
        kinds = _file_kinds(name_l, ext)
        special = name_l == "schema.prisma" or ext in ("service", "timer") or (ext == "conf")
        if not kinds and not special:
            continue
        if name_l in LOCK_NAMES or name_l.endswith(".lock"):
            continue
        try:
            if p.stat().st_size > MAX_READ_BYTES:
                read_skipped += 1
                continue
        except OSError:
            continue
        if read_count >= MAX_READ:
            read_skipped += 1
            continue
        text = read_text(p)
        read_count += 1
        if not text:
            continue
        for sid, rx, rkinds in _CONTENT_RES:
            if not (kinds & rkinds):
                continue
            m = rx.search(text)
            if m:
                add(sid, relp, line_of(text, m.start()), m.group(0))
        if ext in JS_EXTS or ext in HTML_EXTS:
            for m in JS_IMPORT_RE.finditer(text):
                pkg = js_pkg(m.group(1))
                if pkg:
                    for sid in npm_stacks(pkg):
                        add(sid, relp, line_of(text, m.start()), m.group(0))
            fm = FORMDATA_RE.search(text)
            if fm and FILE_TYPE_RE.search(text):
                add("uploads", relp, line_of(text, fm.start()), "formData() с File")
        if ext == "py":
            for m in PY_IMPORT_RE.finditer(text):
                mods = [m.group(1)] if m.group(1) else [x.strip() for x in m.group(2).split(",")]
                for mod in mods:
                    for sid in py_mod_stacks(mod):
                        add(sid, relp, line_of(text, m.start()), m.group(0).strip())
        if name_l == "schema.prisma":
            pm = re.search(r"provider\s*=\s*\"(postgresql|postgres|sqlite|cockroachdb)\"", text)
            if pm:
                sid = "sqlite" if pm.group(1) == "sqlite" else "postgres"
                add(sid, relp, line_of(text, pm.start()), pm.group(0))
        if ext in ("service", "timer") and re.search(r"^\[(?:Service|Timer|Unit)\]", text, re.M):
            add("systemd", relp)
        if ext == "conf" and re.search(r"\bserver\s*\{", text) and re.search(r"\blisten\s+\S+|\bserver_name\b", text):
            add("nginx", relp, line_of(text, re.search(r"\bserver\s*\{", text).start()), "server {")

    if read_skipped:
        notes.append(f"не проверено: {read_skipped} файлов не прочитаны при распознавании стека "
                     f"(больше {MAX_READ_BYTES // 1_000_000} МБ или лимит {MAX_READ} файлов)")

    # репозиторий на GitHub: адрес remote в .git/config (только чтение файла)
    gcfg = root / ".git" / "config"
    if gcfg.is_file():
        gtext = read_text(gcfg)
        gm = re.search(r"^\s*url\s*=\s*\S*github\.com[:/]\S*", gtext, re.M)
        if gm:
            add("github-repo", ".git/config", line_of(gtext, gm.start()), "remote на github.com")

    # статический HTML: страницы без package.json (шаблоны серверных фреймворков не считаются)
    if not (root / "package.json").exists():
        for relp in html_files:
            if relp.count("/") <= 2 and not re.search(r"(?:^|/)(?:templates?|jinja|views)/", relp):
                add("static-html", relp)
        for bd in ("dist", "out", "build", "public", "site", "_site"):
            if (root / bd / "index.html").is_file():
                add("static-html", f"{bd}/index.html")

    stacks = [{"id": sid, "label": STACKS[sid][0], "hint": STACKS[sid][1], "evidence": found[sid]}
              for sid in STACKS if sid in found]
    checklists = checklists_for([s["id"] for s in stacks])
    missing = [c["name"] for c in checklists if not c["exists"]]
    if missing:
        notes.append(f"чек-листов ещё нет в навыке: {', '.join(missing)} (references/checklists/); "
                     f"пройди эти темы по справочникам references/threats/")
    if not stacks:
        notes.append("стек не распознан: в папке нет package.json, pyproject.toml, requirements.txt, html и других "
                     "признаков; проверь, та ли это папка")
    return {"tool": "detect", "version": VERSION, "target": posix(apath(root)), "stacks": stacks,
            "checklists": checklists, "metrics": {"files_seen": len(files), "files_read": read_count},
            "notes": notes}


def _detect_package_json(p, relp, add, notes, is_root):
    text = read_text(p)
    try:
        data = json.loads(text) if text.strip() else {}
    except ValueError as e:
        notes.append(f"не проверено: {relp} не разбирается как JSON ({e}), зависимости из него не учтены")
        return
    if not isinstance(data, dict):
        return
    if is_root:
        add("node", relp)
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name in deps:
            ids = npm_stacks(str(name))
            if not ids:
                continue
            m = re.search(r'"' + re.escape(str(name)) + r'"\s*:', text)
            line = line_of(text, m.start()) if m else None
            if m:
                end = text.find("\n", m.start())
                snippet = text[m.start(): end if end >= 0 else len(text)].strip().rstrip(",")
            else:
                snippet = f'"{name}"'
            for sid in ids:
                add(sid, relp, line, snippet)
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for k, v in scripts.items():
            if isinstance(v, str) and re.search(r"\b(?:rsync|scp)\b.*[\w.\-]+@[\w.\-]+:|\bssh\s+\S+@\S+", v):
                m = re.search(r'"' + re.escape(str(k)) + r'"\s*:', text)
                add("deploy-ssh", relp, line_of(text, m.start()) if m else None, f"scripts.{k}")


def _detect_py_deps(p, relp, name_l, add):
    text = read_text(p)
    names = []
    if name_l.endswith(".txt") or name_l in ("setup.cfg", "environment.yml", "environment.yaml"):
        for m in REQ_LINE_RE.finditer(text):
            line_start = text.rfind("\n", 0, m.start()) + 1
            if text[line_start:m.start()].strip().startswith("#"):
                continue
            names.append((m.group(1), m.start()))
    if name_l in ("pyproject.toml", "pipfile", "setup.py", "setup.cfg"):
        names += [(m.group(1), m.start(1)) for m in PYPROJ_DEP_RE.finditer(text)]
        names += [(m.group(1), m.start(1)) for m in TOML_KEY_RE.finditer(text)]
    lines = text.splitlines()
    for name, pos in names:
        for sid in py_pkg_stacks(name):
            ln = line_of(text, pos)
            line_text = lines[ln - 1] if 0 <= ln - 1 < len(lines) else name
            add(sid, relp, ln, line_text.strip())


def print_detect(det):
    print(f"detect: {det['target']}")
    if det["stacks"]:
        print(f"Стек ({len(det['stacks'])}):")
        for s in det["stacks"]:
            ev = s["evidence"][0] if s["evidence"] else {}
            where = ev.get("file", "") + (f":{ev['line']}" if ev.get("line") else "")
            more = f" (+{len(s['evidence']) - 1})" if len(s["evidence"]) > 1 else ""
            txt = f"  «{ev['text']}»" if ev.get("text") else ""
            print(f"  {s['id']:<22} {where}{more}{txt}")
    else:
        print("Стек не распознан.")
    print()
    print("Чек-листы для ручной проверки (прочитать и пройти обязательно):")
    for c in det["checklists"]:
        flag = "" if c["exists"] else "   (ещё не написан)"
        print(f"  {c['path']:<42} {', '.join(c['because'])}{flag}")
    for n in det.get("notes", []):
        print(f"i  {n}")


# ---------------------------------------------------------------------------------------------
# Запуск сканеров
# ---------------------------------------------------------------------------------------------


def _supports(src: str, flag: str) -> bool:
    return re.search(r"""["']""" + re.escape(flag) + r"""["']""", src) is not None


def plan_scanners(project, url, opts, sdir: Path, out_dir: Path):
    plans = []
    for spec in SCANNERS:
        tool = spec["tool"]
        script = sdir / spec["script"]
        pl = {"tool": tool, "script": posix(script), "timeout": _timeout(spec["timeout"]), "cmd": None,
              "state": None, "reason": None, "code": None, "duration_s": None,
              "json": posix(out_dir / f"{tool}.json"), "report": None, "notes": []}
        skip = None
        if spec["needs"] == "project" and project is None:
            skip = "не указана папка проекта"
        elif tool == "scan_deps" and opts.no_deps:
            skip = "пропущено флагом --no-deps"
        elif tool == "scan_live":
            if not url:
                skip = "не указан --url"
            elif opts.no_live:
                skip = "пропущено флагом --no-live"
            elif opts.offline:
                skip = "режим --offline: живой проверке нужна сеть"
        if skip:
            pl.update(state="skipped", reason=skip)
            plans.append(pl)
            continue
        if not script.is_file():
            where_dir = "" if apath(sdir) == apath(HERE) else f" в {posix(sdir)}"
            pl.update(state="missing", reason=f"скрипта {spec['script']} ещё нет{where_dir}")
            plans.append(pl)
            continue
        src = read_text(script)
        cmd = [sys.executable, str(script)]
        if tool == "scan_live":
            positional = re.search(r"""add_argument\(\s*["'](?:url|target)["']""", src)
            if _supports(src, "--url") and not positional:
                cmd += ["--url", url]
            else:
                cmd.append(url)
            if project is not None and _supports(src, "--project"):
                cmd += ["--project", str(project)]
            if opts.owner_confirmed:
                if _supports(src, "--owner-confirmed"):
                    cmd.append("--owner-confirmed")
                else:
                    pl["notes"].append("scan_live.py не знает флаг --owner-confirmed: он не передан")
            if getattr(opts, "admin_path", None):
                if _supports(src, "--admin-path"):
                    cmd += ["--admin-path", opts.admin_path]
                else:
                    pl["notes"].append("scan_live.py не знает флаг --admin-path: он не передан")
            subs = getattr(opts, "subdomains", None)
            if subs and _supports(src, "--subdomains"):
                cmd += ["--subdomains", subs]
            else:
                pl["notes"].append("захват поддоменов не проверялся: список не передан (--subdomains a.домен,b.домен)")
        else:
            cmd.append(str(project))
        if tool == "scan_code" and opts.no_history:
            if _supports(src, "--no-history"):
                cmd.append("--no-history")
            else:
                pl["notes"].append("scan_code.py не знает флаг --no-history: история git могла проверяться")
        if opts.offline and tool in ("scan_code", "scan_deps"):
            if _supports(src, "--offline"):
                cmd.append("--offline")
            elif tool == "scan_deps":
                pl.update(state="skipped", reason="scan_deps.py не поддерживает --offline, а без сети реестры не проверить")
                plans.append(pl)
                continue
        cmd += ["--json", "--out", str(out_dir / f"{tool}.json")]
        pl["cmd"] = cmd
        plans.append(pl)
    return plans


def _kill_tree(proc):
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=30)
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=15)
    except Exception:
        pass


def _load_json_file(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig")), None
    except FileNotFoundError:
        return None, "файла нет"
    except (OSError, ValueError) as e:
        return None, f"не читается как JSON: {e}"


def _parse_json_text(text: str):
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        i = text.find("{")
        if i < 0:
            return None
        try:
            return json.loads(text[i:])
        except ValueError:
            return None


def _stderr_tail(path: Path) -> str:
    text = read_text(path)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return clip(scrub(lines[-1])[0], 200) if lines else ""


def validate_report(d, tool_fallback):
    """Отчёт сканера в общем формате или None. Битые находки выкидываются с пометкой."""
    if not isinstance(d, dict):
        return None, ["отчёт не объект JSON"]
    problems = []
    tool = d.get("tool") or tool_fallback
    good = []
    raw = d.get("findings", [])
    if not isinstance(raw, list):
        problems.append("поле findings не список")
        raw = []
    for f in raw:
        if isinstance(f, dict) and f.get("level") in LEVELS and f.get("rule"):
            g = dict(f)
            g.setdefault("tool", tool)
            good.append(g)
        else:
            problems.append(f"находка без rule или с неизвестным уровнем: {clip(json.dumps(f, ensure_ascii=False), 80)}")
    out = dict(d)
    out["tool"] = tool
    out["findings"] = good
    out["notes"] = [str(n) for n in d.get("notes", [])] if isinstance(d.get("notes"), list) else []
    return out, problems


def exec_scanner(pl, out_dir: Path):
    tool = pl["tool"]
    logs = out_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    so, se = logs / f"{tool}.stdout.txt", logs / f"{tool}.stderr.txt"
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    t0 = time.monotonic()
    try:
        with open(so, "wb") as fo, open(se, "wb") as fe:
            # Рабочая папка сканера: папка отчёта (случайная запись по относительному пути не попадёт в проект).
            # Если путь длиннее MAX_PATH, CreateProcess его не принимает: тогда временная папка системы.
            proc = None
            last_err = None
            for cwd in (str(out_dir), tempfile.gettempdir()):
                try:
                    proc = subprocess.Popen(pl["cmd"], stdout=fo, stderr=fe, stdin=subprocess.DEVNULL,
                                            cwd=cwd, env=env)
                    break
                except OSError as e:
                    last_err = e
            if proc is None:
                pl.update(state="error", reason=f"не запустился: {last_err}")
                return pl
            try:
                code = proc.wait(timeout=pl["timeout"])
            except subprocess.TimeoutExpired:
                _kill_tree(proc)
                pl.update(state="timeout", reason=f"таймаут {pl['timeout']} с, процесс остановлен")
                return pl
    finally:
        pl["duration_s"] = round(time.monotonic() - t0, 1)
    pl["code"] = code
    masked = sum(scrub_file(x) for x in (Path(pl["json"]), so, se))
    if masked:
        pl["notes"].append(f"{tool} напечатал секрет целиком ({masked} шт.): в файлах аудита он замаскирован, "
                           f"сканер нужно исправить (улики только через mask())")
    rep, _err = _load_json_file(Path(pl["json"]))
    if rep is None:
        rep = _parse_json_text(read_text(so))
    tail = _stderr_tail(se)
    problems = []
    if rep is not None:
        rep, problems = validate_report(rep, tool)
    pl["notes"] += [f"{tool}: {p}" for p in problems[:5]]
    pl["report"] = rep
    if code == 3:
        reason = (rep or {}).get("error") or tail or "сканер вернул код 3 (проверку выполнить нельзя)"
        pl.update(state="not_checked", reason=clip(reason, 200))
    elif code in (0, 1) and rep is not None:
        status = rep.get("status")
        if status in ("not_checked", "error"):
            reason = rep.get("error") or (rep["notes"][0] if rep["notes"] else "сканер сообщил: не проверено")
            pl.update(state="not_checked", reason=clip(reason, 200))
        else:
            pl.update(state="ok")
    elif rep is None:
        pl.update(state="error", reason=f"код {code}, нет JSON-отчёта" + (f": {tail}" if tail else ""))
    else:
        pl.update(state="error", reason=f"код {code}" + (f": {tail}" if tail else ""))
    return pl


# ---------------------------------------------------------------------------------------------
# Журнал
# ---------------------------------------------------------------------------------------------


def journal_path() -> Path:
    return data_dir() / "journal.jsonl"


def journal_read(notes=None):
    p = journal_path()
    if not p.exists():
        return []
    out = []
    bad = 0
    for line in read_text(p).splitlines():
        if not line.strip():
            continue
        try:
            d = json.loads(line)
            if isinstance(d, dict):
                out.append(d)
            else:
                bad += 1
        except ValueError:
            bad += 1
    if bad and notes is not None:
        notes.append(f"в журнале {posix(p)} {bad} битых строк: они пропущены")
    return out


def journal_append(entry):
    p = journal_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def identity(project=None, url=None) -> str:
    if project:
        return "path:" + os.path.normcase(str(apath(project)))
    return "url:" + (norm_domain(url or "") or str(url or "").lower())


def entry_identity(e) -> str:
    return identity(e.get("project"), e.get("url"))


def finding_key(f) -> str:
    place = f.get("file") or f.get("url") or f.get("host") or "-"
    return f"{f.get('tool') or '?'}:{f.get('rule')}:{str(place).replace(chr(92), '/')}"


def _key_tool(k: str) -> str:
    return k.split(":", 1)[0]


def previous_entry(entries, ident):
    for e in reversed(entries):
        if entry_identity(e) != ident:
            continue
        tools = e.get("tools")
        if tools is None or any(s == "ok" for s in tools.values()):
            return e
    return None


def _origin(url):
    """Схема, хост и порт адреса в нижнем регистре: для сравнения, тот ли это сайт."""
    m = re.match(r"^([a-z][a-z0-9+.\-]*)://([^/?#]+)", str(url or "").strip(), re.I)
    return f"{m.group(1).lower()}://{m.group(2).lower()}" if m else ""


def _is_url_key(k: str) -> bool:
    return re.match(r"^[^:]+:[^:]+:https?://", k) is not None


def make_diff(prev, keys, levels, tools_state, findings, url=None):
    ptools = prev.get("tools")
    pkeys = set(prev.get("keys") or [])
    plevels = prev.get("levels") or {}
    now_ok = {t for t, s in tools_state.items() if s == "ok"}
    if ptools is None:
        comparable = now_ok
        not_compared = []
    else:
        comparable = {t for t in now_ok if ptools.get(t) == "ok"}
        not_compared = []
        for t in sorted(set(tools_state) | set(ptools)):
            if t in comparable:
                continue
            a, b = tools_state.get(t), ptools.get(t)
            if a == "ok" or b == "ok":
                not_compared.append({"tool": t, "now": a or "нет", "prev": b or "нет"})
    cur = {k for k in keys if _key_tool(k) in comparable}
    old = {k for k in pkeys if _key_tool(k) in comparable}
    url_changed = None
    if _origin(prev.get("url")) != _origin(url) and (any(_is_url_key(k) for k in cur | old)):
        # другой адрес сайта: находки по адресам нельзя считать ни новыми, ни исправленными
        url_changed = {"prev": prev.get("url"), "now": url}
        cur = {k for k in cur if not _is_url_key(k)}
        old = {k for k in old if not _is_url_key(k)}
    by_key = {}
    for f in findings:
        by_key.setdefault(finding_key(f), f)

    def order(k, lv):
        return (LEVEL_ORDER.get(lv, 9), k)

    new = [{"key": k, "level": levels.get(k), "finding": by_key.get(k)}
           for k in sorted(cur - old, key=lambda k: order(k, levels.get(k)))]
    fixed = [{"key": k, "level": plevels.get(k)} for k in sorted(old - cur, key=lambda k: order(k, plevels.get(k)))]
    return {"prev_date": prev.get("date"), "prev_out": prev.get("out"), "prev_counts": prev.get("counts"),
            "compared_tools": sorted(comparable), "new": new, "fixed": fixed, "not_compared": not_compared,
            "url_changed": url_changed}


# ---------------------------------------------------------------------------------------------
# Сводка
# ---------------------------------------------------------------------------------------------


def where(f) -> str:
    if f.get("file"):
        return str(f["file"]).replace("\\", "/") + (f":{f['line']}" if f.get("line") else "")
    return str(f.get("url") or f.get("host") or "-")


def human_date(iso) -> str:
    try:
        return dt.datetime.fromisoformat(str(iso)).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return str(iso)


def assemble(project, url, runs, det, now, out_dir: Path, notes, flags, journal=True, mode="run"):
    """Общая сборка сводки для run и merge: summary.json, report.md, журнал. Возвращает summary."""
    findings = []
    masked = 0
    for r in runs:
        rep = r.get("report")
        if not rep:
            continue
        for f in rep["findings"]:
            g = dict(f)
            g.setdefault("tool", rep.get("tool") or r["tool"])
            for k in ("evidence", "url", "fix"):
                if isinstance(g.get(k), str):
                    g[k], n = scrub(g[k])
                    masked += n
            findings.append(g)
    if masked and mode == "merge":
        notes.append(f"во входных JSON нашёлся незамаскированный секрет ({masked} шт.): в сводке он замаскирован, "
                     f"сами входные файлы удали или перегенерируй")
    findings.sort(key=lambda f: (LEVEL_ORDER[f["level"]], f.get("tool", ""), where(f)))
    counts = {lv: 0 for lv in LEVELS}
    for f in findings:
        counts[f["level"]] += 1

    tools_state = {}
    for r in runs:
        tools_state[r["tool"]] = r["state"]
        rep = r.get("report")
        if rep:
            for name in {rep.get("tool")} | {f.get("tool") for f in rep["findings"]}:
                if name and name not in tools_state:
                    tools_state[name] = r["state"]

    keys, levels = [], {}
    for f in findings:
        if f["level"] == "INFO":
            continue
        k = finding_key(f)
        if k not in levels:
            keys.append(k)
            levels[k] = f["level"]
        elif LEVEL_ORDER[f["level"]] < LEVEL_ORDER[levels[k]]:
            levels[k] = f["level"]

    stacks = [s["id"] for s in det["stacks"]] if det else []
    checklists = server_checklists(det["checklists"] if det else checklists_for([]), runs, findings)
    if det is None and project is None:
        notes.append("стек не распознавался: папка проекта не указана, чек-лист только общий")

    ident = identity(project, url)
    entries = journal_read(notes)
    prev = previous_entry(entries, ident) if (project or url) else None
    diff = make_diff(prev, keys, levels, tools_state, findings, url) if prev else None

    ran = [r for r in runs if r["state"] == "ok"]
    review = sorted({f["rule"] for f in findings if f.get("rule") in REVIEW_RULES and f["level"] == "P2"})
    code = release_code(counts, bool(ran), review)
    if code == 1:
        verdict = "есть P0, выкладывать нельзя"
    elif code == 3:
        verdict = "ни одна проверка не отработала: вывода о защищённости нет"
    elif code == 4:
        parts = []
        if counts["P1"]:
            parts.append(f"P1: {counts['P1']}, выкладывать после исправления или записанного решения о риске "
                         f"(security-ok с причиной)")
        if review:
            parts.append("нужна ручная проверка доступа: " + ", ".join(review))
        verdict = "P0 нет; " + "; ".join(parts)
    else:
        verdict = "P0 и P1 нет"
        if any(r["state"] != "ok" for r in runs):
            verdict += " (но часть проверок не выполнена, см. «Что не проверено»)"

    all_notes = []
    for r in runs:
        if r["state"] != "ok":
            all_notes.append(f"{r['tool']}: НЕ ПРОВЕРЕНО: {run_reason(r)}")
    for r in runs:
        for n in r.get("notes", []):
            all_notes.append(n if n.startswith(r["tool"]) else f"{r['tool']}: {n}")
        rep = r.get("report")
        if rep:
            for n in rep.get("notes", []):
                all_notes.append(f"{rep.get('tool') or r['tool']}: {scrub(n)[0]}")
    if det:
        all_notes += [f"detect: {n}" for n in det.get("notes", [])]
    all_notes += [f"audit: {n}" for n in notes]

    slug = project_slug(project, url)
    summary = {
        "tool": TOOL, "version": VERSION, "mode": mode,
        "target": posix(apath(project)) if project else (url or f"свод {len(runs)} отчётов"),
        "project": posix(apath(project)) if project else None,
        "slug": slug, "url": url, "date": now.isoformat(timespec="seconds"), "out": posix(out_dir),
        "flags": flags, "status": "error" if code == 3 else ("findings" if any(counts[lv] for lv in ("P0", "P1", "P2")) else "ok"),
        "verdict": verdict, "exit_code": code, "counts": counts,
        "runs": [{k: r.get(k) for k in ("tool", "state", "reason", "code", "duration_s", "json", "script")}
                 | {"counts": _run_counts(r)} for r in runs],
        "stacks": stacks, "detect": det, "checklists": checklists, "diff": diff,
        "manual": MANUAL_MD if (out_dir / MANUAL_MD).is_file() else None,
        "findings": findings, "notes": all_notes,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    (out_dir / "report.md").write_text(render_md(summary), encoding="utf-8")
    if journal and (project or url):
        journal_append({
            "date": summary["date"], "project": summary["project"], "slug": slug, "url": url,
            "stacks": stacks, "counts": counts, "keys": keys, "levels": levels, "tools": tools_state,
            "out": posix(out_dir), "mode": mode,
        })
    return summary


def _run_counts(r):
    rep = r.get("report")
    if not rep:
        return None
    c = {lv: 0 for lv in LEVELS}
    for f in rep["findings"]:
        c[f["level"]] += 1
    return c


def _group(findings):
    groups = {}
    for f in findings:
        groups.setdefault((f.get("tool", "?"), f["rule"]), []).append(f)
    return sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))


def render_md(s) -> str:
    L = []
    runs = s["runs"]
    findings = s["findings"]
    L.append(f"# Аудит безопасности: {s['slug']}")
    L.append("")
    L.append(f"- Проект: {md_code(s['project']) if s['project'] else 'не указан'}")
    L.append(f"- Сайт: {s['url'] or 'не указан, живая проверка не запускалась'}")
    L.append(f"- Дата: {human_date(s['date'])}")
    L.append(f"- Стек: {', '.join(s['stacks']) or 'не распознан'}")
    if s.get("flags"):
        L.append(f"- Флаги: {', '.join(s['flags'])}")
    ran = [r["tool"] for r in runs if r["state"] == "ok"]
    not_ran = [f"{r['tool']} ({run_reason(r)})" for r in runs if r["state"] != "ok"]
    L.append(f"- Запускались и отработали: {', '.join(ran) or 'ни одна проверка'}")
    if not runs:
        L.append("- НЕ ПРОВЕРЕНО: всё, отчётов сканеров нет")
    else:
        L.append(f"- НЕ ПРОВЕРЕНО: {'; '.join(not_ran) or 'нет, все проверки отработали'}")
    L.append(f"- Итог: **{s['verdict']}**")
    if s.get("manual"):
        L.append(f"- Итоги ручной проверки: {s['manual']}")
    L.append(f"- Папка отчёта: {md_code(s['out'])}")
    L.append("")

    L.append("## Счётчики")
    L.append("")
    L.append("| Проверка | Состояние | P0 | P1 | P2 | INFO | Время, с |")
    L.append("|---|---|---|---|---|---|---|")
    for r in runs:
        c = r.get("counts")
        state = "готово" if r["state"] == "ok" else f"НЕ ПРОВЕРЕНО: {run_reason(r)}"
        cells = [str(c[lv]) for lv in LEVELS] if c else ["-"] * 4
        dur = "-" if r.get("duration_s") is None else str(r["duration_s"])
        L.append(f"| {md_cell(r['tool'])} | {md_cell(state)} | " + " | ".join(cells) + f" | {dur} |")
    t = s["counts"]
    L.append(f"| **Всего** |  | **{t['P0']}** | **{t['P1']}** | **{t['P2']}** | **{t['INFO']}** |  |")
    L.append("")

    d = s.get("diff")
    if d:
        L.append(f"## Изменения с прошлого аудита ({human_date(d['prev_date'])})")
        L.append("")
        pc = d.get("prev_counts") or {}
        if pc:
            L.append("Счётчики тогда: " + ", ".join(f"{lv} {pc.get(lv, 0)}" for lv in LEVELS)
                     + "; сейчас: " + ", ".join(f"{lv} {t[lv]}" for lv in LEVELS) + ".")
            L.append("")
        L.append(f"Сравнивались: {', '.join(d['compared_tools']) or 'ни один сканер (не было общих отработавших)'}.")
        L.append("")
        L.append(f"### Новые находки, регресс ({len(d['new'])})")
        L.append("")
        if d["new"]:
            for item in d["new"][:60]:
                f = item.get("finding") or {}
                ev = f"  Улика: {md_code(f['evidence'])}" if f.get("evidence") else ""
                L.append(f"- {item.get('level') or '?'} {md_code(item['key'])}{ev}")
            if len(d["new"]) > 60:
                L.append(f"- и ещё {len(d['new']) - 60}, полный список в summary.json")
        else:
            L.append("Новых находок нет.")
        L.append("")
        L.append(f"### Исчезли, исправлено ({len(d['fixed'])})")
        L.append("")
        if d["fixed"]:
            for item in d["fixed"][:60]:
                L.append(f"- {item.get('level') or '?'} {md_code(item['key'])}")
            if len(d["fixed"]) > 60:
                L.append(f"- и ещё {len(d['fixed']) - 60}, полный список в summary.json")
        else:
            L.append("Исчезнувших находок нет.")
        if d.get("url_changed"):
            uc = d["url_changed"]
            L.append("")
            L.append(f"Адрес сайта сменился ({uc['prev'] or 'не был задан'} → {uc['now'] or 'не задан'}): "
                     f"находки по адресам не сравнивались.")
        if d["not_compared"]:
            L.append("")
            L.append("Не сравнивались (сканер отработал только в одном из двух аудитов): " + "; ".join(
                f"{x['tool']} (сейчас: {STATE_RU.get(x['now'], x['now'])}, тогда: {STATE_RU.get(x['prev'], x['prev'])})"
                for x in d["not_compared"]) + ".")
        L.append("")
    else:
        L.append("## Изменения с прошлого аудита")
        L.append("")
        if s["project"] or s["url"]:
            L.append("Прошлых аудитов этого проекта в журнале нет: сравнивать не с чем.")
        else:
            L.append("Не указаны ни проект, ни сайт: с журналом не сравнивалось.")
        L.append("")

    for lv in ("P0", "P1"):
        items = [f for f in findings if f["level"] == lv]
        L.append(f"## {LEVEL_TITLE[lv]} ({len(items)})")
        L.append("")
        if not items:
            L.append("Нет.")
            L.append("")
            continue
        for i, f in enumerate(items, 1):
            L.append(f"{i}. **{f['rule']}** ({f.get('tool', '?')}), {md_code(where(f))}")
            if f.get("evidence"):
                L.append(f"   - Улика: {md_code(f['evidence'])}")
            if f.get("fix"):
                L.append(f"   - Исправление: {clip(f['fix'], 400)}")
            if f.get("doc"):
                L.append(f"   - Справка: {md_code(f['doc'])}")
        L.append("")

    p2 = [f for f in findings if f["level"] == "P2"]
    groups = _group(p2)
    L.append(f"## {LEVEL_TITLE['P2']} ({len(p2)} шт., правил: {len(groups)})")
    L.append("")
    if not groups:
        L.append("Нет.")
    for (tool, rule), items in groups:
        L.append(f"- **{rule}** ({tool}): {len(items)} шт.")
        for f in items[:3]:
            ev = f": {md_code(f['evidence'])}" if f.get("evidence") else ""
            L.append(f"  - {md_code(where(f))}{ev}")
        if len(items) > 3:
            L.append(f"  - и ещё {len(items) - 3}")
        fix = next((f["fix"] for f in items if f.get("fix")), None)
        if fix:
            L.append(f"  - Исправление: {clip(fix, 400)}")
        doc = next((f["doc"] for f in items if f.get("doc")), None)
        if doc:
            L.append(f"  - Справка: {md_code(doc)}")
    L.append("")

    info = [f for f in findings if f["level"] == "INFO"]
    L.append(f"## {LEVEL_TITLE['INFO']} ({len(info)})")
    L.append("")
    if not info:
        L.append("Нет.")
    for (tool, rule), items in _group(info):
        f = items[0]
        ev = f", {md_code(clip(f['evidence'], 120))}" if f.get("evidence") else ""
        L.append(f"- {rule} ({tool}): {len(items)} шт., например {md_code(where(f))}{ev}")
    L.append("")

    L.append("## Что не проверено")
    L.append("")
    if s["notes"]:
        for n in s["notes"]:
            L.append(f"- {n}")
    else:
        L.append("Сканеры не сообщили о пропусках.")
    L.append("")

    L.append("## Ручная проверка")
    L.append("")
    if s.get("manual"):
        L.append(f"Итоги ручной проверки: {s['manual']}")
        L.append("")
    L.append("Автоматические сканеры не видят логику авторизации и прав: кто может читать и менять чужие данные, "
             "подмену id в запросе, обход оплаты, лимиты, бизнес-логику. Claude обязан пройти эти чек-листы вручную "
             "по коду проекта и по каждому пункту записать вывод: выполнено, нарушено (файл и строка), неприменимо.")
    if not s.get("manual"):
        L.append(f"Итоги писать в {MANUAL_MD} рядом с этим файлом: report.md перезаписывается при повторном run "
                 f"или merge в эту папку, а {MANUAL_MD} audit.py не трогает.")
    L.append("")
    for c in s["checklists"]:
        extra = "" if c.get("exists") else " (чек-листа ещё нет: иди по справочникам references/threats/)"
        L.append(f"- [ ] {md_code(c['path'])}: {', '.join(c['because'])}{extra}")
    if any(c["name"] == "vps" and "отчёт server_audit" in c["because"] for c in s["checklists"]):
        L.append("")
        L.append("Сервер: vps.md проходится по выводу server_audit.sh. Команды из чек-листа сверх server_audit.sh "
                 "(на сервере и проверки портов снаружи) только на чтение, одним списком и после «да» автора на этот список.")
    det = s.get("detect")
    if det and det.get("stacks"):
        L.append("")
        L.append("На что смотреть по стеку:")
        L.append("")
        for st in det["stacks"]:
            ev = st["evidence"][0] if st["evidence"] else {}
            place = ev.get("file", "") + (f":{ev['line']}" if ev.get("line") else "")
            L.append(f"- **{st['id']}** ({md_code(place) if place else 'без улики'}): {st['hint']}")
    L.append("")

    L.append("## Файлы")
    L.append("")
    L.append(f"- {md_code('summary.json')}: вся сводка в JSON")
    if s.get("manual"):
        L.append(f"- {md_code(s['manual'])}: итоги ручной проверки")
    for r in runs:
        if r.get("json") and Path(r["json"]).exists():
            jp = Path(r["json"])
            shown = jp.name if inside(jp, s["out"]) else posix(jp)
            L.append(f"- {md_code(shown)}: отчёт {r['tool']}")
    L.append("")
    return "\n".join(L)


class SummaryText(Report):
    """Текстовая сводка через Report.print_text: счётчики берутся из полной сводки."""

    def __init__(self, target, totals):
        super().__init__(TOOL, target)
        self._totals = totals

    def counts(self):
        return dict(self._totals)


def print_summary(s):
    rep = SummaryText(s["target"], s["counts"])
    if s["exit_code"] == 3:
        rep.fail(s["verdict"])
    for f in s["findings"]:
        if f["level"] in ("P0", "P1"):
            g = dict(f)
            g["rule"] = f"{f['rule']} ({f.get('tool', '?')})"
            if not g.get("file") and not g.get("url") and where(f) != "-":
                g["url"] = where(f)
            rep.findings.append(g)
    for lv in ("P2", "INFO"):
        for (tool, rule), items in _group([f for f in s["findings"] if f["level"] == lv]):
            ex = ", ".join(where(f) for f in items[:3]) + (", ..." if len(items) > 3 else "")
            rep.findings.append({"tool": tool, "rule": f"{rule} ({tool})", "level": lv,
                                 "evidence": f"{len(items)} шт.: {ex}",
                                 "fix": next((f["fix"] for f in items if f.get("fix")), None) if lv == "P2" else None})
    rep.notes = list(s["notes"])
    rep.print_text()
    print()
    print(f"Стек: {', '.join(s['stacks']) or 'не распознан'}")
    print("Проверки:")
    for r in s["runs"]:
        c = r.get("counts")
        cnt = f"  P0 {c['P0']}, P1 {c['P1']}, P2 {c['P2']}, INFO {c['INFO']}" if c and r["state"] == "ok" else ""
        state = "готово" if r["state"] == "ok" else f"НЕ ПРОВЕРЕНО ({run_reason(r)})"
        print(f"  {r['tool']:<12} {state}{cnt}")
    d = s.get("diff")
    if d:
        print(f"С прошлого аудита ({human_date(d['prev_date'])}): новых {len(d['new'])}, исправлено {len(d['fixed'])}")
    else:
        print("Прошлых аудитов в журнале нет.")
    print("Ручная проверка (обязательно): " + ", ".join(c["path"] for c in s["checklists"]))
    if s.get("manual"):
        print(f"Итоги ручной проверки: {s['out']}/{s['manual']}")
    print(f"Отчёт: {s['out']}/report.md")


# ---------------------------------------------------------------------------------------------
# Команды
# ---------------------------------------------------------------------------------------------


def opts_flags(opts):
    flags = []
    for name in ("no_deps", "no_history", "no_live", "owner_confirmed", "offline"):
        if getattr(opts, name, False):
            flags.append("--" + name.replace("_", "-"))
    if getattr(opts, "admin_path", None):
        flags.append("--admin-path")  # без значения: адрес админки в журнал и отчёт не попадает
    return flags


def _progress(msg):
    print(msg, file=sys.stderr, flush=True)


def run_audit(project, url, opts, out_dir=None, journal=True):
    """Один аудит: сканеры, detect, сводка, журнал. project: Path или None."""
    now = dt.datetime.now()
    notes = []
    slug = project_slug(project, url)
    if out_dir:
        out_dir = apath(out_dir)
    else:
        out_dir = unique_dir(data_dir() / "audits" / slug / now.strftime("%Y-%m-%d_%H%M"))
    out_dir.mkdir(parents=True, exist_ok=True)
    if project is not None and inside(out_dir, project):
        notes.append("папка отчёта лежит внутри проекта: не коммить её и не выкладывай вместе с сайтом")
    live_planned = url and not getattr(opts, "no_live", False) and not getattr(opts, "offline", False)
    if live_planned and not is_local_host(url_host(url)) and norm_domain(url) not in {norm_domain(x.get("domain", "")) for x in sites_load_safe()}:
        warn = "" if getattr(opts, "owner_confirmed", False) else ", без --owner-confirmed scan_live его не проверит"
        notes.append(f"домена {norm_domain(url)} нет в sites.json{warn}: если сайт твой, добавь его командой "
                     f"audit.py sites add {norm_domain(url)} --project <папка>")
    if project is not None and not url:
        own = [x.get("domain") for x in sites_load_safe()
               if x.get("project") and identity(x["project"]) == identity(project)]
        if own:
            notes.append(f"в sites.json у этого проекта есть домен {own[0]}: живая проверка не запускалась, "
                         f"добавь --url https://{own[0]}")
    plans = plan_scanners(project, url, opts, scanners_dir(), out_dir)
    to_run = [p for p in plans if p["cmd"]]
    det = None
    if to_run:
        with ThreadPoolExecutor(max_workers=len(to_run)) as ex:
            futs = {ex.submit(exec_scanner, p, out_dir): p for p in to_run}
            for p in to_run:
                _progress(f"audit: запущен {p['tool']} (таймаут {p['timeout']} с)")
            det = _safe_detect(project, notes)
            for fut in as_completed(futs):
                p = futs[fut]
                try:
                    fut.result()
                except Exception as e:  # сбой самого запуска не должен ронять аудит
                    p.update(state="error", reason=f"сбой запуска: {e}")
                _progress(f"audit: {p['tool']}: " + ("готово" if p["state"] == "ok" else f"НЕ ПРОВЕРЕНО ({run_reason(p)})"))
    else:
        det = _safe_detect(project, notes)
    return assemble(project, url, plans, det, now, out_dir, notes, opts_flags(opts), journal=journal, mode="run")


def _safe_detect(project, notes):
    if project is None:
        return None
    try:
        return detect(project)
    except Exception as e:
        notes.append(f"стек не распознан: сбой detect ({e})")
        return None


def cmd_detect(a):
    root = Path(a.folder)
    if not root.is_dir():
        print(f"detect: папки нет: {a.folder}", file=sys.stderr)
        return 3
    det = detect(root)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(det, ensure_ascii=False, indent=1), encoding="utf-8")
    if a.json:
        print(json.dumps(det, ensure_ascii=False, indent=1))
    else:
        print_detect(det)
    return 0


def _emit(summary, as_json):
    if as_json:
        print(json.dumps(summary, ensure_ascii=False, indent=1))
    else:
        print_summary(summary)
    return summary["exit_code"]


def cmd_run(a):
    project = None
    if a.folder:
        project = Path(a.folder)
        if not project.is_dir():
            print(f"run: папки нет: {a.folder}", file=sys.stderr)
            return 3
        project = apath(project)
    url, err = norm_url(a.url) if a.url else (None, None)
    if err:
        print(f"run: {err}", file=sys.stderr)
        return 3
    if project is None and not url:
        print("run: укажи папку проекта или --url", file=sys.stderr)
        return 3
    summary = run_audit(project, url, a, out_dir=a.out)
    return _emit(summary, a.json)


def cmd_history(a):
    arg = a.target
    if arg.startswith("~"):
        arg = os.path.expanduser(arg)  # PowerShell ~ сам не раскрывает (путь сервера из merge --project)
    notes = []
    entries = journal_read(notes)
    if Path(arg).is_dir() or (re.search(r"[\\/]", arg) and not re.match(r"^https?://", arg, re.I)):
        ident = identity(Path(arg))  # папки уже может не быть, а записи в журнале остались
        title = posix(apath(arg))
    else:
        dom = norm_domain(arg)
        if not dom:
            print(f"history: это не папка и не домен: {arg}", file=sys.stderr)
            return 3
        ident = identity(None, dom)
        title = dom
    if ident.startswith("url:"):
        dom = ident[4:]
        items = [e for e in entries if norm_domain(e.get("url") or "") == dom]
    else:
        items = [e for e in entries if e.get("project") and entry_identity(e) == ident]
    items = items[-a.limit:] if a.limit else items
    if a.json:
        print(json.dumps({"target": title, "journal": posix(journal_path()), "audits": items}, ensure_ascii=False, indent=1))
        return 0
    print(f"История аудитов: {title} ({len(items)}), журнал: {posix(journal_path())}")
    if not items:
        print("Аудитов в журнале нет.")
    for e in items:
        c = e.get("counts") or {}
        cnt = "  ".join(f"{lv} {c.get(lv, 0)}" for lv in LEVELS)
        bad = [t for t, st in (e.get("tools") or {}).items() if st != "ok"]
        nc = f"  НЕ ПРОВЕРЕНО: {', '.join(bad)}" if bad else ""
        print(f"  {human_date(e.get('date'))}  {cnt}  {e.get('url') or '-'}{nc}")
        if e.get("out"):
            print(f"      {e['out']}/report.md")
    for n in notes:
        print(f"i  {n}")
    return 0


# --- sites -----------------------------------------------------------------------------------


class SitesError(Exception):
    pass


def sites_path() -> Path:
    return data_dir() / "sites.json"


def sites_load() -> dict:
    p = sites_path()
    if not p.exists():
        return {"sites": []}
    try:
        d = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        raise SitesError(f"{posix(p)} не читается: {e}") from e
    if not isinstance(d, dict) or not isinstance(d.get("sites", []), list):
        raise SitesError(f'{posix(p)}: ожидался объект {{"sites": [...]}}')
    d.setdefault("sites", [])
    d["sites"] = [s for s in d["sites"] if isinstance(s, dict) and s.get("domain")]
    return d


def sites_load_safe():
    try:
        return sites_load()["sites"]
    except SitesError:
        return []


def sites_save(d):
    p = sites_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def cmd_sites(a):
    try:
        data = sites_load()
    except SitesError as e:
        print(f"sites: {e}. Исправь файл вручную, audit.py его не перезаписывает.", file=sys.stderr)
        return 3
    sites = data["sites"]
    if a.sites_cmd == "list":
        if a.json:
            print(json.dumps({"file": posix(sites_path()), "sites": sites}, ensure_ascii=False, indent=1))
            return 0
        print(f"Свои сайты ({len(sites)}), файл: {posix(sites_path())}")
        if not sites:
            print("Список пуст: audit.py sites add <домен> --project <папка>")
        for s in sites:
            proj = s.get("project") or "-"
            mark = "" if not s.get("project") or Path(s["project"]).is_dir() else "  (папки нет)"
            note = f"  {s['note']}" if s.get("note") else ""
            print(f"  {s['domain']:<28} {proj}{mark}{note}")
        return 0
    dom = norm_domain(a.domain)
    if not dom:
        print(f"sites: не похоже на домен: {a.domain}", file=sys.stderr)
        return 3
    idx = next((i for i, s in enumerate(sites) if norm_domain(s.get("domain", "")) == dom), None)
    if a.sites_cmd == "add":
        entry = dict(sites[idx]) if idx is not None else {"domain": dom}
        entry["domain"] = dom
        if a.project:
            pp = Path(a.project)
            entry["project"] = posix(apath(pp))
            if not pp.is_dir():
                print(f"sites: внимание, папки {a.project} сейчас нет: запись сохранена, но run её не проверит",
                      file=sys.stderr)
        if a.note is not None:
            entry["note"] = a.note
        entry.setdefault("added", dt.date.today().isoformat())
        if idx is None:
            sites.append(entry)
            verb = "добавлен"
        else:
            sites[idx] = entry
            verb = "обновлён"
        data["sites"] = sites
        sites_save(data)
        print(f"{dom}: {verb} ({posix(sites_path())})")
        return 0
    if a.sites_cmd == "remove":
        if idx is None:
            print(f"sites: домена {dom} в списке нет", file=sys.stderr)
            return 3
        sites.pop(idx)
        data["sites"] = sites
        sites_save(data)
        print(f"{dom}: удалён из списка ({posix(sites_path())})")
        return 0
    return 3


def cmd_all(a):
    try:
        sites = sites_load()["sites"]
    except SitesError as e:
        print(f"all: {e}", file=sys.stderr)
        return 3
    if not sites:
        print("all: список сайтов пуст: audit.py sites add <домен> --project <папка>", file=sys.stderr)
        return 3
    results = []
    for s in sites:
        dom = norm_domain(s.get("domain", ""))
        if not dom:
            results.append({"domain": s.get("domain"), "error": "не похоже на домен", "exit_code": 3})
            continue
        project = None
        extra = None
        if s.get("project"):
            pp = Path(s["project"])
            if pp.is_dir():
                project = apath(pp)
            else:
                extra = f"папки проекта {s['project']} нет: проверялся только сайт"
        url = f"https://{dom}"
        if project is None and (a.no_live or a.offline):
            results.append({"domain": dom, "project": s.get("project"), "exit_code": 3,
                            "error": (extra or "папка проекта не указана") + ", а живая проверка выключена"})
            continue
        _progress(f"audit all: {dom}")
        out = Path(a.out) / slugify(dom, "site") if a.out else None
        summ = run_audit(project, url, a, out_dir=out)
        if extra:
            summ["notes"].insert(0, f"audit: {extra}")
        results.append({"domain": dom, "project": summ["project"], "url": url, "exit_code": summ["exit_code"],
                        "counts": summ["counts"], "verdict": summ["verdict"],
                        "not_checked": [r["tool"] for r in summ["runs"] if r["state"] != "ok"],
                        "report": summ["out"] + "/report.md", "note": extra})
    totals = {lv: sum((r.get("counts") or {}).get(lv, 0) for r in results) for lv in LEVELS}
    codes = [r["exit_code"] for r in results]
    code = 1 if totals["P0"] else (3 if all(c == 3 for c in codes) else (4 if 4 in codes else 0))
    out = {"tool": "audit-all", "version": VERSION, "date": dt.datetime.now().isoformat(timespec="seconds"),
           "counts": totals, "exit_code": code, "sites": results}
    if a.out:
        Path(a.out).mkdir(parents=True, exist_ok=True)
        (Path(a.out) / "all-summary.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return code
    print(f"Сводка по своим сайтам ({len(results)}):")
    for r in results:
        if r.get("error"):
            print(f"  {r['domain']:<26} НЕ ПРОВЕРЕНО: {r['error']}")
            continue
        c = r["counts"]
        nc = f"  НЕ ПРОВЕРЕНО: {', '.join(r['not_checked'])}" if r["not_checked"] else ""
        print(f"  {r['domain']:<26} P0 {c['P0']}  P1 {c['P1']}  P2 {c['P2']}  INFO {c['INFO']}{nc}")
        print(f"      {r['report']}")
    print()
    verdict = {1: "есть P0, выкладывать нельзя", 3: "ничего не проверено",
               4: "P0 нет, но есть P1 или находки для ручной проверки"}.get(code, "P0 и P1 нет")
    print(f"Всего: P0 {totals['P0']}, P1 {totals['P1']}, P2 {totals['P2']}, INFO {totals['INFO']}. Итог: {verdict}")
    return code


SUMMARY_TOOLS = {TOOL, "audit-all"}

# P2-находки, которые сканер не может оценить сам: нет ли проверки прав в другом файле, публичное ли
# действие по замыслу. Без ручной проверки по чек-листу выпуск не разрешается (код 4).
REVIEW_RULES = frozenset({"server-action-no-auth", "route-handler-no-auth", "upload-into-public-dir",
                          "payment-update-not-idempotent"})


def release_code(counts, ran, review=()):
    """Код выхода аудита: 1 есть P0; 3 ничего не проверено; 4 есть P1 или P2 из REVIEW_RULES;
    0 блокирующих находок нет."""
    if counts.get("P0"):
        return 1
    if not ran:
        return 3
    if counts.get("P1") or review:
        return 4
    return 0


def not_scanner_report(d):
    """Почему JSON не берётся в merge (None, если это отчёт сканера). Сводки audit.py (summary.json,
    all-summary.json) не берутся: их находки уже есть в отчётах сканеров, и повторный merge их удвоил бы."""
    if not isinstance(d, dict):
        return "не объект JSON"
    if d.get("tool") in SUMMARY_TOOLS:
        return "это сводка audit.py, а не отчёт сканера"
    missing = [k for k in ("tool", "findings") if k not in d]
    if missing:
        return f"нет {' и '.join(missing)}: это не отчёт сканера"
    return None


def dedupe_key(f):
    """Ключ одинаковой находки для merge: сканер, правило, файл или адрес, хост, строка, улика."""
    def place(v):
        return "" if v in (None, "") else str(v).replace("\\", "/")
    ev = f.get("evidence")
    ev = scrub(ev)[0] if isinstance(ev, str) else json.dumps(ev, ensure_ascii=False, sort_keys=True)
    return (f.get("tool") or "", f.get("rule") or "", place(f.get("file")), place(f.get("url")),
            str(f.get("host") or ""), str(f.get("line") or ""), ev)


def merge_inputs(files, notes):
    """Входные пути merge: шаблон с * или ? раскрывается здесь (PowerShell его не раскрывает),
    один и тот же файл берётся один раз."""
    out, seen = [], set()
    for fp in files:
        if ("*" in fp or "?" in fp) and not Path(fp).exists():
            matched = sorted(glob.glob(os.path.expanduser(fp)))
            if not matched:
                notes.append(f"по шаблону {fp} файлов нет")
        else:
            matched = [fp]
        for m in matched:
            key = os.path.normcase(str(apath(m)))
            if key in seen:
                continue
            seen.add(key)
            out.append(m)
    return out


def cmd_merge(a):
    now = dt.datetime.now()
    notes = []
    project = None
    project_missing = False
    if a.project:
        project = Path(os.path.expanduser(a.project))
        if project.exists() and not project.is_dir():
            print(f"merge: --project указывает на файл, а нужна папка или путь, которого ещё нет: {a.project}",
                  file=sys.stderr)
            return 3
        project_missing = not project.is_dir()
        project = apath(project)
    url, err = norm_url(a.url) if a.url else (None, None)
    if err:
        print(f"merge: {err}", file=sys.stderr)
        return 3
    runs = []
    skipped = []
    for fp in merge_inputs(a.files, notes):
        p = Path(fp)
        d, err = _load_json_file(p)
        name = p.stem
        run = {"tool": name, "script": None, "state": "error", "reason": None, "code": None, "duration_s": None,
               "json": posix(apath(p)), "report": None, "notes": []}
        if d is None:
            run["reason"] = f"{p.name}: {err}"
            runs.append(run)
            continue
        why = not_scanner_report(d)
        if why:
            skipped.append(f"{p.name} ({why})")
            continue
        rep, problems = validate_report(d, name)
        if rep is None:
            run["reason"] = f"{p.name}: не отчёт сканера"
            runs.append(run)
            continue
        run["tool"] = rep.get("tool") or name
        run["report"] = rep
        run["notes"] = [f"{run['tool']}: {x}" for x in problems[:5]]
        status = rep.get("status")
        if status in ("error", "not_checked"):
            run["state"] = "not_checked"
            run["reason"] = clip(rep.get("error") or (rep["notes"][0] if rep["notes"] else "сканер сообщил: не проверено"), 200)
        else:
            run["state"] = "ok"
        runs.append(run)
    if skipped:
        notes.append("пропущены JSON, которые не отчёты сканеров: " + "; ".join(skipped))
    seen, dropped = set(), 0
    for run in runs:
        rep = run.get("report")
        if not rep:
            continue
        keep = []
        for f in rep["findings"]:
            k = dedupe_key(f)
            if k in seen:
                dropped += 1
                continue
            seen.add(k)
            keep.append(f)
        rep["findings"] = keep
    if dropped:
        notes.append(f"одинаковые находки во входных JSON взяты один раз, повторов отброшено: {dropped} "
                     f"(совпали сканер, правило, файл или адрес, хост, строка и улика)")
    if a.out:
        out_dir = apath(a.out)
    else:
        out_dir = unique_dir(data_dir() / "audits" / project_slug(project, url) / (now.strftime("%Y-%m-%d_%H%M") + "_merge"))
    if project is not None and inside(out_dir, project):
        notes.append("папка отчёта лежит внутри проекта: не коммить её и не выкладывай вместе с сайтом")
    if project_missing:
        det = None
        notes.append(f"папки {posix(project)} нет: стек не распознавался, путь служит только ключом журнала")
    else:
        det = _safe_detect(project, notes)
    if not (project or url):
        notes.append("журнал не дописан: для сравнения с прошлым аудитом укажи --project или --url "
                     "(для сервера --project ~/.claude/site-security-data/servers/<имя>, папки может не быть)")
    summary = assemble(project, url, runs, det, now, out_dir, notes, ["merge"], journal=not a.no_journal, mode="merge")
    return _emit(summary, a.json)


def build_parser():
    ap = ArgumentParser(prog="audit.py", description="Оркестратор проверки защищённости сайта (site-security).")
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=ArgumentParser, metavar="команда")

    p = sub.add_parser("detect", help="распознать стек и выдать чек-листы")
    p.add_argument("folder")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", help="сохранить JSON в файл")

    def scan_flags(p):
        p.add_argument("--no-deps", action="store_true", help="не запускать scan_deps")
        p.add_argument("--no-history", action="store_true", help="scan_code без истории git")
        p.add_argument("--no-live", action="store_true", help="не запускать scan_live")
        p.add_argument("--owner-confirmed", action="store_true", help="владелец подтвердил, что сайт его (для scan_live)")
        p.add_argument("--offline", action="store_true", help="без сети: scan_live не идёт, scan_deps с --offline")
        p.add_argument("--json", action="store_true")

    p = sub.add_parser("run", help="полный аудит проекта")
    p.add_argument("folder", nargs="?")
    p.add_argument("--url")
    p.add_argument("--out", help="папка отчёта (по умолчанию DATA/audits/<slug>/<дата>)")
    p.add_argument("--admin-path", help="адрес админки для scan_live.py (например /secret-admin)")
    p.add_argument("--subdomains", help="поддомены через запятую для проверки захвата (scan_live.py)")
    scan_flags(p)

    p = sub.add_parser("history", help="прошлые аудиты проекта")
    p.add_argument("target", metavar="папка|домен")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("sites", help="список своих сайтов")
    ssub = p.add_subparsers(dest="sites_cmd", required=True, parser_class=ArgumentParser, metavar="list|add|remove")
    q = ssub.add_parser("list")
    q.add_argument("--json", action="store_true")
    q = ssub.add_parser("add")
    q.add_argument("domain")
    q.add_argument("--project")
    q.add_argument("--note")
    q = ssub.add_parser("remove")
    q.add_argument("domain")

    p = sub.add_parser("all", help="аудит всех сайтов из sites.json")
    p.add_argument("--out", help="корень для папок отчётов (по сайту в подпапке)")
    scan_flags(p)

    p = sub.add_parser(
        "merge", help="свести готовые JSON-отчёты",
        description="Свести готовые JSON-отчёты сканеров (например server_audit_parse.py --out) в report.md и "
                    "summary.json. Берутся только отчёты сканеров (поля tool и findings): summary.json, detect.json "
                    "и прочие JSON пропускаются с заметкой, одинаковые находки берутся один раз, поэтому "
                    "merge <папка>/*.json можно повторять в ту же папку. Итоги ручной проверки пишутся в manual.md "
                    "рядом: audit.py его не трогает, report.md на него ссылается.")
    p.add_argument("files", nargs="+", metavar="file.json",
                   help="отчёты сканеров; шаблон с * или ? раскрывается и в PowerShell")
    p.add_argument("--out", help="папка отчёта (по умолчанию DATA/audits/<slug>/<дата>_merge)")
    p.add_argument("--project",
                   help="папка проекта (detect и ключ журнала). Папки может не быть: тогда путь только ключ "
                        "журнала, для сервера ~/.claude/site-security-data/servers/<имя>, создавать не нужно")
    p.add_argument("--url", help="адрес сайта (ключ журнала, если нет --project)")
    p.add_argument("--no-journal", action="store_true", help="не дописывать журнал")
    p.add_argument("--json", action="store_true")
    return ap


def main(argv=None):
    setup_utf8()
    private_files(data_dir())
    a = build_parser().parse_args(argv)
    handlers = {"detect": cmd_detect, "run": cmd_run, "history": cmd_history, "sites": cmd_sites,
                "all": cmd_all, "merge": cmd_merge}
    return handlers[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
