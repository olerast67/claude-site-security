# -*- coding: utf-8 -*-
"""scan_code.py: проверка исходников сайта на утечки секретов и опасный код. Только чтение.

Ничего не меняет ни в проекте, ни на сервере. Отчёт печатается или сохраняется в --out.
Только стандартная библиотека Python 3.10+; git вызывается, если он установлен.

Что проверяет:
  A. Секреты в файлах: шаблоны data/secret_patterns.json и «секретные» присваивания с высокой
     энтропией. Уровень из шаблона, если файл под git, не в .gitignore или лежит в папке, которую
     отдаёт сервер. Файл вне git и в .gitignore (обычный .env) находкой не считается.
     JWT с role=service_role/admin: P0, anon-ключ Supabase: INFO.
  B. Опасные файлы под git: .env, ключи, базы, дампы, бэкапы, .claude/settings.local.json, .mcp.json,
     .npmrc/.pypirc/.netrc с токеном.
  C. .gitignore: файлы с секретами и базы на диске, которые не игнорируются и уйдут в коммит;
     нет .gitignore в репозитории.
  D. Опасные файлы в папках, которые отдаются браузеру: public, static, dist, out, build, _site,
     .next/static, .output/public (.env, базы, дампы, ключи, .git, CLAUDE.md, бэкапы, *.map).
  E. Серверные секреты в клиентской сборке: значения из .env, .env.local, .env.production
     (без публичного префикса) ищутся в файлах сборки; NEXT_PUBLIC_/VITE_ с секретом в имени или значении.
  F. Правила кода из data/code_rules.json (XSS, SQL, команды, eval, SSTI, TLS, CORS, JWT, отладка,
     редиректы, пути, next.config, source maps, CSP, логи, LLM в браузере, Telegram, платежи, MCP и агенты,
     ML-модели, Docker, compose, GitHub Actions, systemd, Caddy, nginx). Правило с "context": "client"
     срабатывает только в коде, который уходит в браузер ("use client", <script> в .astro/.html, public/,
     JS с document/window).
  G. История git: секреты в добавленных строках последних N коммитов (git log --all -p).
  H. Подавление: комментарий `security-ok: <rule-id>: <причина>` на той же или предыдущей строке.
     Без причины находка остаётся и добавляется INFO suppress-no-reason.

Запуск:
  python scan_code.py D:/sites/my-site
  python scan_code.py . --json --out C:/Temp/scan.json
  python scan_code.py . --no-history --include-build
  python scan_code.py . --changed-only app/actions.ts lib/db.ts
  python scan_code.py . --rules my_rules.json --history-depth 1000

Флаги:
  <папка>               папка проекта (если передан файл: проверяется только он, корень ищется вверх)
  --json                печать JSON-отчёта вместо текста
  --out FILE            сохранить JSON-отчёт в файл
  --no-history          не смотреть историю git
  --history-depth N     сколько коммитов смотреть в истории (по умолчанию 300)
  --include-build       прогонять правила кода и по папкам сборки (dist, out, build, .next, .output);
                        без флага в сборке ищутся только секреты и серверные значения из .env
  --changed-only F ...  только эти файлы (A, B, C, D, F); сравнение со сборкой и история пропускаются;
                        папку проекта ставь перед флагом
  --rules FILE          свой файл правил вместо data/code_rules.json
  --list-rules          все правила (встроенные и правила кода): уровень, id, заголовок, пункты исследования;
                        с --json печатает {"tool", "rules": [{id, level, levels?, title, refs, fix, doc, kind}], "errors"}
                        для каталога rules.md

Ссылка doc у каждой находки: rules.md#<rule-id>. refs у правила: id пунктов исследования (SEC-01, AI-01...).

Код выхода: 0 нет P0, 1 есть P0, 3 проверку выполнить нельзя (нет папки, ошибка аргументов, битый файл правил).

Встроенные правила (id: уровень, что ловит):
  secret-in-code: из шаблона (обычно P0), ключ в исходнике под git или не в .gitignore
  secret-generic-assignment: P1, пароль или ключ строкой в коде (энтропия, без заглушек)
  secret-in-public-file: из шаблона, ключ в папке, которую отдаёт сервер (public, static)
  secret-in-client-bundle: из шаблона, ключ в клиентской сборке (.next/static, dist, out, build)
  env-example-real-value: P1 (P0, если это ключ известного формата), настоящее значение в .env.example
  jwt-service-role: P0, JWT с role или aud = service_role/admin
  jwt-anon-key: INFO, anon-ключ Supabase (публичный, безопасен только с RLS)
  secret-in-git-history: из шаблона (обычно P0), ключ в истории git с коммитом
  env-file-tracked: P0 (.env с секретами под git), P2 (только публичные значения)
  private-key-file-tracked: P0, *.pem с приватным ключом, *.key, id_rsa, *.p12, *.pfx под git
  db-file-tracked: P1 (P0 в публичной папке), *.sqlite, *.db, *.db-wal под git
  db-dump-tracked: P1 (P0 в публичной папке), дамп *.sql, *.dump под git
  backup-file-tracked: P1, *.bak, *.backup, *.old под git
  claude-config-tracked: P1 (.claude/settings.local.json, .mcp.json с токенами), P2 (.mcp.json без них)
  rc-token-tracked: P0, .npmrc/.pypirc/.netrc с токеном под git
  htpasswd-tracked, tfstate-tracked: P1
  gitignore-missing: P1, в git-репозитории нет .gitignore
  secret-file-not-ignored: P0, .env, база, ключ или дамп на диске не в .gitignore (уйдёт в коммит)
  env-in-public-dir: P0 (.env.example: P1); db-in-public-dir, dump-in-public-dir: P0;
  private-key-in-public-dir: P0; vcs-dir-in-public-dir: P0 (.git в public/static), P1 (в dist/out/build);
  sql-in-public-dir, backup-in-public-dir, internal-doc-in-public-dir, claude-dir-in-public-dir,
  rc-file-in-public-dir, htpasswd-in-public-dir, log-in-public-dir: P1;
  source-map-in-public-dir, ds-store-in-public-dir: P2
  webroot-dangerous-file: P1, корень проекта похож на папку сайта и в нём лежит опасный файл
  git-dir-in-webroot: INFO, .git рядом с index.html в корне (проверь, что сервер его не отдаёт)
  server-secret-in-client-bundle: P0, значение серверной переменной из .env найдено в сборке
  secret-in-public-env: P0 (по шаблону), NEXT_PUBLIC_/VITE_ переменная со значением-секретом
  public-env-secret-name: P1, NEXT_PUBLIC_*SECRET*, VITE_*TOKEN* и т.п. в .env или коде
  suppress-no-reason: INFO, security-ok без причины
  + правила кода из data/code_rules.json, список: python scan_code.py --list-rules [--json]

Общие функции, которых нет в _common.py и которые определены здесь:
  is_suppressed (обёртка над suppressed: comment на предыдущей строке), run_stream (потоковый git log
  с таймаутом и лимитом байтов), shannon_entropy, glob_to_regex, parse_env, jwt_claims.
"""
import base64
import bisect
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (ArgumentParser, BUILD_DIRS, LEVELS, MAX_FILE_BYTES, Report, SKIP_DIRS,  # noqa: E402
                     GIT, find_project_root, git_tracked, is_text_candidate, load_data, mask, read_text,
                     run, setup_utf8, skill_root, suppressed, which)

TOOL = "scan_code"
# Ссылка doc у каждой находки: rules.md#<rule-id> (общий каталог правил навыка).
DOC = "rules.md"


def doc_for(rule):
    return f"{DOC}#{rule}"


def _b(level, title, refs, fix, levels=None):
    d = {"level": level, "title": title, "refs": list(refs), "fix": fix}
    if levels:
        d["levels"] = list(levels)
    return d


# Встроенные правила (проверки A-E, G, H). refs: id пунктов справочника references/threats/*.md.
# После правки правил пересобрать каталог: python scripts/gen_rules_md.py.
# fix здесь общий для каталога; в находке он может быть точнее (зависит от места и уровня).
# levels: все уровни, которые правило даёт в зависимости от места и формата ключа.
BUILTIN_RULES = {
    "secret-in-code": _b(
        "P0", "ключ или пароль в исходнике под git (или в файле, который уйдёт в коммит)",
        ["SEC-04", "SEC-05", "SEC-12", "SEC-20", "AI-01", "SUP-16"],
        "Удали ключ из кода, отзови его в кабинете сервиса и выпусти новый; храни в .env (в .gitignore) или в секретах хостинга.",
        levels=["P0", "P1", "P2"]),
    "secret-generic-assignment": _b(
        "P1", "пароль или ключ строкой в коде (высокая энтропия, не заглушка)", ["SEC-04", "SEC-12", "AI-01"],
        "Вынеси значение в переменную окружения, а если оно настоящее, смени его."),
    "secret-in-public-file": _b(
        "P0", "ключ в папке, которую отдаёт сервер (public, static)", ["SEC-04", "SEC-11", "AI-14"],
        "Убери ключ из папки, которую отдаёт сервер, отзови его и выпусти новый.", levels=["P0", "P1", "P2"]),
    "secret-in-client-bundle": _b(
        "P0", "ключ в клиентской сборке (.next/static, dist, out, build)", ["SEC-01", "SEC-02", "SEC-05", "AI-01", "AI-25"],
        "Отзови ключ и перенеси вызов API на сервер (route handler, server action).", levels=["P0", "P1", "P2"]),
    "env-example-real-value": _b(
        "P1", "настоящее значение в .env.example (P0, если это ключ известного формата)", ["SEC-07"],
        "Замени значение в примере на заглушку (your-key-here); если ключ настоящий, отзови его.", levels=["P0", "P1"]),
    "jwt-service-role": _b(
        "P0", "JWT с role или aud = service_role/admin в коде", ["SEC-17", "AI-02"],
        "Ключ service_role обходит RLS: отзови его в Supabase (Settings, API) и держи только на сервере."),
    "jwt-anon-key": _b(
        "INFO", "anon-ключ Supabase (публичный, безопасен только с RLS)", ["SEC-17", "AI-02"],
        "Проверь, что RLS включён на всех таблицах и политики сверяют auth.uid()."),
    "secret-in-git-history": _b(
        "P0", "ключ в истории git (удалён из файлов, но остался в коммитах)", ["SEC-03", "SEC-04", "AI-01"],
        "Отзови ключ и выпусти новый: удаление файла не помогает, историю чистят git filter-repo, но отзыв обязателен.",
        levels=["P0", "P1"]),
    "env-file-tracked": _b(
        "P0", ".env под git (P2, если в нём только публичные значения)", ["SEC-03", "AI-01"],
        "git rm --cached <файл>, строка в .gitignore и смена всех ключей из файла (они уже в истории).", levels=["P0", "P2"]),
    "private-key-file-tracked": _b(
        "P0", "приватный ключ под git (*.pem с PRIVATE KEY, *.key, id_rsa, *.p12, *.pfx)", ["SEC-04", "AI-01"],
        "Убери ключ из git (git rm --cached), добавь в .gitignore и выпусти новый."),
    "db-file-tracked": _b(
        "P1", "файл базы под git (*.sqlite, *.db, *.db-wal); P0 в публичной папке", ["PRIV-02", "BAK-03", "AI-01"],
        "Убери базу из git (git rm --cached), добавь *.db и *.sqlite в .gitignore; данные людей в ней считай утёкшими.",
        levels=["P0", "P1"]),
    "db-dump-tracked": _b(
        "P1", "дамп базы под git (*.sql с данными, *.dump); P0 в публичной папке", ["PRIV-02", "BAK-03"],
        "Убери дамп из git и храни бэкапы вне репозитория, зашифрованными.", levels=["P0", "P1"]),
    "backup-file-tracked": _b(
        "P1", "бэкап под git (*.bak, *.backup, *.old)", ["PRIV-02", "BAK-03"],
        "Убери бэкап из git и добавь *.bak, *.backup, *.old в .gitignore."),
    "claude-config-tracked": _b(
        "P1", ".claude/settings.local.json или .mcp.json с токенами под git (P2: .mcp.json без токенов)", ["SEC-15", "AI-22"],
        "Держи локальные настройки агента вне git, токены MCP передавай через ${VAR}; если токен уже в файле, смени его.",
        levels=["P1", "P2"]),
    "rc-token-tracked": _b(
        "P0", ".npmrc, .pypirc, .netrc с токеном под git", ["SUP-16"],
        "Убери файл из git, отзови токен реестра и передавай его через переменную окружения (${NPM_TOKEN})."),
    "htpasswd-tracked": _b(
        "P1", ".htpasswd под git (хэши паролей)", ["SEC-03", "INF-30"], "Убери .htpasswd из git и смени пароли: хэши подбираются офлайн."),
    "tfstate-tracked": _b(
        "P1", "состояние Terraform под git (там бывают пароли)", ["SEC-03", "INF-07", "INF-30"],
        "Храни tfstate в удалённом бэкенде с шифрованием, убери из git."),
    "gitignore-missing": _b(
        "P1", "в git-репозитории нет .gitignore", ["SEC-03", "AI-01"],
        "Создай .gitignore: .env*, !.env.example, *.db, *.sqlite, *.pem, *.key, node_modules, .next, dist."),
    "secret-file-not-ignored": _b(
        "P0", ".env, база, ключ или дамп на диске не в .gitignore (git add . отправит его в репозиторий)",
        ["SEC-03", "AI-01", "PRIV-02"], "Добавь файл в .gitignore до ближайшего коммита.", levels=["P0", "P2"]),
    "env-in-public-dir": _b(
        "P0", ".env в папке, которую отдаёт сервер (P1 для .env.example)", ["SEC-11", "AI-14"],
        "Убери .env из папки сайта и смени ключи: файл скачивается по прямой ссылке.", levels=["P0", "P1"]),
    "db-in-public-dir": _b(
        "P0", "база в отдаваемой папке", ["PRIV-02", "BAK-03", "AI-14"],
        "Перенеси базу вне папки сайта: её можно скачать целиком."),
    "dump-in-public-dir": _b(
        "P0", "дамп базы в отдаваемой папке", ["PRIV-02", "BAK-03", "AI-14"],
        "Убери дамп из папки сайта и храни бэкапы вне веб-корня."),
    "sql-in-public-dir": _b(
        "P1", "SQL-файл (схема базы) в отдаваемой папке", ["AI-14"],
        "Убери SQL-файлы из папки сайта: схема подсказывает атакующему."),
    "private-key-in-public-dir": _b(
        "P0", "приватный ключ в отдаваемой папке", ["SEC-11", "AI-14"], "Убери ключ из папки сайта и выпусти новый."),
    "backup-in-public-dir": _b(
        "P1", "бэкап или архив исходников в отдаваемой папке", ["SEC-11", "BAK-03", "AI-14"],
        "Убери бэкапы и архивы исходников из папки сайта."),
    "internal-doc-in-public-dir": _b(
        "P1", "служебные заметки (CLAUDE.md, SERVER.md, DEPLOY.md) в отдаваемой папке", ["SEC-11", "SEC-20"],
        "Убери служебные заметки из папки сайта: там адреса, пути и порядок деплоя."),
    "rc-file-in-public-dir": _b(
        "P1", ".npmrc или .netrc в отдаваемой папке", ["SEC-11", "SUP-16"],
        "Убери .npmrc и .netrc из папки сайта: там бывают токены."),
    "htpasswd-in-public-dir": _b("P1", ".htpasswd в отдаваемой папке", ["SEC-11"], "Держи .htpasswd вне веб-корня."),
    "log-in-public-dir": _b(
        "P1", "лог в отдаваемой папке", ["SEC-11", "PRIV-01"],
        "Убери логи из папки сайта: в них адреса, токены и данные пользователей."),
    "ds-store-in-public-dir": _b(
        "P2", ".DS_Store в отдаваемой папке (раскрывает имена файлов)", ["SEC-11"],
        "Удали .DS_Store из папки сайта и добавь в .gitignore."),
    "source-map-in-public-dir": _b(
        "P2", "файлы .map в отдаваемой папке (исходники читаются в браузере)", ["SEC-06", "AI-14"],
        "Выключи source maps в продакшен-сборке (productionBrowserSourceMaps: false, build.sourcemap: false) или не выкладывай .map."),
    "vcs-dir-in-public-dir": _b(
        "P0", ".git в отдаваемой папке (P1 в dist, out, build)", ["SEC-11", "AI-14"],
        "Убери папку репозитория из веб-корня или закрой её на сервере (nginx: location ~ /\\.git { deny all; }).",
        levels=["P0", "P1"]),
    "claude-dir-in-public-dir": _b(
        "P1", ".claude в отдаваемой папке", ["SEC-11", "SEC-15"],
        "Убери .claude из папки сайта: там настройки и разрешения агента."),
    "webroot-dangerous-file": _b(
        "P1", "опасный файл в корне, который похож на папку сайта (index.html без сборщика)", ["SEC-11", "AI-14"],
        "Вынеси служебные файлы из папки, которую отдаёт сервер, или закрой их правилами сервера."),
    "git-dir-in-webroot": _b(
        "INFO", ".git рядом с index.html в корне проекта без сборщика", ["SEC-11", "AI-14"],
        "Проверь снаружи (scan_live) или закрой на сервере: location ~ /\\.git { deny all; }."),
    "server-secret-in-client-bundle": _b(
        "P0", "значение серверной переменной из .env найдено в клиентской сборке", ["SEC-01", "SEC-18", "AI-01"],
        "Отзови секрет, убери его из клиентского кода и next.config env, вызывай API только на сервере."),
    "secret-in-public-env": _b(
        "P0", "NEXT_PUBLIC_, VITE_, PUBLIC_ переменная со значением-секретом (по формату ключа)",
        ["SEC-01", "AI-01", "AI-25", "PAY-09"],
        "Убери публичный префикс, перенеси вызов на сервер и смени ключ.", levels=["P0", "P1", "INFO"]),
    "public-env-secret-name": _b(
        "P1", "публичная переменная с секретным именем (NEXT_PUBLIC_*SECRET*, VITE_*TOKEN*, PUBLIC_*OPENAI*KEY)",
        ["SEC-01", "AI-01", "AI-25", "PAY-09"],
        "Убери префикс NEXT_PUBLIC_/VITE_/PUBLIC_ и читай значение только на сервере."),
    "suppress-no-reason": _b(
        "INFO", "подавление security-ok без причины", ["AI-18"],
        "Допиши причину: security-ok: <rule-id>: <почему это безопасно>."),
}

SERVED_DIRS = {"public", "static", "dist", "out", "build", "_site", "storybook-static", "public_html", "htdocs", "www"}
BUNDLE_DIRS = {"dist", "out", "build", "_astro"}
BUNDLE_SEQS = ((".next", "static"), (".output", "public"))
BUNDLE_EXTS = {"js", "mjs", "cjs", "html", "htm", "css", "json", "map", "txt", "xml", "rsc", "webmanifest"}
BUNDLE_MAX_BYTES = 8_000_000
MAX_PER_RULE_FILE = 20
HISTORY_TIMEOUT = 90
HISTORY_MAX_BYTES = 150_000_000
HISTORY_CHUNK_CHARS = 4_000_000
HISTORY_EXCLUDE = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "poetry.lock",
                   "Pipfile.lock", "Cargo.lock", "composer.lock", "uv.lock", "Gemfile.lock", "go.sum"]
LOCK_NAMES = {n.lower() for n in HISTORY_EXCLUDE}
EXTRA_EXTS = {"jinja", "jinja2", "j2", "njk", "rules", "hbs", "ejs", "pug", "liquid", "twig", "erb", "nginx",
              "caddy", "envrc", "tfvars", "rsc", "webmanifest", "zsh", "mdc"}
EXTRA_NAMES = {".cursorrules", ".windsurfrules"}
# служебные папки из SKIP_DIRS, которые всё же читаются: там бывают автозапуск задач и токены MCP
WALK_KEEP_DIRS = {".vscode"}
CONF_PARENTS = {"sites-available", "sites-enabled", "conf.d", "nginx", "sshd_config.d"}
VCS_DIRS = {".git", ".svn", ".hg"}
HASH_COMMENT_OFF = {"js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "vue", "svelte", "astro", "html", "htm",
                    "css", "scss", "json", "jsonc", "md", "mdx", "sql"}

PRIV_ROLES = {"service_role", "admin", "supabase_admin"}
WEAK_PASSWORDS = {"postgres", "password", "root", "secret", "example", "pass", "admin", "mysql", "redis", "test",
                  "dev", "changeme", "123456", "user", "app", "mongo", "guest", "demo", "local"}
LOOPBACK = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]", "host.docker.internal"}
DB_EXTS = {"sqlite", "sqlite3", "db", "db3", "db-wal", "db-shm", "db-journal", "sqlite-wal", "sqlite-shm",
           "sqlite-journal", "sqlite3-wal", "mdb", "accdb"}
KEY_EXTS = {"pem", "key", "p12", "pfx", "jks", "keystore", "ppk", "p8"}
KEY_NAMES = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
BACKUP_EXTS = {"bak", "backup", "old", "orig", "save", "swp"}
ARCHIVE_EXTS = {"zip", "tar", "gz", "tgz", "7z", "rar", "bz2", "xz"}
ARCHIVE_NAME_RE = re.compile(r"(?i)backup|dump|бэкап|копия|site|www|\bdb\b|database|src|source|public_html")
INTERNAL_DOCS = {"claude.md", "claude.local.md", "agents.md", "gemini.md", "server.md", "deploy.md", "secrets.md",
                 "credentials.md", ".cursorrules", ".windsurfrules", ".mcp.json"}
SERVER_ENV_FILES = (".env", ".env.local", ".env.production", ".env.production.local")
STRONG_MARKERS = ("SECRET", "PRIVATE", "PASSWORD", "PASSWD", "SERVICE_ROLE", "SERVICE_KEY", "ADMIN_KEY", "DB_URL",
                  "DATABASE_URL", "SIGNING")
EXTRA_SERVER_MARKERS = ("KEY", "PASS", "CREDENTIAL", "AUTH", "WEBHOOK")
PUBLIC_NAME_OK_RE = re.compile(r"(?i)MAPBOX|PUBLISHABLE")
NON_SECRET_NAME_RE = re.compile(
    r"(?i)(?:url|uri|endpoint|path|file|name|type|field|label|placeholder|header|id|length|len|min|max|policy|"
    r"regex|pattern|hint|prefix|suffix|mode|method|format|expires?(?:_?in|_?at)?|ttl|count|limit|route|page|"
    r"storage_?key|cookie_?name|param|query|env|var|text|title|message|msg|error|description|desc|selector|class|"
    r"icon|version|alg|algorithm|input|button|link|visible|shown|reset|confirm|strength|rule|rules|schema|"
    r"validator|validation|required|enabled|disabled)$")
IDENT_LIKE_RE = re.compile(r"^[A-Za-z]+(?:[._\-:/][A-Za-z]+)*$")
DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$")
CONST_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+(?:=\d)?$")
PATH_EXT_RE = re.compile(r"(?i)\.(?:md|mdx|html?|js|mjs|ts|tsx|jsx|json|py|css|scss|png|jpe?g|gif|svg|webp|avif|ico|txt|ya?ml|toml|xml|pdf|woff2?)(?:[#?]|$)")
PLAIN_VALUES = {"true", "false", "null", "none", "undefined", "yes", "no", "on", "off", "nil"}
TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{24,}")
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*=\s*(.*?)\s*$")
ENV_STYLE_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|API_?KEY|PRIVATE|ACCESS_?KEY|DB_PASS\w*|"
    r"CREDENTIALS|DATABASE_URL)[A-Z0-9_]*)([\"']?\s*[=:]\s*)([\"']?)([^\s\"',;)]{4,})")
SSHPASS_RE = re.compile(r"(\bsshpass\s+-p\s*)(\S+)")
USERINFO_RE = re.compile(r"(://[^\s:@/'\"`]+:)([^\s@/'\"`]{3,})(@)")
B64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
USE_SERVER_RE = re.compile(r"\A(?:\s|//[^\n]*\n|/\*[\s\S]*?\*/)*[\"']use server[\"']")
EXPORT_ACTION_RE = re.compile(
    r"^[ \t]*export\s+(?:default\s+)?async\s+function\s*\*?\s*([A-Za-z_$][\w$]*)?\s*(?:<[^>(]*>)?\s*\("
    r"|^[ \t]*export\s+const\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*async\b", re.M)
# Методы route.ts в App Router: группа 1 у function (не только async), группа 2 у export const (стрелка или обёртка).
ROUTE_HANDLER_RE = re.compile(
    r"^[ \t]*export\s+(?:async\s+)?function\s+(GET|HEAD|POST|PUT|PATCH|DELETE)\s*(?:<[^>(]*>)?\s*\("
    r"|^[ \t]*export\s+const\s+(GET|HEAD|POST|PUT|PATCH|DELETE)\s*(?::[^=\n]+)?=\s*", re.M)
ROUTE_ID_SEGMENT_RE = re.compile(r"/\[(?:\.\.\.)?\w*(?:id|Id|ID)\]/")
ROUTE_ADMIN_SEGMENT_RE = re.compile(r"(?i)/(?:admin|internal|cron)/")
# запись, которая меняет или удаляет существующее (а не только добавляет новую строку)
ROUTE_WRITE_RE = re.compile(
    r"(?i:\bUPDATE\s+[\w\"`.]+\s+SET\b|\bDELETE\s+FROM\b|\bREPLACE\s+INTO\b|\bON\s+CONFLICT\b)"
    r"|\.(?:update|updateMany|upsert|delete|deleteMany|destroy|findOneAndUpdate|findByIdAndUpdate)\s*\("
    r"|\brevalidate(?:Path|Tag)\s*\(|\b(?:unlink|rm|rmdir|writeFile)(?:Sync)?\s*\(")
# Функции файла (для поиска помощников с проверкой): группы как у EXPORT_ACTION_RE, чтобы работал action_body.
LOCAL_FN_RE = re.compile(
    r"^[ \t]*(?:export\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>(]*>)?\s*\("
    r"|^[ \t]*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?=async\b|function\b|\()", re.M)
# тело функции (от `{`) начинается с директивы "use server": Server Action внутри серверного компонента
INLINE_USE_SERVER_RE = re.compile(r"\A\{\s*(?://[^\n]*\n\s*|/\*[\s\S]*?\*/\s*)*[\"']use server[\"']")
ROUTE_PUBLIC_SEGMENT_RE = re.compile(
    r"(?i)/(?:auth|login|logout|signin|sign-in|signout|sign-out|signup|sign-up|register|otp|magic-link|"
    r"health|healthz|ping|og|robots|sitemap)/")
DUMP_MARKERS_RE = re.compile(
    r"(?i)-- (?:PostgreSQL|MySQL|MariaDB) database dump|mysqldump|pg_dump|-- Dump completed|COPY [\w.\"]+ \([^)]*\) FROM stdin")
DUMP_NAME_RE = re.compile(r"(?i)dump|backup|bak|export|prod|full|бэкап|копия")
PEM_PRIVATE_RE = re.compile(r"PRIVATE KEY")
RC_TOKEN_RES = {
    ".npmrc": re.compile(r"(?im)^\s*(?:\S*:)?_(?:authToken|auth|password)\s*=\s*(?!\$\{)(\S{6,})"),
    ".yarnrc.yml": re.compile(r"(?im)^\s*npmAuthToken\s*:\s*[\"']?(?!\$\{)([^\s\"']{6,})"),
    ".pypirc": re.compile(r"(?im)^\s*password\s*[=:]\s*(?!\$\{|%\()(\S{6,})"),
    ".netrc": re.compile(r"(?im)\bpassword\s+(\S{4,})"),
    "_netrc": re.compile(r"(?im)\bpassword\s+(\S{4,})"),
}

# Быстрый предфильтр: регэксп шаблона запускается, только если в тексте есть одна из подстрок.
# Шаблоны, которых нет в списке (например, добавленные в secret_patterns.json позже), запускаются всегда.
PATTERN_HINTS = {
    "anthropic-api-key": ("sk-ant-",), "openai-api-key": ("sk-proj-", "sk-svcacct-", "sk-admin-", "T3BlbkFJ"),
    "openrouter-api-key": ("sk-or-v1-",), "groq-api-key": ("gsk_",), "xai-api-key": ("xai-",),
    "huggingface-token": ("hf_", "api_org_"), "replicate-token": ("r8_",), "llm-sk-key": ("sk-",),
    "github-token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "aws-access-key": ("AKIA", "ASIA", "ABIA", "ACCA"),
    "yandex-api-key": ("AQVN",), "yandex-iam-token": ("t1.",), "yandex-static-key": ("YC",),
    "yandex-oauth-token": ("y0_",), "google-oauth-secret": ("GOCSPX-",), "google-api-key": ("AIza",),
    "stripe-live-key": ("_live_",), "stripe-test-key": ("_test_",), "slack-token": ("xox",),
    "slack-webhook": ("hooks.slack.com",), "discord-webhook": ("/api/webhooks/",), "sendgrid-key": ("SG.",),
    "npm-token": ("npm_",), "pypi-token": ("pypi-",), "supabase-secret-key": ("sb_secret_",),
    "age-secret-key": ("AGE-SECRET-KEY-1",), "private-key": ("PRIVATE KEY",), "totp-secret-uri": ("otpauth://",),
    "db-url-with-password": ("://",), "url-basic-auth": ("://",), "jwt": ("eyJ",),
}

_PATTERN_CACHE = {}


# ---------------------------------------------------------------- утилиты

def shannon_entropy(s):
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def glob_to_regex(pattern):
    """Glob с ** (любое число папок), * (внутри имени), ? (один символ). Регистр не важен."""
    i, out = 0, []
    p = pattern.replace("\\", "/")
    while i < len(p):
        if p.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif p.startswith("**", i):
            out.append(".*")
            i += 2
        elif p[i] == "*":
            out.append("[^/]*")
            i += 1
        elif p[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(p[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$", re.I)


def is_suppressed(text, pos, rule):
    """suppressed() из _common по строке находки и по предыдущей строке отдельно.
    Обёртка нужна потому, что suppressed() не видит `// security-ok: ...` на предыдущей строке
    (в SUPPRESS_RE конец строки `$` без re.M)."""
    ls = text.rfind("\n", 0, pos) + 1
    le = text.find("\n", pos)
    le = len(text) if le < 0 else le
    res = suppressed(text[ls:le], 0, rule)
    if res[0]:
        return res
    if ls > 0:
        ps = text.rfind("\n", 0, ls - 1) + 1
        res = suppressed(text[ps:ls - 1], 0, rule)
        if res[0]:
            return res
    return False, None


def run_stream(cmd, cwd=None, timeout=90, max_bytes=HISTORY_MAX_BYTES, on_line=None):
    """Потоковый запуск без оболочки: строки stdout отдаются в on_line по мере чтения.
    Возвращает (код, обрезано_по_объёму, обрезано_по_времени, stderr)."""
    try:
        p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
    except FileNotFoundError:
        return 127, False, False, f"не найдено: {cmd[0]}"
    state = {"timeout": False}
    err_chunks = []

    def _kill():
        state["timeout"] = True
        try:
            p.kill()
        except OSError:
            pass

    def _drain_err():
        try:
            err_chunks.append(p.stderr.read())
        except Exception:
            pass

    timer = threading.Timer(timeout, _kill)
    timer.daemon = True
    timer.start()
    t_err = threading.Thread(target=_drain_err, daemon=True)
    t_err.start()
    total, truncated = 0, False
    try:
        for raw in p.stdout:
            total += len(raw)
            if total > max_bytes:
                truncated = True
                p.kill()
                break
            if on_line:
                on_line(raw.decode("utf-8", "replace"))
    finally:
        timer.cancel()
        try:
            p.stdout.close()
        except Exception:
            pass
        p.wait()
        t_err.join(2)
        try:
            p.stderr.close()
        except Exception:
            pass
    err = b"".join(x for x in err_chunks if x).decode("utf-8", "replace")
    return p.returncode, truncated, state["timeout"], err


def parse_env(text):
    """Строки NAME=VALUE из .env: [(номер строки, имя, значение без кавычек)]."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        st = line.strip()
        if not st or st.startswith("#"):
            continue
        m = ENV_LINE_RE.match(line)
        if not m:
            continue
        name, val = m.group(1), m.group(2)
        if val[:1] in ("'", '"'):
            q = val[0]
            end = val.find(q, 1)
            val = val[1:end] if end > 0 else val[1:]
        else:
            val = re.split(r"\s+#", val, maxsplit=1)[0].strip()
        out.append((i, name, val))
    return out


def jwt_claims(token):
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        data = json.loads(base64.urlsafe_b64decode(part.encode("ascii")).decode("utf-8", "replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def jwt_role(token):
    c = jwt_claims(token)
    for key in ("role", "aud"):
        v = c.get(key)
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, str) and x.lower() in PRIV_ROLES:
                return x
    if c.get("role") == "anon":
        return "anon"
    return None


def env_kind(name):
    """'env' для настоящих .env, 'env_example' для примеров, иначе None."""
    n = name.lower()
    is_env = n == ".env" or n.startswith(".env.") or (n.endswith(".env") and len(n) > 4) or n in ("env.example", "env.sample")
    if not is_env:
        return None
    parts = n.split(".")
    if any(p in ("example", "sample", "template", "dist", "tpl") for p in parts):
        return "env_example"
    return "env"


def file_kind(name):
    n = name.lower()
    ek = env_kind(n)
    if ek:
        return ek
    if n == "thumbs.db":
        return None
    ext = n.rsplit(".", 1)[1] if "." in n.lstrip(".") else ""
    if n.endswith((".sql.gz", ".dump.gz", ".sql.zip", ".sql.bz2", ".sql.xz")):
        return "dump"
    if ext in DB_EXTS:
        return "db"
    if (n in KEY_NAMES or n.startswith(tuple(k + "." for k in KEY_NAMES)) or n.startswith(tuple(k + "_" for k in KEY_NAMES))) \
            and not n.endswith(".pub"):
        return "key"
    if ext in KEY_EXTS:
        return "key"
    if ext == "sql":
        return "sql"
    if ext == "dump":
        return "dump"
    if ext == "tfstate" or n.endswith(".tfstate.backup"):
        return "tfstate"
    if ext in BACKUP_EXTS or n.endswith("~"):
        return "backup"
    if n in (".npmrc", ".pypirc", ".netrc", "_netrc", ".yarnrc.yml"):
        return "rc"
    if n == ".htpasswd":
        return "htpasswd"
    if ext == "log":
        return "log"
    if ext == "map":
        return "map"
    if n == ".ds_store":
        return "ds_store"
    if n in INTERNAL_DOCS:
        return "internal_doc"
    if ext in ARCHIVE_EXTS and ARCHIVE_NAME_RE.search(n):
        return "archive"
    return None


def classify(rel):
    """(served, bundle, build) по относительному пути файла."""
    parts = [p.lower() for p in rel.split("/")[:-1]]
    seq = any((a, b) in BUNDLE_SEQS for a, b in zip(parts, parts[1:]))
    served = seq or any(p in SERVED_DIRS for p in parts)
    bundle = seq or any(p in BUNDLE_DIRS for p in parts)
    build = any(p in BUILD_DIRS for p in parts)
    return served, bundle, build


def served_root(rel):
    parts = rel.split("/")[:-1]
    low = [p.lower() for p in parts]
    for i, p in enumerate(low):
        if i + 1 < len(low) and (p, low[i + 1]) in BUNDLE_SEQS:
            return "/".join(parts[:i + 2])
        if p in SERVED_DIRS:
            return "/".join(parts[:i + 1])
    return "/".join(parts)


def bundle_project_dir(rel):
    parts = rel.split("/")[:-1]
    low = [p.lower() for p in parts]
    for i, p in enumerate(low):
        if (i + 1 < len(low) and (p, low[i + 1]) in BUNDLE_SEQS) or p in BUNDLE_DIRS:
            return "/".join(parts[:i])
    return ""


def is_candidate(name):
    n = name.lower()
    if n in EXTRA_NAMES:
        return True
    if n.startswith(("dockerfile", "containerfile", "caddyfile", "docker-compose", "compose.", "sshd_config")):
        return True
    ext = n.rsplit(".", 1)[1] if "." in n.lstrip(".") else ""
    if ext in EXTRA_EXTS:
        return True
    return is_text_candidate(Path(name))


def looks_like_dump(path, name):
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if DUMP_NAME_RE.search(name) or size > 1_000_000:
        return True
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            head = f.read(65536)
    except OSError:
        return False
    return bool(DUMP_MARKERS_RE.search(head)) or len(re.findall(r"(?i)\binsert\s+into\b", head)) >= 20


def pem_is_public_only(path):
    try:
        with open(path, "rb") as f:
            data = f.read(200_000)
    except OSError:
        return False
    if b"\x00" in data[:1024]:
        return False
    txt = data.decode("utf-8", "replace")
    return "CERTIFICATE" in txt and not PEM_PRIVATE_RE.search(txt) or ("PUBLIC KEY" in txt and not PEM_PRIVATE_RE.search(txt))


def load_patterns():
    if "cfg" not in _PATTERN_CACHE:
        cfg = load_data("secret_patterns.json")
        compiled = []
        for p in cfg.get("patterns", []):
            compiled.append((p, re.compile(p["regex"])))
        _PATTERN_CACHE["cfg"] = cfg
        _PATTERN_CACHE["compiled"] = compiled
        g = cfg.get("generic_assignment", {})
        _PATTERN_CACHE["generic"] = re.compile(g["regex"]) if g.get("regex") else None
    return _PATTERN_CACHE["cfg"], _PATTERN_CACHE["compiled"], _PATTERN_CACHE["generic"]


def pattern_hits(compiled, text):
    """Совпадения всех шаблонов секретов: [(p, match)], с предфильтром по подстрокам."""
    out = []
    for p, rx in compiled:
        hints = PATTERN_HINTS.get(p.get("id"))
        if hints and not any(h in text for h in hints):
            continue
        for m in rx.finditer(text):
            out.append((p, m))
    return out


def redact(s):
    """Маскирует в фрагменте кода всё, что похоже на секрет: шаблоны, NAME=value, пароли в URL, длинные случайные строки."""
    try:
        _cfg, compiled, generic = load_patterns()
    except Exception:
        compiled, generic = [], None
    for _p, rx in compiled:
        s = rx.sub(lambda m: mask(m.group(0)), s)
    if generic is not None:
        s = generic.sub(lambda m: m.group(0).replace(m.group(2), mask(m.group(2))), s)
    s = USERINFO_RE.sub(lambda m: m.group(1) + mask(m.group(2)) + m.group(3), s)
    s = SSHPASS_RE.sub(lambda m: m.group(1) + mask(m.group(2)), s)

    def _env(m):
        v = m.group(4)
        low = v.lower()
        if "…" in v:
            return m.group(0)  # значение уже замаскировано шаблоном выше: повторная маска съела бы имя переменной
        if low.startswith(("$", "{", "%", "<", "process.env", "os.environ", "import.meta", "getenv", "env.")) or v.endswith("("):
            return m.group(0)
        if low in PLAIN_VALUES or low.isdigit():
            return m.group(0)
        return m.group(1) + m.group(2) + m.group(3) + mask(v)
    s = ENV_STYLE_RE.sub(_env, s)

    def _tok_part(t):
        if not t or DOTTED_IDENT_RE.match(t) or CONST_NAME_RE.match(t) or ("/" in t and PATH_EXT_RE.search(t)):
            return t
        if sum(c.isdigit() for c in t) >= 2 and any(c.isalpha() for c in t) and shannon_entropy(t) >= 3.5:
            return mask(t)
        return t

    def _tok(m):
        t = m.group(0)
        core = t.rstrip("=")
        if "=" in core:
            # NAME=value без пробелов (Environment=BOT_TOKEN=...): имена остаются читаемыми, маскируются значения
            return "=".join(_tok_part(p) for p in core.split("=")) + t[len(core):]
        return _tok_part(t)
    return TOKEN_RUN_RE.sub(_tok, s)


# ---------------------------------------------------------------- индекс строк

class Lines:
    def __init__(self, text):
        self.text = text
        self.starts = [0]
        find = text.find
        i = find("\n")
        while i >= 0:
            self.starts.append(i + 1)
            i = find("\n", i + 1)

    def lineno(self, pos):
        return bisect.bisect_right(self.starts, pos)

    def line(self, n):
        s = self.starts[n - 1]
        e = self.starts[n] - 1 if n < len(self.starts) else len(self.text)
        return self.text[s:e]

    def window(self, n, w):
        a = max(1, n - w)
        b = min(len(self.starts), n + w)
        s = self.starts[a - 1]
        e = self.starts[b] - 1 if b < len(self.starts) else len(self.text)
        return self.text[s:e]


def make_evidence(line, col):
    if len(line) <= 160:
        s = line.strip()
    else:
        start = max(0, col - 50)
        s = ("…" if start > 0 else "") + line[start:start + 140].strip() + ("…" if start + 140 < len(line) else "")
    return redact(s)


def blank_strings(line):
    """Строка без содержимого строковых литералов; ${...} в `...` и {...} в f"..." остаются."""
    out, i, n = [], 0, len(line)
    while i < n:
        c = line[i]
        if c in "\"'`":
            fstr = c != "`" and i > 0 and line[i - 1] in "fF" and (i < 2 or not line[i - 2].isalnum() or line[i - 2] in "rRbB")
            q, i, keep = c, i + 1, []
            while i < n and line[i] != q:
                if line[i] == "\\":
                    i += 2
                    continue
                if (q == "`" and line.startswith("${", i)) or (fstr and line[i] == "{"):
                    j = line.find("}", i)
                    j = n if j < 0 else j
                    keep.append(line[i + (2 if q == "`" else 1):j])
                    i = j + 1
                    continue
                i += 1
            out.append(q + " " + " ".join(keep) + " " + q)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def is_comment_line(line, ext):
    st = line.lstrip()
    if st.startswith(("//", "/*", "*", "<!--", "{#", "{/*")):
        return True
    if st.startswith("#") and ext not in HASH_COMMENT_OFF:
        return True
    if ext == "sql" and st.startswith("--"):
        return True
    return False


def yaml_parent_is(lines, ln, key):
    cur = lines.line(ln)
    ci = len(cur) - len(cur.lstrip())
    is_item = cur.lstrip().startswith("-")
    for k in range(ln - 1, 0, -1):
        ln_text = lines.line(k)
        st = ln_text.strip()
        if not st or st.startswith("#"):
            continue
        li = len(ln_text) - len(ln_text.lstrip())
        if li < ci or (li == ci and is_item and not st.startswith("-")):
            return re.match(r"^-?\s*[\"']?" + re.escape(key) + r"[\"']?\s*:", st) is not None
    return False


def is_stage_alias(m, text):
    try:
        image = (m.group(1) or "").lower()
    except IndexError:
        return False
    if not image or image == "scratch" or image.startswith("$"):
        return True
    aliases = {a.lower() for a in re.findall(r"(?im)^\s*FROM\s+.+?\s+AS\s+(\S+)\s*$", text)}
    return image in aliases


def match_bracket(text, i, open_ch, close_ch):
    """Индекс парной скобки с пропуском строк и комментариев; -1, если не нашлась."""
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'`":
            q = c
            i += 1
            while i < n and text[i] != q:
                if text[i] == "\\":
                    i += 1
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j < 0:
                return -1
            i = j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            if j < 0:
                return -1
            i = j + 1
        elif c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def find_body_start(text, i):
    """После `)` параметров: индекс `{` тела функции, пропуская возвращаемый тип вида `: Promise<{...}>`."""
    angle, n = 0, len(text)
    limit = min(n, i + 800)
    last = ")"
    while i < limit:
        c = text[i]
        if c == "<":
            angle += 1
        elif c == ">" and angle > 0 and text[i - 1] != "=":
            angle -= 1
        elif c == "{":
            if angle == 0 and last not in ":|&,<(":
                return i
            j = match_bracket(text, i, "{", "}")
            if j < 0:
                return -1
            i, last = j + 1, "}"
            continue
        elif c == ";" and angle == 0:
            return -1
        if not c.isspace():
            last = c
        i += 1
    return -1


def action_body(text, m):
    n = len(text)
    if m.group(2) is None:
        close = match_bracket(text, m.end() - 1, "(", ")")
        if close < 0:
            return None
        b = find_body_start(text, close + 1)
        if b < 0:
            return None
        e = match_bracket(text, b, "{", "}")
        return text[b:(e + 1) if e >= 0 else n]
    i = m.end()
    while i < n and text[i].isspace():
        i += 1
    if text.startswith("function", i):
        p = text.find("(", i)
        if p < 0:
            return None
        close = match_bracket(text, p, "(", ")")
        b = find_body_start(text, close + 1) if close >= 0 else -1
        if b < 0:
            return None
        e = match_bracket(text, b, "{", "}")
        return text[b:(e + 1) if e >= 0 else n]
    if i < n and text[i] == "(":
        close = match_bracket(text, i, "(", ")")
        if close < 0:
            return None
        i = close + 1
    arrow = text.find("=>", i)
    if arrow < 0 or arrow - i > 400:
        return None
    j = arrow + 2
    while j < n and text[j].isspace():
        j += 1
    if j < n and text[j] == "{":
        e = match_bracket(text, j, "{", "}")
        return text[j:(e + 1) if e >= 0 else n]
    end = text.find("\n\n", j)
    return text[j:end if end > 0 else min(n, j + 2000)]


# ---------------------------------------------------------------- правила кода

REF_RE = re.compile(r"^[A-Z]{2,6}-\d{2,3}$")
CONTEXTS = ("client",)


class Rule:
    FIELDS_RE = ("exclude_regex", "near_absent", "near_present", "requires_in_file", "require_code", "auth_regex")

    def __init__(self, d):
        for k in ("id", "level", "title", "globs", "regex", "fix"):
            if k not in d:
                raise ValueError(f"нет поля {k}")
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", str(d["id"])):
            raise ValueError("id не в kebab-case")
        if d["level"] not in LEVELS:
            raise ValueError(f"уровень {d['level']} не из {LEVELS}")
        if not isinstance(d["globs"], list) or not d["globs"]:
            raise ValueError("globs должен быть непустым списком")
        self.id, self.level, self.title = d["id"], d["level"], d["title"]
        self.fix = d["fix"]
        self.doc = d.get("doc") or doc_for(self.id)
        refs = d.get("refs", [])
        if not isinstance(refs, list) or not all(isinstance(x, str) and REF_RE.match(x) for x in refs):
            raise ValueError("refs: список id пунктов исследования вида SEC-01")
        self.refs = refs
        self.context = d.get("context")
        if self.context is not None and self.context not in CONTEXTS:
            raise ValueError(f"context: одно из {CONTEXTS}")
        self.show_codepoint = bool(d.get("show_codepoint"))
        self.globs = re.compile("|".join(f"(?:{glob_to_regex(g).pattern})" for g in d["globs"]), re.I)
        ex = d.get("exclude_globs", [])
        self.exclude_globs = re.compile("|".join(f"(?:{glob_to_regex(g).pattern})" for g in ex), re.I) if ex else None
        self.rx = re.compile(d["regex"], re.M)
        # именованная группа at: строка и улика находки берутся с её начала (для многострочных регэкспов)
        self.at_group = "at" in self.rx.groupindex
        for k in self.FIELDS_RE:
            setattr(self, k, re.compile(d[k], re.M) if d.get(k) else None)
        self.window = d.get("window", 3)
        if not (self.window == "file" or (isinstance(self.window, int) and self.window >= 0)):
            raise ValueError("window: целое >= 0 или \"file\"")
        self.mode = d.get("mode", "match")
        if self.mode not in ("match", "file_absent", "server_actions", "route_handlers"):
            raise ValueError(f"неизвестный mode {self.mode}")
        if self.mode in ("server_actions", "route_handlers") and not self.auth_regex:
            raise ValueError(f"для mode={self.mode} нужен auth_regex")
        self.yaml_parent = d.get("yaml_parent")
        self.skip_stage_alias = bool(d.get("skip_stage_alias"))
        self.in_comments = bool(d.get("in_comments"))

    def applies(self, rel):
        return bool(self.globs.match(rel)) and not (self.exclude_globs and self.exclude_globs.match(rel))


def load_rules(path):
    """(правила, ошибки). Исключение, если файл не читается или это не JSON."""
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    items = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("в файле правил нет списка rules")
    rules, errors, seen = [], [], set()
    for i, d in enumerate(items):
        rid = d.get("id", f"#{i}") if isinstance(d, dict) else f"#{i}"
        try:
            if not isinstance(d, dict):
                raise ValueError("правило должно быть объектом")
            r = Rule(d)
            if r.id in seen:
                raise ValueError("повтор id")
            seen.add(r.id)
            rules.append(r)
        except (ValueError, re.error, TypeError) as e:
            errors.append(f"{rid}: {e}")
    return rules, errors


def _hit(rule, text, lines, pos, evidence=None):
    ln = lines.lineno(pos)
    line = lines.line(ln)
    col = pos - lines.starts[ln - 1]
    ok, reason = is_suppressed(text, pos, rule.id)
    sup = "ok" if ok and reason else ("noreason" if ok else None)
    if evidence is None:
        evidence = make_evidence(line, col)
        if rule.show_codepoint and pos < len(text):
            evidence = f"U+{ord(text[pos]):04X} в строке: {evidence}"
    return {"rule": rule.id, "level": rule.level, "line": ln, "evidence": evidence,
            "fix": rule.fix, "doc": rule.doc, "title": rule.title, "suppressed": sup}


# ---- клиентский код: правило с "context": "client" срабатывает, только если совпадение уходит в браузер

USE_CLIENT_RE = re.compile(r"\A(?:\s|//[^\n]*\n|/\*[\s\S]*?\*/)*[\"']use client[\"']")
SERVER_ONLY_RE = re.compile(r"^\s*import\s+[\"']server-only[\"']", re.M)
BROWSER_API_RE = re.compile(
    r"\b(?:document|window|localStorage|sessionStorage|navigator)\.|\bTelegram\.WebApp\b|\bimport\.meta\.env\.(?:VITE|PUBLIC)_")
SERVER_PATH_RE = re.compile(
    r"(?:^|/)(?:api|server|functions|netlify|lambda|backend|bot|bots|workers?)/|\.server\.|"
    r"(?:^|/)(?:route|middleware|proxy|instrumentation)\.[cm]?[jt]sx?$", re.I)
CLIENT_PATH_RE = re.compile(r"\.client\.[cm]?[jt]sx?$|(?:^|/)client/", re.I)
HTML_CALL_RE = re.compile(r"(?i)\b(?:action|href|src|formaction)\s*=|\bfetch\(|\baxios\b|XMLHttpRequest|sendBeacon")
JS_EXTS = {"js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts"}


def in_script_block(low, pos):
    """pos внутри <script>...</script>; low: текст файла в нижнем регистре."""
    s = low.rfind("<script", 0, pos)
    return s >= 0 and low.rfind("</script", s, pos) < 0


def astro_frontmatter_end(text):
    """Конец блока --- ... --- в начале .astro (код в нём выполняется на сервере); 0, если блока нет."""
    m = re.match(r"\A\s*---[ \t]*\r?\n", text)
    if not m:
        return 0
    e = re.compile(r"^---[ \t]*$", re.M).search(text, m.end())
    return e.end() if e else len(text)


def client_context(rel, text, pos, cache):
    """Эвристика «этот код выполняется в браузере»: "use client", <script> в .astro/.html/.vue/.svelte,
    файл в public/static, *.client.*, или JS, который трогает document/window/Telegram.WebApp.
    Серверные пути (api/, server/, route.ts, middleware.ts) и "use server"/server-only считаются сервером."""
    name = rel.rsplit("/", 1)[-1].lower()
    ext = name.rsplit(".", 1)[1] if "." in name.lstrip(".") else ""
    if ext in ("html", "htm", "vue", "svelte", "astro"):
        if ext == "astro":
            if "fm_end" not in cache:
                cache["fm_end"] = astro_frontmatter_end(text)
            if pos < cache["fm_end"]:
                return False
        if "low" not in cache:
            cache["low"] = text.lower()
        if in_script_block(cache["low"], pos):
            return True
        ls = text.rfind("\n", 0, pos) + 1
        le = text.find("\n", pos)
        return bool(HTML_CALL_RE.search(text[ls:le if le >= 0 else len(text)]))
    if ext not in JS_EXTS:
        return False
    if "js" not in cache:
        if USE_CLIENT_RE.match(text):
            cache["js"] = True
        elif USE_SERVER_RE.match(text) or SERVER_ONLY_RE.search(text):
            cache["js"] = False
        elif classify(rel)[0] or CLIENT_PATH_RE.search(rel):
            cache["js"] = True
        elif SERVER_PATH_RE.search(rel):
            cache["js"] = False
        else:
            cache["js"] = bool(BROWSER_API_RE.search(text))
    return cache["js"]


def server_action_hits(rule, text, lines):
    """Эвристика: файл начинается с "use server", у каждой export async function ищется auth_regex в теле.
    В остальных файлах ищутся функции, у которых "use server" стоит первой строкой тела (Server Action прямо
    в серверном компоненте: async function remove(formData) { "use server"; ... }); у них тоже нужна проверка.
    Не видит проверку в вызываемых помощниках с другими именами и в middleware; скобки считаются без полного разбора JS."""
    if not rule.rx.search(text):
        return []
    out = []
    if not USE_SERVER_RE.match(text):
        for m in LOCAL_FN_RE.finditer(text):
            body = action_body(text, m)
            if not body or not INLINE_USE_SERVER_RE.match(body) or rule.auth_regex.search(body):
                continue
            name = m.group(1) or m.group(2) or "action"
            pos = m.start() + (len(m.group(0)) - len(m.group(0).lstrip()))
            out.append(_hit(rule, text, lines, pos,
                            evidence=f"{name}(): Server Action внутри компонента, в теле нет проверки сессии"))
        return out
    for m in EXPORT_ACTION_RE.finditer(text):
        name = m.group(1) or m.group(2) or "default"
        body = action_body(text, m)
        if body is None or rule.auth_regex.search(body):
            continue
        pos = m.start() + (len(m.group(0)) - len(m.group(0).lstrip()))
        out.append(_hit(rule, text, lines, pos, evidence=f"{name}(): в теле нет проверки сессии"))
    return out


def route_handler_hits(rule, rel, text, lines):
    """Эвристика AUTH-06 для app/**/route.ts: у экспортируемого метода в теле (и в обёртке вида
    export const POST = withAuth(...)) ищется auth_regex: сессия, роль или проверка подписи. Проверяются:
    POST, PUT, PATCH, DELETE, которые меняют существующие записи (UPDATE, DELETE, .update(), revalidatePath,
    удаление файла) или лежат в маршруте с сегментом-id ([id], [orderId]) либо под /admin/; GET и HEAD в маршруте
    с сегментом-id (чтение объекта по угадываемому номеру, AUTH-02) или под /admin/. Публичная форма, которая
    только создаёт запись (контакты, предложка), и маршруты входа и служебные (auth, login, otp, health, og...)
    не проверяются. Вызов помощника из этого же файла, в теле которого есть проверка, тоже считается проверкой.
    Помощник из другого файла с непохожим именем и проверку в proxy/middleware эвристика не видит
    (proxy защитой и не считается)."""
    path = "/" + rel.replace("\\", "/")
    if ROUTE_PUBLIC_SEGMENT_RE.search(path) or not rule.rx.search(text):
        return []
    by_id = bool(ROUTE_ID_SEGMENT_RE.search(path))
    admin = bool(ROUTE_ADMIN_SEGMENT_RE.search(path))
    # помощники этого же файла, в теле которых есть проверка (checkInitData с HMAC, ensureOwner...): их вызов тоже проверка
    helpers = set()
    for fm in LOCAL_FN_RE.finditer(text):
        name = fm.group(1) or fm.group(2)
        fbody = action_body(text, fm)
        if name and fbody and rule.auth_regex.search(fbody):
            helpers.add(name)
    helper_rx = re.compile(r"\b(?:" + "|".join(re.escape(h) for h in sorted(helpers)) + r")\s*\(") if helpers else None
    out = []
    for m in ROUTE_HANDLER_RE.finditer(text):
        method = m.group(1) or m.group(2)
        reading = method in ("GET", "HEAD")
        if reading and not (by_id or admin):
            continue
        body = action_body(text, m)
        if body is None:
            continue
        if not reading and not (by_id or admin or ROUTE_WRITE_RE.search(body)):
            continue  # публичная форма, которая только добавляет запись: её защищают лимит и капча, не сессия
        b = text.find(body, m.start())
        scope = text[m.start():(b + len(body)) if b >= 0 else m.end()]
        if rule.auth_regex.search(scope) or (helper_rx and helper_rx.search(scope)):
            continue
        pos = m.start() + (len(m.group(0)) - len(m.group(0).lstrip()))
        what = ("отдаёт объект по id" if by_id else "отдаёт данные админки") if reading else "меняет данные"
        out.append(_hit(rule, text, lines, pos,
                        evidence=f"{method}(): {what}, в теле нет проверки сессии, роли или подписи"))
    return out


def apply_rules(rules, rel, text, overflow=None):
    """Прогон правил по одному файлу. Возвращает список находок-словарей (поле suppressed: None/'ok'/'noreason')."""
    out = []
    lines = None
    ctx_cache = {}
    name = rel.rsplit("/", 1)[-1].lower()
    ext = name.rsplit(".", 1)[1] if "." in name.lstrip(".") else ""
    for rule in rules:
        if not rule.applies(rel):
            continue
        if rule.requires_in_file and not rule.requires_in_file.search(text):
            continue
        if lines is None:
            lines = Lines(text)
        if rule.mode == "file_absent":
            if not rule.rx.search(text):
                out.append(_hit(rule, text, lines, 0, evidence=f"в файле нет: {rule.title}"))
            continue
        if rule.mode == "server_actions":
            out.extend(server_action_hits(rule, text, lines))
            continue
        if rule.mode == "route_handlers":
            out.extend(route_handler_hits(rule, rel, text, lines))
            continue
        file_ok = None  # near_absent/near_present по всему файлу проверяются один раз, при первом совпадении
        count = 0
        last_ln = 0
        for m in rule.rx.finditer(text):
            if rule.window == "file" and (rule.near_absent or rule.near_present):
                if file_ok is None:
                    file_ok = not ((rule.near_absent and rule.near_absent.search(text))
                                   or (rule.near_present and not rule.near_present.search(text)))
                if not file_ok:
                    break
            pos = m.start()
            if rule.at_group and m.start("at") >= 0:
                pos = m.start("at")
            ln = lines.lineno(pos)
            line = lines.line(ln)
            if not rule.in_comments and is_comment_line(line, ext):
                continue
            if rule.exclude_regex and rule.exclude_regex.search(line):
                continue
            if rule.require_code and not rule.require_code.search(blank_strings(line)):
                continue
            if rule.window != "file" and (rule.near_absent or rule.near_present):
                win = lines.window(ln, rule.window)
                if rule.near_absent and rule.near_absent.search(win):
                    continue
                if rule.near_present and not rule.near_present.search(win):
                    continue
            if rule.yaml_parent and not yaml_parent_is(lines, ln, rule.yaml_parent):
                continue
            if rule.skip_stage_alias and is_stage_alias(m, text):
                continue
            if rule.context == "client" and not client_context(rel, text, pos, ctx_cache):
                continue
            if rule.show_codepoint and ln == last_ln:
                continue  # невидимые символы: одна находка на строку, в улике первый из них
            last_ln = ln
            count += 1
            if count > MAX_PER_RULE_FILE:
                if overflow is not None:
                    overflow.append((rule.id, rel))
                break
            out.append(_hit(rule, text, lines, pos))
    return out


# ---------------------------------------------------------------- git

class Git:
    def __init__(self, root):
        self.root = root
        self.available = which("git") is not None
        self.is_repo = False
        self.toplevel = None
        self.error = ""
        self.tracked = []
        self.tracked_set = set()
        self.tracked_lower = set()
        self._ignored = {}
        if not self.available:
            self.error = "git не найден"
            return
        # Корень репозитория ищем сами: каждый запуск git на Windows стоит около 0,5 с.
        top = next((c for c in [Path(root), *Path(root).parents] if (c / ".git").exists()), None)
        if top is None:
            self.error = "это не git-репозиторий"
            return
        tracked = git_tracked(root)
        if tracked is None:
            code, _out, err = run([*GIT, "-C", str(root), "rev-parse", "--show-toplevel"], timeout=30)
            self.error = (err.strip().splitlines() or ["git ls-files завершился с ошибкой"])[-1][:200]
            return
        self.is_repo = True
        self.toplevel = top
        self.tracked = tracked
        self.tracked_set = set(tracked)
        self.tracked_lower = {t.lower() for t in tracked}

    def is_tracked(self, rel):
        return rel in self.tracked_set or rel.lower() in self.tracked_lower

    def prefetch_ignored(self, rels):
        need = [r for r in dict.fromkeys(rels) if r not in self._ignored]
        for i in range(0, len(need), 100):
            batch = need[i:i + 100]
            code, out, _err = run([*GIT, "-C", str(self.root), "check-ignore", "--", *batch],
                                  timeout=60)
            ignored = set()
            if code in (0, 1):
                for ln in out.splitlines():
                    ln = ln.strip()
                    if ln.startswith('"') and ln.endswith('"'):
                        try:
                            ln = ln[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode("utf-8")
                        except Exception:
                            ln = ln[1:-1]
                    ignored.add(ln.replace("\\", "/"))
            for r in batch:
                self._ignored[r] = r in ignored

    def is_ignored(self, rel):
        if rel not in self._ignored:
            self.prefetch_ignored([rel])
        return self._ignored.get(rel, False)

    def state(self, rel):
        if not self.is_repo:
            return "nogit"
        if self.is_tracked(rel):
            return "tracked"
        return "ignored" if self.is_ignored(rel) else "untracked"


# ---------------------------------------------------------------- файлы проекта

class FileInfo:
    __slots__ = ("path", "rel", "name", "size", "served", "bundle", "build")

    def __init__(self, path, rel, size):
        self.path = path
        self.rel = rel
        self.name = rel.rsplit("/", 1)[-1]
        self.size = size
        self.served, self.bundle, self.build = classify(rel)


def walk_project(root, include_build):
    """(файлы, служебные папки, нечитаемые папки). Файлы: все, не только текстовые; служебные папки: .git и .claude
    внутри отдаваемых папок. node_modules, .git и прочие служебные папки не обходятся; из .next берётся только static
    (с --include-build ещё server и остальное, кроме cache)."""
    root_s = str(root)
    files, special = [], []
    unreadable = []
    for dirpath, dirnames, filenames in os.walk(root_s, onerror=lambda e: unreadable.append(getattr(e, "filename", str(e)))):
        rel_dir = "" if dirpath == root_s else dirpath[len(root_s):].lstrip("\\/").replace("\\", "/")
        low = [p.lower() for p in rel_dir.split("/")] if rel_dir else []
        keep = []
        for d in dirnames:
            dl = d.lower()
            sub_rel = f"{rel_dir}/{d}" if rel_dir else d
            if dl in VCS_DIRS or dl == ".claude":
                if classify(sub_rel + "/x")[0]:
                    special.append((sub_rel, dl))
                if dl in VCS_DIRS:
                    continue
            if dl == "node_modules":
                continue
            if low and low[-1] == ".next":
                if dl == "static" or (include_build and dl != "cache"):
                    keep.append(d)
                continue
            if low and low[-1] == ".output":
                if dl == "public" or include_build:
                    keep.append(d)
                continue
            if dl in (".next", ".output"):
                keep.append(d)
                continue
            if (d in SKIP_DIRS or dl in SKIP_DIRS) and dl not in WALK_KEEP_DIRS:
                continue
            keep.append(d)
        dirnames[:] = sorted(keep)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                size = p.stat().st_size
            except OSError:
                continue
            files.append(FileInfo(p, f"{rel_dir}/{fn}" if rel_dir else fn, size))
    return files, special, unreadable


# ---------------------------------------------------------------- сканер

class Scanner:
    def __init__(self, root, args, report, rules):
        self.root = root
        self.args = args
        self.r = report
        self.rules = rules
        self.cfg, self.patterns, self.gen_rx = load_patterns()
        self.placeholders = [s.lower() for s in self.cfg.get("placeholders", [])]
        self.gen = self.cfg.get("generic_assignment", {})
        self.gen_name_rx = re.compile(self.gen["name_regex"]) if self.gen.get("name_regex") else None
        self.public_prefixes = tuple(self.cfg.get("public_env_prefixes", []))
        self.markers = [m.upper() for m in self.cfg.get("secret_name_markers", [])]
        self.pub_name_rx = None
        if self.public_prefixes and self.markers:
            # после префикса: имя с «секретным» словом (SECRET, TOKEN...) или ключ сервиса из
            # public_env_secret_name_extra (OPENAI_API_KEY, ROBOKASSA_PASS1: у них в имени нет SECRET/TOKEN)
            alts = [r"[A-Z0-9_]*(?:" + "|".join(re.escape(m) for m in self.markers) + r")[A-Z0-9_]*"]
            if self.cfg.get("public_env_secret_name_extra"):
                alts.append(r"(?:" + self.cfg["public_env_secret_name_extra"] + r")")
            self.pub_name_rx = re.compile(
                r"\b(?:" + "|".join(re.escape(p) for p in self.public_prefixes) + r")(?:" + "|".join(alts) + r")\b")
        self.git = Git(root)
        self.secret_values = {}
        self.ignored_with_secrets = []
        self.suppressed_count = 0
        self.files_scanned = 0
        self.bundle_scanned = 0
        self.too_big = []
        self.binary_skipped = []
        self.minified_skipped = 0
        self.overflow = []
        self.server_env = None
        self.bundle_hits = {}
        self.env_sources = []

    # ---- общий вывод с подавлением
    def emit(self, rule, level, text=None, pos=None, alt_ids=(), **fields):
        if text is not None and pos is not None:
            for rid in (rule, *alt_ids):
                ok, reason = is_suppressed(text, pos, rid)
                if ok:
                    if reason:
                        self.suppressed_count += 1
                        return None
                    self.r.add("suppress-no-reason", "INFO", file=fields.get("file"), line=fields.get("line"),
                               evidence=f"security-ok: {rid} без причины",
                               fix="Допиши причину: security-ok: <rule-id>: <почему это безопасно>.",
                               doc=f"{DOC}#suppress-no-reason")
                    break
        return self.r.add(rule, level, **fields)

    def is_placeholder(self, v):
        low = v.lower()
        return any(ph in low for ph in self.placeholders)

    # ---- оценка совпадения шаблона секрета
    def judge(self, p, value, text, s, e):
        """None (не секрет) или (уровень, пояснение, особое правило или None)."""
        if self.is_placeholder(value):
            return None
        if text is not None and self._in_base64(text, s, e):
            return None
        level = p.get("level", "P1")
        if p["id"] == "jwt":
            role = jwt_role(value)
            if role and role.lower() in PRIV_ROLES:
                return "P0", f" (JWT role={role})", "jwt-service-role"
            if role == "anon":
                return "INFO", " (anon)", "jwt-anon-key"
        if p["id"] in ("db-url-with-password", "url-basic-auth"):
            m = re.search(r"://([^\s:@/'\"`]+):([^\s@/'\"`]+)@([^/:?\s'\"`]+)", value)
            if m:
                pw, host = m.group(2), m.group(3).lower()
                if pw.lower() in WEAK_PASSWORDS or pw.lower() == m.group(1).lower():
                    return "P2", " (учебная учётка по умолчанию)", None
                if host in LOOPBACK and level == "P0":
                    return "P1", " (локальная база)", None
        return level, "", None

    @staticmethod
    def _in_base64(text, s, e):
        i = s
        while i > 0 and text[i - 1] in B64_CHARS and s - i < 200:
            i -= 1
        j = e
        while j < len(text) and text[j] in B64_CHARS and j - e < 200:
            j += 1
        run_ = text[i:j]
        return (j - i) >= (e - s) + 40 and ("+" in run_ or "/" in run_)

    def generic_ok(self, name, value):
        if len(value) < int(self.gen.get("min_length", 12)):
            return False
        if self.is_placeholder(value) or NON_SECRET_NAME_RE.search(name):
            return False
        low = value.lower()
        if low.startswith(("http://", "https://", "/", "./", "../", "file:", "data:", "#", "%", "$")):
            return False
        if IDENT_LIKE_RE.match(value) or DOTTED_IDENT_RE.match(value):
            return False
        if ("/" in value or "#" in value) and PATH_EXT_RE.search(value):
            return False  # путь к файлу или якорь документа, например threats/01-secrets.md#jwt
        classes = sum([any(c.islower() for c in value), any(c.isupper() for c in value),
                       any(c.isdigit() for c in value), any(not c.isalnum() for c in value)])
        if classes < 2:
            return False
        return shannon_entropy(value) >= float(self.gen.get("min_entropy", 3.3))

    def has_secret_name(self, name):
        up = name.upper()
        return bool((self.gen_name_rx and self.gen_name_rx.search(name)) or any(mk in up for mk in self.markers))

    # ---- контекст находки секрета в текущем файле
    def secret_context(self, fi):
        if fi.bundle:
            return "secret-in-client-bundle", ""
        if fi.served:
            return "secret-in-public-file", ""
        ek = env_kind(fi.name)
        if ek == "env_example":
            return "env-example-real-value", ""
        st = self.git.state(fi.rel)
        if st == "tracked":
            return "secret-in-code", ""
        if st == "ignored":
            return None, ""
        if st == "untracked":
            return "secret-in-code", " (файл не под git и не в .gitignore: уйдёт в коммит)"
        if ek == "env":
            return None, ""
        return "secret-in-code", ""

    # ---- A: секреты
    def scan_secrets(self, fi, text, mode):
        hits, spans = [], []
        for p, m in pattern_hits(self.patterns, text):
            if any(a <= m.start() and m.end() <= b for a, b in spans):
                continue  # тот же ключ уже нашёл более точный шаблон (шаблоны идут от точных к общим)
            j = self.judge(p, m.group(0), text, m.start(), m.end())
            if not j:
                continue
            spans.append((m.start(), m.end()))
            hits.append((m.start(), p, m.group(0), j, None))
        if mode == "source" and not self._skip_generic(fi, text):
            starts = set()
            if self.gen_rx is not None:
                for m in self._generic_matches(text):
                    vs, ve = m.start(2), m.end(2)
                    if vs in starts or any(a < ve and vs < b for a, b in spans):
                        continue
                    name, value = m.group(1), m.group(2)
                    if name.upper().startswith(self.public_prefixes) or not self.generic_ok(name, value):
                        continue
                    starts.add(vs)
                    hits.append((vs, None, value, (self.gen.get("level", "P1"), "", None), name))
            if env_kind(fi.name):
                offs = Lines(text).starts
                for ln, name, val in parse_env(text):
                    if not val or name.upper().startswith(self.public_prefixes) or not self.has_secret_name(name):
                        continue
                    lstart = offs[ln - 1]
                    vs = text.find(val, lstart)
                    if vs < 0 or vs in starts or any(a < vs + len(val) and vs < b for a, b in spans):
                        continue
                    if not self.generic_ok(name, val):
                        continue
                    starts.add(vs)
                    hits.append((vs, None, val, (self.gen.get("level", "P1"), "", None), name))
        if not hits:
            return
        ctx_rule, suffix = self.secret_context(fi)
        if ctx_rule is None:
            self.ignored_with_secrets.append(fi.rel)
            return
        lines = Lines(text)
        for pos, p, value, (level, note, special), name in sorted(hits, key=lambda h: h[0]):
            if ctx_rule == "env-example-real-value" and level == "P2":
                continue  # учебная строка подключения (логин и пароль по умолчанию) в примере: заглушка, а не утечка
            ln = lines.lineno(pos)
            if p is None:
                rule = "env-example-real-value" if ctx_rule == "env-example-real-value" else (
                    "secret-generic-assignment" if ctx_rule == "secret-in-code" else ctx_rule)
                evidence = f"{name} = {mask(value)}{suffix}"
                alt = ("secret-generic-assignment", "secret-in-code")
                fix = self._fix(rule)
            else:
                rule = special or ctx_rule
                evidence = f"{p.get('name', p['id'])} ({p['id']}): {mask(value)}{note}{suffix}"
                alt = (p["id"], "secret-in-code")
                fix = self._fix(rule)
            f = self.emit(rule, level, text=text, pos=pos, alt_ids=alt, file=fi.rel, line=ln, evidence=evidence,
                          fix=fix, doc=f"{DOC}#{rule}")
            if f is not None and level != "INFO":
                self.secret_values.setdefault(value, f)

    def _generic_matches(self, text):
        """generic_assignment только по строкам, где есть «секретное» слово: так в разы быстрее на больших файлах."""
        if self.gen_name_rx is None:
            yield from self.gen_rx.finditer(text)
            return
        done = set()
        for km in self.gen_name_rx.finditer(text):
            ls = text.rfind("\n", 0, km.start()) + 1
            if ls in done:
                continue
            done.add(ls)
            le = text.find("\n", km.end())
            yield from self.gen_rx.finditer(text, ls, len(text) if le < 0 else le)

    @staticmethod
    def _skip_generic(fi, text):
        n = fi.name.lower()
        if n in LOCK_NAMES or n.endswith((".map", ".min.js", ".min.css", ".lock", ".svg")):
            return True
        return len(text) > 5000 and len(text) / (text.count("\n") + 1) > 1000

    @staticmethod
    def _fix(rule):
        return {
            "secret-in-code": "Удали ключ из кода, отзови его в кабинете сервиса и выпусти новый; храни в .env (в .gitignore) или в секретах хостинга.",
            "secret-generic-assignment": "Похоже на пароль или ключ в коде: вынеси в переменную окружения, а если значение настоящее, смени его.",
            "secret-in-public-file": "Убери ключ из папки, которую отдаёт сервер, отзови его и выпусти новый.",
            "secret-in-client-bundle": "Ключ попал в JS, который скачивает браузер: отзови его и перенеси вызов API на сервер (route handler, server action).",
            "env-example-real-value": "Замени значение в примере на заглушку (your-key-here); если ключ настоящий, отзови его.",
            "jwt-service-role": "Ключ service_role обходит RLS: отзови его в Supabase (Settings, API) и держи только на сервере.",
            "jwt-anon-key": "anon-ключ можно отдавать браузеру только при включённом RLS на всех таблицах: проверь политики.",
        }.get(rule, "Убери секрет из файла и смени его.")

    # ---- E: публичные переменные
    def scan_env_public(self, fi, text):
        offs = Lines(text).starts
        for ln, name, val in parse_env(text):
            if not name.upper().startswith(self.public_prefixes):
                continue
            pos = offs[ln - 1]
            if val:
                for p, rx in self.patterns:
                    m = rx.search(val)
                    if not m:
                        continue
                    j = self.judge(p, m.group(0), None, 0, 0)
                    if not j or j[2] == "jwt-anon-key":
                        break
                    level = "INFO" if p["id"] == "google-api-key" else j[0]
                    self.emit("secret-in-public-env", level, text=text, pos=pos, alt_ids=(p["id"],), file=fi.rel, line=ln,
                              evidence=f"{name} = {p.get('name', p['id'])}: {mask(m.group(0))}{j[1]}",
                              fix="Переменная с публичным префиксом попадёт в JS браузера: убери префикс, перенеси вызов на сервер и смени ключ.",
                              doc=f"{DOC}#secret-in-public-env")
                    break
            if self.pub_name_rx and self.pub_name_rx.search(name) and not PUBLIC_NAME_OK_RE.search(name) \
                    and not val.lower().startswith(("pk.", "pk_")):
                self.emit("public-env-secret-name", "P1", text=text, pos=pos, file=fi.rel, line=ln,
                          evidence=name + (f" = {mask(val)}" if val else ""),
                          fix="Секрет с префиксом NEXT_PUBLIC_/VITE_ уходит в браузер: убери префикс и читай значение только на сервере.",
                          doc=f"{DOC}#public-env-secret-name")

    def scan_public_names_in_code(self, fi, text):
        if not self.pub_name_rx or fi.name.lower().endswith((".md", ".mdx", ".txt", ".rst")):
            return  # упоминание имени в документации ничего не раскрывает
        seen = set()
        lines = None
        for m in self.pub_name_rx.finditer(text):
            name = m.group(0)
            if name in seen or PUBLIC_NAME_OK_RE.search(name):
                continue
            seen.add(name)
            lines = lines or Lines(text)
            self.emit("public-env-secret-name", "P1", text=text, pos=m.start(), file=fi.rel, line=lines.lineno(m.start()),
                      evidence=name,
                      fix="Секрет с префиксом NEXT_PUBLIC_/VITE_ уходит в браузер: убери префикс и читай значение только на сервере.",
                      doc=f"{DOC}#public-env-secret-name")

    # ---- E: значения серверных переменных
    def server_value_candidate(self, name, val):
        if len(val) < 8 or self.is_placeholder(val):
            return False
        if val.lower() in ("true", "false", "production", "development", "localhost", "undefined"):
            return False
        if val.startswith("eyJ") and jwt_role(val) == "anon":
            return False
        up = name.upper()
        if any(mk in up for mk in self.markers) or any(mk in up for mk in EXTRA_SERVER_MARKERS):
            return True
        if re.match(r"(?i)^https?://[^@\s]*$", val) or re.match(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", val, re.I):
            return False
        return len(val) >= 16 and shannon_entropy(val) >= 3.0 and any(c.isdigit() for c in val) and any(c.isalpha() for c in val)

    def load_server_env(self, files):
        proj_dirs = sorted({bundle_project_dir(fi.rel) for fi in files if fi.bundle})
        if not proj_dirs:
            return None
        envs, public_vals = {}, {}
        for d in dict.fromkeys(proj_dirs + [""]):
            base = self.root / d if d else self.root
            try:
                names = sorted(p.name for p in base.iterdir() if p.is_file() and env_kind(p.name) == "env")
            except OSError:
                continue
            for fn in names:
                rel = f"{d}/{fn}" if d else fn
                text = read_text(base / fn)
                for _ln, name, val in parse_env(text):
                    if not val:
                        continue
                    if name.upper().startswith(self.public_prefixes):
                        public_vals.setdefault(val, name)
                        continue
                    if fn.lower() not in SERVER_ENV_FILES:
                        continue
                    if rel not in self.env_sources:
                        self.env_sources.append(rel)
                    if self.server_value_candidate(name, val):
                        envs.setdefault(val, [name, rel, None])
        for val in list(envs):
            if val in public_vals:
                name = envs[val][0]
                strong = any(mk in name.upper() for mk in STRONG_MARKERS) or (val.startswith("eyJ") and jwt_role(val) in PRIV_ROLES)
                if strong:
                    envs[val][2] = public_vals[val]
                else:
                    del envs[val]
        return envs

    def scan_bundle_values(self, fi, text):
        if not self.server_env:
            return
        for val, (name, src, via) in self.server_env.items():
            idx = text.find(val)
            if idx < 0:
                continue
            n = self.bundle_hits.get(val, 0) + 1
            self.bundle_hits[val] = n
            if n > 3:
                continue
            ev = f"{name} из {src}: {mask(val)}" + (f" (попало через {via})" if via else "")
            self.emit("server-secret-in-client-bundle", "P0", file=fi.rel, line=text.count("\n", 0, idx) + 1, evidence=ev,
                      fix="Серверный секрет попал в JS для браузера: отзови его, убери из клиентского кода и next.config env, вызывай API только на сервере.",
                      doc=f"{DOC}#server-secret-in-client-bundle")

    # ---- F: правила
    def apply_rules_to(self, fi, text):
        for h in apply_rules(self.rules, fi.rel, text, overflow=self.overflow):
            if h["suppressed"] == "ok":
                self.suppressed_count += 1
                continue
            if h["suppressed"] == "noreason":
                self.r.add("suppress-no-reason", "INFO", file=fi.rel, line=h["line"],
                           evidence=f"security-ok: {h['rule']} без причины",
                           fix="Допиши причину: security-ok: <rule-id>: <почему это безопасно>.",
                           doc=f"{DOC}#suppress-no-reason")
            self.r.add(h["rule"], h["level"], file=fi.rel, line=h["line"], evidence=h["evidence"], fix=h["fix"],
                       doc=h["doc"], title=h["title"])

    # ---- B: файлы под git
    def env_has_secrets(self, text):
        for _ln, name, val in parse_env(text):
            if not val or name.upper().startswith(self.public_prefixes) or self.is_placeholder(val):
                continue
            if self.has_secret_name(name) or self.generic_ok(name, val):
                return True
            for p, rx in self.patterns:
                m = rx.search(val)
                if m and self.judge(p, m.group(0), None, 0, 0):
                    return True
        return False

    def check_tracked(self, only=None):
        if not self.git.is_repo:
            return
        for rel in self.git.tracked:
            if only is not None and rel not in only and rel.lower() not in only:
                continue
            name = rel.rsplit("/", 1)[-1]
            low = rel.lower()
            kind = file_kind(name)
            served = classify(rel)[0]
            path = self.root / rel
            exists = path.is_file()
            where = {"file": rel}
            if low.endswith(".claude/settings.local.json") or low == ".claude/settings.local.json":
                self.r.add("claude-config-tracked", "P1", evidence="локальные настройки Claude под git", **where,
                           fix="Держи .claude/settings.local.json только локально: git rm --cached и строка в .gitignore; проверь, нет ли там токенов.",
                           doc=f"{DOC}#claude-config-tracked")
            elif name.lower() == ".mcp.json":
                text = read_text(path) if exists else ""
                risky = bool(re.search(r"(?i)\"[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD)[A-Z0-9_]*\"\s*:\s*\"(?!\$\{)[^\"]{8,}\"", text)) or \
                    any(rx.search(text) for _p, rx in self.patterns)
                self.r.add("claude-config-tracked", "P1" if risky else "P2",
                           evidence="в .mcp.json есть значения, похожие на токены" if risky else ".mcp.json под git: токены только через ${VAR}",
                           **where, fix="Передавай токены MCP через переменные окружения (${VAR}), а если они уже в файле, смени их.",
                           doc=f"{DOC}#claude-config-tracked")
            if kind == "env":
                text = read_text(path) if exists else ""
                has = self.env_has_secrets(text) if exists else True
                self.emit("env-file-tracked", "P0" if has else "P2", text=text if exists else None, pos=0 if exists else None,
                          evidence=".env под git" + ("" if has else ": похожих на секреты значений нет"), **where,
                          fix="Убери файл из git: git rm --cached <файл>, добавь в .gitignore и смени все ключи из него (они уже в истории).",
                          doc=f"{DOC}#env-file-tracked")
            elif kind == "key":
                if name.lower().endswith(".pem") and exists and pem_is_public_only(path):
                    continue
                self.r.add("private-key-file-tracked", "P0", evidence=f"ключ под git: {name}", **where,
                           fix="Убери ключ из git (git rm --cached), добавь в .gitignore и выпусти новый: старый скомпрометирован.",
                           doc=f"{DOC}#private-key-file-tracked")
            elif kind == "db":
                self.r.add("db-file-tracked", "P0" if served else "P1", evidence=f"база под git: {name}", **where,
                           fix="Убери базу из git (git rm --cached), добавь *.db и *.sqlite в .gitignore; данные людей в ней считай утёкшими.",
                           doc=f"{DOC}#db-file-tracked")
            elif kind == "dump" or (kind == "sql" and exists and looks_like_dump(path, name)):
                self.r.add("db-dump-tracked", "P0" if served else "P1", evidence=f"дамп базы под git: {name}", **where,
                           fix="Убери дамп из git и храни бэкапы вне репозитория (зашифрованными).",
                           doc=f"{DOC}#db-dump-tracked")
            elif kind == "backup":
                self.r.add("backup-file-tracked", "P1", evidence=f"бэкап под git: {name}", **where,
                           fix="Убери бэкап из git и добавь *.bak, *.backup, *.old в .gitignore.",
                           doc=f"{DOC}#backup-file-tracked")
            elif kind == "rc":
                rx = RC_TOKEN_RES.get(name.lower())
                text = read_text(path) if exists else ""
                m = rx.search(text) if rx else None
                if m and not self.is_placeholder(m.group(1)):
                    self.emit("rc-token-tracked", "P0", text=text, pos=m.start(), file=rel, line=text.count("\n", 0, m.start()) + 1,
                              evidence=f"токен в {name}: {mask(m.group(1))}",
                              fix="Убери файл из git, отзови токен реестра и передавай его через переменную окружения (${NPM_TOKEN}).",
                              doc=f"{DOC}#rc-token-tracked")
            elif kind == "htpasswd":
                self.r.add("htpasswd-tracked", "P1", evidence=".htpasswd под git (хэши паролей)", **where,
                           fix="Убери .htpasswd из git и смени пароли: хэши подбираются офлайн.", doc=f"{DOC}#htpasswd-tracked")
            elif kind == "tfstate":
                self.r.add("tfstate-tracked", "P1", evidence="состояние Terraform под git (там бывают пароли)", **where,
                           fix="Храни tfstate в удалённом бэкенде с шифрованием, убери из git.", doc=f"{DOC}#tfstate-tracked")

    # ---- C: не в .gitignore
    def check_gitignore(self, files, project_wide=True):
        if not self.git.is_repo:
            return
        if project_wide:
            top = self.git.toplevel
            if not ((top / ".gitignore").exists() if top else False) and not (self.root / ".gitignore").exists():
                self.r.add("gitignore-missing", "P1", file=".gitignore", evidence="в репозитории нет .gitignore",
                           fix="Создай .gitignore: .env*, !.env.example, *.db, *.sqlite, *.pem, *.key, node_modules, .next, dist.",
                           doc=f"{DOC}#gitignore-missing")
        cands = []
        for fi in files:
            kind = file_kind(fi.name)
            if kind not in ("env", "db", "key", "dump", "sql"):
                continue
            if self.git.is_tracked(fi.rel):
                continue
            if kind == "sql" and not looks_like_dump(fi.path, fi.name):
                continue
            if kind == "key" and fi.name.lower().endswith(".pem") and pem_is_public_only(fi.path):
                continue
            cands.append((fi, kind))
        self.git.prefetch_ignored([fi.rel for fi, _ in cands])
        for fi, kind in cands:
            if self.git.is_ignored(fi.rel):
                continue
            level = "P0"
            ev = {"env": ".env", "db": "база", "key": "ключ", "dump": "дамп", "sql": "дамп"}[kind]
            text, pos = None, None
            if kind == "env":
                text = read_text(fi.path)
                pos = 0
                if not self.env_has_secrets(text):
                    level = "P2"
                    ev += " (без похожих на секреты значений)"
            self.emit("secret-file-not-ignored", level, text=text, pos=pos, file=fi.rel,
                      evidence=f"{ev} не в .gitignore и не под git: git add . отправит его в репозиторий",
                      fix="Добавь файл в .gitignore до ближайшего коммита.", doc=f"{DOC}#secret-file-not-ignored")

    # ---- D: опасное в отдаваемых папках
    def check_served(self, files, special):
        maps = {}
        for fi in files:
            if not fi.served:
                continue
            kind = file_kind(fi.name)
            if not kind:
                continue
            w = {"file": fi.rel}
            if kind == "env":
                self.r.add("env-in-public-dir", "P0", evidence=f"{fi.name} в отдаваемой папке", **w,
                           fix="Убери .env из папки сайта и смени ключи: файл скачивается по прямой ссылке.",
                           doc=f"{DOC}#env-in-public-dir")
            elif kind == "env_example":
                self.r.add("env-in-public-dir", "P1", evidence=f"{fi.name} в отдаваемой папке", **w,
                           fix="Убери пример .env из папки сайта: он раскрывает, какие сервисы и ключи используются.",
                           doc=f"{DOC}#env-in-public-dir")
            elif kind == "db":
                self.r.add("db-in-public-dir", "P0", evidence=f"база {fi.name} в отдаваемой папке", **w,
                           fix="Перенеси базу вне папки сайта: её можно скачать целиком.", doc=f"{DOC}#db-in-public-dir")
            elif kind == "dump" or (kind == "sql" and looks_like_dump(fi.path, fi.name)):
                self.r.add("dump-in-public-dir", "P0", evidence=f"дамп {fi.name} в отдаваемой папке", **w,
                           fix="Убери дамп из папки сайта и храни бэкапы вне веб-корня.", doc=f"{DOC}#dump-in-public-dir")
            elif kind == "sql":
                self.r.add("sql-in-public-dir", "P1", evidence=f"{fi.name} в отдаваемой папке (схема базы)", **w,
                           fix="Убери SQL-файлы из папки сайта: схема подсказывает атакующему.", doc=f"{DOC}#sql-in-public-dir")
            elif kind == "key":
                if fi.name.lower().endswith(".pem") and pem_is_public_only(fi.path):
                    continue
                self.r.add("private-key-in-public-dir", "P0", evidence=f"ключ {fi.name} в отдаваемой папке", **w,
                           fix="Убери ключ из папки сайта и выпусти новый.", doc=f"{DOC}#private-key-in-public-dir")
            elif kind in ("backup", "archive", "tfstate"):
                self.r.add("backup-in-public-dir", "P1", evidence=f"бэкап {fi.name} в отдаваемой папке", **w,
                           fix="Убери бэкапы и архивы исходников из папки сайта.", doc=f"{DOC}#backup-in-public-dir")
            elif kind == "internal_doc":
                self.r.add("internal-doc-in-public-dir", "P1", evidence=f"{fi.name} в отдаваемой папке", **w,
                           fix="Убери служебные заметки (CLAUDE.md, SERVER.md, DEPLOY.md) из папки сайта: там адреса, пути и порядок деплоя.",
                           doc=f"{DOC}#internal-doc-in-public-dir")
            elif kind == "rc":
                self.r.add("rc-file-in-public-dir", "P1", evidence=f"{fi.name} в отдаваемой папке", **w,
                           fix="Убери .npmrc/.netrc из папки сайта: там бывают токены.", doc=f"{DOC}#rc-file-in-public-dir")
            elif kind == "htpasswd":
                self.r.add("htpasswd-in-public-dir", "P1", evidence=".htpasswd в отдаваемой папке", **w,
                           fix="Держи .htpasswd вне веб-корня.", doc=f"{DOC}#htpasswd-in-public-dir")
            elif kind == "log":
                self.r.add("log-in-public-dir", "P1", evidence=f"лог {fi.name} в отдаваемой папке", **w,
                           fix="Убери логи из папки сайта: в них адреса, токены и данные пользователей.", doc=f"{DOC}#log-in-public-dir")
            elif kind == "ds_store":
                self.r.add("ds-store-in-public-dir", "P2", evidence=".DS_Store раскрывает имена файлов", **w,
                           fix="Удали .DS_Store из папки сайта и добавь в .gitignore.", doc=f"{DOC}#ds-store-in-public-dir")
            elif kind == "map":
                key = served_root(fi.rel)
                cnt, ex = maps.get(key, (0, fi.rel))
                maps[key] = (cnt + 1, ex)
        for key, (cnt, ex) in sorted(maps.items()):
            self.r.add("source-map-in-public-dir", "P2", file=ex, evidence=f"{cnt} файлов .map в {key}/: исходники читаются в браузере",
                       fix="Выключи source maps в продакшен-сборке (productionBrowserSourceMaps: false, build.sourcemap: false) или не выкладывай .map.",
                       doc=f"{DOC}#source-map-in-public-dir")
        for rel, dl in special:
            if dl in VCS_DIRS:
                parts = [p.lower() for p in rel.split("/")]
                strong = any(p in ("public", "static", "_site", "public_html", "htdocs", "www") for p in parts)
                self.r.add("vcs-dir-in-public-dir", "P0" if strong else "P1", file=rel + "/",
                           evidence=f"{dl} в отдаваемой папке: скачивается вся история и исходники",
                           fix="Убери папку репозитория из веб-корня или закрой её на сервере (nginx: location ~ /\\.git { deny all; }).",
                           doc=f"{DOC}#vcs-dir-in-public-dir")
            else:
                self.r.add("claude-dir-in-public-dir", "P1", file=rel + "/", evidence=".claude в отдаваемой папке",
                           fix="Убери .claude из папки сайта: там настройки и разрешения агента.", doc=f"{DOC}#claude-dir-in-public-dir")

    def check_webroot(self, files):
        root = self.root
        if not (root / "index.html").is_file():
            return
        if any((root / m).exists() for m in ("package.json", "pyproject.toml", "requirements.txt", "manage.py", "go.mod")):
            return
        if (root / ".git").is_dir():
            self.r.add("git-dir-in-webroot", "INFO", file=".git/",
                       evidence="index.html в корне рядом с .git: если сервер отдаёт корень, /.git/config доступен",
                       fix="Проверь снаружи (scan_live) или закрой на сервере: location ~ /\\.git { deny all; }.",
                       doc=f"{DOC}#git-dir-in-webroot")
        for fi in files:
            if "/" in fi.rel or fi.served:
                continue
            kind = file_kind(fi.name)
            if kind in ("env", "db", "dump", "key", "internal_doc", "backup", "log", "htpasswd", "rc"):
                self.r.add("webroot-dangerous-file", "P1", file=fi.rel,
                           evidence=f"{fi.name} в корне, который похож на папку сайта (index.html без сборщика)",
                           fix="Вынеси служебные файлы из папки, которую отдаёт сервер, или закрой их правилами сервера.",
                           doc=f"{DOC}#webroot-dangerous-file")

    # ---- G: история git
    def scan_history(self, depth):
        cmd = [*GIT, "-C", str(self.root), "log", "--all", "-p", "-U0", "--no-color",
               "--no-ext-diff", "--no-textconv", "--no-show-signature", "--format=@@@SSC %h", f"-n{depth}", "--", "."]
        cmd += [f":(exclude,glob)**/{n}" for n in HISTORY_EXCLUDE]
        st = {"commit": None, "file": None, "in_hunk": False, "line": 0, "chunk": [], "size": 0, "commits": 0}
        seen_hist = set()
        found = []

        def flush():
            if st["chunk"] and st["file"] and st["commit"]:
                self._scan_hist_chunk(st["commit"], st["file"], st["chunk"], seen_hist, found)
            st["chunk"], st["size"] = [], 0

        def on_line(line):
            line = line.rstrip("\r\n")
            if line.startswith("@@@SSC "):
                flush()
                st["commit"] = line[7:].strip()
                st["commits"] += 1
                st["file"], st["in_hunk"] = None, False
            elif line.startswith("diff --git "):
                flush()
                st["file"], st["in_hunk"] = None, False
            elif not st["in_hunk"] and line.startswith("+++ "):
                path = line[4:]
                if path.startswith('"') and path.endswith('"'):
                    path = path[1:-1]
                st["file"] = None if path == "/dev/null" else (path[2:] if path.startswith("b/") else path)
            elif line.startswith("@@ "):
                m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", line)
                st["line"] = int(m.group(1)) if m else 0
                st["in_hunk"] = True
            elif st["in_hunk"] and line.startswith("+"):
                st["chunk"].append((st["line"], line[1:]))
                st["size"] += len(line)
                st["line"] += 1
                if st["size"] > HISTORY_CHUNK_CHARS:
                    flush()

        code, truncated, timed_out, err = run_stream(cmd, timeout=HISTORY_TIMEOUT, on_line=on_line)
        flush()
        self.r.metric("history_commits", st["commits"])
        if code == 127:
            self.r.note("не проверено: история git, потому что git не найден")
            return
        if timed_out:
            self.r.note(f"история git проверена частично: git log не уложился в {HISTORY_TIMEOUT} с, просмотрено коммитов: {st['commits']}")
        elif truncated:
            self.r.note(f"история git проверена частично: вывод больше {HISTORY_MAX_BYTES // 1_000_000} МБ, просмотрено коммитов: {st['commits']}")
        elif code not in (0, None) and st["commits"] == 0:
            self.r.note(f"не проверено: история git, потому что git log завершился с кодом {code}: {err.strip()[:160]}")
        if st["commits"] >= depth:
            self.r.note(f"история git: просмотрены последние {depth} коммитов (--history-depth), более старые не проверены")
        self.r.note("история git: lock-файлы (package-lock.json, yarn.lock и т.п.) не просматривались")

    def _scan_hist_chunk(self, commit, file, chunk, seen_hist, found):
        text = "\n".join(t for _ln, t in chunk)
        offs, acc = [], 0
        for _ln, t in chunk:
            offs.append(acc)
            acc += len(t) + 1
        for p, m in pattern_hits(self.patterns, text):
            value = m.group(0)
            j = self.judge(p, value, text, m.start(), m.end())
            if not j or j[0] in ("P2", "INFO"):
                continue  # в истории только P0/P1: учебные логины и тестовые ключи не стоят чистки истории
            cur = self.secret_values.get(value)
            if cur is not None:
                if "commit" not in cur:
                    cur["commit"] = commit
                    ev = cur.get("evidence", "") + f" (есть и в истории git, коммит {commit})"
                    cur["evidence"] = ev if len(ev) <= 160 else ev[:157] + "..."
                continue
            if value in seen_hist:
                continue
            seen_hist.add(value)
            idx = bisect.bisect_right(offs, m.start()) - 1
            lineno = chunk[idx][0] if idx >= 0 else None
            f = self.r.add("secret-in-git-history", j[0], file=file, line=lineno, commit=commit,
                           evidence=f"{p.get('name', p['id'])} ({p['id']}): {mask(value)}{j[1]}, коммит {commit}",
                           fix="Ключ остался в истории git: отзови его и выпусти новый; удаление файла не помогает (историю чистят git filter-repo, но отзыв обязателен).",
                           doc=f"{DOC}#secret-in-git-history")
            if f is not None:
                found.append(f)

    # ---- общий прогон
    def scan(self, files, special, changed_mode=False):
        args = self.args
        only = {fi.rel for fi in files} | {fi.rel.lower() for fi in files} if changed_mode else None
        if self.git.is_repo:
            self.check_tracked(only=only)
            self.check_gitignore(files, project_wide=not changed_mode)
        self.check_served(files, special)
        if not changed_mode:
            self.check_webroot(files)
            self.server_env = self.load_server_env(files)
        for fi in files:
            name_low = fi.name.lower()
            ext = name_low.rsplit(".", 1)[1] if "." in name_low.lstrip(".") else ""
            if fi.bundle:
                if ext not in BUNDLE_EXTS and not env_kind(fi.name):
                    continue
                limit = BUNDLE_MAX_BYTES
            elif fi.build:
                if not args.include_build or not is_candidate(fi.name):
                    continue
                limit = BUNDLE_MAX_BYTES
            else:
                if not is_candidate(fi.name):
                    continue
                limit = MAX_FILE_BYTES
            if fi.size > limit:
                self.too_big.append(fi.rel)
                continue
            text = read_text(fi.path)
            if "\x00" in text[:4096]:
                self.binary_skipped.append(fi.rel)
                continue
            self.files_scanned += 1
            if fi.bundle or fi.build:
                if fi.bundle:
                    self.bundle_scanned += 1
                self.scan_secrets(fi, text, "bundle")
                if fi.bundle:
                    self.scan_bundle_values(fi, text)
                if args.include_build:
                    if len(text) > 5000 and len(text) / (text.count("\n") + 1) > 1000:
                        self.minified_skipped += 1
                    else:
                        self.apply_rules_to(fi, text)
                continue
            self.scan_secrets(fi, text, "source")
            if env_kind(fi.name):
                self.scan_env_public(fi, text)
            else:
                self.scan_public_names_in_code(fi, text)
            self.apply_rules_to(fi, text)
        if not changed_mode:
            if args.no_history:
                self.r.metric("history_commits", 0)
                self.r.note("не проверено: история git, потому что указан флаг --no-history")
            elif not self.git.is_repo:
                self.r.metric("history_commits", 0)
                self.r.note(f"не проверено: история git, потому что {self.git.error or 'это не git-репозиторий'}")
            else:
                self.scan_history(args.history_depth)
        else:
            self.r.metric("history_commits", 0)
        self.finish_notes(files, changed_mode)

    def finish_notes(self, files, changed_mode):
        r = self.r
        r.metric("files_scanned", self.files_scanned)
        r.metric("rules_loaded", len(self.rules))
        r.metric("bundle_files_scanned", self.bundle_scanned)
        r.metric("server_env_values_compared", len(self.server_env or {}))
        r.metric("suppressed", self.suppressed_count)
        if not self.git.is_repo:
            r.note(f"не проверено: файлы под git и .gitignore (проверки B, C), потому что {self.git.error or 'это не git-репозиторий'}")
        if changed_mode:
            r.note("режим --changed-only: сравнение сборки с .env (E) и история git (G) не проверялись, .gitignore проверен только для указанных файлов")
        elif self.server_env is None:
            r.note("сборки нет: сверка сборки с .env не выполнена; собрать проект можно только с согласия автора (папки сборки .next/static, dist, out, build, .output/public не найдены)")
        elif not self.env_sources:
            r.note("сборка есть, но .env, .env.local, .env.production не найдены: значения серверных переменных со сборкой не сравнивались (шаблоны секретов в сборке проверены)")
        else:
            stamp = ""
            try:
                mt = max(fi.path.stat().st_mtime for fi in files if fi.bundle)
                stamp = time.strftime(" (файлы сборки от %Y-%m-%d %H:%M)", time.localtime(mt))
            except (ValueError, OSError):
                pass
            r.note(f"сборка сверена с {', '.join(self.env_sources)}: {len(self.server_env)} серверных значений{stamp}; если сборка старая, сверка неполная: пересобрать проект можно только с согласия автора")
        if self.ignored_with_secrets:
            ex = ", ".join(self.ignored_with_secrets[:5])
            r.note(f"секреты в {len(self.ignored_with_secrets)} файлах вне git и в .gitignore не считаются находкой (это правильное место): {ex}")
        if self.too_big:
            ex = ", ".join(self.too_big[:5])
            r.note(f"не проверено: {len(self.too_big)} файлов больше лимита ({MAX_FILE_BYTES // 1_000_000} МБ для исходников, {BUNDLE_MAX_BYTES // 1_000_000} МБ для сборки): {ex}")
        if self.binary_skipped:
            ex = ", ".join(self.binary_skipped[:5])
            r.note(f"не проверено: {len(self.binary_skipped)} файлов с текстовым расширением оказались двоичными: {ex}")
        if self.minified_skipped:
            r.note(f"--include-build: правила кода не прогонялись по {self.minified_skipped} минифицированным файлам сборки (там только поиск секретов)")
        for rid, rel in self.overflow[:10]:
            r.note(f"правило {rid}: в {rel} больше {MAX_PER_RULE_FILE} совпадений, показаны первые {MAX_PER_RULE_FILE}")
        many = [v for v, n in self.bundle_hits.items() if n > 3]
        if many:
            r.note(f"{len(many)} серверных значений найдены больше чем в 3 файлах сборки, показаны первые 3")


# ---------------------------------------------------------------- CLI

def build_parser():
    ap = ArgumentParser(prog="scan_code.py",
                        description="Проверка исходников сайта на утечки секретов и опасный код (только чтение).")
    ap.add_argument("project", nargs="?", help="папка проекта")
    ap.add_argument("--json", action="store_true", help="печать JSON-отчёта")
    ap.add_argument("--out", metavar="FILE", help="сохранить JSON-отчёт в файл")
    ap.add_argument("--no-history", action="store_true", help="не смотреть историю git")
    ap.add_argument("--history-depth", type=int, default=300, metavar="N", help="сколько коммитов смотреть (300)")
    ap.add_argument("--include-build", action="store_true", help="правила кода и по папкам сборки")
    ap.add_argument("--changed-only", nargs="+", metavar="FILE", help="проверить только эти файлы")
    ap.add_argument("--rules", metavar="FILE", help="свой файл правил вместо data/code_rules.json")
    ap.add_argument("--list-rules", action="store_true",
                    help="показать все правила (встроенные и из файла правил) и выйти; с --json печатает JSON для каталога rules.md")
    return ap


def rules_catalog(rules):
    """Все правила для каталога rules.md: встроенные проверки и правила кода."""
    out = []
    for rid, b in BUILTIN_RULES.items():
        item = {"id": rid, "level": b["level"], "title": b["title"], "refs": b["refs"], "fix": b["fix"],
                "doc": doc_for(rid), "kind": "builtin"}
        if b.get("levels"):
            item["levels"] = b["levels"]
        out.append(item)
    for r in rules:
        out.append({"id": r.id, "level": r.level, "title": r.title, "refs": r.refs, "fix": r.fix, "doc": r.doc,
                    "kind": "code"})
    return out


def list_rules(rules_path, as_json):
    try:
        rules, errors = load_rules(rules_path)
    except Exception as e:  # noqa: BLE001
        print(f"не читается файл правил {rules_path}: {e}", file=sys.stderr)
        return 3
    cat = rules_catalog(rules)
    if as_json:
        print(json.dumps({"tool": TOOL, "rules": cat, "errors": errors}, ensure_ascii=False, indent=1))
    else:
        for r in cat:
            refs = ", ".join(r["refs"]) or "-"
            print(f"{r['level']:<4} {r['id']:<36} {r['title']}  [{refs}]")
        for e in errors:
            print(f"ошибка: {e}")
    return 3 if errors else 0


def resolve_changed(root, items, report):
    files = []
    for it in items:
        p = Path(it)
        if not p.is_absolute():
            p = (root / it) if (root / it).exists() else (Path.cwd() / it)
        try:
            p = p.resolve()
            rel = p.relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            report.note(f"не проверено: {it}, потому что файл вне папки проекта")
            continue
        if not p.is_file():
            report.note(f"не проверено: {it}, потому что файла нет")
            continue
        files.append(FileInfo(p, rel, p.stat().st_size))
    return files


def main(argv=None):
    setup_utf8()
    ap = build_parser()
    args = ap.parse_args(argv)
    t0 = time.time()
    rules_path = Path(args.rules) if args.rules else skill_root() / "data" / "code_rules.json"

    if args.list_rules:
        return list_rules(rules_path, args.json)
    if not args.project:
        ap.error("нужна папка проекта")
    if args.history_depth < 1:
        ap.error("--history-depth должен быть >= 1")

    target = Path(args.project)
    report = Report(TOOL, target)
    if not target.exists():
        report.fail(f"нет такой папки: {target}")
        report.finish(as_json=args.json, out=args.out)
    changed = list(args.changed_only or [])
    if target.is_file():
        root = find_project_root(target)
        changed = [str(target.resolve())] + changed
    else:
        root = target.resolve()
    report.target = str(root)

    try:
        load_patterns()
    except Exception as e:  # noqa: BLE001
        report.fail(f"не читается data/secret_patterns.json: {e}")
        report.finish(as_json=args.json, out=args.out)
    try:
        rules, errors = load_rules(rules_path)
    except Exception as e:  # noqa: BLE001
        report.fail(f"не читается файл правил {rules_path}: {e}")
        report.finish(as_json=args.json, out=args.out)
    for e in errors:
        report.note(f"правило пропущено: {e}")

    sc = Scanner(root, args, report, rules)
    if not sc.git.available:
        report.note("git не найден: проверки B, C и G (файлы под git, .gitignore, история) не выполнялись")
    if changed:
        files = resolve_changed(root, changed, report)
        special = []
        sc.scan(files, special, changed_mode=True)
    else:
        files, special, unreadable = walk_project(root, args.include_build)
        if unreadable:
            report.note(f"не проверено: {len(unreadable)} папок не открылись (нет прав): {', '.join(map(str, unreadable[:3]))}")
        sc.scan(files, special)
    if args.out:
        try:
            Path(args.out).resolve().relative_to(root)
            report.note("отчёт сохранён внутри проекта: не коммить его (или положи вне папки)")
        except ValueError:
            pass
    report.metric("duration_s", round(time.time() - t0, 2))
    report.finish(as_json=args.json, out=args.out)


if __name__ == "__main__":
    sys.exit(main())
