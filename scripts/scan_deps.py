# -*- coding: utf-8 -*-
"""scan_deps.py - проверка зависимостей сайта: известные уязвимости и вредоносные версии, выдуманные
нейросетью и подозрительные пакеты, скрипты установки, закрепление версий, GitHub Actions и образы Docker.

Только чтение: в папке проекта ничего не создаётся и не меняется, пакеты не ставятся. Отчёт печатается
текстом, а с --json или --out FILE сохраняется в JSON (общий формат навыка, см. _common.Report).

Запуск:
    python scan_deps.py D:/my-site
    python scan_deps.py D:/my-site --offline              # без сети: только data/known_vulns.json
    python scan_deps.py D:/my-site --json --out C:/tmp/deps.json
    python scan_deps.py . --no-registry --prod-only

Флаги:
    --offline         без сети: OSV и реестры не опрашиваются, уязвимости только из data/known_vulns.json
    --no-osv          не запрашивать api.osv.dev (known_vulns.json всё равно проверяется)
    --no-registry     не проверять прямые зависимости в реестрах npm и PyPI (существование, возраст, скачивания)
    --prod-only       уязвимости и реестр только для прод-зависимостей (скрипты установки проверяются у всех,
                      потому что npm install запускает их и для dev-зависимостей)
    --time-limit N    общий лимит времени на сетевые запросы, секунды (по умолчанию 120)
    --json            напечатать JSON-отчёт
    --out FILE        сохранить JSON-отчёт в файл

Код выхода: 0 нет P0, 1 есть P0, 3 проверку выполнить нельзя (нет папки, ошибка аргументов).

Что читается: package.json, package-lock.json (v1, v2, v3), npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock
(v1 и Berry), bun.lock, node_modules/<пакет>/package.json (если lock-файла нет), requirements*.txt и файлы из -r/-c,
pyproject.toml (PEP 621, PEP 735, uv, Poetry), uv.lock, poetry.lock, pdm.lock, Pipfile, Pipfile.lock,
.github/workflows/*.yml, .github/**/action.yml, Dockerfile*, *.Dockerfile, Containerfile, compose-файлы, .nvmrc, .node-version,
.npmrc (приватные scope не отправляются в публичный реестр, ignore-scripts=true понижает install-script до INFO).
Сеть: api.osv.dev, registry.npmjs.org, api.npmjs.org, pypi.org (таймаут 10 с, User-Agent site-security-audit).
Если установлены osv-scanner или pip-audit, их результаты добавляются к своим запросам OSV.

Правила (id, уровень, что ловит):
    malicious-package         P0       версия пакета помечена как вредоносная (OSV MAL-*, захваты аккаунтов npm)
    vulnerable-dependency     P0-INFO  известная уязвимость точной версии: CRITICAL или CVSS>=9 у прод-зависимости P0
                                       (у dev P1), HIGH P1, MODERATE P2, LOW INFO; одна находка на пакет и версию
    vulnerable-range          P2/INFO  lock-файла нет, а диапазон из package.json/pyproject допускает уязвимую версию
    no-lockfile               P1       у package.json с зависимостями нет lock-файла (сборки невоспроизводимы)
    lockfile-out-of-sync      P2       зависимость из package.json отсутствует в lock-файле
    lockfile-untracked        P2       lock-файл есть, но не добавлен в git (package.json в git есть)
    insecure-registry-url     P1/P2    пакеты, индекс или реестр в .npmrc по http:// (P1), --trusted-host (P2)
    pip-extra-index-url       P2       --extra-index-url: риск подмены приватного пакета публичным (dependency confusion)
    unpinned-deps             P2       Python-зависимости без == и без lock-файла
    package-not-found         P1       прямой зависимости нет в реестре: выдумана нейросетью (slopsquatting) или приватная
    package-too-new           P1       пакет в реестре моложе 90 дней
    package-low-downloads     P2       меньше 200 скачиваний npm за неделю
    possible-typosquat        P1       имя на расстоянии 1-2 правки от популярного пакета (опечатка, тайпсквоттинг)
    fresh-version             P2       точная версия прямой зависимости (npm из lock, PyPI из ==) опубликована в реестре
                                       меньше 7 суток назад (карантин, только онлайн)
    install-script            P2/INFO  пакет со скриптом установки (hasInstallScript, requiresBuild) не из белого списка
                                       (INFO, если в .npmrc ignore-scripts=true)
    install-script-allowed    INFO     скрипты установки у пакетов из data/install_script_allowlist.json
    action-not-pinned         P2/INFO  uses: owner/repo@тег или ветка вместо 40-символьного SHA (actions/*, github/*: INFO)
    action-docker-unpinned    P2       uses: docker://образ без @sha256
    base-image-unpinned       P2       FROM или image: без тега или с :latest
    framework-outdated        P2       мажорная версия next ниже 15, react ниже 18
    node-engine-outdated      P2/INFO  engines.node допускает Node ниже 20 (P2), Node 20 или нечётную ветку (INFO)
    runtime-outdated          P2/INFO  .nvmrc, .node-version или образ node ниже 20, образ python ниже 3.10

Подавление находки в файлах с комментариями (requirements, Dockerfile, YAML): на той же или предыдущей строке
`# security-ok: <rule-id>: причина`. В JSON (package.json, lock-файлы) комментариев нет, такие находки не подавляются.

Метрики: packages_total, direct_deps, osv_queries, vulns_found, manifests, lockfiles, registry_checked, suppressed.
"""
import concurrent.futures
import datetime as dt
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (Report, ArgumentParser, setup_utf8, read_text, rel, line_of, suppressed,  # noqa: E402
                     run, which, git_tracked, load_data, SKIP_DIRS, BUILD_DIRS, LEVELS)

TOOL = "scan_deps"
DOC = "rules.md#"
UA = "site-security-audit"
NET_TIMEOUT = 10
MAX_JSON = 8_000_000
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
NPM_REG = "https://registry.npmjs.org/"
NPM_DL = "https://api.npmjs.org/downloads/point/last-week/"
PYPI_JSON = "https://pypi.org/pypi/{}/json"
# Одна политика возраста для сканера и справочников: новый пакет моложе 90 дней ставится только
# с причиной, которую подтвердил автор; свежую версию ждут 7 суток (как min-release-age=7).
NEW_PACKAGE_DAYS = 90
KNOWN_VULNS_STALE_DAYS = 30  # офлайн-список старше этого предупреждает в отчёте
LOW_DOWNLOADS = 200
POPULAR_DOWNLOADS = 10_000      # столько скачиваний в неделю снимают подозрение в тайпсквоттинге
ESTABLISHED_DOWNLOADS = 50_000  # столько скачиваний: полную карточку пакета не качаем, он давно известен
MAX_OSV_DETAILS = 800
WORKERS = 8

LOCK_NAMES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
PY_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")
DEV_GROUPS = {"dev", "develop", "development", "test", "tests", "testing", "lint", "linting", "docs", "doc",
              "typing", "types", "mypy", "ci", "qa"}
DEV_FILE_RE = re.compile(r"(^|[-_./])(dev|develop|test|tests|testing|lint|docs?|ci|qa)([-_.]|$)")
NODE_CODENAMES = {"argon": 4, "boron": 6, "carbon": 8, "dubnium": 10, "erbium": 12, "fermium": 14, "gallium": 16,
                  "hydrogen": 18, "iron": 20, "jod": 22, "krypton": 24}
NODE_EOL = {16: "2023-09-11", 18: "2025-04-30", 20: "2026-04-30", 21: "2024-06-01", 23: "2025-06-01", 25: "2026-06-01"}
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
LEVEL_RANK = {lv: i for i, lv in enumerate(reversed(LEVELS))}  # INFO 0 ... P0 3

FRESH_VERSION_DAYS = 7  # карантин: версия из lock опубликована в реестре меньше N суток назад

# Каталог правил scan_deps: id -> уровень (основной), русское название, refs (пункты
# справочника references/threats/*.md), fix. Печатается через --list-rules, rules.md собирает gen_rules_md.py.
RULES = [
    ("malicious-package", "P0", "Версия пакета помечена как вредоносная (OSV MAL-*)", ["SUP-20", "SUP-06", "AI-17"],
     "удали пакет, поставь чистую версию, с другого компьютера смени все токены, пароли и ключи с этой машины и из CI"),
    ("vulnerable-dependency", "P1", "Известная уязвимость в точной версии пакета", ["SUP-01", "INJ-28", "SUP-04"],
     "обнови пакет до исправленной версии (у прод-зависимости CRITICAL/CVSS>=9 это P0)"),
    ("vulnerable-range", "P2", "Диапазон из манифеста допускает уязвимую версию (нет lock-файла)", ["SUP-09", "SUP-01"],
     "закоммить lock-файл, чтобы знать точную версию, и обнови пакет"),
    ("no-lockfile", "P1", "У package.json с зависимостями нет lock-файла", ["SUP-09"],
     "выполни npm install и закоммить package-lock.json, на сервере ставь через npm ci"),
    ("lockfile-out-of-sync", "P2", "Зависимость из package.json отсутствует в lock-файле", ["SUP-09"],
     "выполни установку и закоммить обновлённый lock-файл"),
    ("lockfile-untracked", "P2", "lock-файл есть, но не добавлен в git", ["SUP-09"],
     "закоммить lock-файл: без него сервер и CI ставят другие версии"),
    ("insecure-registry-url", "P1", "Реестр или индекс пакетов по http:// (без TLS)", ["SUP-10"],
     "используй реестр по https://"),
    ("pip-extra-index-url", "P2", "--extra-index-url: риск подмены приватного пакета публичным", ["SUP-10"],
     "используй один --index-url с прокси или uv с index-strategy first-index"),
    ("unpinned-deps", "P2", "Python-зависимости без точной версии и без lock-файла", ["SUP-09", "AI-17"],
     "зафиксируй версии lock-файлом (uv lock или poetry lock) и закоммить его"),
    ("package-not-found", "P1", "Прямой зависимости нет в реестре (slopsquatting или приватный пакет)", ["SUP-05", "AI-17"],
     "проверь имя: нейросети выдумывают пакеты; для приватного убедись, что он ставится из своего реестра"),
    ("package-too-new", "P1", "Пакет опубликован в реестре меньше 90 дней назад", ["SUP-08"],
     "проверь автора, репозиторий и код нового пакета или замени известным аналогом"),
    ("package-low-downloads", "P2", "Меньше 200 скачиваний npm за неделю", ["SUP-06", "SUP-26"],
     "проверь репозиторий, автора и install-скрипты, при сомнении возьми популярный аналог"),
    ("possible-typosquat", "P1", "Имя на расстоянии 1-2 правки от популярного пакета (тайпсквоттинг)", ["SUP-06"],
     "проверь, что нужен именно этот пакет, а не популярный с похожим именем"),
    ("install-script", "P2", "Пакет со скриптом установки не из белого списка", ["SUP-07"],
     "проверь, зачем пакету install-скрипт; ставь через npm ci --ignore-scripts, нужные сборки запускай явно"),
    ("install-script-allowed", "INFO", "Скрипты установки у известных пакетов из белого списка", ["SUP-07"],
     "это ожидаемо (нативные модули), но с ignore-scripts их надо запускать явно"),
    ("fresh-version", "P2", "Точная версия зависимости опубликована в реестре меньше 7 суток назад (карантин)", ["SUP-08"],
     "подожди несколько дней перед обновлением: свежие версии чаще оказываются взломанными (захват аккаунта "
     "сопровождающего); карантин: min-release-age=7 в .npmrc, exclude-newer = \"7 days\" в [tool.uv]"),
    ("action-not-pinned", "P2", "GitHub Action подключён по тегу или ветке, а не по SHA", ["SUP-13", "INF-29"],
     "закрепи действие на полном SHA коммита (uses: owner/repo@<40 символов>)"),
    ("action-docker-unpinned", "P2", "uses: docker://образ без @sha256", ["SUP-13", "SUP-17"],
     "укажи образ с digest: docker://образ@sha256:..."),
    ("base-image-unpinned", "P2", "Базовый образ Docker без тега или с :latest", ["SUP-17"],
     "укажи конкретный тег и лучше digest (node:22-alpine@sha256:...)"),
    ("framework-outdated", "P2", "Устаревшая мажорная версия next или react", ["SUP-01", "INJ-28", "DOS-06"],
     "обнови Next.js или React: старые ветки не получают исправлений безопасности"),
    ("node-engine-outdated", "P2", "engines.node допускает Node ниже 20", ["SUP-26"],
     "подними минимальную версию Node в engines до LTS (22 или 24)"),
    ("runtime-outdated", "P2", "Node или Python в .nvmrc/Dockerfile ниже поддерживаемой версии", ["SUP-26", "SUP-17", "SUP-27"],
     "перейди на поддерживаемую версию (Node 22/24, Python 3.12+)"),
]


def print_rules(as_json):
    """Каталог правил scan_deps для сборки rules.md: id, level, title, refs, fix, doc."""
    cat = [{"id": r[0], "level": r[1], "title": r[2], "refs": list(r[3]), "fix": r[4], "doc": DOC + r[0]}
           for r in RULES]
    if as_json:
        print(json.dumps({"tool": TOOL, "rules": cat}, ensure_ascii=False, indent=1))
    else:
        for r in cat:
            print(f"{r['level']:<4} {r['id']:<24} {r['title']}  [{', '.join(r['refs'])}]")


# ---------------------------------------------------------------------------------------------------------------
# Версии: semver для npm, упрощённый PEP 440 для PyPI

_SEMVER_RE = re.compile(r"^\s*[v=]*\s*(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
                        r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\s*$")
_PEP440_RE = re.compile(r"""^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)
    (?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?
    (?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?
    (?:[-_.]?(dev)[-_.]?(\d*))?
    (?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\s*$""", re.I | re.X)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def semver_key(v):
    """Ключ сравнения semver: 1.2.3-beta.1 < 1.2.3; числовые части пререлиза меньше буквенных."""
    m = _SEMVER_RE.match(str(v))
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2)) if m.group(2) and m.group(2).isdigit() else 0
    patch = int(m.group(3)) if m.group(3) and m.group(3).isdigit() else 0
    pre = m.group(4)
    if pre:
        ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
        return (major, minor, patch, 0, ids)
    return (major, minor, patch, 1, ())


def pep440_key(v):
    """Ключ сравнения PEP 440 (эпоха, релиз без хвостовых нулей, pre, post, dev; локальная часть игнорируется)."""
    m = _PEP440_RE.match(str(v))
    if not m:
        return None
    epoch = int(m.group(1) or 0)
    release = [int(x) for x in m.group(2).split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    post_present = m.group(5) is not None or m.group(6) is not None
    post_n = int(m.group(5)) if m.group(5) is not None else (int(m.group(7) or 0) if m.group(6) else -1)
    dev_present = m.group(8) is not None
    dev_n = int(m.group(9) or 0) if dev_present else float("inf")
    if m.group(3):
        pre_k = (_PRE_RANK[m.group(3).lower()], int(m.group(4) or 0))
    elif dev_present and not post_present:
        pre_k = (-1, 0)
    else:
        pre_k = (9, 0)
    return (epoch, tuple(release), pre_k, post_n, dev_n)


def vkey(v, eco):
    return semver_key(v) if eco == "npm" else pep440_key(v)


def vcmp(a, b, eco):
    """-1, 0, 1 или None, если версию не разобрать."""
    ka, kb = vkey(a, eco), vkey(b, eco)
    if ka is None or kb is None:
        return None
    return (ka > kb) - (ka < kb)


_CMP_RE = re.compile(r"^(>=|<=|>|<|===|==|=|!=)?\s*(\S+)$")


def in_range(version, rng, eco):
    """Попадает ли версия в диапазон вида '>=15.0.0 <15.2.3' (все условия через пробел должны выполняться)."""
    k = vkey(version, eco)
    if k is None:
        return False
    rng = re.sub(r"(>=|<=|===|==|!=|>|<|=)\s+", r"\1", rng.replace(",", " "))
    parts = rng.split()
    if not parts:
        return False
    for part in parts:
        m = _CMP_RE.match(part)
        if not m:
            return False
        op, bound = m.group(1) or "=", m.group(2)
        bk = vkey(bound, eco)
        if bk is None:
            return False
        ok = {"=": k == bk, "==": k == bk, "===": k == bk, "!=": k != bk, ">=": k >= bk, "<=": k <= bk,
              ">": k > bk, "<": k < bk}[op]
        if not ok:
            return False
    return True


def npm_spec_info(spec):
    """Диапазон из package.json: (точная версия или None, нижняя граница или None)."""
    s = (spec or "").strip()
    if not s or s in ("*", "x", "X", "latest", "next", "canary", "beta"):
        return None, None
    if re.fullmatch(r"=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", s):
        v = s.lstrip("=v")
        return v, v
    lows = []
    for alt in s.split("||"):
        alt = alt.strip()
        if " - " in alt:
            alt = alt.split(" - ")[0].strip()
        m = re.match(r"^(>=|>|=|\^|~>?|<=|<)?\s*v?(\d+(?:\.(?:\d+|[xX*]))?(?:\.(?:\d+|[xX*]))?(?:-[0-9A-Za-z.-]+)?)", alt)
        if not m:
            continue
        op, ver = m.group(1) or "", m.group(2)
        if op in ("<", "<="):
            continue
        parts = re.split(r"\.", ver.split("-")[0])
        parts = [p if p.isdigit() else "0" for p in parts] + ["0"] * (3 - len(parts))
        low = ".".join(parts[:3])
        if "-" in ver and op != ">":
            low += "-" + ver.split("-", 1)[1]
        lows.append(low)
    lows = [x for x in lows if semver_key(x) is not None]
    if not lows:
        return None, None
    return None, min(lows, key=semver_key)


def is_suppressed(text, pos, rule):
    """Обёртка над _common.suppressed: та не находит комментарий с причиной на предыдущей строке
    (в её регулярном выражении $ без re.M), поэтому текущая и предыдущая строки проверяются ещё и по отдельности."""
    ok, reason = suppressed(text, pos, rule)
    if ok:
        return ok, reason
    nl = "\n"
    ls = text.rfind(nl, 0, pos) + 1
    le = text.find(nl, pos)
    cur = text[ls:len(text) if le < 0 else le]
    prev = ""
    if ls > 0:
        ps = text.rfind(nl, 0, ls - 1) + 1
        prev = text[ps:ls - 1]
    for chunk in (cur, prev):
        ok, reason = suppressed(chunk, 0, rule)
        if ok:
            return ok, reason
    return False, None


def norm_py(name):
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def norm_name(name, eco):
    return norm_py(name) if eco == "PyPI" else str(name).lower()


def osa_distance(a, b, maxd=2):
    """Расстояние Левенштейна с перестановкой соседних символов (optimal string alignment), с отсечкой."""
    la, lb = len(a), len(b)
    if abs(la - lb) > maxd:
        return maxd + 1
    prev2 = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        rowmin = i
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                v = min(v, prev2[j - 2] + 1)
            cur[j] = v
            rowmin = min(rowmin, v)
        if rowmin > maxd:
            return maxd + 1
        prev2, prev = prev, cur
    return prev[lb]


# ---------------------------------------------------------------------------------------------------------------
# CVSS 3.x: базовая оценка по вектору (OSV отдаёт вектор, а не число)

_CVSS3_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x):
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (i // 10000 + 1) / 10.0


def cvss3_score(vector):
    """Базовая оценка CVSS 3.0/3.1 или None."""
    try:
        parts = dict(p.split(":", 1) for p in str(vector).split("/")[1:])
        if not str(vector).startswith("CVSS:3"):
            return None
        scope_changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[parts["PR"]]
        c, i, a = (_CVSS3_W["CIA"][parts[k]] for k in ("C", "I", "A"))
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        expl = 8.22 * _CVSS3_W["AV"][parts["AV"]] * _CVSS3_W["AC"][parts["AC"]] * pr * _CVSS3_W["UI"][parts["UI"]]
        if impact <= 0:
            return 0.0
        if scope_changed:
            return _roundup(min(1.08 * (impact + expl), 10))
        return _roundup(min(impact + expl, 10))
    except (KeyError, ValueError, IndexError):
        return None


def severity_from_score(score):
    if score is None:
        return "UNKNOWN"
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MODERATE"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def vuln_level(sev, cvss, dev):
    """Уровень находки по уязвимости: CRITICAL или CVSS>=9 у прод P0 (у dev P1), HIGH P1, MODERATE P2, LOW INFO."""
    sev = (sev or "UNKNOWN").upper()
    if sev == "CRITICAL" or (cvss is not None and cvss >= 9):
        return "P1" if dev else "P0"
    if sev == "HIGH":
        return "P1"
    if sev in ("MODERATE", "MEDIUM"):
        return "P2"
    if sev == "LOW":
        return "INFO"
    return "P2"


def max_level(levels):
    levels = list(levels)
    return max(levels, key=lambda lv: LEVEL_RANK[lv]) if levels else "INFO"


# ---------------------------------------------------------------------------------------------------------------
# TOML: tomllib (3.11+), tomli или копия tomli внутри pip (Python 3.10)

def toml_loads(text):
    for modname in ("tomllib", "tomli", "pip._vendor.tomli"):
        try:
            mod = __import__(modname, fromlist=["loads"])
            return mod.loads(text)
        except ImportError:
            continue
    raise ImportError("нет tomllib: нужен Python 3.11+ или pip")


# ---------------------------------------------------------------------------------------------------------------
# Разбор lock-файлов и манифестов (функции без побочных эффектов, их проверяют тесты)

def _pkg(eco, name, version, dev=None, direct=False, file=None, needle=None, exact=True, spec=None,
         install_script=False, resolved=None, optional=False):
    return {"eco": eco, "name": name, "version": version, "dev": dev, "direct": direct, "file": file,
            "needle": needle, "exact": exact, "spec": spec, "install_script": install_script,
            "resolved": resolved, "optional": optional}


def parse_package_lock(text):
    """package-lock.json / npm-shrinkwrap.json v1, v2, v3.
    Возвращает dict: version, entries (список пакетов), keys (все ключи packages), root (запись "")."""
    data = json.loads(text)
    lv = data.get("lockfileVersion", 1)
    entries, keys = [], set()
    root = {}
    packages = data.get("packages")
    if isinstance(packages, dict) and lv >= 2:
        for key, e in packages.items():
            keys.add(key)
            if not isinstance(e, dict):
                continue
            if key == "":
                root = e
                continue
            if "node_modules/" not in key or e.get("link"):
                continue
            name = e.get("name") or key.rsplit("node_modules/", 1)[1]
            ver = e.get("version")
            if not ver:
                continue
            entries.append(_pkg("npm", name, ver, dev=bool(e.get("dev")), needle=f'"{key}"',
                                install_script=bool(e.get("hasInstallScript")), resolved=e.get("resolved"),
                                optional=bool(e.get("optional"))))
    else:
        def walk(deps, prefix):
            for name, e in (deps or {}).items():
                if not isinstance(e, dict):
                    continue
                ver = e.get("version", "")
                if ver and not re.match(r"^(file|link|git|github|http)", ver):
                    entries.append(_pkg("npm", name, ver, dev=bool(e.get("dev")), needle=f'"{name}"',
                                        resolved=e.get("resolved"), optional=bool(e.get("optional"))))
                keys.add(prefix + "node_modules/" + name)
                walk(e.get("dependencies"), prefix + "node_modules/" + name + "/")
        walk(data.get("dependencies"), "")
    return {"version": lv, "entries": entries, "keys": keys, "root": root}


def _pnpm_key(raw):
    s = raw.strip().strip("'\"")
    if s.endswith(":"):
        s = s[:-1].strip().strip("'\"")
    s = s.lstrip("/")
    s = re.sub(r"\(.*$", "", s)
    if re.match(r"^(@[^/]+/)?[^/@]+/\d", s):          # pnpm v5: /name/1.2.3_peer
        name, _, ver = s.rpartition("/")
        ver = ver.split("_")[0]
    else:
        at = s.rfind("@")
        if at <= 0:
            return None, None
        name, ver = s[:at], s[at + 1:]
    if not re.match(r"^\d", ver or ""):
        return None, None
    return name, ver


def parse_pnpm_lock(text):
    """pnpm-lock.yaml v5-v9 (разбор по строкам, без YAML-библиотеки)."""
    entries = {}
    section = None
    cur = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            section = line.split(":")[0].strip()
            cur = None
            continue
        if section not in ("packages", "snapshots"):
            continue
        if re.match(r"^  \S", line):
            name, ver = _pnpm_key(line)
            cur = None
            if name:
                k = (name, ver)
                cur = entries.get(k)
                if cur is None:
                    cur = _pkg("npm", name, ver, dev=None, needle=f"{name}@{ver}")
                    cur["needle_alt"] = f"/{name}/{ver}"
                    entries[k] = cur
            continue
        if cur is not None and re.match(r"^    \S", line):
            s = line.strip()
            if s == "dev: true":
                cur["dev"] = True if cur["dev"] is None else cur["dev"]
            elif s == "dev: false":
                cur["dev"] = False
            elif s == "requiresBuild: true":
                cur["install_script"] = True
            elif s.startswith("resolution:") and "tarball:" in s:
                m = re.search(r"tarball:\s*([^,}\s]+)", s)
                if m:
                    cur["resolved"] = m.group(1)
    return list(entries.values())


def _yarn_name(spec):
    s = spec.strip().strip('"').strip("'")
    at = s.find("@", 1)
    if at <= 0:
        return None
    name, rest = s[:at], s[at + 1:]
    if rest.startswith(("workspace:", "link:", "portal:", "file:", "patch:", "exec:")):
        return None
    if rest.startswith("npm:"):
        real = rest[4:]
        at2 = real.rfind("@")
        if at2 > 0:
            name = real[:at2]
    return name


def parse_yarn_lock(text):
    """yarn.lock: классический v1 и Berry (v2+)."""
    entries = {}
    cur_name = None
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line.startswith(" "):
            cur_name = None
            if line.rstrip().endswith(":") and not line.startswith("__metadata"):
                first = line.rstrip()[:-1].split(",")[0]
                cur_name = _yarn_name(first)
            continue
        if cur_name:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m:
                ver = m.group(1)
                if re.match(r"^\d", ver):
                    entries[(cur_name, ver)] = _pkg("npm", cur_name, ver, dev=None, needle=f"{cur_name}@")
                cur_name = None
    return list(entries.values())


def parse_bun_lock(text):
    """bun.lock (текстовый JSONC с висячими запятыми)."""
    cleaned = re.sub(r",(\s*[}\]])", r"\1", text)
    data = json.loads(cleaned)
    entries = {}
    for _, val in (data.get("packages") or {}).items():
        if not isinstance(val, list) or not val or not isinstance(val[0], str):
            continue
        ident = val[0]
        at = ident.rfind("@")
        if at <= 0:
            continue
        name, ver = ident[:at], ident[at + 1:]
        if not re.match(r"^\d", ver):
            continue
        entries[(name, ver)] = _pkg("npm", name, ver, dev=None, needle=f'"{ident}"')
    return list(entries.values())


def parse_toml_lock(text, kind):
    """uv.lock, poetry.lock, pdm.lock: блоки [[package]] с name и version (разбор по строкам)."""
    out = []
    cur = None
    mode = None
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s == "[[package]]":
            cur = {"name": None, "version": None, "dev": None, "skip": False, "url": None, "line": i}
            out.append(cur)
            mode = "head"
            continue
        if s.startswith("["):
            mode = "source" if s == "[package.source]" else None
            continue
        if cur is None or mode is None:
            continue
        if mode == "head":
            m = re.match(r'^(name|version|category)\s*=\s*"([^"]*)"', s)
            if m:
                if m.group(1) == "category":
                    cur["dev"] = m.group(2) == "dev"
                elif cur[m.group(1)] is None:
                    cur[m.group(1)] = m.group(2)
                continue
            m = re.match(r"^groups\s*=\s*\[(.*)\]", s)
            if m:
                groups = re.findall(r'"([^"]+)"', m.group(1))
                if groups:
                    cur["dev"] = not any(g in ("main", "default") for g in groups)
                continue
            m = re.match(r"^source\s*=\s*\{(.*)\}", s)
            if m:
                src = m.group(1)
                if re.search(r"\b(editable|virtual|path|directory)\s*=", src):
                    cur["skip"] = True
                mu = re.search(r'\b(?:registry|url)\s*=\s*"([^"]+)"', src)
                if mu:
                    cur["url"] = mu.group(1)
        elif mode == "source":
            m = re.match(r'^(type|url)\s*=\s*"([^"]*)"', s)
            if m:
                if m.group(1) == "type" and m.group(2) in ("directory", "file"):
                    cur["skip"] = True
                if m.group(1) == "url":
                    cur["url"] = m.group(2)
    res = []
    for p in out:
        if not p["name"] or not p["version"] or p["skip"]:
            continue
        name = norm_py(p["name"])
        item = _pkg("PyPI", name, p["version"], dev=p["dev"], needle=f'name = "{p["name"]}"', resolved=p["url"])
        item["lineno"] = p["line"]
        res.append(item)
    return res


def parse_pipfile_lock(text):
    data = json.loads(text)
    res = []
    for section, dev in (("default", False), ("develop", True)):
        for name, e in (data.get(section) or {}).items():
            if not isinstance(e, dict):
                continue
            ver = str(e.get("version", ""))
            if not ver.startswith("=="):
                continue
            res.append(_pkg("PyPI", norm_py(name), ver[2:], dev=dev, needle=f'"{name}"'))
    urls = [s.get("url") for s in ((data.get("_meta") or {}).get("sources") or []) if isinstance(s, dict)]
    return res, [u for u in urls if u]


_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_PIN_RE = re.compile(r"^===?\s*([^\s,;*]+)$")


def split_pep508(s):
    """'fastapi[all]>=0.110,<1; python_version>"3.9"' -> ('fastapi', '>=0.110,<1') или (None, None)."""
    s = s.strip()
    if " @ " in s or s.startswith(("git+", "http:", "https:", "file:")):
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", s)
        return (m.group(1) if m and " @ " in s else None), "@url"
    s = s.split(";", 1)[0].strip()
    m = _REQ_RE.match(s)
    if not m:
        return None, None
    spec = m.group(3).strip().strip("()").strip()
    return m.group(1), spec


def pinned_version(spec):
    m = _PIN_RE.match((spec or "").strip())
    return m.group(1) if m else None


def parse_requirements(text):
    """requirements.txt: список требований и опций.
    Возвращает dict: reqs [{name, spec, version, line, pos, url}], options [{opt, value, line, pos}], refs [(opt, path, line)]."""
    reqs, options, refs = [], [], []
    lines = text.splitlines()
    pos = 0
    offsets = []
    for ln in lines:
        offsets.append(pos)
        pos += len(ln) + 1
    i = 0
    while i < len(lines):
        start = i
        raw = lines[i]
        while raw.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            raw = raw.rstrip()[:-1] + " " + lines[i]
        i += 1
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        s = re.split(r"\s+#", s, maxsplit=1)[0].strip()
        lineno, lpos = start + 1, offsets[start]
        m = re.match(r"^(-r|--requirement|-c|--constraint)[\s=]+(\S+)", s)
        if m:
            refs.append(("c" if m.group(1) in ("-c", "--constraint") else "r", m.group(2), lineno))
            continue
        m = re.match(r"^(-i|--index-url|--extra-index-url|--trusted-host|-f|--find-links)[\s=]+(\S+)", s)
        if m:
            opt = {"-i": "--index-url", "-f": "--find-links"}.get(m.group(1), m.group(1))
            options.append({"opt": opt, "value": m.group(2), "line": lineno, "pos": lpos})
            continue
        if s.startswith(("-e", "--editable", ".", "/")) or re.match(r"^[A-Za-z]:[\\/]", s):
            continue
        if s.startswith("-"):
            continue
        s = re.split(r"\s+--hash", s, maxsplit=1)[0].strip()
        if "://" in s or s.startswith("git+"):
            egg = re.search(r"#egg=([A-Za-z0-9._-]+)", s)
            name = egg.group(1) if egg else (s.split("@")[0].strip() if " @ " in s else None)
            pinned = bool(re.search(r"@[0-9a-f]{40}\b", s) or "sha256=" in s)
            reqs.append({"name": norm_py(name) if name else None, "spec": "@url", "version": None,
                         "line": lineno, "pos": lpos, "url": True, "pinned": pinned})
            continue
        name, spec = split_pep508(s)
        if not name:
            continue
        ver = pinned_version(spec)
        reqs.append({"name": norm_py(name), "spec": spec, "version": ver, "line": lineno, "pos": lpos,
                     "url": False, "pinned": ver is not None})
    return {"reqs": reqs, "options": options, "refs": refs}


def pyproject_deps(data):
    """Прямые зависимости из pyproject.toml: [(name, spec, dev, version_if_pinned, section)]."""
    out = []

    def add508(s, dev, section):
        if not isinstance(s, str):
            return
        name, spec = split_pep508(s)
        if name:
            out.append((norm_py(name), spec, dev, pinned_version(spec), section))

    def add_poetry(name, spec, dev, section):
        if norm_py(name) == "python":
            return
        if isinstance(spec, dict):
            if any(k in spec for k in ("git", "path", "url", "file")):
                return
            spec = spec.get("version", "*")
        spec = str(spec).strip()
        ver = None
        if re.fullmatch(r"(==?)?\s*\d+(\.\d+)*([a-zA-Z0-9.+-]*)", spec) and "*" not in spec:
            ver = spec.lstrip("=").strip()
        out.append((norm_py(name), spec, dev, ver, section))

    proj = data.get("project") or {}
    for s in proj.get("dependencies") or []:
        add508(s, False, "project.dependencies")
    for g, lst in (proj.get("optional-dependencies") or {}).items():
        for s in lst or []:
            add508(s, g.lower() in DEV_GROUPS, f"project.optional-dependencies.{g}")
    for g, lst in (data.get("dependency-groups") or {}).items():
        for s in lst or []:
            add508(s, True, f"dependency-groups.{g}")
    tool = data.get("tool") or {}
    for s in (tool.get("uv") or {}).get("dev-dependencies") or []:
        add508(s, True, "tool.uv.dev-dependencies")
    poetry = tool.get("poetry") or {}
    for name, spec in (poetry.get("dependencies") or {}).items():
        add_poetry(name, spec, False, "tool.poetry.dependencies")
    for name, spec in (poetry.get("dev-dependencies") or {}).items():
        add_poetry(name, spec, True, "tool.poetry.dev-dependencies")
    for g, gd in (poetry.get("group") or {}).items():
        for name, spec in ((gd or {}).get("dependencies") or {}).items():
            add_poetry(name, spec, g != "main", f"tool.poetry.group.{g}")
    return out


def parse_npmrc(text):
    """.npmrc: {"scopes": {"@org": url}, "registry": url|None, "ignore_scripts": bool, "lines": {key: номер строки}}."""
    res = {"scopes": {}, "registry": None, "ignore_scripts": False, "lines": {}}
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", ";")) or "=" not in s:
            continue
        key, _, val = s.partition("=")
        key, val = key.strip().lower(), val.strip().strip("'\"")
        m = re.match(r"^(@[^:]+):registry$", key)
        if m:
            res["scopes"][m.group(1)] = val
            res["lines"][key] = i
        elif key == "registry":
            res["registry"] = val
            res["lines"][key] = i
        elif key == "ignore-scripts":
            res["ignore_scripts"] = val.lower() == "true"
    return res


def split_image(ref):
    """'node:22-alpine@sha256:..' -> ('node', '22-alpine', 'sha256:..')."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        cut = ref.rfind(":")
        return ref[:cut], ref[cut + 1:], digest
    return ref, None, digest


def node_major_from_text(s):
    s = (s or "").strip().lower()
    if s.startswith("lts/"):
        return NODE_CODENAMES.get(s[4:])
    if s in NODE_CODENAMES:
        return NODE_CODENAMES[s]
    m = re.match(r"^v?(\d+)", s)
    return int(m.group(1)) if m else None


# ---------------------------------------------------------------------------------------------------------------
# Сеть

class Net:
    """HTTP-клиент с общим лимитом времени, кэшем в памяти и счётчиком запросов по хостам."""

    def __init__(self, deadline):
        self.deadline = deadline
        self.cache = {}
        self.counts = {}
        self.lock = threading.Lock()

    def remaining(self):
        return self.deadline - time.monotonic()

    def fetch(self, url, data=None, max_bytes=MAX_JSON):
        """(status, json | 'too_big' | None). status: код HTTP, 'timeout' или 'error'."""
        ck = (url, json.dumps(data, sort_keys=True) if data is not None else None)
        with self.lock:
            if ck in self.cache:
                return self.cache[ck]
        rem = self.remaining()
        if rem <= 1:
            return "timeout", None
        host = urllib.parse.urlsplit(url).hostname or ""
        with self.lock:
            self.counts[host] = self.counts.get(host, 0) + 1
        headers = {"User-Agent": UA, "Accept": "application/json"}
        body = None
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST" if body else "GET")
        try:
            with urllib.request.urlopen(req, timeout=min(NET_TIMEOUT, rem)) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    res = (resp.status, "too_big")
                else:
                    res = (resp.status, json.loads(raw.decode("utf-8")))
        except urllib.error.HTTPError as e:
            res = (e.code, None)
        except (urllib.error.URLError, OSError, ValueError) as e:
            res = ("error", str(e)[:120])
        if res[0] != "error":
            with self.lock:
                self.cache[ck] = res
        return res


def parallel(fn, items, workers=WORKERS):
    items = list(items)
    if not items:
        return {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(items))) as ex:
        return dict(zip(items, ex.map(fn, items)))


def iso_date(s):
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", str(s or ""))
    if not m:
        return None
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def iso_datetime(s):
    """Метка времени ISO из реестра ('2026-09-23T16:32:59.123Z') в datetime UTC или None."""
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})", str(s or ""))
    if not m:
        d = iso_date(s)
        return dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc) if d else None
    try:
        return dt.datetime(*[int(m.group(i)) for i in range(1, 7)], tzinfo=dt.timezone.utc)
    except ValueError:
        return None


# ---------------------------------------------------------------------------------------------------------------
# OSV: разбор записи уязвимости

def osv_fixed(v, eco, name, version):
    """Первая исправленная версия для этой версии пакета или None."""
    best = None
    fallback = None
    for a in v.get("affected") or []:
        p = a.get("package") or {}
        if p.get("ecosystem") != eco or norm_name(p.get("name", ""), eco) != norm_name(name, eco):
            continue
        for r in a.get("ranges") or []:
            if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            intro = None
            for ev in r.get("events") or []:
                if "introduced" in ev:
                    intro = ev["introduced"]
                elif "fixed" in ev:
                    fx = ev["fixed"]
                    c = vcmp(version, fx, eco)
                    if c is None or c >= 0:
                        continue
                    if fallback is None or vcmp(fx, fallback, eco) == -1:
                        fallback = fx
                    ci = 0 if intro in (None, "0") else vcmp(version, intro, eco)
                    if ci is not None and ci >= 0 and (best is None or vcmp(fx, best, eco) == -1):
                        best = fx
    return best or fallback


def osv_info(v, eco, name, version):
    """Запись OSV -> {id, aliases, severity, cvss, title, fixed, malicious, source}."""
    ds = v.get("database_specific") or {}
    sev = str(ds.get("severity") or "").upper() or None
    cvss = None
    for s in v.get("severity") or []:
        if s.get("type") in ("CVSS_V3", "CVSS_V31", "CVSS_V30"):
            sc = cvss3_score(s.get("score"))
            if sc is not None:
                cvss = sc if cvss is None else max(cvss, sc)
    if not sev:
        for a in v.get("affected") or []:
            es = (a.get("ecosystem_specific") or {}).get("severity")
            if es:
                sev = str(es).upper()
                break
    if not sev:
        sev = severity_from_score(cvss)
    if sev == "MEDIUM":
        sev = "MODERATE"
    aliases = list(v.get("aliases") or [])
    vid = v.get("id", "?")
    malicious = vid.startswith("MAL-") or any(str(x).startswith("MAL-") for x in aliases) or \
        "CWE-506" in (ds.get("cwe_ids") or [])
    title = (v.get("summary") or (v.get("details") or "").split("\n")[0] or "").strip()[:140]
    return {"id": vid, "aliases": aliases, "severity": "CRITICAL" if malicious else sev, "cvss": cvss,
            "title": title, "fixed": osv_fixed(v, eco, name, version), "malicious": malicious, "source": "osv"}


def merge_vulns(items):
    """Склейка одной и той же уязвимости из разных баз (GHSA, CVE, PYSEC, MAL) по id и псевдонимам."""
    groups = []
    for v in items:
        ids = {v["id"], *v.get("aliases", [])}
        target = None
        for g in groups:
            if g["_ids"] & ids:
                target = g
                break
        if target is None:
            g = dict(v)
            g["_ids"] = set(ids)
            groups.append(g)
            continue
        target["_ids"] |= ids
        if SEV_RANK.get(v["severity"], 0) > SEV_RANK.get(target["severity"], 0):
            target["severity"] = v["severity"]
        if v.get("cvss") is not None and (target.get("cvss") is None or v["cvss"] > target["cvss"]):
            target["cvss"] = v["cvss"]
        if v.get("title_ru") and not target.get("title_ru"):
            target["title_ru"] = v["title_ru"]
        if not target.get("fixed") and v.get("fixed"):
            target["fixed"] = v["fixed"]
        target["malicious"] = target.get("malicious") or v.get("malicious")
        if v["id"].startswith(("CVE-", "GHSA-")) and not target["id"].startswith(("CVE-", "GHSA-")):
            target["id"] = v["id"]
        target["source"] = "+".join(sorted(set(target["source"].split("+")) | {v["source"]}))
    for g in groups:
        g["aliases"] = sorted(g.pop("_ids") - {g["id"]})
    return groups


def known_matches(known, eco, name, version):
    """Совпадения версии с data/known_vulns.json."""
    res = []
    for rec in known.get((eco, norm_name(name, eco)), []):
        for i, rng in enumerate(rec.get("affected") or []):
            if in_range(version, rng, eco):
                fixed = (rec.get("fixed") or [None] * (i + 1))
                fixed = fixed[i] if i < len(fixed) else None
                res.append({"id": rec["id"], "aliases": rec.get("aliases") or [],
                            "severity": str(rec.get("severity") or "UNKNOWN").upper(), "cvss": rec.get("cvss"),
                            "title": rec.get("title_ru"), "title_ru": rec.get("title_ru"), "fixed": fixed,
                            "malicious": bool(rec.get("malicious")), "source": "known_vulns",
                            "url": rec.get("source")})
                break
    return res


def index_known(data):
    idx = {}
    for rec in (data or {}).get("vulns") or []:
        eco = rec.get("ecosystem")
        idx.setdefault((eco, norm_name(rec.get("package", ""), eco)), []).append(rec)
    return idx


# ---------------------------------------------------------------------------------------------------------------
# Сканер

def known_age_days(updated, today=None):
    """Сколько дней назад обновлён known_vulns.json ('2026-10-06'). None, если дату не разобрать."""
    try:
        d = dt.date.fromisoformat(str(updated)[:10])
    except ValueError:
        return None
    return ((today or dt.date.today()) - d).days


class Scanner:
    def __init__(self, root, args):
        self.root = Path(root).resolve()
        self.args = args
        self.online = not args.offline
        self.r = Report(TOOL, os.path.abspath(root))
        self.pkgs = []            # инвентарь: точные и приблизительные версии
        self.direct = []          # прямые зависимости: {eco, name, spec, dev, file, needle, version}
        self.texts = {}
        self.suppressed_count = 0
        self.manifests = 0
        self.lockfiles = 0
        self.osv_queries = 0
        self.tracked = None
        self.private_scopes = set()
        self.ignore_scripts = False
        self.net = Net(time.monotonic() + max(5, args.time_limit)) if self.online else None
        try:
            kv = load_data("known_vulns.json")
            self.known = index_known(kv)
            self.known_updated = kv.get("updated", "?")
        except (OSError, ValueError) as e:
            self.known, self.known_updated = {}, None
            self.r.note(f"не проверено: офлайн-список уязвимостей, data/known_vulns.json не прочитан ({e})")
        try:
            pop = load_data("popular_packages.json")
        except (OSError, ValueError) as e:
            pop = {}
            self.r.note(f"не проверено: тайпсквоттинг, data/popular_packages.json не прочитан ({e})")
        self.pop = {"npm": set(x.lower() for x in pop.get("npm", [])), "PyPI": set(norm_py(x) for x in pop.get("pypi", []))}
        self.scopes = set(x.lower() for x in pop.get("npm_scopes", []))
        try:
            allow = load_data("install_script_allowlist.json")
            self.allow = [p["name"] for p in allow.get("packages", []) if p.get("name")]
        except (OSError, ValueError):
            self.allow = []
            self.r.note("белый список скриптов установки не прочитан: все пакеты со скриптами получат P2")

    # --- служебное -----------------------------------------------------------------------------------------
    def text(self, p):
        p = Path(p)
        if p not in self.texts:
            self.texts[p] = read_text(p)
        return self.texts[p]

    def rel(self, p):
        return rel(p, self.root)

    def line(self, p, needle):
        if not needle:
            return None
        t = self.text(p)
        i = t.find(needle)
        return line_of(t, i) if i >= 0 else None

    def add(self, rule, level, path=None, line=None, text=None, pos=None, **kw):
        """Находка с проверкой подавления security-ok (если известны текст файла и позиция)."""
        if text is not None and pos is not None:
            ok, reason = is_suppressed(text, pos, rule)
            if ok:
                self.suppressed_count += 1
                self.r.note(f"подавлено {rule} в {self.rel(path)}:{line}" + (f" ({reason})" if reason else ""))
                return
        kw.setdefault("doc", DOC + rule)
        self.r.add(rule, level, file=self.rel(path) if path else None, line=line, **kw)

    def allowed_script(self, name):
        for a in self.allow:
            if a.endswith("/*") and name.startswith(a[:-1]):
                return True
            if a == name:
                return True
        return False

    def is_tracked(self, p):
        if self.tracked is None:
            return None
        return self.rel(p) in self.tracked

    # --- обход ---------------------------------------------------------------------------------------------
    def collect(self):
        found = {"package.json": [], "py": {}, "workflows": [], "docker": [], "compose": [], "nvmrc": [], "npmrc": []}
        skip = SKIP_DIRS | BUILD_DIRS
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in skip)
            d = Path(dirpath)
            names = set(filenames)
            if "package.json" in names:
                found["package.json"].append(d / "package.json")
            py = [n for n in filenames if (n.lower().startswith("requirements") and n.lower().endswith(".txt"))
                  or n in ("pyproject.toml", "Pipfile")]
            if d.name.lower() == "requirements":
                py += [n for n in filenames if n.lower().endswith(".txt")]
            if py:
                found["py"].setdefault(d, set()).update(py)
            parts = [x.lower() for x in d.relative_to(self.root).parts]
            if ".github" in parts:
                for n in filenames:
                    low = n.lower()
                    if (parts[-1] == "workflows" and low.endswith((".yml", ".yaml"))) or low in ("action.yml", "action.yaml"):
                        found["workflows"].append(d / n)
            for n in filenames:
                low = n.lower()
                if low in ("dockerfile", "containerfile") or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                    found["docker"].append(d / n)
                elif re.match(r"^(docker-)?compose([.-][\w.-]+)?\.ya?ml$", low):
                    found["compose"].append(d / n)
                elif low in (".nvmrc", ".node-version"):
                    found["nvmrc"].append(d / n)
                elif low == ".npmrc":
                    found["npmrc"].append(d / n)
        return found

    def find_up(self, d, names):
        cur = Path(d)
        while True:
            for n in names:
                if (cur / n).is_file():
                    return cur / n
            if cur == self.root or self.root not in cur.parents:
                return None
            cur = cur.parent

    # --- Node ----------------------------------------------------------------------------------------------
    def scan_npmrc(self, files):
        for f in files:
            conf = parse_npmrc(self.text(f))
            self.private_scopes |= set(conf["scopes"])
            self.ignore_scripts = self.ignore_scripts or conf["ignore_scripts"]
            urls = list(conf["scopes"].items()) + ([("registry", conf["registry"])] if conf["registry"] else [])
            for key, url in urls:
                if url.lower().startswith("http://") and not re.match(r"^http://(localhost|127\.0\.0\.1|\[::1\])", url.lower()):
                    self.add("insecure-registry-url", "P1", f, conf["lines"].get(key if key == "registry" else f"{key}:registry"),
                             evidence=f"{key} = {url[:80]}: пакеты качаются без TLS",
                             fix="используй реестр по https://")
            if conf["registry"] and "registry.npmjs.org" not in conf["registry"]:
                self.r.note(f"в {self.rel(f)} задан свой реестр npm ({conf['registry'][:60]}): существование пакетов "
                            f"проверяется в публичном registry.npmjs.org, а не в нём")

    def scan_node(self, pkg_files):
        locks = {}      # lock path -> parsed
        for pj in pkg_files:
            self.manifests += 1
            try:
                data = json.loads(self.text(pj) or "{}")
            except ValueError as e:
                self.r.note(f"не проверено: {self.rel(pj)} не разобран как JSON ({e})")
                continue
            if not isinstance(data, dict):
                continue
            deps = []
            for section, dev in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
                for name, spec in (data.get(section) or {}).items():
                    if isinstance(spec, str):
                        deps.append((name, spec, dev, section))
            names_prod = {n for n, _, dev, _ in deps if not dev}
            lock = self.find_up(pj.parent, LOCK_NAMES)
            parsed = None
            if lock is not None:
                if lock not in locks:
                    locks[lock] = self.parse_lock(lock)
                parsed = locks[lock]
                if parsed and parsed.get("kind") == "npm" and lock.parent != pj.parent:
                    sub = rel(pj.parent, lock.parent)
                    if sub not in parsed["keys"]:
                        lock, parsed = None, None      # lock-файл выше принадлежит другому проекту
            if lock is None and deps:
                self.add("no-lockfile", "P1", pj, 1,
                         evidence=f"зависимостей в package.json: {len(deps)}, lock-файла нет",
                         fix="выполни npm install и закоммить package-lock.json, на сервере и в CI ставь через npm ci")
            elif lock is not None and deps and self.tracked is not None:
                if self.is_tracked(pj) and not self.is_tracked(lock):
                    self.add("lockfile-untracked", "P2", lock, None,
                             evidence=f"{lock.name} не добавлен в git",
                             fix=f"закоммить {lock.name}: без него сервер и CI ставят другие версии, чем проверены у тебя")
            for name, spec, dev, section in deps:
                if dev and name in names_prod:
                    continue
                real, spec2, registry = self.npm_alias(name, spec)
                entry = {"eco": "npm", "name": real, "spec": spec2, "dev": dev, "file": pj, "lock": lock,
                         "needle": f'"{name}"', "version": None, "registry": registry, "section": section}
                if parsed:
                    entry["version"] = self.lock_version(parsed, lock, pj, name)
                    if registry and entry["version"] is None and section != "optionalDependencies" \
                            and not parsed.get("error"):
                        self.add("lockfile-out-of-sync", "P2", pj, self.line(pj, f'"{name}"'),
                                 evidence=f"{name} {spec} есть в package.json, но нет в {lock.name}",
                                 fix="выполни npm install (или pnpm/yarn install) и закоммить обновлённый lock-файл")
                elif registry:
                    inst = pj.parent / "node_modules" / name / "package.json"
                    exact, low = npm_spec_info(spec2)
                    if inst.is_file():
                        try:
                            entry["version"] = json.loads(read_text(inst)).get("version")
                            entry["how"] = "node_modules"
                        except ValueError:
                            pass
                    if entry["version"]:
                        self.pkgs.append(_pkg("npm", real, entry["version"], dev=dev, direct=True, file=pj,
                                              needle=f'"{name}"', exact=True, spec=spec2))
                    elif exact:
                        entry["version"] = exact
                        self.pkgs.append(_pkg("npm", real, exact, dev=dev, direct=True, file=pj,
                                              needle=f'"{name}"', exact=True, spec=spec2))
                    elif low:
                        entry["version_low"] = low
                        self.pkgs.append(_pkg("npm", real, low, dev=dev, direct=True, file=pj,
                                              needle=f'"{name}"', exact=False, spec=spec2))
                self.direct.append(entry)
            self.check_engines(pj, data)
        for lock, parsed in locks.items():
            if parsed is None:
                continue
            self.lockfiles += 1
            direct_names = {d["name"] for d in self.direct if d["eco"] == "npm" and d.get("lock") == lock}
            direct_dev = {d["name"] for d in self.direct if d["eco"] == "npm" and d["dev"]} - \
                {d["name"] for d in self.direct if d["eco"] == "npm" and not d["dev"]}
            for e in parsed.get("entries", []):
                e["file"] = lock
                e["direct"] = e["name"] in direct_names
                if e["dev"] is None and e["name"] in direct_dev:
                    e["dev"] = True
                self.pkgs.append(e)
            self.check_install_scripts(lock, parsed.get("entries", []))
            self.check_resolved(lock, parsed.get("entries", []))
        self.check_frameworks()

    @staticmethod
    def npm_alias(name, spec):
        """(настоящее имя, диапазон, из реестра ли) для записи package.json."""
        s = spec.strip()
        if s.startswith("npm:"):
            rest = s[4:]
            at = rest.rfind("@")
            if at > 0:
                return rest[:at], rest[at + 1:], True
            return rest, "*", True
        if s.startswith(("file:", "link:", "workspace:", "portal:", "git", "github:", "http:", "https:", "patch:", "exec:")):
            return name, s, False
        if re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", s):   # user/repo на GitHub
            return name, s, False
        return name, s, True

    def parse_lock(self, lock):
        text = self.text(lock)
        kind = lock.name
        try:
            if kind in ("package-lock.json", "npm-shrinkwrap.json"):
                p = parse_package_lock(text)
                p["kind"] = "npm"
                return p
            if kind == "pnpm-lock.yaml":
                return {"kind": "pnpm", "entries": parse_pnpm_lock(text), "keys": set()}
            if kind == "yarn.lock":
                return {"kind": "yarn", "entries": parse_yarn_lock(text), "keys": set()}
            if kind == "bun.lock":
                return {"kind": "bun", "entries": parse_bun_lock(text), "keys": set()}
            if kind == "bun.lockb":
                self.r.note(f"не проверено: {self.rel(lock)} двоичный, версии не прочитаны "
                            f"(перейди на текстовый bun.lock: bun install --save-text-lockfile)")
                return {"kind": "bunb", "entries": [], "keys": set(), "error": True}
        except (ValueError, KeyError, TypeError) as e:
            self.r.note(f"не проверено: {self.rel(lock)} не разобран ({e})")
            return {"kind": "error", "entries": [], "keys": set(), "error": True}
        return None

    def lock_version(self, parsed, lock, pj, name):
        entries = parsed.get("entries", [])
        if parsed.get("kind") == "npm":
            prefix = "" if lock.parent == pj.parent else rel(pj.parent, lock.parent) + "/"
            for key in (f"{prefix}node_modules/{name}", f"node_modules/{name}"):
                if key in parsed["keys"]:
                    for e in entries:
                        if e.get("needle") == f'"{key}"':
                            return e["version"]
                    return "?"          # ключ есть (например, link), версии нет
            if parsed.get("version", 1) < 2:
                vers = [e["version"] for e in entries if e["name"] == name and e.get("needle") == f'"{name}"']
                return vers[0] if vers else None
            return None
        vers = sorted({e["version"] for e in entries if e["name"] == name}, key=lambda v: semver_key(v) or (0,))
        return vers[-1] if vers else None

    def check_install_scripts(self, lock, entries):
        allowed, seen = [], set()
        for e in entries:
            if not e.get("install_script"):
                continue
            key = (e["name"], e["version"])
            if key in seen:
                continue
            seen.add(key)
            if self.allowed_script(e["name"]):
                allowed.append(f"{e['name']}@{e['version']}")
                continue
            self.add("install-script", "INFO" if self.ignore_scripts else "P2", lock, self.line(lock, e.get("needle")),
                     evidence=f"{e['name']}@{e['version']}: "
                              + ("скрипт установки есть, но в .npmrc ignore-scripts=true" if self.ignore_scripts
                                 else "скрипт установки запускается при npm install")
                              + (" (dev)" if e.get("dev") else ""),
                     fix="проверь, зачем пакету install-скрипт; ставь через npm ci --ignore-scripts или "
                         "npm config set ignore-scripts true, а нужные сборки запускай явно (npm rebuild <пакет>)")
        if allowed:
            self.add("install-script-allowed", "INFO", lock, None,
                     evidence="скрипты установки у известных пакетов: " + ", ".join(sorted(allowed)[:8])
                              + (f" и ещё {len(allowed) - 8}" if len(allowed) > 8 else ""),
                     fix="это ожидаемо (нативные модули, бинарники), но с ignore-scripts их надо запускать явно")

    def check_resolved(self, lock, entries):
        bad = [e for e in entries if str(e.get("resolved") or "").startswith("http://")
               and not re.match(r"^http://(localhost|127\.0\.0\.1|\[::1\])", str(e.get("resolved")))]
        if bad:
            self.add("insecure-registry-url", "P1", lock, self.line(lock, bad[0].get("resolved")),
                     evidence=f"{len(bad)} пакетов качаются по http://, например {bad[0]['name']}: "
                              f"{str(bad[0].get('resolved'))[:60]}",
                     fix="переключи реестр на https:// (npm config set registry https://registry.npmjs.org/) и пересобери lock-файл")

    def check_engines(self, pj, data):
        eng = (data.get("engines") or {}).get("node") if isinstance(data.get("engines"), dict) else None
        if not isinstance(eng, str):
            return
        _, low = npm_spec_info(eng)
        if not low:
            return
        major = semver_key(low)[0]
        line = self.line(pj, '"node"')
        self.node_major_finding("node-engine-outdated", pj, line, major, f'engines.node "{eng}"')

    def node_major_finding(self, rule, path, line, major, what, text=None, pos=None):
        if major is None:
            return
        if major < 20:
            eol = NODE_EOL.get(major)
            self.add(rule, "P2", path, line, text=text, pos=pos,
                     evidence=f"{what}: Node {major} вне поддержки" + (f" с {eol}" if eol else "")
                              + ", исправлений безопасности больше нет",
                     fix="переходи на Node 22 или 24 (LTS) и подними минимальную версию в engines, .nvmrc и Dockerfile")
        elif major == 20 or (major % 2 == 1 and major in NODE_EOL):
            eol = NODE_EOL.get(major)
            self.add(rule, "INFO", path, line, text=text, pos=pos,
                     evidence=f"{what}: Node {major}" + (f" вне поддержки с {eol}" if eol else " не LTS"),
                     fix="планируй переход на Node 22 или 24 (LTS)")

    def check_frameworks(self):
        seen = set()
        for d in self.direct:
            if d["eco"] != "npm" or d["name"] not in ("next", "react"):
                continue
            ver = d.get("version") if d.get("version") not in (None, "?") else d.get("version_low")
            k = semver_key(ver) if ver else None
            if not k:
                continue
            key = (d["name"], ver, d["file"])
            if key in seen:
                continue
            seen.add(key)
            limit = 15 if d["name"] == "next" else 18
            if k[0] < limit:
                self.add("framework-outdated", "P2", d["file"], self.line(d["file"], d["needle"]),
                         evidence=f"{d['name']} {ver}: мажорная версия {k[0]} ниже {limit}",
                         fix=("обнови Next.js до 15.5 или 16 по гайду миграции: исправления безопасности "
                              "(например, React2Shell) выходят не для всех старых веток") if d["name"] == "next"
                         else "обнови React до 18 или 19: старые версии не получают исправлений")

    # --- Python --------------------------------------------------------------------------------------------
    def scan_python(self, py_dirs):
        done_files = set()
        for d, names in sorted(py_dirs.items()):
            lock = self.find_up(d, PY_LOCKS)
            if lock is not None and lock not in done_files:
                done_files.add(lock)
                self.lockfiles += 1
                self.parse_py_lock(lock)
            constraint_pins = {}
            req_files = sorted(n for n in names if n.lower().endswith(".txt"))
            queue = [d / n for n in req_files]
            while queue:
                f = queue.pop(0)
                if f in done_files or not f.is_file():
                    continue
                done_files.add(f)
                self.manifests += 1
                extra = self.scan_requirements(f, constraint_pins, lock)
                queue.extend(x for x in extra if x not in done_files)
            if "pyproject.toml" in names:
                self.manifests += 1
                self.scan_pyproject(d / "pyproject.toml", lock)
            if "Pipfile" in names:
                self.manifests += 1
                if not (d / "Pipfile.lock").is_file():
                    self.add("unpinned-deps", "P2", d / "Pipfile", 1, evidence="Pipfile без Pipfile.lock",
                             fix="выполни pipenv lock и закоммить Pipfile.lock, на сервере ставь pipenv sync")
                self.scan_pipfile(d / "Pipfile")

    def parse_py_lock(self, lock):
        text = self.text(lock)
        try:
            if lock.name == "Pipfile.lock":
                entries, urls = parse_pipfile_lock(text)
                for u in urls:
                    self.check_index_url(lock, u, self.line(lock, u), None, None, "--index-url")
            else:
                entries = parse_toml_lock(text, lock.name)
                bad = [e for e in entries if str(e.get("resolved") or "").startswith("http://")]
                if bad:
                    self.check_index_url(lock, bad[0]["resolved"], bad[0].get("lineno"), None, None, "--index-url")
        except (ValueError, KeyError, TypeError) as e:
            self.r.note(f"не проверено: {self.rel(lock)} не разобран ({e})")
            return
        for e in entries:
            e["file"] = lock
            self.pkgs.append(e)

    def check_index_url(self, path, url, line, text, pos, opt):
        low = url.lower()
        if opt == "--trusted-host":
            self.add("insecure-registry-url", "P2", path, line, text=text, pos=pos,
                     evidence=f"--trusted-host {url}: pip не проверяет сертификат этого хоста",
                     fix="убери --trusted-host и почини сертификат индекса")
            return
        if low.startswith("http://") and not re.match(r"^http://(localhost|127\.0\.0\.1|\[::1\])", low):
            self.add("insecure-registry-url", "P1", path, line, text=text, pos=pos,
                     evidence=f"{opt} {url[:80]}: пакеты качаются без TLS, их можно подменить по дороге",
                     fix="используй индекс по https://")
        if opt == "--extra-index-url":
            self.add("pip-extra-index-url", "P2", path, line, text=text, pos=pos,
                     evidence=f"--extra-index-url {url[:80]}: pip берёт самую новую версию из любого индекса",
                     fix="для приватных пакетов используй один --index-url с прокси (devpi, Artifactory) или uv с index-strategy first-index")

    def scan_requirements(self, f, constraint_pins, lock):
        text = self.text(f)
        parsed = parse_requirements(text)
        dev = bool(DEV_FILE_RE.search(f.name.lower()))
        refs = []
        for kind, ref, lineno in parsed["refs"]:
            p = (f.parent / ref).resolve()
            if kind == "c" and p.is_file():
                for rq in parse_requirements(self.text(p))["reqs"]:
                    if rq["version"]:
                        constraint_pins[rq["name"]] = rq["version"]
            if p.is_file() and (self.root == p or self.root in p.parents):
                refs.append(p)
        for o in parsed["options"]:
            if o["opt"] in ("--index-url", "--extra-index-url", "--trusted-host", "--find-links"):
                self.check_index_url(f, o["value"], o["line"], text, o["pos"], o["opt"])
        unpinned = []
        for rq in parsed["reqs"]:
            name = rq["name"]
            if name and not rq["url"]:
                self.direct.append({"eco": "PyPI", "name": name, "spec": rq["spec"], "dev": dev, "file": f,
                                    "needle": None, "line": rq["line"], "version": rq["version"], "registry": True,
                                    "text": text, "pos": rq["pos"]})
            ver = rq["version"] or (constraint_pins.get(name) if name else None)
            if ver:
                self.pkgs.append(_pkg("PyPI", name, ver, dev=dev, direct=True, file=f, exact=True, spec=rq["spec"]))
                self.pkgs[-1]["lineno"] = rq["line"]
            elif not rq.get("pinned"):
                ok, reason = is_suppressed(text, rq["pos"], "unpinned-deps")
                if ok:
                    self.suppressed_count += 1
                    self.r.note(f"подавлено unpinned-deps в {self.rel(f)}:{rq['line']}" + (f" ({reason})" if reason else ""))
                    continue
                unpinned.append(rq)
        if unpinned:
            names = ", ".join((u["name"] or "url") + (u["spec"] if u["spec"] and u["spec"] != "@url" else "")
                              for u in unpinned[:6])
            more = f" и ещё {len(unpinned) - 6}" if len(unpinned) > 6 else ""
            self.add("unpinned-deps", "P2", f, unpinned[0]["line"],
                     evidence=f"{len(unpinned)} из {len(parsed['reqs'])} без точной версии ==: {names}{more}",
                     fix="закрепи версии: pip freeze > requirements.txt, pip-compile или uv pip compile (лучше с --generate-hashes)")
        return refs

    def scan_pyproject(self, f, lock):
        try:
            data = toml_loads(self.text(f))
        except ImportError as e:
            self.r.note(f"не проверено: {self.rel(f)} ({e})")
            return
        except Exception as e:  # tomllib.TOMLDecodeError и его аналоги
            self.r.note(f"не проверено: {self.rel(f)} не разобран как TOML ({str(e)[:100]})")
            return
        deps = pyproject_deps(data)
        if not deps:
            return
        text = self.text(f)
        unpinned = []
        for name, spec, dev, ver, section in deps:
            m = re.search(r'["\']?' + re.escape(name).replace(r"\-", "[-_.]") + r'["\'\s\[=<>~!^;]', text, re.I)
            line = line_of(text, m.start()) if m else None
            if spec != "@url":
                self.direct.append({"eco": "PyPI", "name": name, "spec": spec, "dev": dev, "file": f, "needle": None,
                                    "line": line, "version": ver, "registry": True})
            if lock is None:
                if ver:
                    self.pkgs.append(_pkg("PyPI", name, ver, dev=dev, direct=True, file=f, exact=True, spec=spec))
                    self.pkgs[-1]["lineno"] = line
                elif spec != "@url":
                    unpinned.append((name, spec, line))
                    low = self.py_lower_bound(spec)
                    if low:
                        self.pkgs.append(_pkg("PyPI", name, low, dev=dev, direct=True, file=f, exact=False, spec=spec))
                        self.pkgs[-1]["lineno"] = line
        if unpinned and lock is None:
            has_pinned_req = any(p["file"].parent == f.parent and p["file"].suffix == ".txt" for p in self.pkgs
                                 if p["eco"] == "PyPI")
            if not has_pinned_req:
                names = ", ".join(n + (s or "") for n, s, _ in unpinned[:6])
                self.add("unpinned-deps", "P2", f, unpinned[0][2],
                         evidence=f"{len(unpinned)} зависимостей без lock-файла: {names}",
                         fix="зафиксируй версии lock-файлом (uv lock или poetry lock) и закоммить его, на сервере ставь uv sync --frozen")

    @staticmethod
    def py_lower_bound(spec):
        for part in re.split(r"\s*,\s*", spec or ""):
            m = re.match(r"^(>=|~=|==)\s*([0-9][^\s,*]*)$", part.strip())
            if m:
                return m.group(2)
        return None

    def scan_pipfile(self, f):
        try:
            data = toml_loads(self.text(f))
        except Exception as e:
            self.r.note(f"не проверено: {self.rel(f)} не разобран ({str(e)[:100]})")
            return
        for section, dev in (("packages", False), ("dev-packages", True)):
            for name, spec in (data.get(section) or {}).items():
                if isinstance(spec, dict) and any(k in spec for k in ("git", "path", "file")):
                    continue
                spec = spec.get("version", "*") if isinstance(spec, dict) else str(spec)
                self.direct.append({"eco": "PyPI", "name": norm_py(name), "spec": spec, "dev": dev, "file": f,
                                    "needle": None, "line": self.line(f, name), "version": pinned_version(spec),
                                    "registry": True})
        for src in data.get("source") or []:
            if isinstance(src, dict) and src.get("url"):
                self.check_index_url(f, src["url"], self.line(f, src["url"]), None, None, "--index-url")

    # --- GitHub Actions и Docker ---------------------------------------------------------------------------
    def scan_actions(self, files):
        uses_re = re.compile(r"^\s*-?\s*uses\s*:\s*['\"]?([^'\"\s#]+)['\"]?", re.M)
        for f in files:
            self.manifests += 1
            text = self.text(f)
            official = []
            for m in uses_re.finditer(text):
                ref = m.group(1)
                ln = line_of(text, m.start(1))
                if ref.startswith(("./", ".\\")):
                    continue
                if ref.startswith("docker://"):
                    if "@sha256:" not in ref:
                        self.add("action-docker-unpinned", "P2", f, ln, text=text, pos=m.start(1),
                                 evidence=f"uses: {ref}",
                                 fix="укажи образ с digest: docker://образ@sha256:..., тег образа можно перезаписать")
                    continue
                target, _, ver = ref.rpartition("@") if "@" in ref else (ref, "", "")
                if re.fullmatch(r"[0-9a-f]{40}", ver):
                    continue
                owner = target.split("/")[0].lower()
                if owner in ("actions", "github"):
                    ok, _ = is_suppressed(text, m.start(1), "action-not-pinned")
                    if not ok:
                        official.append(ref)
                    continue
                self.add("action-not-pinned", "P2", f, ln, text=text, pos=m.start(1),
                         evidence=f"uses: {ref}" + ("" if ver else " (без версии)"),
                         fix="закрепи действие на полном SHA коммита (uses: owner/repo@<40 символов> # v1.2.3): тег или "
                             "ветку перезаписывают при взломе, как с tj-actions/changed-files в марте 2025")
            if official:
                self.add("action-not-pinned", "INFO", f, None,
                         evidence="официальные действия на теге: " + ", ".join(sorted(set(official))[:6]),
                         fix="по желанию закрепи и их на SHA, Dependabot умеет обновлять такие ссылки")

    def image_findings(self, f, text, pos, ref, what):
        ln = line_of(text, pos)
        if "$" in ref:
            self.r.note(f"не проверено: образ в {self.rel(f)}:{ln} задан переменной ({ref[:60]})")
            return
        name, tag, digest = split_image(ref)
        if not digest and (tag is None or tag == "latest"):
            self.add("base-image-unpinned", "P2", f, ln, text=text, pos=pos,
                     evidence=f"{what} {ref}" + (" (без тега)" if tag is None else ""),
                     fix="укажи конкретный тег и лучше digest (node:22-alpine@sha256:...): latest меняется без предупреждения")
        base = name.rsplit("/", 1)[-1].lower()
        if tag and base == "node":
            m = re.match(r"^(\d+)", tag)
            if m:
                self.node_major_finding("runtime-outdated", f, ln, int(m.group(1)), f"{what} {ref}", text=text, pos=pos)
        if tag and base == "python":
            m = re.match(r"^3\.(\d+)", tag)
            if m and int(m.group(1)) < 10:
                self.add("runtime-outdated", "P2", f, ln, text=text, pos=pos,
                         evidence=f"{what} {ref}: Python 3.{m.group(1)} вне поддержки",
                         fix="переходи на Python 3.12 или новее")

    def scan_docker(self, files, compose, nvmrc):
        from_re = re.compile(r"^[ \t]*FROM[ \t]+((?:--\S+[ \t]+)*)(\S+)(?:[ \t]+AS[ \t]+(\S+))?", re.I | re.M)
        for f in files:
            self.manifests += 1
            text = self.text(f)
            stages = set()
            for m in from_re.finditer(text):
                ref = m.group(2)
                if m.group(3):
                    stages.add(m.group(3).lower())
                if ref.lower() == "scratch" or ref.lower() in stages - {(m.group(3) or "").lower()}:
                    continue
                self.image_findings(f, text, m.start(2), ref, "FROM")
        img_re = re.compile(r"^\s*image\s*:\s*['\"]?([^'\"\s#]+)", re.M)
        for f in compose:
            self.manifests += 1
            text = self.text(f)
            for m in img_re.finditer(text):
                self.image_findings(f, text, m.start(1), m.group(1), "image:")
        for f in nvmrc:
            text = self.text(f)
            val = text.strip().splitlines()[0] if text.strip() else ""
            self.node_major_finding("runtime-outdated", f, 1, node_major_from_text(val), f"{f.name} {val}")

    # --- уязвимости ----------------------------------------------------------------------------------------
    def check_vulns(self):
        pkgs = [p for p in self.pkgs if p.get("version") and p["version"] != "?"]
        if self.args.prod_only:
            dev_n = sum(1 for p in pkgs if p["dev"] is True)
            pkgs = [p for p in pkgs if p["dev"] is not True]
            if dev_n:
                self.r.note(f"dev-зависимости пропущены при проверке уязвимостей (--prod-only): {dev_n} записей")
        keys = sorted({(p["eco"], p["name"], p["version"]) for p in pkgs})
        hits = {k: known_matches(self.known, *k) for k in keys}
        if self.known:
            src = f"known_vulns.json от {self.known_updated}"
        else:
            src = None
        if not self.online:
            self.r.note(f"не проверено: база OSV (режим --offline), уязвимости сверены только со встроенным списком "
                        f"{src or 'known_vulns.json (не прочитан)'}, он неполный")
            age = known_age_days(self.known_updated)
            if age is not None and age > KNOWN_VULNS_STALE_DAYS:
                self.r.note(f"встроенному списку уязвимостей {age} дн. (обновлён {self.known_updated}): "
                            f"уязвимости, опубликованные позже, офлайн не видны; для полной проверки запусти без --offline")
        elif self.args.no_osv:
            self.r.note(f"не проверено: база OSV (--no-osv), уязвимости сверены только с {src or 'known_vulns.json'}")
        else:
            osv_hits = self.osv_lookup(keys)
            for k, lst in osv_hits.items():
                hits.setdefault(k, []).extend(lst)
            self.external_scanners(hits, keys)
        groups_total = set()
        by_loc = {}
        for p in pkgs:
            k = (p["eco"], p["name"], p["version"])
            if not hits.get(k):
                continue
            loc = (k, p["file"])
            cur = by_loc.get(loc)
            if cur is None:
                by_loc[loc] = dict(p)
            else:
                if p["dev"] is not True:
                    cur["dev"] = p["dev"] if cur["dev"] is True else cur["dev"]
                cur["direct"] = cur["direct"] or p["direct"]
        for (k, file), p in sorted(by_loc.items(), key=lambda x: (x[0][0], str(x[0][1]))):
            groups = merge_vulns(hits[k])
            for g in groups:
                groups_total.add((k[0], k[1], g["id"]))
            self.emit_vulns(p, groups)
        self.r.metric("vulns_found", len(groups_total))

    def emit_vulns(self, p, groups):
        eco, name, version = p["eco"], p["name"], p["version"]
        dev = p["dev"] is True
        path = p["file"]
        line = p.get("lineno") or self.line(path, p.get("needle")) or self.line(path, p.get("needle_alt"))
        exact = p.get("exact", True)
        mal = [g for g in groups if g.get("malicious")] if exact else []
        if mal:
            g = mal[0]
            self.add("malicious-package", "P0", path, line,
                     evidence=f"{name} {version}: вредоносная версия ({g['id']}), {g.get('title_ru') or g.get('title') or ''}",
                     fix="удали пакет и lock-запись, поставь чистую версию, с другого компьютера смени все токены, "
                         "пароли и ключи, которые были на этой машине и в CI",
                     package=name, version=version, vuln_ids=[x["id"] for x in mal])
        rest = [g for g in groups if not g.get("malicious")] if exact else groups
        if not rest:
            return
        levels = [vuln_level(g["severity"], g.get("cvss"), dev) for g in rest]
        level = max_level(levels)
        rest_sorted = sorted(zip(levels, rest), key=lambda x: (-LEVEL_RANK[x[0]], -SEV_RANK.get(x[1]["severity"], 0),
                                                               -(x[1].get("cvss") or 0), x[1]["id"]))
        worst = rest_sorted[0][1]
        fixes = [g.get("fixed") for g in rest]
        target = None
        for fx in fixes:
            if fx and (target is None or vcmp(fx, target, eco) == 1):
                target = fx
        no_fix = sum(1 for fx in fixes if not fx)
        tag = " (dev)" if dev else ""
        title = worst.get("title_ru") or worst.get("title") or ""
        sev = worst["severity"] + (f", CVSS {worst['cvss']}" if worst.get("cvss") else "")
        count = f"{len(rest)} уязв., худшая " if len(rest) > 1 else ""
        rule = "vulnerable-dependency" if p.get("exact", True) else "vulnerable-range"
        if rule == "vulnerable-range":
            level = "P2" if LEVEL_RANK[level] >= LEVEL_RANK["P2"] else level
        evidence = f"{name} {version}{tag}: {count}{worst['id']} ({sev}) {title}"
        if rule == "vulnerable-range":
            evidence = f"{name} {p.get('spec')} допускает {version}{tag}: {count}{worst['id']} ({sev}) {title}"
        if target:
            fix = f"обнови {name} до {target} или новее"
            if eco == "npm":
                fix += f" (npm i {name}@{target})" if p.get("direct") else \
                    f"; пакет транзитивный: обнови то, что его тянет (npm ls {name}), или задай overrides в package.json"
            else:
                fix += f" (в requirements или pyproject: {name}>={target}, затем обнови lock)"
            if no_fix:
                fix += f"; для {no_fix} уязв. исправления нет, нужна замена или отключение функции"
        else:
            fix = f"исправленной версии нет: замени {name} или отключи уязвимую функцию, следи за выпуском исправления"
        if rule == "vulnerable-range":
            fix = "закоммить lock-файл, чтобы знать точную версию; " + fix
        vulns = [{"id": g["id"], "severity": g["severity"], "fixed": g.get("fixed"),
                  "title": g.get("title_ru") or g.get("title")} for _, g in rest_sorted]
        self.add(rule, level, path, line, evidence=evidence, fix=fix, package=name, version=version, vulns=vulns)

    def osv_lookup(self, keys):
        """Запрос к api.osv.dev: querybatch по всем версиям, затем детали каждой уязвимости."""
        ids_by_key = {}
        failed = False
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            body = {"queries": [{"package": {"name": n, "ecosystem": e}, "version": v} for (e, n, v) in chunk]}
            st, data = self.net.fetch(OSV_BATCH, data=body)
            self.osv_queries += 1
            if st != 200 or not isinstance(data, dict):
                failed = True
                self.r.note(f"не проверено: база OSV недоступна ({st}{': ' + str(data) if isinstance(data, str) else ''}), "
                            f"{len(keys) - i} пакетов сверены только с known_vulns.json")
                break
            for k, res in zip(chunk, data.get("results") or []):
                ids_by_key[k] = [x.get("id") for x in (res or {}).get("vulns") or [] if x.get("id")]
                if (res or {}).get("next_page_token"):
                    self.r.note(f"OSV вернул не все уязвимости для {k[1]} {k[2]} (много записей), список неполный")
        all_ids = sorted({i for ids in ids_by_key.values() for i in ids})
        if len(all_ids) > MAX_OSV_DETAILS:
            self.r.note(f"деталей уязвимостей больше {MAX_OSV_DETAILS}: для остальных {len(all_ids) - MAX_OSV_DETAILS} "
                        f"уровень не уточнён (P2)")
        want = all_ids[:MAX_OSV_DETAILS]

        def get(vid):
            st, data = self.net.fetch(OSV_VULN + urllib.parse.quote(vid, safe=""))
            return data if st == 200 and isinstance(data, dict) else None
        details = parallel(get, want)
        self.osv_queries += len(want)
        missing = [v for v in want if details.get(v) is None]
        if missing:
            self.r.note(f"не получены детали {len(missing)} уязвимостей OSV (сеть или лимит времени): "
                        f"{', '.join(missing[:5])}; их уровень считается P2")
        out = {}
        for k, ids in ids_by_key.items():
            eco, name, ver = k
            lst = []
            for vid in ids:
                d = details.get(vid)
                if d is None:
                    lst.append({"id": vid, "aliases": [], "severity": "UNKNOWN", "cvss": None, "title": "детали не получены",
                                "fixed": None, "malicious": vid.startswith("MAL-"), "source": "osv"})
                    continue
                if d.get("withdrawn"):
                    continue
                lst.append(osv_info(d, eco, name, ver))
            if lst:
                out[k] = lst
        if not failed:
            self.r.metric("osv_packages_checked", len(ids_by_key))
        return out

    def external_scanners(self, hits, keys):
        """osv-scanner и pip-audit, если установлены: их находки добавляются к своим."""
        used = []
        exe = which("osv-scanner")
        if exe:
            used.append("osv-scanner")
            code, out, err = run([exe, "--format", "json", "-r", str(self.root)], timeout=180)
            try:
                for k, vulns in parse_osv_scanner(out).items():
                    hits.setdefault(k, []).extend(vulns)
                    if k not in keys:
                        self.r.note(f"osv-scanner нашёл уязвимость в {k[1]} {k[2]}, которого нет в разобранных lock-файлах")
            except ValueError:
                self.r.note(f"osv-scanner не отработал (код {code}): {err.strip()[:120]}")
        exe = which("pip-audit")
        if exe:
            used.append("pip-audit")
            reqs = sorted({p["file"] for p in self.pkgs if p["eco"] == "PyPI" and p["file"].suffix == ".txt"})
            for f in reqs:
                code, out, err = run([exe, "-r", str(f), "--no-deps", "--disable-pip", "-f", "json",
                                      "--progress-spinner", "off"], timeout=180)
                try:
                    for k, vulns in parse_pip_audit(out).items():
                        hits.setdefault(k, []).extend(vulns)
                except ValueError:
                    self.r.note(f"pip-audit не отработал для {self.rel(f)} (код {code}): {err.strip()[:120]}")
        if not used:
            self.r.note("osv-scanner и pip-audit не установлены: уязвимости проверены прямыми запросами к api.osv.dev")

    # --- реестры и тайпсквоттинг ---------------------------------------------------------------------------
    def direct_targets(self):
        seen = {}
        for d in self.direct:
            if not d.get("registry") or not d.get("name"):
                continue
            if self.args.prod_only and d["dev"]:
                continue
            if d["eco"] == "npm" and d["name"].startswith("@") and d["name"].split("/")[0].lower() in self.private_scopes:
                continue
            k = (d["eco"], norm_name(d["name"], d["eco"]))
            if k not in seen:
                seen[k] = d
        return seen

    def check_registry_and_typos(self):
        targets = self.direct_targets()
        if self.private_scopes:
            self.r.note("пакеты приватных scope из .npmrc не проверялись в публичном реестре и на тайпсквоттинг: "
                        + ", ".join(sorted(self.private_scopes)))
        self.r.metric("direct_deps", len({(d["eco"], norm_name(d["name"], d["eco"])) for d in self.direct if d.get("name")}))
        info = {}
        if not self.online or self.args.no_registry:
            self.r.note("не проверено: реестры npm и PyPI (существование, возраст, скачивания) "
                        + ("в режиме --offline" if not self.online else "из-за --no-registry")
                        + "; тайпсквоттинг проверен только по встроенному словарю")
        else:
            todo = [k for k in targets if k[1] not in self.pop.get(k[0], set())]
            info = parallel(self.registry_one, todo)
            self.r.metric("registry_checked", len(todo))
            errs = [k[1] for k, v in info.items() if v.get("error")]
            if errs:
                self.r.note(f"не проверено в реестре (сеть или лимит времени): {', '.join(errs[:10])}"
                            + (f" и ещё {len(errs) - 10}" if len(errs) > 10 else ""))
        today = dt.date.today()
        for k, d in sorted(targets.items()):
            eco, name = k
            path, line = d["file"], d.get("line") or self.line(d["file"], d.get("needle"))
            text, pos = d.get("text"), d.get("pos")
            reg = info.get(k) or {}
            where = "npm" if eco == "npm" else "PyPI"
            typo = self.typosquat(name, eco)
            if reg.get("exists") is False:
                self.add("package-not-found", "P1", path, line, text=text, pos=pos,
                         evidence=f"{d['name']}: нет в реестре {where}" + (" (снят с публикации)" if reg.get("unpublished") else " (404)")
                                  + (f", похоже на {typo[0]}" if typo else ""),
                         fix="проверь имя: нейросети выдумывают пакеты, а злоумышленники регистрируют такие имена "
                             "(slopsquatting); если пакет приватный, убедись, что он ставится только из своего реестра")
                continue
            created = reg.get("created")
            if created and (today - created).days < NEW_PACKAGE_DAYS:
                self.add("package-too-new", "P1", path, line, text=text, pos=pos,
                         evidence=f"{d['name']}: первая публикация {created.isoformat()} ({(today - created).days} дн. назад)",
                         fix="новые пакеты чаще оказываются вредоносными: проверь автора, репозиторий и код, "
                             "или замени известным аналогом")
            dl = reg.get("downloads")
            if eco == "npm" and dl is not None and dl < LOW_DOWNLOADS:
                self.add("package-low-downloads", "P2", path, line, text=text, pos=pos,
                         evidence=f"{d['name']}: {dl} скачиваний за неделю",
                         fix="малоизвестный пакет: проверь репозиторий, автора и install-скрипты, при сомнении возьми популярный аналог")
            if typo and not (dl is not None and dl >= POPULAR_DOWNLOADS):
                similar, dist = typo
                self.add("possible-typosquat", "P1", path, line, text=text, pos=pos,
                         evidence=f"{d['name']} похоже на популярный {similar} (отличие в {dist} симв.)"
                                  + ("" if reg else ", по реестру не проверено"),
                         fix=f"проверь, что нужен именно {d['name']}, а не {similar}: опечатка в имени ставит чужой, "
                             f"возможно вредоносный пакет")

    def typosquat(self, name, eco):
        n = norm_name(name, eco)
        pop = self.pop.get(eco, set())
        if not pop or n in pop:
            return None
        if eco == "npm" and n.startswith("@"):
            scope, _, base = n.partition("/")
            if scope in self.scopes:
                return None
            best = None
            for s in self.scopes:
                d = osa_distance(scope, s)
                lim = 1 if min(len(scope), len(s)) < 6 else 2
                if 1 <= d <= lim and (best is None or d < best[1]):
                    best = (f"{s}/{base}", d)
            return best
        best = None
        for p in pop:
            if p.startswith("@"):
                continue
            m = min(len(n), len(p))
            if m < 4:
                continue
            d = osa_distance(n, p)
            lim = 1 if m < 6 else 2
            if 1 <= d <= lim and (best is None or d < best[1] or (d == best[1] and p < best[0])):
                best = (p, d)
        return best

    def registry_one(self, k):
        eco, name = k
        try:
            return self.npm_registry(name) if eco == "npm" else self.pypi_registry(name)
        except Exception as e:  # сеть не должна ронять проверку
            return {"error": str(e)[:100]}

    def npm_registry(self, name):
        res = {}
        st, d = self.net.fetch(NPM_DL + name)
        if st == 200 and isinstance(d, dict) and isinstance(d.get("downloads"), int):
            res["downloads"] = d["downloads"]
            if d["downloads"] >= ESTABLISHED_DOWNLOADS:
                res["exists"] = True
                return res
        enc = "@" + urllib.parse.quote(name[1:], safe="") if name.startswith("@") else urllib.parse.quote(name, safe="")
        st, d = self.net.fetch(NPM_REG + enc)
        if st == 404:
            res["exists"] = False
        elif st == 200 and d == "too_big":
            res["exists"] = True
        elif st == 200 and isinstance(d, dict):
            t = d.get("time") or {}
            if not d.get("versions") and t.get("unpublished"):
                res["exists"] = False
                res["unpublished"] = True
            else:
                res["exists"] = True
                res["created"] = iso_date(t.get("created"))
        else:
            res["error"] = str(st)
        return res

    def pypi_registry(self, name):
        res = {}
        st, d = self.net.fetch(PYPI_JSON.format(urllib.parse.quote(name, safe="")))
        if st == 404:
            res["exists"] = False
        elif st == 200 and d == "too_big":
            res["exists"] = True
        elif st == 200 and isinstance(d, dict):
            res["exists"] = True
            dates = [iso_date(f.get("upload_time_iso_8601") or f.get("upload_time"))
                     for files in (d.get("releases") or {}).values() for f in files or []]
            dates = [x for x in dates if x]
            if dates:
                res["created"] = min(dates)
        else:
            res["error"] = str(st)
        return res

    # --- карантин свежих версий ----------------------------------------------------------------------------
    def check_fresh_versions(self):
        """Прямая зависимость, чья точная версия опубликована меньше 7 суток назад: npm (версия из lock,
        время из packument time[version]) и PyPI (версия из ==, самая ранняя загрузка файлов релиза).
        Только онлайн. Свежая версия чаще оказывается взломанной (захват аккаунта сопровождающего)."""
        if not self.online or self.args.no_registry:
            return
        seen = {}
        for p in self.pkgs:
            if p["eco"] not in ("npm", "PyPI") or not p.get("direct") or not p.get("exact", True):
                continue
            v = p.get("version")
            if not v or v == "?":
                continue
            if p["eco"] == "npm":
                if semver_key(v) is None:
                    continue
                scope = p["name"].split("/")[0].lower() if p["name"].startswith("@") else ""
                if scope in self.private_scopes:
                    continue
            elif pep440_key(v) is None:
                continue
            seen.setdefault((p["eco"], p["name"], v), p)
        if not seen:
            return

        def times(key):
            """{версия: время публикации ISO} из реестра или None."""
            eco, name = key
            if eco == "npm":
                enc = "@" + urllib.parse.quote(name[1:], safe="") if name.startswith("@") else urllib.parse.quote(name, safe="")
                st, d = self.net.fetch(NPM_REG + enc)
                if st == 200 and isinstance(d, dict):
                    return d.get("time") or {}
                return None
            st, d = self.net.fetch(PYPI_JSON.format(urllib.parse.quote(name, safe="")))
            if st != 200 or not isinstance(d, dict):
                return None
            out = {}
            for rv, files in (d.get("releases") or {}).items():
                stamps = sorted(str(f.get("upload_time_iso_8601") or f.get("upload_time") or "")
                                for f in files or [] if isinstance(f, dict))
                stamps = [x for x in stamps if x]
                if stamps:
                    out[rv] = stamps[0]
            return out
        tmap = parallel(times, sorted({(eco, n) for eco, n, _ in seen}))
        now = dt.datetime.now(dt.timezone.utc)
        checked = 0
        for (eco, name, ver), p in sorted(seen.items()):
            tm = tmap.get((eco, name))
            if not tm:
                continue
            checked += 1
            stamp = tm.get(ver)
            if stamp is None and eco == "PyPI":
                # 2.0 и 2.0.0 одна версия: ищем ключ релиза с тем же PEP 440
                k = pep440_key(ver)
                stamp = next((t for rv, t in tm.items() if pep440_key(rv) == k), None)
            pub = iso_datetime(stamp)
            if pub is None:
                continue
            age_days = (now - pub).total_seconds() / 86400.0
            if 0 <= age_days < FRESH_VERSION_DAYS:
                line = p.get("lineno") or self.line(p["file"], p.get("needle"))
                self.add("fresh-version", "P2", p["file"], line,
                         evidence=f"{name} {ver} опубликован {pub.date().isoformat()} ({age_days:.1f} дн. назад): свежее карантина {FRESH_VERSION_DAYS} сут.",
                         fix="подожди несколько дней перед обновлением: свежие версии чаще оказываются взломанными "
                             "(захват аккаунта сопровождающего); карантин: min-release-age=7 в .npmrc, "
                             "exclude-newer = \"7 days\" в [tool.uv]",
                         package=name, version=ver, ecosystem=eco)
        if checked:
            self.r.metric("fresh_checked", checked)

    # --- запуск --------------------------------------------------------------------------------------------
    def run(self):
        if not self.root.is_dir():
            self.r.fail(f"папка не найдена: {self.root}")
            return self.r
        tracked = git_tracked(self.root)
        self.tracked = set(tracked) if tracked else None
        found = self.collect()
        self.scan_npmrc(found["npmrc"])
        self.scan_node(found["package.json"])
        self.scan_python(found["py"])
        self.scan_actions(found["workflows"])
        self.scan_docker(found["docker"], found["compose"], found["nvmrc"])
        uniq = {(p["eco"], p["name"], p["version"]) for p in self.pkgs if p.get("version") and p["version"] != "?"}
        self.r.metric("packages_total", len(uniq))
        self.r.metric("manifests", self.manifests)
        self.r.metric("lockfiles", self.lockfiles)
        if uniq:
            self.check_vulns()
        else:
            self.r.metric("vulns_found", 0)
        self.check_registry_and_typos()
        self.check_fresh_versions()
        self.r.metric("osv_queries", self.osv_queries)
        self.r.metric("suppressed", self.suppressed_count)
        if not self.manifests and not self.lockfiles:
            self.r.not_checked = True
            self.r.note("не проверено: в папке нет package.json, requirements*.txt, pyproject.toml, Pipfile, "
                        "workflow GitHub Actions, Dockerfile или compose-файла")
        if self.online and not self.args.no_osv and any(p["eco"] == "npm" for p in self.pkgs):
            self.r.note("npm audit не запускается: те же данные GitHub Advisory Database берутся из OSV")
        return self.r


def parse_osv_scanner(out):
    """JSON osv-scanner (v1 и v2) -> {(eco, name, version): [vuln info]}."""
    data = json.loads(out or "")
    res = {}
    for r in data.get("results") or []:
        for p in r.get("packages") or []:
            pk = p.get("package") or {}
            eco = {"npm": "npm", "pypi": "PyPI"}.get(str(pk.get("ecosystem", "")).lower())
            if not eco or not pk.get("name") or not pk.get("version"):
                continue
            name = norm_name(pk["name"], eco) if eco == "PyPI" else pk["name"]
            k = (eco, name, pk["version"])
            for v in p.get("vulnerabilities") or []:
                info = osv_info(v, eco, name, pk["version"])
                info["source"] = "osv-scanner"
                res.setdefault(k, []).append(info)
    return res


def parse_pip_audit(out):
    """JSON pip-audit -> {(PyPI, name, version): [vuln info]} (уровень неизвестен, pip-audit его не отдаёт)."""
    data = json.loads(out or "")
    deps = data.get("dependencies") if isinstance(data, dict) else data
    res = {}
    for d in deps or []:
        name, ver = d.get("name"), d.get("version")
        if not name or not ver:
            continue
        k = ("PyPI", norm_py(name), ver)
        for v in d.get("vulns") or []:
            fixes = v.get("fix_versions") or []
            fixed = min(fixes, key=lambda x: pep440_key(x) or (0,)) if fixes else None
            res.setdefault(k, []).append({"id": v.get("id", "?"), "aliases": v.get("aliases") or [],
                                          "severity": "UNKNOWN", "cvss": None,
                                          "title": (v.get("description") or "").split("\n")[0][:140],
                                          "fixed": fixed, "malicious": False, "source": "pip-audit"})
    return res


def main(argv=None):
    setup_utf8()
    ap = ArgumentParser(prog="scan_deps.py", description="Проверка зависимостей сайта (только чтение).")
    ap.add_argument("path", nargs="?", help="папка проекта")
    ap.add_argument("--json", action="store_true", help="напечатать JSON-отчёт")
    ap.add_argument("--out", help="сохранить JSON-отчёт в файл")
    ap.add_argument("--offline", action="store_true", help="без сети: только data/known_vulns.json")
    ap.add_argument("--no-registry", action="store_true", help="не проверять пакеты в реестрах npm и PyPI")
    ap.add_argument("--no-osv", action="store_true", help="не запрашивать api.osv.dev")
    ap.add_argument("--prod-only", action="store_true", help="уязвимости и реестр только для прод-зависимостей")
    ap.add_argument("--time-limit", type=float, default=120, help="лимит времени на сеть, секунды (по умолчанию 120)")
    ap.add_argument("--list-rules", action="store_true", help="показать все правила (id, уровень, refs, fix) и выйти")
    args = ap.parse_args(argv)
    if args.list_rules:
        print_rules(args.json)
        return
    if not args.path:
        ap.error("нужна папка проекта или флаг --list-rules")
    report = Scanner(args.path, args).run()
    if args.out:
        try:
            Path(args.out).resolve().relative_to(Path(args.path).resolve())
            report.note("отчёт сохранён внутри проекта: не коммить его (или положи вне папки)")
        except ValueError:
            pass
    report.finish(as_json=args.json, out=args.out)


if __name__ == "__main__":
    main()
