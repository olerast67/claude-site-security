# -*- coding: utf-8 -*-
"""gen_rules_md.py: сборка каталога правил references/rules.md.

Берёт каталоги правил у сканеров (--list-rules --json у scan_code.py, scan_deps.py, scan_live.py,
server_audit_parse.py) и заголовки пунктов справочника references/threats/*.md
(«### SEC-01 · Название (P0)»), пишет rules.md: введение, оглавление по сканерам и раздел
«### <rule-id>» на каждое правило, чтобы ссылка doc у находки (rules.md#<rule-id>) открывала его.

Запуск:
  python gen_rules_md.py            пересобрать references/rules.md
  python gen_rules_md.py --check    ничего не писать: код 1, если rules.md устарел или есть битые ссылки
  python gen_rules_md.py --out FILE записать в другой файл

Битая ссылка: id в refs правила, которого нет в references/threats, или doc правила, который не ведёт
на раздел rules.md или файл в references. Такие места печатаются в stderr и помечаются в rules.md.

Коды выхода: 0 готово; 1 с --check: rules.md устарел или есть битые ссылки; 3 сканер не отдал каталог.
Только стандартная библиотека.
"""
import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
SKILL = SCRIPTS.parent
REFERENCES = SKILL / "references"
THREATS = REFERENCES / "threats"
RULES_MD = REFERENCES / "rules.md"

# имя сканера в отчётах (поле tool), скрипт с --list-rules, что проверяет, где лежат правила
SCANNERS = [
    ("scan_code", "scan_code.py",
     "исходники проекта: секреты в файлах и истории git, опасные файлы под git и в публичных папках, "
     "`.gitignore`, серверные секреты в клиентской сборке, правила кода (XSS, SQL, команды, TLS, CORS, JWT, "
     "редиректы, пути, next.config, Docker, compose, Actions, systemd, Caddy)",
     "`BUILTIN_RULES` в `scripts/scan_code.py`, правила кода в `data/code_rules.json`"),
    ("scan_deps", "scan_deps.py",
     "зависимости: уязвимые и вредоносные версии, выдуманные и похожие на опечатку пакеты, скрипты установки, "
     "lock-файлы, Actions без SHA, образы без тега",
     "`RULES` в `scripts/scan_deps.py`"),
    ("scan_live", "scan_live.py",
     "живой сайт: TLS и срок сертификата, редирект на https, заголовки и CSP, куки, CORS, открытые служебные "
     "файлы, секреты и source maps в отдаваемом JS, смешанный контент, SRI, формы, раскрытие ошибок, открытый "
     "редирект, порты, SPF, DMARC, CAA, захват поддомена",
     "`RULES` и `file_refs` в `scripts/scan_live.py`, служебные файлы и порты в `data/live_probes.json`"),
    ("server_audit", "server_audit_parse.py",
     "сервер: вывод `server_audit.sh` (ОС и обновления, пользователи и ключи, sshd, fail2ban, порты, "
     "фаервол и Docker, службы, права на `.env` и базы, веб-корни, Caddy, сертификаты, бэкапы, cron), "
     "разобранный `server_audit_parse.py`",
     "`RULES_META` и `FIXES` в `scripts/server_audit_parse.py`, находки выдаёт `scripts/server_audit.sh`"),
]
LEVELS = ("P0", "P1", "P2", "INFO")
LEVEL_RANK = {lv: i for i, lv in enumerate(LEVELS)}
DOC_PREFIX = "rules.md#"
RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
THREAT_HEAD_RE = re.compile(r"^###\s+([A-Z]{2,6}-\d{2,3})\s*·\s*(.+?)\s*$")
THREAT_LEVEL_RE = re.compile(r"\s*\((?:P\d|INFO)\)$")
CODE_SPAN_RE = re.compile(r"(`+)(.+?)\1")


class GenError(Exception):
    """Каталог собрать нельзя (сканер упал или отдал не JSON)."""


# ---------------------------------------------------------------- сбор данных
def _run_list_rules(script):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    cmd = [sys.executable, str(SCRIPTS / script), "--list-rules", "--json"]
    try:
        cp = subprocess.run(cmd, capture_output=True, timeout=180, env=env, cwd=str(SCRIPTS))
    except (OSError, subprocess.SubprocessError) as e:
        raise GenError(f"{script} --list-rules не запустился: {e}") from e
    out = cp.stdout.decode("utf-8", "replace")
    err = cp.stderr.decode("utf-8", "replace").strip()
    if cp.returncode != 0:
        raise GenError(f"{script} --list-rules --json: код {cp.returncode}. {err[:500]}")
    try:
        data = json.loads(out)
    except json.JSONDecodeError as e:
        raise GenError(f"{script} --list-rules --json вернул не JSON: {e}") from e
    if data.get("errors"):
        raise GenError(f"{script}: ошибки в правилах: {data['errors']}")
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise GenError(f"{script}: в выводе нет списка rules")
    return data.get("tool"), rules


def collect_catalog():
    """{tool: [правило, ...]} в порядке SCANNERS. Правило: id, level, levels?, title, refs, fix, doc."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(SCANNERS)) as ex:
        futures = [(name, ex.submit(_run_list_rules, script)) for name, script, _d, _w in SCANNERS]
        result = {}
        for name, fut in futures:
            tool, rules = fut.result()
            if tool and tool != name:
                raise GenError(f"сканер {name} называет себя {tool}: поправь SCANNERS в gen_rules_md.py")
            for r in rules:
                for key in ("id", "level", "title", "fix"):
                    if not isinstance(r.get(key), str):
                        raise GenError(f"{name}: у правила {r.get('id')!r} нет поля {key}")
                r.setdefault("refs", [])
                r.setdefault("doc", DOC_PREFIX + r["id"])
            result[name] = rules
    return result


def threat_index():
    """{id пункта: (файл относительно references, название без уровня)} и список предупреждений."""
    index, warnings = {}, []
    for md in sorted(THREATS.glob("*.md")):
        rel = md.relative_to(REFERENCES).as_posix()
        for line in md.read_text(encoding="utf-8").splitlines():
            m = THREAT_HEAD_RE.match(line)
            if not m:
                continue
            tid, title = m.group(1), THREAT_LEVEL_RE.sub("", m.group(2)).strip()
            if tid in index:
                warnings.append(f"пункт {tid} есть и в {index[tid][0]}, и в {rel}: ссылка ведёт на первый")
                continue
            index[tid] = (rel, title)
    return index, warnings


# ---------------------------------------------------------------- разметка
def _escape_plain(text):
    """Текст из сканера (не markdown): экранировать то, что markdown превратит в разметку."""
    out = []
    n = len(text)
    for i, ch in enumerate(text):
        nxt = text[i + 1] if i + 1 < n else ""
        prev = text[i - 1] if i else ""
        if ch in "\\`*[":
            out.append("\\" + ch)
        elif ch == "_" and not (prev.isalnum() and nxt.isalnum()):
            out.append("\\_")
        elif ch == "<" and nxt and (nxt.isascii() and nxt.isalpha() or nxt in "/!?"):
            out.append("\\<")
        elif ch == "&" and re.match(r"&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z]+);", text[i:]):
            out.append("&amp;")
        else:
            out.append(ch)
    return "".join(out)


def _escape_heading(text):
    """Название пункта справочника (уже markdown): спрятать только <tag> вне `кода`."""
    parts, pos = [], 0
    for m in CODE_SPAN_RE.finditer(text):
        parts.append(re.sub(r"<(?=[A-Za-z/!?])", r"\\<", text[pos:m.start()]))
        parts.append(m.group(0))
        pos = m.end()
    parts.append(re.sub(r"<(?=[A-Za-z/!?])", r"\\<", text[pos:]))
    return "".join(parts)


def _sentence(text):
    text = " ".join(str(text).split())
    return text if not text or text[-1] in ".!?" else text + "."


def _plural(n, one, few, many):
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def _rules_word(n):
    return f"{n} {_plural(n, 'правило', 'правила', 'правил')}"


def _join_or(items):
    items = list(items)
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " или " + items[-1]


def _level_phrase(rule):
    other = [lv for lv in rule.get("levels") or [] if lv != rule["level"]]
    return rule["level"] + (f" (бывает {_join_or(other)})" if other else "")


def _sort_key(rule):
    return LEVEL_RANK.get(rule["level"], len(LEVELS)), rule["id"]


# ---------------------------------------------------------------- проверка и сборка
def build(catalog, threats):
    """Собрать текст rules.md. Возвращает (текст, предупреждения, битые ссылки)."""
    warnings, broken = [], []
    by_id = {}  # id -> [(tool, rule)]
    for name, _s, _d, _w in SCANNERS:
        for r in catalog.get(name, []):
            by_id.setdefault(r["id"], []).append((name, r))
    for rid, entries in sorted(by_id.items()):
        if not RULE_ID_RE.match(rid):
            warnings.append(f"id {rid!r} не в kebab-case: якорь rules.md#{rid} может не совпасть с заголовком")
        tools = [t for t, _r in entries]
        if len(set(tools)) != len(tools):
            warnings.append(f"правило {rid} дважды в каталоге {tools[0]}: в rules.md взят первый вариант")
        for tool, r in entries:
            if not r["refs"]:
                warnings.append(f"{tool}/{rid}: refs пустые, в разделе нет ссылок на threats")
            for ref in r["refs"]:
                if ref not in threats:
                    broken.append(f"{tool}/{rid}: в refs {ref}, такого пункта нет в references/threats")
            doc = r.get("doc") or ""
            if doc.startswith(DOC_PREFIX):
                if doc[len(DOC_PREFIX):] not in by_id:
                    broken.append(f"{tool}/{rid}: doc {doc} ведёт на несуществующий раздел rules.md")
            elif not doc or not (REFERENCES / doc.split("#", 1)[0]).is_file():
                broken.append(f"{tool}/{rid}: doc {doc!r} не ведёт ни на раздел rules.md, ни на файл в references")

    home = {}  # id -> сканер, в чьей части лежит раздел (первый по порядку SCANNERS)
    for rid, entries in by_id.items():
        home[rid] = entries[0][0]

    L = []
    total = len(by_id)
    L += [
        "# Каталог правил сканеров",
        "",
        f"Все правила сканеров навыка ({_rules_word(total)}): что ловит, как исправить и где в `threats/` "
        "читать подробно. Ссылка `doc` у находки ведёт сюда: `rules.md#<id правила>`.",
        "",
        "Файл собирает `scripts/gen_rules_md.py` из `--list-rules --json` сканеров и заголовков "
        "`threats/*.md`. Руками не править: после изменения правил или справочника пересобрать и проверить.",
        "",
        "```bash",
        "python scripts/gen_rules_md.py",
        "python scripts/gen_rules_md.py --check",
        "```",
        "",
        "`--check` ничего не пишет и выходит с кодом 1, если файл устарел или у правила битая ссылка "
        "(id в `refs`, которого нет в `threats/`).",
        "",
        "## Как читать",
        "",
        "- Заголовок раздела: id правила, как в поле `rule` находки. В сводке `audit.py` за id в скобках стоит "
        "сканер: `csp-unsafe-inline (scan_live)`.",
        "- Строка «Сканер, уровень»: кто выдаёт находку и её обычный уровень. У части правил уровень зависит "
        "от места и обстоятельств (база под git опаснее в публичной папке; уязвимость прод-зависимости с "
        "CRITICAL выше обычной): в отчёте стоит итоговый уровень находки.",
        "- «Что ловит» и «Как исправить»: тексты самих сканеров, те же, что в отчёте.",
        "- «Подробно»: пункты справочника `threats/` с причинами, способами поиска и примерами. Файлы большие: "
        "пункт искать по id (`SEC-04`), целиком не читать.",
        "- Правило с одним id бывает у двух сканеров (CSP в коде и в ответе сайта): раздел один, в нём тексты "
        "обоих.",
        "",
        "## Уровни",
        "",
        "| Уровень | Что значит | Что делать |",
        "|---|---|---|",
        "| P0 | утечка или захват без условий: секрет в браузере или git, открытая база, чужие данные по id, "
        "вход без лимита, оплата без подписи | выкладывать нельзя; чинить первым; секрет ротировать |",
        "| P1 | серьёзно при условии: XSS в админке, CSP с `unsafe-inline`, нет HSTS, порт dev-сервера наружу, "
        "секрет в unit-файле | исправить до следующего релиза или записать причину |",
        "| P2 | ослабление защиты и гигиена | исправить, когда трогаешь это место; перечислить в отчёте |",
        "| INFO | справка и «не проверено» | прочитать; «не проверено» объяснить автору |",
        "",
        "## Подавление",
        "",
        "Ложное срабатывание подавляется только с причиной.",
        "",
        "- `scan_code` и `scan_deps`: комментарий `security-ok: <rule-id>: <причина>` на строке находки или "
        "строкой выше (`//`, `#`, `<!-- -->`). Без причины находка остаётся и добавляется INFO "
        "[suppress-no-reason](#suppress-no-reason). В JSON (package.json, lock-файлы) комментариев нет, такие "
        "находки `scan_deps` не подавляются.",
        "- `scan_live` и `server_audit` подавления не знают: ложное срабатывание записывается в отчёт с причиной.",
        "",
        "## Где лежат правила",
        "",
        "| Сканер | Правила | Что проверяет |",
        "|---|---|---|",
    ]
    for name, script, what, where in SCANNERS:
        L.append(f"| `{name}` (`scripts/{script}`) | {where} | {what} |")
    L += [
        "",
        "Новое правило: добавить туда, указать `refs` (id пунктов `threats/`), пересобрать этот файл, "
        "прогнать `python tests/run_tests.py`.",
        "",
        "## Оглавление",
        "",
    ]
    for name, script, _what, _where in SCANNERS:
        rules = catalog.get(name, [])
        L.append(f"**[{name}](#{name})**, {_rules_word(len(rules))}.")
        L.append("")
        for lv in LEVELS + ("другое",):
            group = sorted((r for r in rules if (r["level"] == lv) or
                            (lv == "другое" and r["level"] not in LEVELS)), key=_sort_key)
            if group:
                links = ", ".join(f"[{r['id']}](#{r['id']})" for r in group)
                L.append(f"- {lv} ({len(group)}): {links}")
        L.append("")

    for name, script, what, _where in SCANNERS:
        rules = catalog.get(name, [])
        L += [f"## {name}", "", f"`scripts/{script}`, {_rules_word(len(rules))}. Проверяет {what}.", ""]
        elsewhere = sorted(r["id"] for r in rules if home[r["id"]] != name)
        if elsewhere:
            L += ["Общие с другим сканером правила описаны в его части: "
                  + ", ".join(f"[{rid}](#{rid})" for rid in elsewhere) + ".", ""]
        seen = set()
        for r in sorted(rules, key=_sort_key):
            rid = r["id"]
            if home[rid] != name or rid in seen:
                continue
            seen.add(rid)
            L += _section(rid, by_id[rid], threats)
    text = "\n".join(L).rstrip("\n") + "\n"
    return text, warnings, broken


def _section(rid, entries, threats):
    first = {}
    for tool, r in entries:  # одно правило дважды у одного сканера: берём первый вариант
        first.setdefault(tool, r)
    entries = list(first.items())
    L = [f"### {rid}", ""]
    if len(entries) == 1:
        tool, r = entries[0]
        L += [f"Сканер `{tool}`, уровень {_level_phrase(r)}.", "",
              f"**Что ловит:** {_sentence(_escape_plain(r['title']))}", "",
              f"**Как исправить:** {_sentence(_escape_plain(r['fix']))}", ""]
    else:
        L += ["Сканеры: " + ", ".join(f"`{t}` ({_level_phrase(r)})" for t, r in entries) + ".", "",
              "**Что ловит:**", ""]
        L += [f"- `{t}`: {_sentence(_escape_plain(r['title']))}" for t, r in entries]
        L += ["", "**Как исправить:**", ""]
        L += [f"- `{t}`: {_sentence(_escape_plain(r['fix']))}" for t, r in entries]
        L.append("")
    refs = []
    for _t, r in entries:
        for ref in r["refs"]:
            if ref not in refs:
                refs.append(ref)
    bad_docs = []
    for t, r in entries:
        doc = r.get("doc") or ""
        if doc != DOC_PREFIX + rid:
            bad_docs.append(f"- `{t}`: ссылка doc у находки ведёт на `{_escape_plain(doc)}`, а не сюда.")
    if refs:
        L += ["**Подробно:**", ""]
        for ref in refs:
            if ref in threats:
                path, title = threats[ref]
                L.append(f"- [{path}]({path}) ({ref} · {_escape_heading(title)})")
            else:
                L.append(f"- `{ref}`: **битая ссылка**, такого пункта нет в `threats/`")
    else:
        L.append("**Подробно:** пунктов справочника у правила нет.")
    L.append("")
    if bad_docs:
        L += ["**Ссылка doc:**", ""] + bad_docs + [""]
    return L


# ---------------------------------------------------------------- CLI
def _first_diff(old, new):
    a, b = old.splitlines(), new.splitlines()
    for i, (x, y) in enumerate(zip(a, b), 1):
        if x != y:
            return i
    return min(len(a), len(b)) + 1


def _show(path):
    try:
        return path.resolve().relative_to(SKILL).as_posix()
    except (OSError, ValueError):
        return str(path)


def generate():
    """Собрать каталог и текст rules.md: (текст, число правил, предупреждения, битые ссылки).
    GenError, если сканер не отдал каталог или в справочнике нет пунктов."""
    catalog = collect_catalog()
    threats, warnings = threat_index()
    if not threats:
        raise GenError(f"в {THREATS} не нашлось ни одного пункта «### ID · Название»")
    text, w2, broken = build(catalog, threats)
    n_rules = len({r["id"] for rules in catalog.values() for r in rules})
    return text, n_rules, warnings + w2, broken


def read_current(target):
    """Текущий файл с переводами строк \n (git на Windows может хранить CRLF) или None, если его нет."""
    try:
        return Path(target).read_text(encoding="utf-8").replace("\r\n", "\n")
    except OSError:
        return None


def check(target, text, broken):
    """Режим --check: (код выхода, сообщение). 1, если файла нет, он устарел или есть битые ссылки."""
    old = read_current(target)
    if old is None:
        return 1, f"{_show(target)} нет: запусти python scripts/gen_rules_md.py"
    if old != text:
        return 1, (f"{_show(target)} устарел (первое расхождение в строке {_first_diff(old, text)}): "
                   "запусти python scripts/gen_rules_md.py")
    if broken:
        return 1, f"{_show(target)} совпадает со сборкой, но битых ссылок {len(broken)}: исправь refs или doc правил"
    return 0, f"{_show(target)} актуален, битых ссылок нет"


def write(target, text):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except Exception:  # noqa: BLE001
            pass
    ap = argparse.ArgumentParser(description="Сборка каталога правил references/rules.md")
    ap.add_argument("--check", action="store_true",
                    help="ничего не писать: код 1, если rules.md устарел или есть битые ссылки")
    ap.add_argument("--out", metavar="FILE", help=f"куда писать (по умолчанию {RULES_MD})")
    args = ap.parse_args(argv)
    target = Path(args.out) if args.out else RULES_MD

    try:
        text, n_rules, warnings, broken = generate()
    except GenError as e:
        print(f"ошибка: {e}", file=sys.stderr)
        return 3
    for w in warnings:
        print(f"предупреждение: {w}", file=sys.stderr)
    for b in broken:
        print(f"битая ссылка: {b}", file=sys.stderr)

    if args.check:
        code, msg = check(target, text, broken)
        if code == 0:
            print(f"{msg}, {_rules_word(n_rules)}")
        else:
            print(msg, file=sys.stderr)
        return code

    write(target, text)
    print(f"записан {_show(target)}: {_rules_word(n_rules)}"
          + (f", битых ссылок {len(broken)} (см. выше)" if broken else ", битых ссылок нет"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
