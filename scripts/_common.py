# -*- coding: utf-8 -*-
"""_common.py - общие функции проверялок навыка site-security.

Не запускается сам. Импорт из соседнего скрипта:

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _common import Report, ArgumentParser, setup_utf8, mask, iter_files, ...

Контракт отчёта (references/report.md):
уровни P0, P1, P2, INFO; код выхода 0 (нет P0), 1 (есть P0), 3 (проверку выполнить нельзя).
Только стандартная библиотека Python 3.10+: скрипты должны работать без установки пакетов.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

LEVELS = ("P0", "P1", "P2", "INFO")
MARK = {"P0": "!!", "P1": "! ", "P2": "··", "INFO": "i "}

# Служебные папки, которые не читаются при обходе исходников.
SKIP_DIRS = {
    "node_modules", ".git", ".next", ".astro", ".web", ".vercel", ".netlify", ".cache", ".turbo",
    "coverage", "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache", ".ruff_cache",
    ".pytest_cache", ".idea", ".vscode", "site-packages", ".svelte-kit", ".nuxt", ".output",
    ".parcel-cache", ".expo", ".gradle", "target", ".terraform",
}
BUILD_DIRS = {"dist", "out", "build", ".next", ".output"}
TEXT_EXTS = {
    "js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "vue", "svelte", "astro", "html", "htm",
    "py", "pyi", "json", "jsonc", "yml", "yaml", "toml", "ini", "cfg", "conf", "env", "md", "mdx",
    "txt", "sh", "bash", "ps1", "bat", "cmd", "sql", "xml", "svg", "php", "rb", "go", "rs", "java",
    "kt", "swift", "properties", "service", "timer", "caddyfile", "dockerfile", "tf", "hcl", "css",
    "scss", "map", "lock", "example", "sample", "template", "local", "production", "development",
}
MAX_FILE_BYTES = 2_000_000

SUPPRESS_RE = re.compile(r"security-ok\s*:\s*([a-z0-9][a-z0-9-]*)\s*(?::\s*(.+?))?\s*(?:\*/|-->|#\}|\}|$)", re.I)


def setup_utf8():
    """Вывод в UTF-8 на Windows, иначе кириллица превращается в кракозябры."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass


class ArgumentParser(argparse.ArgumentParser):
    """argparse с кодом выхода 3 при ошибке аргументов (3 = проверку выполнить нельзя)."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: ошибка аргументов: {message}\n")


def skill_root() -> Path:
    return Path(__file__).resolve().parent.parent


def data_root() -> Path:
    """Журнал аудитов и список своих сайтов лежат вне папки навыка, чтобы переустановка их не стёрла.
    Переменная окружения SITE_SECURITY_DATA_DIR подменяет папку (для тестов)."""
    env = os.environ.get("SITE_SECURITY_DATA_DIR")
    if env:
        return Path(env)
    return Path.home() / ".claude" / "site-security-data"


def private_files(root=None):
    """Отчёты и журнал содержат адреса, пути и улики: на Linux и macOS новые файлы получают права
    600, папки 700 (umask 077), а папка данных, созданная раньше с 755, закрывается до 700.
    На Windows права наследуются от профиля пользователя, вызов ничего не делает."""
    if os.name != "posix":
        return
    os.umask(0o077)
    d = Path(root) if root else data_root()
    try:
        if d.is_dir() and (d.stat().st_mode & 0o077):
            d.chmod(0o700)
    except OSError:
        pass


def load_data(name: str):
    """Файл из SKILL/data/ (json). name без пути: 'code_rules.json'."""
    with open(skill_root() / "data" / name, encoding="utf-8") as f:
        return json.load(f)


def mask(secret: str, keep: int = 4) -> str:
    """Секрет для отчёта: первые символы и длина. Полное значение в отчёт не попадает никогда."""
    s = str(secret)
    if len(s) <= keep + 2:
        return "*" * len(s)
    return f"{s[:keep]}…({len(s)} симв.)"


def find_project_root(path) -> Path:
    """Ближайшая папка вверх с .git, package.json или pyproject.toml; иначе сама папка."""
    p = Path(path).resolve()
    start = p if p.is_dir() else p.parent
    for cand in [start, *start.parents]:
        if any((cand / m).exists() for m in (".git", "package.json", "pyproject.toml")):
            return cand
    return start


def is_text_candidate(p: Path) -> bool:
    name = p.name.lower()
    if name in {"dockerfile", "caddyfile", "makefile", "procfile", ".env", ".npmrc", ".pypirc", ".netrc",
                ".htaccess", ".htpasswd", "nginx.conf", "docker-compose.yml", "compose.yml"}:
        return True
    if name.startswith(".env"):
        return True
    ext = p.suffix.lower().lstrip(".")
    return ext in TEXT_EXTS


def iter_files(root, include_build=False, extra_skip=()):
    """Обход текстовых файлов проекта с пропуском служебных папок.
    Папки сборки (dist, out, build, .next) пропускаются, если include_build=False."""
    root = Path(root)
    if root.is_file():
        yield root
        return
    skip = SKIP_DIRS | set(extra_skip)
    for dirpath, dirnames, filenames in os.walk(root):
        rel_parts = Path(dirpath).relative_to(root).parts
        keep = []
        for d in dirnames:
            if d in skip and not (include_build and d in BUILD_DIRS):
                continue
            if not include_build and d in BUILD_DIRS:
                continue
            keep.append(d)
        dirnames[:] = sorted(keep)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if not is_text_candidate(p):
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield p


def read_text(p: Path) -> str:
    try:
        return Path(p).read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""


def rel(p, root) -> str:
    try:
        return Path(p).resolve().relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        return Path(p).as_posix()


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def suppressed(text: str, pos: int, rule: str):
    """Подавление находки комментарием на той же или предыдущей строке:
    `// security-ok: rule-id: причина`, `# security-ok: rule-id: причина`, `<!-- security-ok: rule-id: причина -->`.
    Возвращает (True, причина) / (True, None) без причины / (False, None)."""
    cur_start = text.rfind("\n", 0, pos) + 1
    cur_end = text.find("\n", pos)
    cur_end = len(text) if cur_end < 0 else cur_end
    lines = [text[cur_start:cur_end]]
    if cur_start > 0:
        prev_start = text.rfind("\n", 0, cur_start - 1) + 1
        lines.append(text[prev_start:cur_start - 1])
    for chunk in lines:
        for m in SUPPRESS_RE.finditer(chunk.rstrip("\r")):
            if m.group(1).lower() == rule.lower():
                reason = (m.group(2) or "").strip() or None
                return True, reason
    return False, None


def run(cmd, cwd=None, timeout=120):
    """Запуск команды без оболочки. Возвращает (код, stdout, stderr); код 127, если программы нет."""
    try:
        cp = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=timeout, shell=False)
        return cp.returncode, cp.stdout, cp.stderr
    except FileNotFoundError:
        return 127, "", f"не найдено: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"таймаут {timeout} с: {' '.join(cmd)}"


def which(name):
    """Путь к программе или None. На Windows ищет и .cmd/.exe (npm, npx)."""
    import shutil
    return shutil.which(name) or (shutil.which(name + ".cmd") if os.name == "nt" else None)


# git для чтения чужого репозитория. Локальный .git/config проверяемого проекта может задать
# команды, которые git запустит сам: core.fsmonitor (при чтении индекса), diff.external,
# textconv-драйверы для git log -p, pager, проверку подписи через gpg.program.
# Флаги -c перекрывают локальный конфиг; git log дополнительно идёт с --no-textconv
# и --no-show-signature.
GIT = ["git", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
       "-c", "diff.external=", "-c", "core.pager=cat", "-c", "core.hooksPath=" + os.devnull,
       "-c", "core.quotepath=false", "-c", "log.showSignature=false", "-c", "gpg.program=false",
       "-c", "gpg.ssh.program=false", "-c", "gpg.x509.program=false"]


def git_tracked(root):
    """Список файлов под git (posix-пути) или None, если это не репозиторий."""
    code, out, _ = run([*GIT, "-C", str(root), "ls-files", "-z"])
    if code != 0:
        return None
    return [x for x in out.split("\0") if x]


def load_sites():
    """Список своих доменов из ~/.claude/site-security-data/sites.json: {"sites": [{"domain": "...", ...}]}."""
    p = data_root() / "sites.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception:
        return []
    return data.get("sites", []) if isinstance(data, dict) else []


class Report:
    """Отчёт проверялки в общем формате.

    r = Report('scan_code', target)
    r.add('secret-in-code', 'P0', file='a.ts', line=3, evidence='sk-a…(108 симв.)', fix='...', doc='threats/01-secrets.md#...')
    r.metric('files_scanned', 120)
    r.note('история git не проверялась: флаг --no-history')
    r.finish(as_json=args.json, out=args.out)   # печать и код выхода
    """

    def __init__(self, tool, target, version=1):
        self.tool = tool
        self.target = str(target)
        self.version = version
        self.findings = []
        self.metrics = {}
        self.notes = []
        self.error = None
        self.not_checked = False
        self._seen = set()

    def add(self, rule, level, dedupe=True, **fields):
        assert level in LEVELS, level
        key = (rule, fields.get("file"), fields.get("line"), fields.get("url"), fields.get("evidence"))
        if dedupe and key in self._seen:
            return None
        self._seen.add(key)
        f = {"tool": self.tool, "rule": rule, "level": level}
        for k, v in fields.items():
            if v is None or v == "":
                continue
            if k == "evidence" and isinstance(v, str) and len(v) > 160:
                v = v[:157] + "..."
            f[k] = v
        self.findings.append(f)
        return f

    def metric(self, key, value):
        self.metrics[key] = value

    def note(self, text):
        self.notes.append(text)

    def fail(self, message):
        """Проверку выполнить нельзя: статус error, код выхода 3."""
        self.error = message

    def counts(self):
        c = {lv: 0 for lv in LEVELS}
        for f in self.findings:
            c[f["level"]] += 1
        return c

    def status(self):
        if self.error:
            return "error"
        if self.not_checked:
            return "not_checked"
        c = self.counts()
        return "findings" if (c["P0"] or c["P1"] or c["P2"]) else "ok"

    def to_dict(self):
        d = {"tool": self.tool, "version": self.version, "target": self.target,
             "status": self.status(), "counts": self.counts(), "findings": self.findings,
             "metrics": self.metrics, "notes": self.notes}
        if self.error:
            d["error"] = self.error
        return d

    def print_text(self):
        print(f"{self.tool}: {self.target}")
        if self.error:
            print(f"ОШИБКА: {self.error}")
        for lv in LEVELS:
            items = [f for f in self.findings if f["level"] == lv]
            if not items:
                continue
            print()
            for f in items:
                where = ""
                if f.get("file"):
                    where = f["file"] + (f":{f['line']}" if f.get("line") else "")
                elif f.get("url"):
                    where = f["url"]
                line = f"{MARK[lv]} {f['rule']:<28} {where}"
                if f.get("evidence"):
                    line += f"  «{f['evidence']}»"
                print(line)
                if f.get("fix"):
                    print(f"     → {f['fix']}")
        for n in self.notes:
            print(f"i  {n}")
        c = self.counts()
        print()
        if self.error:
            verdict = "ОШИБКА"
        elif c["P0"]:
            verdict = "есть P0, выкладывать нельзя"
        elif c["P1"]:
            verdict = "P0 нет, есть P1: выкладывать после исправления или записанного решения о риске"
        else:
            verdict = "P0 и P1 нет"
        print(f"P0: {c['P0']}, P1: {c['P1']}, P2: {c['P2']}, INFO: {c['INFO']}. Итог: {verdict}")

    def exit_code(self):
        if self.error:
            return 3
        return 1 if self.counts()["P0"] else 0

    def finish(self, as_json=False, out=None, code=None, quiet=False):
        d = self.to_dict()
        if out:
            private_files()
            Path(out).parent.mkdir(parents=True, exist_ok=True)
            Path(out).write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
        if as_json:
            print(json.dumps(d, ensure_ascii=False, indent=1))
        elif not quiet:
            self.print_text()
        sys.exit(self.exit_code() if code is None else code)
