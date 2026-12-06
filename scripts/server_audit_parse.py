# -*- coding: utf-8 -*-
"""server_audit_parse.py: разбор вывода server_audit.sh в общий отчёт навыка (tool server_audit).

server_audit.sh выполняется на сервере только для чтения и печатает строки
«## секция», «key: value», «!! rule-id P0|P1|P2|INFO описание» и «НЕ ПРОВЕРЕНО: ...».
Этот скрипт читает такой вывод на рабочей машине: находки становятся записями Report
(с исправлением по-русски и якорем справочника), «НЕ ПРОВЕРЕНО» и пустые или
отсутствующие секции попадают в notes. Сам ничего не проверяет и никуда не подключается.

Запуск:
    ssh root@server 'bash -s' < scripts/server_audit.sh > report.txt      (Git Bash)
    cmd /c "ssh root@server bash -s < scripts\\server_audit.sh > report.txt" (PowerShell 5.1)
    python scripts/server_audit_parse.py report.txt
    python scripts/server_audit_parse.py report.txt --json
    python scripts/server_audit_parse.py report.txt --out reports/server.json
    ssh root@server 'bash -s' < scripts/server_audit.sh | python scripts/server_audit_parse.py -

Флаги:
    report        файл с выводом server_audit.sh или «-» для stdin
    --json        печать JSON-отчёта вместо текста
    --out FILE    сохранить JSON-отчёт в файл

Код выхода: 0 нет P0, 1 есть P0, 3 разобрать нельзя (нет файла, это не вывод server_audit.sh).
Кодировку файла определяет сам: UTF-8 (с BOM и без) и UTF-16 (так пишет «>» в PowerShell 5.1).

Правила приходят из server_audit.sh (список там же в шапке); уровень берётся из строки «!!».
Для каждого известного правила здесь есть исправление (FIXES), русское название и refs
(пункты исследования) в RULES_META, а также ссылка на общий каталог rules.md#<rule-id>.
Каталог правил печатает `server_audit_parse.py --list-rules [--json]`.
Неизвестное правило тоже попадает в отчёт с общим советом.
Дополнительно: server-audit-unknown-line (заметка, строка «!!» с непонятным уровнем).
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import Report, ArgumentParser, setup_utf8, mask, load_data  # noqa: E402

TOOL = "server_audit"
DOC = "rules.md"

EXPECTED_SECTIONS = [
    "meta", "system", "updates", "users", "ssh", "brute-force", "network", "firewall", "docker",
    "services", "secrets-files", "web-roots", "caddy", "tls-local", "backups", "cron", "logs",
    "kernel", "accounts-activity", "summary",
]

FIXES = {
    "reboot-required": "Перезагрузи сервер в спокойное время, чтобы заработали обновлённое ядро и библиотеки.",
    "ntp-not-synced": "Включи синхронизацию времени: timedatectl set-ntp true (и проверь systemd-timesyncd).",
    "apt-lists-stale": "Обнови списки пакетов (apt update) и проверь, что работает apt-daily.timer.",
    "pending-security-updates": "Установи обновления безопасности: apt update и apt upgrade (или unattended-upgrade -v).",
    "no-auto-updates": "Поставь и включи автообновления: apt install unattended-upgrades, затем dpkg-reconfigure -plow unattended-upgrades.",
    "extra-uid0": "Выясни, откуда второй пользователь с UID 0 (частый след взлома): удали его и проверь сервер целиком.",
    "sudo-nopasswd": "Убедись, что sudo без пароля нужен именно этим пользователям и их ключи SSH под контролем.",
    "ssh-dss-key": "Удали ключ ssh-dss из authorized_keys и замени его на ed25519 (ssh-keygen -t ed25519).",
    "ssh-rsa-weak": "Замени короткий RSA-ключ на ed25519 (ssh-keygen -t ed25519) и удали старый из authorized_keys.",
    "ssh-root-login": "Поставь PermitRootLogin prohibit-password (или no) в /etc/ssh/sshd_config.d/ и перезапусти ssh, проверив вход во второй сессии.",
    "ssh-root-key-only": "Для VPS с входом по ключу это нормально; строже: входить обычным пользователем и поставить PermitRootLogin no.",
    "ssh-password-auth": "Поставь PasswordAuthentication no в /etc/ssh/sshd_config.d/00-hardening.conf, проверь вход по ключу во второй сессии и перезапусти ssh.",
    "ssh-kbd-interactive": "Поставь KbdInteractiveAuthentication no, если не используешь двухфакторный вход через PAM.",
    "ssh-pubkey-disabled": "Включи PubkeyAuthentication yes и входи по ключу, а не по паролю.",
    "ssh-maxauthtries": "Поставь MaxAuthTries 3 в конфигурации sshd.",
    "ssh-x11-forwarding": "Поставь X11Forwarding no в конфигурации sshd.",
    "ssh-allowlist": "Проверь, что в AllowUsers и AllowGroups нет лишних пользователей.",
    "ssh-empty-passwords": "Немедленно поставь PermitEmptyPasswords no и PasswordAuthentication no, затем перезапусти ssh.",
    "ssh-match-blocks": "Проверь блоки Match вручную (sshd -T -C user=...,host=...,addr=...): в них может снова включаться вход по паролю.",
    "f2b-no-sshd-jail": "Включи jail sshd в /etc/fail2ban/jail.local ([sshd] enabled = true) и перезапусти fail2ban.",
    "crowdsec-no-bouncer": "Поставь bouncer (crowdsec-firewall-bouncer-iptables), иначе crowdsec только записывает атаки.",
    "no-bruteforce-protection": "Поставь fail2ban с jail sshd (или crowdsec с bouncer), даже если вход по паролю выключен.",
    "ssh-failed-logins": "Это фон интернета: при выключенных паролях не опасно, при большом числе включи fail2ban.",
    "db-listens-public": "Привяжи базу к 127.0.0.1 (или к сети Docker без публикации порта) и закрой порт фаерволом.",
    "docker-api-public": "Немедленно закрой API Docker: убери -H tcp:// из настроек dockerd и оставь только unix-сокет.",
    "caddy-admin-public": "Верни admin API на localhost:2019 (или admin off) в глобальном блоке Caddyfile.",
    "service-listens-public": "Привяжи сервис к 127.0.0.1 и отдавай наружу через Caddy, либо закрой порт фаерволом.",
    "public-service-expected": "Проверь, что этот порт действительно должен быть открыт наружу.",
    "firewall-open": "Разреши только SSH, 80 и 443, поставь политику INPUT DROP и сохрани правила (netfilter-persistent save).",
    "firewall-open-ipv6": "Повтори правила для IPv6 в ip6tables с политикой INPUT DROP и сохрани их (netfilter-persistent save).",
    "firewall-not-persistent": "Сохрани правила (netfilter-persistent save) и включи службу netfilter-persistent, чтобы они пережили перезагрузку.",
    "docker-bypasses-firewall": "Публикуй порты контейнеров как 127.0.0.1:порт:порт или добавь запрещающие правила в цепочку DOCKER-USER.",
    "docker-db-port-public": "Убери публикацию порта базы из compose (ports) или замени её на 127.0.0.1:порт:порт.",
    "docker-port-public": "Публикуй порт как 127.0.0.1:порт:порт, если к нему ходит только Caddy.",
    "docker-image-latest": "Закрепи версию образа (тег с номером или digest), чтобы обновление было осознанным.",
    "docker-privileged": "Убери privileged: true и выдай только нужные capabilities (cap_add) или устройства.",
    "docker-root-user": "Задай пользователя без прав root в образе или compose (USER или user: 1000:1000).",
    "docker-host-network": "Используй сеть bridge и публикуй только нужные порты на 127.0.0.1.",
    "docker-sock-mounted": "Не монтируй /var/run/docker.sock в контейнер; если он нужен, ставь docker-socket-proxy с ограничением API.",
    "secret-in-unit": "Перенеси секреты в EnvironmentFile с правами 600 root:root (или в LoadCredential) и убери их из Environment= и аргументов.",
    "env-file-perms": "Поставь на файл с переменными права 600 (владелец root или пользователь службы).",
    "env-file-owner": "Сделай владельцем файла root (chown root:root) или пользователя самой службы.",
    "service-runs-as-root": "Заведи службе отдельного пользователя (User= в unit-файле) и включи NoNewPrivileges=yes и ProtectSystem=strict.",
    "world-readable-secret": "Закрой файл от чужих: chmod 600, владелец пользователь службы; ключи и .env не храни в веб-корне.",
    "world-readable-xray-config": "Поставь на конфигурацию xray права 600 (или 640 с группой службы).",
    "sensitive-in-webroot": "Убери файл из веб-корня (выкладывай только папку сборки) и закрой служебные пути в Caddy: respond 404 для /.git/*, /.env* и архивов.",
    "caddy-browse": "Убери browse у file_server, если листинг каталогов не нужен намеренно.",
    "caddy-missing-headers": "Добавь в сайт блок header с Strict-Transport-Security, Content-Security-Policy и X-Content-Type-Options nosniff.",
    "caddy-no-body-limit": "Добавь request_body { max_size 10MB } (под размер своих загрузок) в сайты с формами и загрузками.",
    "caddy-basicauth": "Проверь, что хэши созданы через caddy hash-password и пароль длинный и уникальный.",
    "nginx-autoindex": "Поставь autoindex off, если листинг каталогов не нужен намеренно.",
    "nginx-server-tokens": "Добавь server_tokens off; в блок http.",
    "tls-cert-expiring": "Посмотри journalctl -u caddy: обычно мешает закрытый порт 80 или 443, DNS не на этот сервер или лимит Let's Encrypt.",
    "no-backups": "Настрой ежедневный бэкап баз и данных (restic или borg) с шифрованием и копией вне сервера.",
    "backup-stale": "Проверь задание бэкапа в cron или таймере и его логи: последний бэкап слишком старый.",
    "backup-world-readable": "Поставь права 600 на файлы бэкапов и 700 на их каталог.",
    "backup-unencrypted": "Шифруй бэкапы перед хранением (age, gpg или restic с паролем).",
    "backup-local-only": "Добавь копию вне сервера (rclone в облако, restic или borg на другой хост) и проверь восстановление.",
    "cron-pipe-to-shell": "Держи скрипт на сервере или скачивай его в файл, сверяй хэш и только потом запускай.",
    "secret-in-cron": "Вынеси секрет в файл с правами 600 и читай его в скрипте, а не в строке crontab.",
    "journald-volatile": "Включи постоянный журнал: Storage=persistent и SystemMaxUse=500M в /etc/systemd/journald.conf.",
    "caddy-no-access-log": "Включи log в сайтах Caddyfile (output file /var/log/caddy/access.log с roll_size).",
    "unprivileged-bpf": "Поставь kernel.unprivileged_bpf_disabled=1 в файле /etc/sysctl.d/.",
    "ip-forward-open": "Поставь политику FORWARD DROP и разреши пересылку только нужным интерфейсам (Docker добавляет свои правила сам).",
    "apparmor-disabled": "Включи AppArmor (в Ubuntu он есть по умолчанию) и проверь aa-status.",
}
DEFAULT_FIX = "Смотри описание находки и справочник по серверу."

# Метаданные правил server_audit.sh для каталога rules.md: rule -> (основной уровень,
# русское название, refs (пункты справочника references/threats/*.md)). Fix берётся из FIXES.
# rules.md собирает gen_rules_md.py.
# Уровень основной; часть правил в отчёте меняет уровень по контексту (см. шапку server_audit.sh).
RULES_META = {
    "reboot-required": ("P2", "Нужна перезагрузка после обновлений", ["INF-03", "SUP-27"]),
    "ntp-not-synced": ("P2", "Часы не синхронизированы по NTP", ["AUTH-12", "INF-15"]),
    "apt-lists-stale": ("INFO", "Списки пакетов apt устарели", ["INF-03", "SUP-27"]),
    "pending-security-updates": ("P1", "Не установлены обновления безопасности", ["INF-03", "SUP-27"]),
    "no-auto-updates": ("P1", "Не включены автообновления безопасности", ["INF-03", "SUP-27"]),
    "extra-uid0": ("P0", "Второй пользователь с UID 0 (след взлома)", ["IR-01"]),
    "sudo-nopasswd": ("INFO", "sudo без пароля", ["INF-33"]),
    "ssh-dss-key": ("P1", "Слабый ключ ssh-dss в authorized_keys", ["INF-02"]),
    "ssh-rsa-weak": ("P2", "Короткий RSA-ключ SSH", ["INF-02"]),
    "ssh-root-login": ("P1", "Разрешён вход root по SSH", ["AI-12", "INF-01"]),
    "ssh-root-key-only": ("INFO", "Root входит только по ключу", ["AI-12", "INF-01"]),
    "ssh-password-auth": ("P0", "Разрешён вход по паролю по SSH", ["AI-12", "ABU-01", "INF-01"]),
    "ssh-kbd-interactive": ("P1", "Разрешён keyboard-interactive вход", ["AI-12", "INF-01"]),
    "ssh-pubkey-disabled": ("INFO", "Вход по ключу отключён", ["INF-01"]),
    "ssh-maxauthtries": ("P2", "MaxAuthTries больше 3", ["ABU-01", "INF-01"]),
    "ssh-x11-forwarding": ("P2", "Включён X11Forwarding", ["INF-02", "SUP-15"]),
    "ssh-allowlist": ("INFO", "Проверь AllowUsers/AllowGroups", ["INF-01", "INF-02"]),
    "ssh-empty-passwords": ("P0", "Разрешены пустые пароли SSH", ["AI-12", "INF-01"]),
    "ssh-match-blocks": ("INFO", "Блоки Match в sshd (проверить вручную)", ["AI-12", "INF-01"]),
    "f2b-no-sshd-jail": ("P2", "fail2ban без jail sshd", ["ABU-01", "ABU-03", "INF-06"]),
    "crowdsec-no-bouncer": ("P2", "crowdsec без bouncer (только пишет атаки)", ["ABU-01", "INF-06"]),
    "no-bruteforce-protection": ("P2", "Нет защиты от перебора (fail2ban/crowdsec)", ["ABU-01", "ABU-03", "INF-06"]),
    "ssh-failed-logins": ("INFO", "Неуспешные входы по SSH (фон интернета)", ["ABU-01"]),
    "db-listens-public": ("P0", "База слушает на публичном адресе", ["SUP-19", "AI-12", "INF-05", "INF-09"]),
    "docker-api-public": ("P0", "API Docker открыт наружу", ["SUP-19", "AI-12", "INF-31"]),
    "caddy-admin-public": ("P0", "admin API Caddy открыт на всех адресах", ["SUP-19", "AI-12", "INJ-13", "INF-16"]),
    "service-listens-public": ("P1", "Служба слушает на публичном адресе", ["SUP-19", "ABU-03", "DOS-05", "INF-05"]),
    "public-service-expected": ("INFO", "Открытый порт (проверь, что так и надо)", ["SUP-19"]),
    "firewall-open": ("P1", "Фаервол не закрывает лишние порты (IPv4)", ["SUP-19", "AI-12", "INF-04"]),
    "firewall-open-ipv6": ("P1", "Фаервол не закрывает лишние порты (IPv6)", ["SUP-19", "AI-12", "INF-04"]),
    "firewall-not-persistent": ("P2", "Правила фаервола не сохраняются при перезагрузке", ["SUP-19", "INF-04"]),
    "docker-bypasses-firewall": ("P1", "Docker публикует порты в обход фаервола", ["SUP-19", "AI-12", "ABU-03", "INF-08"]),
    "docker-db-port-public": ("P0", "Контейнер публикует порт базы на всех адресах", ["SUP-19", "AI-12", "INF-08"]),
    "docker-port-public": ("P2", "Контейнер публикует порт на всех адресах", ["SUP-19", "ABU-03", "INF-08"]),
    "docker-image-latest": ("INFO", "Контейнер на образе latest или без тега", ["SUP-17"]),
    "docker-privileged": ("P1", "Контейнер запущен с --privileged", ["SUP-18", "AI-12", "INF-10"]),
    "docker-root-user": ("P2", "Контейнер работает от root", ["SUP-18", "AI-12"]),
    "docker-host-network": ("INFO", "Контейнер в сети host", ["SUP-18", "INF-10"]),
    "docker-sock-mounted": ("P1", "В контейнер смонтирован docker.sock", ["SUP-18", "AI-12", "INF-10"]),
    "secret-in-unit": ("P1", "Секрет в systemd unit (Environment= или ExecStart)", ["SEC-10", "INF-12"]),
    "env-file-perms": ("P1", "EnvironmentFile с широкими правами", ["SEC-10", "PRIV-26", "INF-11"]),
    "env-file-owner": ("P1", "EnvironmentFile принадлежит не той учётке", ["SEC-10", "PRIV-26", "INF-11"]),
    "service-runs-as-root": ("INFO", "Служба приложения работает от root", ["AI-12", "PRIV-26", "INF-13"]),
    "world-readable-secret": ("P0", "Секрет или ключ читается всеми пользователями", ["SEC-01", "PRIV-26", "AI-14", "INF-11"]),
    "world-readable-xray-config": ("P2", "Конфигурация xray читается всеми", ["PRIV-26", "SEC-27"]),
    "sensitive-in-webroot": ("P0", "Служебный файл в веб-корне (.git, .env, бэкап)", ["SEC-11", "PRIV-02", "BAK-03", "AI-14", "INF-18"]),
    "caddy-browse": ("P1", "В Caddy включён листинг каталогов (browse)", ["AI-14", "INF-17"]),
    "caddy-missing-headers": ("INFO", "В Caddyfile нет заголовков безопасности", ["AI-09", "INF-20"]),
    "caddy-no-body-limit": ("INFO", "Не задан request_body max_size в Caddy", ["DOS-01", "INF-19"]),
    "caddy-basicauth": ("INFO", "В Caddy есть basicauth", ["AUTH-11", "ABU-01"]),
    "nginx-autoindex": ("P1", "В nginx включён autoindex (листинг каталогов)", ["AI-14"]),
    "nginx-server-tokens": ("INFO", "nginx показывает свою версию", ["SUP-01"]),
    "tls-cert-expiring": ("P1", "Сертификат истёк или скоро истекает", ["MON-01", "INF-22"]),
    "no-backups": ("P1", "Не найдено бэкапов своих данных", ["BAK-01", "BAK-02", "INF-14"]),
    "backup-stale": ("P1", "Самый свежий бэкап слишком старый", ["BAK-02", "MON-01", "INF-14"]),
    "backup-world-readable": ("P1", "Бэкапы читаются всеми пользователями", ["BAK-02", "PRIV-16", "INF-14", "SEC-25"]),
    "backup-unencrypted": ("P2", "Бэкапы без шифрования", ["BAK-02", "PRIV-16", "INF-14"]),
    "backup-local-only": ("INFO", "Бэкапы не выгружаются вне сервера", ["BAK-02", "INF-14"]),
    "cron-pipe-to-shell": ("P1", "cron скачивает код и передаёт в shell", ["SUP-25"]),
    "secret-in-cron": ("P2", "Секрет в строке cron (виден в ps)", ["SEC-10", "MON-03"]),
    "journald-volatile": ("INFO", "Журнал systemd только в памяти", ["PRIV-17", "MON-02", "INF-15"]),
    "caddy-no-access-log": ("INFO", "Access-логи Caddy не включены", ["MON-02", "IR-01", "INF-15"]),
    "unprivileged-bpf": ("INFO", "Разрешён непривилегированный BPF", ["INF-03", "INF-13"]),
    "ip-forward-open": ("INFO", "Пересылка пакетов при политике FORWARD ACCEPT", ["SUP-19", "INF-08"]),
    "apparmor-disabled": ("INFO", "AppArmor выключен", ["INF-13"]),
}


def rules_catalog():
    """Каталог правил server_audit для сборки rules.md: id, level, title, refs, fix, doc."""
    out = []
    for rule in FIXES:
        meta = RULES_META.get(rule)
        level = meta[0] if meta else "P2"
        title = meta[1] if meta else rule
        refs = list(meta[2]) if meta else []
        out.append({"id": rule, "level": level, "title": title, "refs": refs,
                    "fix": FIXES.get(rule, DEFAULT_FIX), "doc": f"{DOC}#{rule}"})
    return out


def print_rules(as_json):
    cat = rules_catalog()
    if as_json:
        print(json.dumps({"tool": TOOL, "rules": cat}, ensure_ascii=False, indent=1))
    else:
        for r in cat:
            print(f"{r['level']:<4} {r['id']:<26} {r['title']}  [{', '.join(r['refs'])}]")


SECTION_RE = re.compile(r"^##\s+(\S.*?)\s*$")
FINDING_RE = re.compile(r"^!!\s+([a-z0-9][a-z0-9-]*)\s+(\S+)\s*(.*)$")
NOT_CHECKED_RE = re.compile(r"^НЕ ПРОВЕРЕНО:\s*(.*)$")
KV_RE = re.compile(r"^([A-Za-z0-9_.@-]+):\s?(.*)$")
LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_=-]{32,}")
BCRYPT_RE = re.compile(r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}")
LEVELS = ("P0", "P1", "P2", "INFO")



def decode_report(raw: bytes) -> str:
    """Текст отчёта из байтов: UTF-16 (PowerShell 5.1 «>»), UTF-8 с BOM или без."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    head = raw[:400]
    if head and head.count(b"\x00") * 3 > len(head):
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def scrub(text: str) -> str:
    """Защита на всякий случай: скрипт на сервере уже маскирует секреты, но если в описание
    попала длинная случайная строка или хэш bcrypt, в отчёт идёт только mask()."""
    text = BCRYPT_RE.sub(lambda m: mask(m.group(0)), text)
    for rx in _known_secret_res():
        text = rx.sub(lambda m: mask(m.group(0)), text)
    return LONG_TOKEN_RE.sub(lambda m: mask(m.group(0)), text)


_SECRET_RES = None


def _known_secret_res():
    """Форматы ключей из data/secret_patterns.json: короткие токены (Telegram, Stripe и др.) тоже маскируются."""
    global _SECRET_RES
    if _SECRET_RES is None:
        _SECRET_RES = []
        try:
            for pat in load_data("secret_patterns.json").get("patterns", []):
                try:
                    _SECRET_RES.append(re.compile(pat["regex"]))
                except (re.error, KeyError, TypeError):
                    pass
        except Exception:  # без файла данных остаётся маска длинных строк
            pass
    return _SECRET_RES


def parse(text: str, report_name: str):
    """Разбор текста. Возвращает словарь: findings (list), notes (list), meta, summary, sections."""
    res = {"findings": [], "notes": [], "meta": {}, "system": {}, "summary": {}, "sections": [], "unparsed": 0}
    section = None
    data_count = {}
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.rstrip("\r").rstrip()
        if not line.strip():
            continue
        m = SECTION_RE.match(line)
        if m:
            section = m.group(1)
            if section not in data_count:
                res["sections"].append(section)
                data_count[section] = 0
            continue
        if section is None:
            res["unparsed"] += 1
            continue
        m = FINDING_RE.match(line)
        if m:
            data_count[section] += 1
            rule, level, desc = m.group(1), m.group(2), m.group(3).strip()
            if level not in LEVELS:
                res["notes"].append(f"server-audit-unknown-line: строка {lineno} с непонятным уровнем «{level}»: {scrub(line)[:120]}")
                continue
            res["findings"].append({"rule": rule, "level": level, "desc": scrub(desc) or rule,
                                    "line": lineno, "section": section})
            continue
        m = NOT_CHECKED_RE.match(line.strip())
        if m:
            data_count[section] += 1
            res["notes"].append(f"не проверено: [{section}] {scrub(m.group(1).strip())}")
            continue
        if line.startswith("| "):
            data_count[section] += 1
            continue
        m = KV_RE.match(line)
        if m:
            data_count[section] += 1
            key, val = m.group(1), m.group(2).strip()
            if section in ("meta", "system"):
                res[section][key] = val
            elif section == "summary":
                res["summary"][key] = val
            continue
        res["unparsed"] += 1
    res["data_count"] = data_count
    return res


def build_report(text: str, report_path: str) -> Report:
    name = Path(report_path).name if report_path != "-" else "stdin"
    p = parse(text, name)
    host = p["meta"].get("host") or ""
    r = Report(TOOL, host or report_path)
    if not p["sections"]:
        r.fail("файл не похож на вывод server_audit.sh: нет ни одной строки «## секция»")
        return r
    if "meta" not in p["sections"]:
        r.note("в отчёте нет секции meta: возможно, это не вывод server_audit.sh или начало обрезано")
    for f in p["findings"]:
        r.add(f["rule"], f["level"], dedupe=False, file=name, line=f["line"], section=f["section"],
              host=host or None, evidence=f["desc"], fix=FIXES.get(f["rule"], DEFAULT_FIX),
              doc=f"{DOC}#{f['rule']}")
    for n in p["notes"]:
        r.note(n)
    for sec in p["sections"]:
        if sec != "summary" and p["data_count"].get(sec, 0) == 0:
            r.note(f"не проверено: секция {sec} пустая (нет данных)")
    missing = [s for s in EXPECTED_SECTIONS if s not in p["sections"]]
    if missing:
        r.note("не проверено: в отчёте нет секций " + ", ".join(missing)
               + " (вывод оборвался, скрипт упал или это старая версия server_audit.sh)")
    mode = p["meta"].get("mode", "")
    if mode and not (mode.startswith("root") or mode.startswith("sudo")):
        r.note("проверка шла без root и sudo: часть секций не проверена, запусти от root (ssh root@сервер)")
    if "summary" in p["sections"]:
        c = r.counts()
        for lv in LEVELS:
            val = p["summary"].get(lv)
            if val is not None and val.isdigit() and int(val) != c[lv]:
                r.note(f"счёт {lv} в summary ({val}) не совпадает с числом разобранных строк ({c[lv]}): проверь отчёт глазами")
    for key in ("host", "mode", "version", "date", "user"):
        if p["meta"].get(key):
            r.metric(key if key != "version" else "script_version", p["meta"][key])
    for key in ("os", "kernel"):
        if p["system"].get(key):
            r.metric(key, p["system"][key])
    r.metric("report", report_path)
    r.metric("sections", len(p["sections"]))
    r.metric("not_checked", sum(1 for n in p["notes"] if n.startswith("не проверено")))
    if p["unparsed"]:
        r.metric("unparsed_lines", p["unparsed"])
    return r


def main(argv=None):
    setup_utf8()
    ap = ArgumentParser(prog="server_audit_parse.py",
                        description="Разбор вывода server_audit.sh в отчёт навыка site-security.")
    ap.add_argument("report", nargs="?", help="файл с выводом server_audit.sh или «-» для stdin")
    ap.add_argument("--json", action="store_true", help="печать JSON-отчёта")
    ap.add_argument("--out", help="сохранить JSON-отчёт в файл")
    ap.add_argument("--list-rules", action="store_true", help="показать все правила (id, уровень, refs, fix) и выйти")
    args = ap.parse_args(argv)
    if args.list_rules:
        print_rules(args.json)
        return
    if not args.report:
        ap.error("нужен файл отчёта или флаг --list-rules")
    if args.report == "-":
        raw = sys.stdin.buffer.read()
    else:
        path = Path(args.report)
        if not path.is_file():
            r = Report(TOOL, args.report)
            r.fail(f"нет файла отчёта: {args.report}")
            r.finish(as_json=args.json, out=args.out)
        try:
            raw = path.read_bytes()
        except OSError as e:
            r = Report(TOOL, args.report)
            r.fail(f"файл отчёта не читается: {e}")
            r.finish(as_json=args.json, out=args.out)
    r = build_report(decode_report(raw), args.report)
    r.finish(as_json=args.json, out=args.out)


if __name__ == "__main__":
    main()
