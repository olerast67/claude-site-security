# -*- coding: utf-8 -*-
"""Тесты server_audit.sh и server_audit_parse.py.

(а) bash -n проходит; (б) статическая проверка: в скрипте нет команд записи и изменения,
у медленных команд есть timeout; (в) запуск в Git Bash (не Ubuntu) не падает и помечает
недоступное как НЕ ПРОВЕРЕНО, плюс запуск с подменёнными командами (ss, iptables, docker...)
проверяет, что находки срабатывают и не срабатывают там, где не должны; (г) разбор фикстуры
tests/fixtures/server_audit/sample_report.txt. К серверам и в сеть тесты не ходят.
"""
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
SH = SCRIPTS / "server_audit.sh"
PARSER = SCRIPTS / "server_audit_parse.py"
FIXTURE = HERE / "fixtures" / "server_audit" / "sample_report.txt"
sys.path.insert(0, str(SCRIPTS))

import server_audit_parse as sap  # noqa: E402

EXPECTED = sap.EXPECTED_SECTIONS


def find_bash():
    """Bash из Git for Windows (usr/bin/bash.exe не переписывает PATH, поэтому подмены видны).
    На Linux и macOS обычный bash. WSL-овский System32\\bash.exe не подходит."""
    if os.name != "nt":
        return shutil.which("bash"), None
    roots = []
    for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramW6432"), os.environ.get("ProgramFiles(x86)"),
                 os.environ.get("LOCALAPPDATA") and str(Path(os.environ["LOCALAPPDATA"]) / "Programs")):
        if base:
            roots.append(Path(base) / "Git")
    git = shutil.which("git")
    if git:
        g = Path(git).resolve()
        roots += [g.parent.parent, g.parent.parent.parent]
    for root in roots:
        b = root / "usr" / "bin" / "bash.exe"
        if b.is_file():
            return str(b), str(root / "usr" / "bin")
    w = shutil.which("bash")
    if w and "system32" not in w.lower() and "windowsapps" not in w.lower():
        return w, None
    return None, None


BASH, BASH_BIN = find_bash()


def bash_env(prefix_dirs=()):
    env = dict(os.environ)
    parts = [str(d) for d in prefix_dirs]
    if BASH_BIN:
        parts.append(BASH_BIN)
    parts.append(env.get("PATH", ""))
    env["PATH"] = os.pathsep.join(parts)
    env.pop("BASH_ENV", None)
    env.pop("ENV", None)
    return env


def run_script(cwd, prefix_dirs=(), timeout=240):
    """Запуск как на сервере: bash -s, скрипт приходит через stdin."""
    cp = subprocess.run([BASH, "-s"], input=SH.read_bytes(), capture_output=True, cwd=str(cwd),
                        env=bash_env(prefix_dirs), timeout=timeout)
    return cp.returncode, cp.stdout.decode("utf-8", errors="replace"), cp.stderr.decode("utf-8", errors="replace")


def code_lines(text):
    """Строки кода без пустых и строк-комментариев (номер, строка)."""
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        yield i, line


ALLOWED_REDIRECTS = re.compile(r"&>\s*/dev/null|\d?>\s*/dev/null|\d?>&\d")

# Команды записи и изменения (список из задания и близкие к ним).
FORBIDDEN = [
    (r"(?<![\w/.|-])(rm|mv|cp|tee|chmod|chown|chgrp|dd|truncate|mkdir|rmdir|touch|ln|install|shred|unlink|mkfifo|mknod"
     r"|reboot|shutdown|poweroff|halt|kill|pkill|killall|useradd|userdel|usermod|groupadd|passwd|chpasswd|chage|visudo"
     r"|mount|umount|swapoff|swapon|modprobe|insmod|rmmod|wget)(?![\w|)=-])", "команда записи или изменения"),
    (r"\bsed\b[^|;]*\s-(?:[a-zA-Z]*i\b|-in-place)", "sed -i"),
    (r"\bsystemctl\s+(?:--\S+\s+)*(start|stop|restart|reload|try-restart|reload-or-restart|enable|disable|mask|unmask|kill"
     r"|daemon-reload|daemon-reexec|edit|set-property|isolate|reboot|poweroff|halt|link|preset|revert|reset-failed"
     r"|set-default|set-environment|import-environment)\b", "systemctl меняет состояние"),
    (r"\bapt(?:-get)?\s+(?:-\S+\s+)*(install|update|upgrade|full-upgrade|dist-upgrade|remove|purge|autoremove|reinstall)\b", "apt меняет систему"),
    (r"\bapt-get\b", "apt-get"),
    (r"\bdpkg\s+(-i|-r|-P|--install|--remove|--purge|--configure)", "dpkg меняет систему"),
    (r"\b(snap|pip3?|npm|pnpm|yarn|gem)\s+(install|remove|refresh|add|i)\b", "установка пакетов"),
    (r"\bip6?tables\b[^|;]*\s-(A|I|D|F|X|P|N|R|Z|E)\b", "iptables меняет правила"),
    (r"\bip6?tables-(restore|apply)\b", "iptables-restore"),
    (r"\bnetfilter-persistent\s+(save|reload|flush|start|restart)\b", "netfilter-persistent меняет правила"),
    (r"\bnft\s+(add|delete|flush|insert|replace|create|destroy|reset|-f)\b", "nft меняет правила"),
    (r"\bufw\s+(--force\s+)?(enable|disable|allow|deny|reject|limit|delete|insert|reset|reload|default|route|logging|prepend)\b", "ufw меняет правила"),
    (r"\bdocker\s+(run|exec|stop|start|restart|kill|rm|rmi|pull|push|create|update|compose|system|volume|network|cp|commit"
     r"|build|prune|pause|unpause|login|swarm|service|stack|image|container|save|load|tag|attach)\b", "docker меняет состояние"),
    (r"\bcaddy\s+(reload|stop|start|run|fmt|upgrade|add-package|remove-package|trust|untrust|validate|adapt)\b", "caddy меняет состояние"),
    (r"\bfail2ban-client\s+(set|unban|reload|restart|stop|start|add|flushlogs)\b", "fail2ban-client меняет состояние"),
    (r"\bcscli\s+(decisions\s+(add|delete)|bouncers\s+(add|delete)|hub\s+(update|upgrade)|collections\s+(install|remove))", "cscli меняет состояние"),
    (r"(?<![\w/.-])crontab(?![\w./-])(?![^\n]*\s-l\b)", "crontab без -l"),
    (r"\b(timedatectl|hostnamectl)\s+set", "смена настроек"),
    (r"\bsysctl\s+(-w|--write|-p|--load|--system)\b", "sysctl меняет ядро"),
    (r"\bjournalctl\b[^|;]*--(vacuum|rotate|flush|relinquish)", "journalctl меняет журнал"),
    (r"(?:^|[;&|(]|\$\()\s*(?:t\s+|r\s+|\$TMO\s+)?(curl|wget|nc|ncat|socat|scp|rsync|ssh|telnet)\s", "сетевая команда"),
    (r"(?:^|[;&|(]|\$\()\s*(?:t\s+|r\s+)?sudo\s+(?!-n\b)", "sudo без -n"),
    (r"\bexec\s", "exec"),
    (r"\beval\b", "eval"),
    (r"(?:^|[;&|(]|\$\()\s*(source|\.)\s", "source"),
    (r"^\s*set\s+-[a-zA-Z]*e", "set -e"),
    (r"\bmktemp\b", "временные файлы"),
]

# Медленные или зависающие команды: в позиции команды только через t, r или $TMO.
SLOW = ("find|ss|iptables|ip6tables|nft|docker|journalctl|systemctl|sshd|apt|dpkg-query|fail2ban-client|cscli|openssl"
        "|systemd-analyze|last|lastb|crontab|ufw|caddy|timedatectl|ssh-keygen|aa-status|sysctl|ip|uptime|uname|who|sudo"
        "|netfilter-persistent")
BARE_SLOW = re.compile(r"(?:^|;|&&|\|\||\s\||\$\(|\bthen\b|\bdo\b|\bif\b|\belse\b|!\s)\s*(" + SLOW + r")(?=\s|$)")


def violations(text):
    out = []
    for i, line in code_lines(text):
        rest = ALLOWED_REDIRECTS.sub(" ", line)
        if ">" in rest:
            out.append((i, "перенаправление в файл", line.strip()))
        for rx, why in FORBIDDEN:
            if re.search(rx, line):
                out.append((i, why, line.strip()))
        m = BARE_SLOW.search(line)
        if m:
            out.append((i, f"{m.group(1)} без timeout (t, r)", line.strip()))
    return out


def extract_function(text, name):
    m = re.search(r"^" + re.escape(name) + r"\(\) \{\n.*?^\}\n", text, re.S | re.M)
    assert m, name
    return m.group(0)


@unittest.skipUnless(BASH, "нет bash (Git Bash)")
class ShellSyntax(unittest.TestCase):
    def test_bash_n(self):
        cp = subprocess.run([BASH, "-n"], input=SH.read_bytes(), capture_output=True, env=bash_env(), timeout=60)
        self.assertEqual(cp.returncode, 0, cp.stderr.decode("utf-8", "replace"))

    def test_bash_n_cyrillic_path(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "проверка сервера"
            d.mkdir()
            p = d / "аудит сервера.sh"
            p.write_bytes(SH.read_bytes())
            cp = subprocess.run([BASH, "-n", str(p)], capture_output=True, env=bash_env(), timeout=60)
            self.assertEqual(cp.returncode, 0, cp.stderr.decode("utf-8", "replace"))


class ShellStatic(unittest.TestCase):
    def setUp(self):
        self.raw = SH.read_bytes()
        self.text = self.raw.decode("utf-8")

    def test_utf8_lf_and_header(self):
        self.assertNotIn(b"\r", self.raw, "в скрипте CRLF: bash на сервере сломается")
        self.assertFalse(self.raw.startswith(b"\xef\xbb\xbf"), "BOM в начале скрипта")
        self.assertTrue(self.text.startswith("#!/usr/bin/env bash\n# -*- coding: utf-8 -*-"))

    def test_set_u_without_set_e(self):
        self.assertRegex(self.text, r"(?m)^set -u$")
        self.assertNotRegex(self.text, r"(?m)^\s*set\s+-[a-zA-Z]*e")
        self.assertNotIn("set -o errexit", self.text)

    def test_timeout_and_stdin_guard(self):
        self.assertIn('TMO="timeout 10"', self.text)
        self.assertRegex(self.text, r'(?m)^main "\$@" </dev/null$', "main должен идти с </dev/null (bash -s)")

    def test_no_write_or_change_commands(self):
        v = violations(self.text)
        self.assertEqual(v, [], "\n".join(f"{i}: {why}: {line}" for i, why, line in v))

    def test_checker_catches_bad_code(self):
        bad = [
            "rm -rf /tmp/x", "echo x > /etc/foo", "printf x >> /var/log/a", "cmd | tee /tmp/a",
            "systemctl restart caddy", "t systemctl --now enable fail2ban", "apt-get update", "apt install -y fail2ban",
            "iptables -A INPUT -j DROP", "r ip6tables -P INPUT DROP", "docker run --rm alpine", "r docker exec db sh",
            "sed -i 's/a/b/' /etc/ssh/sshd_config", "chmod 600 /opt/.env", "caddy reload", "ufw allow 22",
            "crontab -r", "nft flush ruleset", "x=$(curl -s https://example.org)", "sudo cat /etc/shadow",
            "ss -tulpn", "docker ps", "find / -name x", "set -e", "fail2ban-client set sshd unbanip 1.2.3.4",
        ]
        for line in bad:
            self.assertTrue(violations(line), f"не пойман: {line}")

    def test_checker_accepts_safe_code(self):
        good = [
            "x=$(r ss -tulpnH 2>/dev/null)", "have docker >/dev/null 2>&1", "echo oops >&2",
            "t systemctl is-active fail2ban 2>/dev/null", "r iptables -S 2>/dev/null",
            "c=$(r crontab -l -u \"$u\" 2>/dev/null)", "t apt list --upgradable 2>/dev/null",
            "awk -F: '$3 == 0 && $1 != \"root\" {print $1}' /etc/passwd", "kv file \"/etc/crontab\"",
            "r docker ps --format '{{.Names}}' 2>/dev/null", "r find /opt -maxdepth 5 -type f 2>/dev/null",
            "if [ \"$n\" -gt 4 ]; then", "done < <(printf '%s\\n' \"$x\")",
        ]
        for line in good:
            self.assertEqual(violations(line), [], f"ложное срабатывание: {line}")

    def test_all_sections_in_order(self):
        found = re.findall(r"(?m)^\s*sec ([a-z-]+)$", self.text)
        self.assertEqual(found, EXPECTED)

    def test_rules_have_fixes(self):
        rules = set(re.findall(r"\bfnd ([a-z0-9-]+) ", self.text))
        rules |= {"sensitive-in-webroot"}
        missing = sorted(r for r in rules if r not in sap.FIXES)
        self.assertEqual(missing, [], "нет исправления в FIXES")
        for r in rules:
            self.assertIn(r, self.text[:6000], f"правило {r} не описано в шапке скрипта")


FAKE_TOKEN = "FAKEFAKE" + "Q" * 36

MOCKS = {
    "id": """case "${1:-}" in -u) echo 0 ;; -un) echo root ;; -nG) echo root ;; *) echo 'uid=0(root) gid=0(root)' ;; esac""",
    "ss": r"""cat <<'EOF'
tcp   LISTEN 0      4096       0.0.0.0:2222      0.0.0.0:*    users:(("sshd",pid=801,fd=3))
tcp   LISTEN 0      4096          [::]:2222         [::]:*    users:(("sshd",pid=801,fd=4))
tcp   LISTEN 0      4096       0.0.0.0:5432      0.0.0.0:*    users:(("docker-proxy",pid=1500,fd=4))
tcp   LISTEN 0      511      127.0.0.1:6379      0.0.0.0:*    users:(("redis-server",pid=900,fd=6))
tcp   LISTEN 0      4096     127.0.0.1:2019      0.0.0.0:*    users:(("caddy",pid=700,fd=9))
tcp   LISTEN 0      4096             *:443             *:*    users:(("caddy",pid=700,fd=7))
tcp   LISTEN 0      4096             *:80              *:*    users:(("caddy",pid=700,fd=8))
tcp   LISTEN 0      511        0.0.0.0:8080      0.0.0.0:*    users:(("node",pid=1200,fd=20))
tcp   LISTEN 0      4096       0.0.0.0:8443      0.0.0.0:*    users:(("xray",pid=650,fd=3))
udp   UNCONN 0      0          0.0.0.0:68        0.0.0.0:*    users:(("dhclient",pid=500,fd=6))
udp   UNCONN 0      0       127.0.0.53%lo:53     0.0.0.0:*    users:(("systemd-resolve",pid=400,fd=13))
EOF""",
    "sshd": """[ "${1:-}" = -T ] && printf 'port 2222\\npermitrootlogin yes\\npasswordauthentication no\\nkbdinteractiveauthentication no\\nusepam yes\\npubkeyauthentication yes\\nmaxauthtries 3\\nx11forwarding yes\\npermitemptypasswords no\\nauthenticationmethods any\\n'""",
    "iptables": """printf -- '-P INPUT ACCEPT\\n-P FORWARD ACCEPT\\n-P OUTPUT ACCEPT\\n-N DOCKER\\n-N DOCKER-USER\\n-A INPUT -i lo -j ACCEPT\\n-A INPUT -p tcp -m tcp --dport 2222 -j ACCEPT\\n-A INPUT -m conntrack --ctstate INVALID -j DROP\\n-A DOCKER-USER -j RETURN\\n'""",
    "ip6tables": """printf -- '-P INPUT DROP\\n-P FORWARD DROP\\n-P OUTPUT ACCEPT\\n-A INPUT -i lo -j ACCEPT\\n'""",
    "docker": r"""case "${1:-}" in
  info) echo 'Server Version: 27.0' ;;
  ps) if [ "${2:-}" = -q ]; then printf 'aaa111\nbbb222\nccc333\n'; else
        printf 'shop-db\tpostgres:16\t0.0.0.0:5432->5432/tcp, [::]:5432->5432/tcp\nweb\tmyapp\t127.0.0.1:3000->3000/tcp\nadminer\tadminer:latest\t0.0.0.0:8081->8080/tcp\n'; fi ;;
  inspect) printf '/shop-db|false||bridge|/var/lib/docker/volumes/pg/_data;\n/web|true|node|bridge|/var/run/docker.sock;/srv/app;\n/adminer|false|www-data|host|\n' ;;
esac""",
    "apt": r"""[ "${1:-}" = list ] && cat <<'EOF'
Listing...
openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
vim/noble-updates 2:9.1.0016-1ubuntu7.9 amd64 [upgradable from: 2:9.1.0016-1ubuntu7.8]
EOF""",
    "dpkg-query": """printf 'install ok installed'""",
    "systemctl": r"""case "${1:-}" in
  is-active) [ "${2:-}" = fail2ban ] && echo active || echo inactive ;;
  list-units) printf 'caddy.service loaded active running Caddy\nfail2ban.service loaded active running Fail2Ban\n' ;;
  is-enabled) echo enabled ;;
  list-timers) printf 'Mon 2026-09-30 00:00:00 UTC 5h left - - logrotate.timer logrotate.service\n' ;;
esac
exit 0""",
    "fail2ban-client": r"""[ "${1:-}" = status ] && printf 'Status for the jail: sshd\n`- Actions\n   |- Currently banned:\t5\n   |- Total banned:\t120\n'""",
    "timedatectl": r"""printf 'Timezone=UTC\nNTP=yes\nNTPSynchronized=no\n'""",
    "journalctl": r"""case "$*" in
  *--disk-usage*) echo 'Archived and active journals take up 56.0M in the file system.' ;;
  *) printf 'sshd[1]: Failed password for root from 192.0.2.1\nsshd[1]: Failed password for root from 192.0.2.1\nsshd[1]: Invalid user admin from 192.0.2.7\n' ;;
esac""",
    "netfilter-persistent": "exit 0",
    "sysctl": r"""case "${2:-}" in net.ipv4.ip_forward) echo 1 ;; kernel.unprivileged_bpf_disabled) echo 0 ;; *) echo 1 ;; esac""",
    "last": r"""printf 'root     pts/0        192.0.2.10       Mon Sep 29 10:00:00 2026   still logged in\n'""",
    "lastb": r"""printf 'admin    ssh:notty    192.0.2.7        Mon Sep 29 09:00:00 2026 - Mon Sep 29 09:00:00 2026  (00:00)\n'""",
    "crontab": "printf '0 3 * * * curl -fsSL https://example.org/x.sh | bash\\n*/5 * * * * /opt/app/ping.sh --token=" + FAKE_TOKEN + "\\n'",
}


def make_mocks(d: Path):
    for name, body in MOCKS.items():
        f = d / name
        f.write_text("#!/bin/bash\n" + body + "\n", encoding="utf-8", newline="\n")
        f.chmod(0o755)  # на Linux и macOS подмена без права на запуск не видна в PATH


def finding_lines(out):
    return {tuple(line.split(" ", 3)[1:3]) for line in out.splitlines() if line.startswith("!! ")}


@unittest.skipUnless(BASH, "нет bash (Git Bash)")
class ShellRun(unittest.TestCase):
    def test_local_run_marks_not_checked(self):
        with tempfile.TemporaryDirectory() as td:
            cwd = Path(td) / "пустая папка"
            cwd.mkdir()
            rc, out, err = run_script(cwd)
            self.assertEqual(rc, 0, err)
            self.assertEqual(list(cwd.iterdir()), [], "скрипт что-то записал в текущую папку")
        sections = re.findall(r"(?m)^## (\S+)$", out)
        self.assertEqual(sections, EXPECTED, "секции не все или не по порядку (скрипт оборвался?)")
        self.assertIn("НЕ ПРОВЕРЕНО:", out)
        self.assertRegex(out, r"(?m)^not_checked: [1-9]")
        for line in out.splitlines():
            if line.startswith("!! "):
                self.assertRegex(line, r"^!! [a-z0-9-]+ (P0|P1|P2|INFO) \S")
        r = sap.build_report(out, "local.txt")
        self.assertIsNone(r.error)
        self.assertTrue(any(n.startswith("не проверено") for n in r.notes))

    def test_mocked_ubuntu_findings(self):
        with tempfile.TemporaryDirectory() as td:
            mocks = Path(td) / "подмены команд"
            mocks.mkdir()
            make_mocks(mocks)
            before = sorted(p.name for p in mocks.iterdir())
            cwd = Path(td) / "cwd"
            cwd.mkdir()
            rc, out, err = run_script(cwd, prefix_dirs=[mocks])
            self.assertEqual(rc, 0, err)
            self.assertEqual(list(cwd.iterdir()), [])
            self.assertEqual(sorted(p.name for p in mocks.iterdir()), before)
        self.assertIn("mode: root", out)
        got = finding_lines(out)
        expect = {
            ("db-listens-public", "P0"), ("service-listens-public", "P1"), ("public-service-expected", "INFO"),
            ("firewall-open", "P1"), ("firewall-not-persistent", "P2"), ("docker-db-port-public", "P0"),
            ("docker-port-public", "P2"), ("docker-bypasses-firewall", "P1"), ("docker-root-user", "P2"),
            ("docker-privileged", "P1"), ("docker-sock-mounted", "P1"), ("docker-host-network", "INFO"),
            ("docker-image-latest", "INFO"), ("pending-security-updates", "P1"), ("no-auto-updates", "P1"),
            ("ssh-root-login", "P1"), ("ssh-x11-forwarding", "P2"), ("ntp-not-synced", "P2"),
            ("ssh-failed-logins", "INFO"), ("cron-pipe-to-shell", "P1"), ("secret-in-cron", "P2"),
            ("unprivileged-bpf", "INFO"), ("ip-forward-open", "INFO"),
        }
        self.assertTrue(expect <= got, f"не сработали: {sorted(expect - got)}")
        rules = {r for r, _ in got}
        for rule in ("ssh-password-auth", "firewall-open-ipv6", "no-bruteforce-protection", "ssh-maxauthtries",
                     "caddy-admin-public", "docker-api-public", "ssh-kbd-interactive"):
            self.assertNotIn(rule, rules, f"ложное срабатывание {rule}")
        net = out.split("## network", 1)[1].split("## firewall", 1)[0]
        self.assertNotIn("6379", "".join(l for l in net.splitlines() if l.startswith("!! ")), "redis на 127.0.0.1 не публичный")
        self.assertNotIn(":2222", "".join(l for l in net.splitlines() if l.startswith("!! ")), "порт SSH из sshd -T")
        self.assertEqual(sum(1 for l in out.splitlines() if l.startswith("!! db-listens-public")), 1, "IPv4 и IPv6 одного порта: одна находка")
        docker = out.split("## docker", 1)[1].split("## services", 1)[0]
        self.assertNotIn("3000", "".join(l for l in docker.splitlines() if l.startswith("!! ")), "порт на 127.0.0.1 не публичный")
        self.assertIn("fail2ban_sshd: jail активен, забанено сейчас 5, всего 120", out)
        self.assertNotIn(FAKE_TOKEN, out, "секрет из crontab попал в отчёт")
        self.assertNotIn(FAKE_TOKEN[8:30], out)
        r = sap.build_report(out, "mocked.txt")
        self.assertEqual(r.exit_code(), 1)
        c = r.counts()
        for lv in ("P0", "P1", "P2", "INFO"):
            self.assertEqual(str(c[lv]), re.search(rf"(?m)^{lv}: (\d+)$", out).group(1))


@unittest.skipUnless(BASH, "нет bash (Git Bash)")
class ShellHelpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SH.read_text(encoding="utf-8")

    def call(self, func, data):
        code = extract_function(self.text, func) + "\n" + func + "\n"
        cp = subprocess.run([BASH, "-c", code], input=data.encode("utf-8"), capture_output=True, env=bash_env(), timeout=60)
        self.assertEqual(cp.returncode, 0, cp.stderr.decode("utf-8", "replace"))
        return cp.stdout.decode("utf-8")

    def test_masksec_hides_secrets(self):
        bcrypt = "$2a$14$" + "Ab1/" * 13 + "Z"
        secrets = {
            f"\t\tuser {bcrypt}": bcrypt,
            "DATABASE_URL=postgres://app:" + "S3cr" + "etPass@db:5432/app": "S3cretPass",
            "header Authorization \"Bearer " + "eyJ" + "x" * 40 + "\"": "eyJ" + "x" * 40,
            "key sk-ant-api03-" + "A" * 95: "A" * 95,
            "0 * * * * TELEGRAM_BOT_TOKEN=" + "12345678:" + "B" * 35 + " /opt/bot/run.sh": "B" * 35,
            "/opt/app/sync --password hunter2FAKE": "hunter2FAKE",
            "0 3 * * * mysqldump -uroot -pDbPw7FAKE shop > /b.sql": "DbPw7FAKE",
            "0 3 * * * sshpass -p SshPw7FAKE ssh u@h": "SshPw7FAKE",
            "*/5 * * * * curl -u admin:CurlPw7FAKE https://x/hook": "CurlPw7FAKE",
            "0 1 * * * restic --pass ResticPw7FAKE backup /srv": "ResticPw7FAKE",
            "0 1 * * * tool --api-key=ApiK7FAKE run": "ApiK7FAKE",
            "\tdns cloudflare CfTok7FAKE": "CfTok7FAKE",
        }
        for line, secret in secrets.items():
            out = self.call("masksec", line + "\n")
            self.assertNotIn(secret, out, f"не замаскировано: {line[:40]}")
        self.assertIn("user [hash]", self.call("masksec", f"\t\tuser {bcrypt}\n"))

    def test_masksec_keeps_structure(self):
        safe = ["root * /srv/example.com/dist", "reverse_proxy 127.0.0.1:3000", "30 3 * * * /opt/shop-api/backup.sh",
                "encode zstd gzip", "header X-Content-Type-Options nosniff", "shop.example.com {", "\tfile_server",
                "0 2 * * * mkdir -p /srv/backups && cp -p a b", "\tdns cloudflare {env.CF_API_TOKEN}"]
        for line in safe:
            self.assertEqual(self.call("masksec", line + "\n").rstrip("\n"), line)

    def run_code(self, code, data):
        cp = subprocess.run([BASH, "-c", code], input=data.encode("utf-8"), capture_output=True, env=bash_env(), timeout=60)
        self.assertEqual(cp.returncode, 0, cp.stderr.decode("utf-8", "replace"))
        return cp.stdout.decode("utf-8")

    def test_caddy_admin_not_taken_from_basicauth(self):
        line = next(l.strip() for l in self.text.splitlines() if l.strip().startswith("adm=$("))
        cases = [
            ("site {\n\tbasic_auth {\n\t\tadmin $2a$14$" + "x" * 53 + "\n\t}\n}\n", ""),
            ("{\n\tadmin 0.0.0.0:2019\n}\n", "0.0.0.0:2019"),
            ("{\n\tadmin [::]:2019\n}\n", "[::]:2019"),
            ("{\n\tadmin :2019\n}\n", ":2019"),
            ("{\n\tadmin off\n}\n", "off"),
            ("{\n\tadmin unix//run/caddy-admin.sock\n}\n", "unix//run/caddy-admin.sock"),
        ]
        for caddy, want in cases:
            out = self.run_code("all=$(cat)\n" + line + "\nprintf '%s' \"$adm\"\n", caddy)
            self.assertEqual(out, want, caddy)

    def test_input_closed(self):
        func = extract_function(self.text, "input_closed")
        cases = [
            ("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n", "no"),
            ("-P INPUT ACCEPT\n-A INPUT -m conntrack --ctstate INVALID -j DROP\n", "no"),
            ("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 3306 -j DROP\n", "no"),
            ("-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n", "yes"),
            ("-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -j DROP\n", "yes"),
            ("-P INPUT ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n", "yes"),
            ("-P INPUT DROP\n-A INPUT -j ufw-before-input\n", "yes"),
        ]
        for rules, want in cases:
            out = self.run_code(func + '\ninput_closed "$(cat)"\n', rules)
            self.assertEqual(out.strip(), want, rules)

    def test_env_names_prints_only_names(self):
        data = ("export JWT_SECRET=" + FAKE_TOKEN + "\nDATABASE_URL=postgres://u:" + "FAKEpw" + "@h/db\n"
                "# COMMENTED=1\nPORT = 3000\n\n")
        out = self.call("env_names", data).strip()
        self.assertEqual(out, "DATABASE_URL,JWT_SECRET,PORT")


def run_parser(args, input_bytes=None):
    env = dict(os.environ)
    env.pop("PYTHONIOENCODING", None)
    cp = subprocess.run([sys.executable, str(PARSER), *args], input=input_bytes, capture_output=True, env=env, timeout=60)
    return cp.returncode, cp.stdout.decode("utf-8"), cp.stderr.decode("utf-8", "replace")


class Parser(unittest.TestCase):
    def test_fixture_levels_and_exit_code(self):
        rc, out, err = run_parser([str(FIXTURE), "--json"])
        self.assertEqual(rc, 1, err)
        d = json.loads(out)
        self.assertEqual(d["tool"], "server_audit")
        self.assertEqual(d["target"], "vps-msk-1")
        self.assertEqual(d["counts"], {"P0": 2, "P1": 5, "P2": 3, "INFO": 8})
        levels = {f["rule"]: f["level"] for f in d["findings"]}
        self.assertEqual(levels["db-listens-public"], "P0")
        self.assertEqual(levels["docker-db-port-public"], "P0")
        self.assertEqual(levels["firewall-open-ipv6"], "P1")
        self.assertEqual(levels["secret-in-unit"], "P1")
        self.assertEqual(levels["reboot-required"], "P2")
        self.assertEqual(levels["ssh-root-key-only"], "INFO")
        for f in d["findings"]:
            self.assertEqual(f["file"], "sample_report.txt")
            self.assertIsInstance(f["line"], int)
            self.assertEqual(f["doc"], "rules.md#" + f["rule"])
            self.assertTrue(f["fix"] and f["fix"] != sap.DEFAULT_FIX, f["rule"])
            self.assertLessEqual(len(f["evidence"]), 160)
            self.assertNotIn("—", f["evidence"] + f["fix"])
        notes = "\n".join(d["notes"])
        self.assertIn("не проверено: [tls-local] tls-local: нет программы openssl", notes)
        self.assertIn("секция accounts-activity пустая", notes)
        self.assertNotIn("не совпадает", notes)
        self.assertEqual(d["metrics"]["os"], "Ubuntu 24.04.3 LTS")

    def test_text_output_and_cyrillic_paths(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "отчёты сервера"
            d.mkdir()
            rep = d / "отчёт 1.txt"
            rep.write_bytes(FIXTURE.read_bytes())
            out_json = d / "результат" / "итог.json"
            rc, out, err = run_parser([str(rep), "--out", str(out_json)])
            self.assertEqual(rc, 1, err)
            self.assertIn("Итог: есть P0", out)
            self.assertIn("db-listens-public", out)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["counts"]["P0"], 2)
            self.assertEqual(sorted(p.name for p in d.iterdir()), ["отчёт 1.txt", "результат"])

    def test_utf16_and_crlf_report(self):
        text = FIXTURE.read_text(encoding="utf-8").replace("\n", "\r\n")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.txt"
            p.write_bytes(text.encode("utf-16"))
            rc, out, err = run_parser([str(p), "--json"])
        self.assertEqual(rc, 1, err)
        self.assertEqual(json.loads(out)["counts"], {"P0": 2, "P1": 5, "P2": 3, "INFO": 8})

    def test_stdin(self):
        rc, out, err = run_parser(["-", "--json"], input_bytes=FIXTURE.read_bytes())
        self.assertEqual(rc, 1, err)
        self.assertEqual(json.loads(out)["counts"]["P0"], 2)

    def test_clean_report_exit_0(self):
        lines = ["## meta", "host: clean", "mode: root"]
        for s in EXPECTED[1:-1]:
            lines += [f"## {s}", "k: v"]
        lines += ["!! ssh-root-key-only INFO root входит только по ключу", "## summary", "P0: 0", "P1: 0", "P2: 0", "INFO: 1"]
        r = sap.build_report("\n".join(lines) + "\n", "clean.txt")
        self.assertEqual(r.exit_code(), 0)
        self.assertEqual(r.status(), "ok")
        self.assertEqual(r.notes, [])

    def test_not_a_report_exit_3(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "junk.txt"
            p.write_text("Permission denied (publickey).\n", encoding="utf-8")
            rc, out, err = run_parser([str(p), "--json"])
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(out)["status"], "error")

    def test_missing_file_and_bad_args_exit_3(self):
        rc, out, err = run_parser([str(HERE / "нет такого файла.txt")])
        self.assertEqual(rc, 3)
        rc, out, err = run_parser([])
        self.assertEqual(rc, 3)
        rc, out, err = run_parser([str(FIXTURE), "--no-such-flag"])
        self.assertEqual(rc, 3)

    def test_truncated_report_notes_missing_sections(self):
        text = FIXTURE.read_text(encoding="utf-8").split("## cron", 1)[0]
        r = sap.build_report(text, "cut.txt")
        notes = "\n".join(r.notes)
        self.assertIn("нет секций cron, logs, kernel, accounts-activity, summary", notes)
        self.assertEqual(r.exit_code(), 1)

    def test_secret_in_description_is_masked(self):
        key = "sk-ant-api03-" + "A" * 95
        text = f"## meta\nhost: h\nmode: root\n## cron\n!! secret-in-cron P2 строка с ключом {key}\n## summary\n"
        r = sap.build_report(text, "s.txt")
        ev = r.findings[0]["evidence"]
        self.assertNotIn(key, ev)
        self.assertNotIn("A" * 20, ev)

    def test_unknown_level_summary_mismatch_and_user_mode(self):
        text = FIXTURE.read_text(encoding="utf-8").replace("P0: 2\n", "P0: 5\n").replace("mode: root", "mode: user (без root)")
        text = text.replace("## logs\n", "## logs\n!! weird-rule P5 непонятно\n")
        r = sap.build_report(text, "x.txt")
        notes = "\n".join(r.notes)
        self.assertIn("server-audit-unknown-line", notes)
        self.assertIn("не совпадает", notes)
        self.assertIn("без root и sudo", notes)

    def test_unknown_rule_gets_default_fix(self):
        r = sap.build_report("## meta\nhost: h\n## ssh\n!! brand-new-rule P1 что-то новое\n", "n.txt")
        self.assertEqual(r.findings[0]["fix"], sap.DEFAULT_FIX)
        self.assertEqual(r.findings[0]["level"], "P1")


class RulesCatalog(unittest.TestCase):
    def test_meta_covers_shell_rules(self):
        # каждое правило из FIXES (то есть из server_audit.sh) имеет метаданные с refs
        for rule in sap.FIXES:
            self.assertIn(rule, sap.RULES_META, f"нет RULES_META для {rule}")

    def test_catalog_valid(self):
        from _threats import threat_ids
        known = threat_ids()  # пункты справочника references/threats
        cat = sap.rules_catalog()
        ids = {r["id"] for r in cat}
        for want in ("db-listens-public", "docker-privileged", "sensitive-in-webroot", "no-backups"):
            self.assertIn(want, ids)
        for r in cat:
            self.assertIn(r["level"], ("P0", "P1", "P2", "INFO"))
            self.assertTrue(r["title"] and r["fix"], r["id"])
            self.assertNotIn("—", r["title"])
            self.assertNotIn("–", r["title"])
            self.assertIsInstance(r["refs"], list)
            self.assertTrue(r["refs"], f"{r['id']} без refs")
            self.assertEqual(r["doc"], "rules.md#" + r["id"])
            for ref in r["refs"]:
                self.assertIn(ref, known, f"{r['id']} ссылается на несуществующий {ref}")

    def test_list_rules_cli(self):
        rc, out, err = run_parser(["--list-rules", "--json"])
        self.assertEqual(rc, 0, err)
        d = json.loads(out)
        self.assertEqual(d["tool"], "server_audit")
        self.assertTrue(any(r["id"] == "db-listens-public" and r["level"] == "P0" for r in d["rules"]))


if __name__ == "__main__":
    unittest.main()


class ParserScrub(unittest.TestCase):
    def test_known_formats_masked(self):
        tok = "12345678:" + "AAH" + "c" * 32
        out = sap.scrub(f"secret-in-cron P2 строка: BOT={tok} /opt/bot.sh")
        self.assertNotIn(tok, out)
        self.assertIn("/opt/bot.sh", out)
