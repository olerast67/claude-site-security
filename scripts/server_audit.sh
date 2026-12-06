#!/usr/bin/env bash
# -*- coding: utf-8 -*-
# server_audit.sh: проверка защищённости VPS (Ubuntu 22.04/24.04) ТОЛЬКО ДЛЯ ЧТЕНИЯ.
#
# Скрипт ничего не меняет, не перезапускает, не ставит и не пишет в файлы: только читает
# конфигурацию и печатает отчёт в stdout. Секреты не печатаются никогда: для Environment=,
# .env и EnvironmentFile выводятся только имена переменных, права и владелец файла;
# Caddyfile и строки cron печатаются с маскировкой хэшей, паролей и токенов.
#
# Справка: bash server_audit.sh --help (только печать текста, проверки не запускаются).
#
# Запуск с рабочей машины (Git Bash или cmd):
#   ssh root@server 'bash -s' < server_audit.sh > report.txt
#   python server_audit_parse.py report.txt            (разбор в общий отчёт навыка)
# Из PowerShell 5.1 оператор < не работает, а > пишет UTF-16, поэтому через cmd:
#   cmd /c "ssh root@server bash -s < server_audit.sh > report.txt"
# Под обычным пользователем с sudo без пароля скрипт сам вызывает sudo -n; без root и sudo
# секции, которым нужен root, помечаются строкой «НЕ ПРОВЕРЕНО: ...: нужен root».
#
# Формат вывода (машинно-читаемый):
#   ## <секция>                       начало секции
#   key: value                        данные
#   | <строка>                        строка Caddyfile (замаскированная)
#   !! <rule-id> P0|P1|P2|INFO <текст> находка, которую скрипт оценил сам
#   НЕ ПРОВЕРЕНО: <что>: <почему>     проверку выполнить нельзя
#
# Секции: meta, system, updates, users, ssh, brute-force, network, firewall, docker,
# services, secrets-files, web-roots, caddy, tls-local, backups, cron, logs, kernel,
# accounts-activity, summary.
#
# Правила (id, уровень):
#   reboot-required P2, ntp-not-synced P2, apt-lists-stale INFO, pending-security-updates P1,
#   no-auto-updates P1, extra-uid0 P0, sudo-nopasswd INFO, ssh-dss-key P1, ssh-rsa-weak P2,
#   ssh-root-login P1, ssh-root-key-only INFO, ssh-password-auth P0 (INFO, если пароль только
#   вторым фактором; P1 без root, если значение взято из умолчаний OpenSSH),
#   ssh-kbd-interactive P1 (P2 при UsePAM no), ssh-pubkey-disabled INFO,
#   ssh-maxauthtries P2, ssh-x11-forwarding P2, ssh-allowlist INFO, ssh-empty-passwords P0,
#   ssh-match-blocks INFO, f2b-no-sshd-jail P2, crowdsec-no-bouncer P2,
#   no-bruteforce-protection P2, ssh-failed-logins INFO, db-listens-public P0,
#   docker-api-public P0, caddy-admin-public P0, service-listens-public P1,
#   public-service-expected INFO, firewall-open P1, firewall-open-ipv6 P1 (INFO без IPv6),
#   firewall-not-persistent P2, docker-bypasses-firewall P1, docker-db-port-public P0,
#   docker-port-public P2, docker-image-latest INFO, docker-privileged P1, docker-root-user P2,
#   docker-host-network INFO, docker-sock-mounted P1, secret-in-unit P1, env-file-perms P1,
#   env-file-owner P1, service-runs-as-root INFO, world-readable-secret P0/P1,
#   world-readable-xray-config P2, sensitive-in-webroot P0 (P1 архив в папке загрузок,
#   P2 .env.example и .DS_Store), caddy-browse P1, caddy-missing-headers INFO,
#   caddy-no-body-limit INFO, caddy-basicauth INFO, nginx-autoindex P1,
#   nginx-server-tokens INFO, tls-cert-expiring P1, no-backups P1, backup-stale P1,
#   backup-world-readable P1, backup-unencrypted P2, backup-local-only INFO,
#   cron-pipe-to-shell P1, secret-in-cron P2, journald-volatile INFO, caddy-no-access-log INFO,
#   unprivileged-bpf INFO, ip-forward-open INFO, apparmor-disabled INFO.
#
# Правила для этого файла (их проверяет tests/test_server_audit.py):
#   set -u без set -e; каждая внешняя команда через t/r (timeout 10); никаких записей в файлы:
#   единственные перенаправления вывода: 2>/dev/null, >/dev/null и >&2. В awk и [ ] сравнения
#   пишутся только через < и -gt, чтобы символ «больше» не появлялся в коде вообще.
#   Вся логика внутри main, который запускается с </dev/null: при запуске через «bash -s»
#   команды не съедят остаток скрипта из stdin.

set -u
export LC_ALL=C.UTF-8 LANG=C.UTF-8
PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SCRIPT_VERSION=1
C_P0=0; C_P1=0; C_P2=0; C_INFO=0; C_NC=0
CUR=""
TMO=""
ROOT=0
SUDO=""
MODE="user"
NOW=0
SSH_PORTS="22"
PUBLIC_TCP=""
DU_STATE="unknown"
FWD_POLICY=""
WEBROOTS=""
CADDY_FILES=""
LOGIN_USERS=""
DB_PORTS=" 3306 5432 6379 27017 27018 9200 9300 11211 5984 8086 9042 7474 26257 1433 1521 "
SYS_BACKUP_RE='^(dpkg\.|dpkg-|apt\.|alternatives\.|passwd\.|group\.|shadow\.|gshadow\.|aptitude|debconf)'

# ---------- помощники ----------

have() { command -v "$1" >/dev/null 2>&1; }

# t: команда с таймаутом 10 с; r: то же от root (через sudo -n, если мы не root).
t() { $TMO "$@"; }
r() { $TMO $SUDO "$@"; }

sec() { CUR="$1"; printf '\n## %s\n' "$1"; }

oneline() {
  local v="$*"
  v="${v//$'\r'/}"
  v="${v//$'\n'/ ; }"
  printf '%s' "$v"
}

kv() {
  local k="$1"; shift
  printf '%s: %s\n' "$k" "$(oneline "$*")"
}

fnd() {
  local rule="$1" lvl="$2"; shift 2
  printf '!! %s %s %s\n' "$rule" "$lvl" "$(oneline "$*")"
  case "$lvl" in
    P0) C_P0=$((C_P0 + 1)) ;;
    P1) C_P1=$((C_P1 + 1)) ;;
    P2) C_P2=$((C_P2 + 1)) ;;
    *) C_INFO=$((C_INFO + 1)) ;;
  esac
}

notchk() { C_NC=$((C_NC + 1)); printf 'НЕ ПРОВЕРЕНО: %s\n' "$(oneline "$*")"; }

needroot() {
  [ "$ROOT" = 1 ] && return 0
  notchk "$1: нужен root (нет root и sudo -n)"
  return 1
}

need() {
  have "$1" && return 0
  notchk "$2: нет программы $1"
  return 1
}

isnum() { case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac; return 0; }

# Число непустых строк в тексте.
nlines() { printf '%s\n' "$1" | grep -c . 2>/dev/null; }

# Имена переменных из текста вида NAME=value (значения отбрасываются).
env_names() {
  sed -nE 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=.*/\2/p' 2>/dev/null \
    | sort -u | head -60 | paste -sd, - 2>/dev/null
}

is_secret_name() {
  local n="${1^^}"
  case "$n" in
    *SECRET*|*TOKEN*|*PASSWORD*|*PASSWD*|*PASS*|*KEY*|*DSN*|*DATABASE_URL*|*DB_URL*|*PRIVATE*|*CREDENTIAL*|*AUTH*) return 0 ;;
  esac
  return 1
}

# Маскировка секретов в строке конфигурации: хэши bcrypt, пароли в URL, NAME=value для
# секретных имён, значения после token/password/Bearer, длинные случайные строки.
masksec() {
  sed -E \
    -e 's/\$2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{53}/[hash]/g' \
    -e 's#(://[^/:@[:space:]]*:)[^@[:space:]]+@#\1***@#g' \
    -e 's/((mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)[^|;&]*[[:space:]]-p)[^[:space:]]+/\1***/Ig' \
    -e 's/(sshpass([[:space:]]+-[a-zA-Z]+)*[[:space:]]+-p[[:space:]]*)[^[:space:]]+/\1***/g' \
    -e 's/(([[:space:]]|^)(-u|--user|--proxy-user)[[:space:]=]+[^:[:space:]]+:)[^[:space:]]+/\1***/g' \
    -e 's/(--?(pass|pwd|passphrase|api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?secret)[=[:space:]]+)[^[:space:]-][^[:space:]]*/\1***/Ig' \
    -e 's/^([[:space:]|]*dns[[:space:]]+[a-z0-9_.]+[[:space:]]+)[^{[:space:]][^[:space:]]*/\1***/I' \
    -e 's/^([[:space:]|]*(basicauth|basic_auth)[[:space:]]+[^{[:space:]]*[[:space:]]*\{?[[:space:]]*[^[:space:]{}]+[[:space:]]+)[^[:space:]{}]+/\1***/I' \
    -e 's/([A-Za-z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|PASS|KEY|DSN|AUTH|CREDENTIAL|PRIVATE)[A-Za-z0-9_]*)[[:space:]]*=[[:space:]]*("[^"]*"|[^[:space:]]+)/\1=***/Ig' \
    -e 's/(Bearer|Basic|token|api_key|apikey|api-key|secret|password|passwd)([[:space:]:=]+)[^[:space:]"}{]+/\1\2***/Ig' \
    -e 's/[A-Za-z0-9+_=-]{32,}/***/g' 2>/dev/null
}

# Входит ли путь в один из веб-корней.
in_webroot() {
  local p="$1" w
  for w in $WEBROOTS; do
    case "$p" in "$w"|"$w"/*) return 0 ;; esac
  done
  return 1
}

# Права «читается всеми»: последняя цифра восьмеричных прав 4..7.
world_readable() {
  local m="${1:-}"
  [ -n "$m" ] || return 1
  case "${m: -1}" in 4|5|6|7) return 0 ;; esac
  return 1
}

# ---------- секции ----------

s_meta() {
  sec meta
  kv tool server_audit.sh
  kv version "$SCRIPT_VERSION"
  kv host "$(t uname -n 2>/dev/null)"
  kv date "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)"
  kv user "$(id -un 2>/dev/null)"
  kv mode "$MODE"
  kv timeout "${TMO:-нет программы timeout}"
}

s_system() {
  sec system
  if [ -r /etc/os-release ]; then
    kv os "$(sed -nE 's/^PRETTY_NAME="?([^"]*)"?$/\1/p' /etc/os-release 2>/dev/null | head -1)"
  else
    notchk "system/os: нет /etc/os-release (это не Linux?)"
  fi
  kv kernel "$(t uname -sr 2>/dev/null)"
  local up=""
  up=$(t uptime -p 2>/dev/null)
  if [ -z "$up" ] && [ -r /proc/uptime ]; then
    up=$(awk '{printf "%d дн. %d ч", $1/86400, ($1%86400)/3600}' /proc/uptime 2>/dev/null)
  fi
  kv uptime "${up:-?}"
  if [ -e /var/run/reboot-required ]; then
    local pk=""
    [ -r /var/run/reboot-required.pkgs ] && pk=$(sort -u /var/run/reboot-required.pkgs 2>/dev/null | head -8 | paste -sd, - 2>/dev/null)
    fnd reboot-required P2 "нужна перезагрузка после обновлений (${pk:-пакеты не указаны}): новое ядро или библиотеки ещё не работают"
  else
    kv reboot_required no
  fi
  if have timedatectl; then
    local td ntp sync tz
    td=$(t timedatectl show 2>/dev/null)
    tz=$(printf '%s\n' "$td" | sed -n 's/^Timezone=//p')
    ntp=$(printf '%s\n' "$td" | sed -n 's/^NTP=//p')
    sync=$(printf '%s\n' "$td" | sed -n 's/^NTPSynchronized=//p')
    kv timezone "${tz:-?}"
    kv ntp "${ntp:-?}"
    kv ntp_synchronized "${sync:-?}"
    if [ "$sync" = no ]; then
      fnd ntp-not-synced P2 "часы не синхронизированы по NTP (NTP=${ntp:-?}): ломаются TLS, одноразовые коды и сопоставление логов"
    fi
  else
    notchk "system/время: нет программы timedatectl"
  fi
}

s_updates() {
  sec updates
  if have apt; then
    local up n sn names stamp age
    up=$(t apt list --upgradable 2>/dev/null | grep -F '[upgradable')
    n=0; sn=0
    [ -n "$up" ] && n=$(nlines "$up")
    [ -n "$up" ] && sn=$(printf '%s\n' "$up" | grep -c -- '-security')
    kv upgradable "$n"
    kv upgradable_security "$sn"
    stamp=""
    for f in /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/partial /var/lib/apt/lists; do
      if [ -e "$f" ]; then stamp=$(stat -c %Y "$f" 2>/dev/null); break; fi
    done
    if isnum "$stamp"; then
      age=$(( (NOW - stamp) / 86400 ))
      kv apt_lists_age_days "$age"
      if [ "$age" -gt 7 ]; then
        fnd apt-lists-stale INFO "списки пакетов не обновлялись $age дн.: число доступных обновлений может быть занижено (скрипт сам списки пакетов не обновляет)"
      fi
    fi
    if isnum "$sn" && [ "$sn" -gt 0 ]; then
      names=$(printf '%s\n' "$up" | grep -- '-security' | cut -d/ -f1 | head -12 | paste -sd, - 2>/dev/null)
      fnd pending-security-updates P1 "ждут установки security-обновлений: $sn ($names)"
    fi
  else
    notchk "updates: нет программы apt (это не Debian/Ubuntu?)"
  fi
  if have dpkg-query; then
    local st inst en val
    st=$(t dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null)
    case "$st" in *"ok installed"*) inst=yes ;; *) inst=no ;; esac
    val=$(cat /etc/apt/apt.conf.d/* 2>/dev/null | grep -oE 'APT::Periodic::Unattended-Upgrade[[:space:]]+"[0-9]+"' | tail -1 | grep -oE '[0-9]+' | head -1)
    en=no
    isnum "$val" && [ "$val" -gt 0 ] && en=yes
    kv unattended_upgrades_installed "$inst"
    kv unattended_upgrade_enabled "$en (APT::Periodic::Unattended-Upgrade=${val:-не задан})"
    if [ "$inst" != yes ] || [ "$en" != yes ]; then
      fnd no-auto-updates P1 "автоматические обновления безопасности не работают (unattended-upgrades установлен: $inst, включён: $en)"
    fi
  else
    notchk "updates/unattended-upgrades: нет программы dpkg-query"
  fi
}

s_users() {
  sec users
  if [ -r /etc/passwd ]; then
    local uid0 lu grp
    uid0=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd 2>/dev/null | paste -sd, - 2>/dev/null)
    if [ -n "$uid0" ]; then
      fnd extra-uid0 P0 "кроме root UID 0 у пользователей: $uid0 (признак взлома или грубой ошибки)"
    else
      kv uid0 root
    fi
    lu=$(awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ && $7 != "" {print $1}' /etc/passwd 2>/dev/null)
    LOGIN_USERS=$(printf '%s\n' "$lu" | grep -v '^root$' | paste -sd' ' - 2>/dev/null)
    kv login_users "$(printf '%s\n' "$lu" | paste -sd, - 2>/dev/null)"
    if [ -r /etc/group ]; then
      grp=$(awk -F: '$1 == "sudo" || $1 == "admin" || $1 == "wheel" || $1 == "docker" {print $1 "=" $4}' /etc/group 2>/dev/null | paste -sd' ' - 2>/dev/null)
      kv groups "${grp:-нет групп sudo/admin/wheel/docker}"
    fi
  else
    notchk "users: /etc/passwd не читается"
  fi

  if needroot "users/sudoers"; then
    local np files who
    np=$(r grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null)
    files=$(r grep -rlE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | paste -sd, - 2>/dev/null)
    if [ -n "$np" ]; then
      who=$(printf '%s\n' "$np" | awk '{print $1}' | sort -u | paste -sd, - 2>/dev/null)
      fnd sudo-nopasswd INFO "sudo без пароля для: $who (файлы: $files)"
    else
      kv sudo_nopasswd no
    fi
  fi

  if needroot "users/authorized_keys"; then
    local homes h u f content line info bits fp typ cmt opts cnt
    homes="root:/root"
    if [ -r /etc/passwd ]; then
      for u in $LOGIN_USERS; do
        h=$(awk -F: -v u="$u" '$1 == u {print $6}' /etc/passwd 2>/dev/null)
        [ -n "$h" ] && homes="$homes $u:$h"
      done
    fi
    for uh in $homes; do
      u="${uh%%:*}"; h="${uh#*:}"
      for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
        r test -f "$f" 2>/dev/null || continue
        content=$(r cat "$f" 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
        cnt=0
        [ -n "$content" ] && cnt=$(nlines "$content")
        kv authorized_keys "$f: ключей $cnt, права $(r stat -c '%a %U:%G' "$f" 2>/dev/null)"
        while IFS= read -r line; do
          [ -n "$line" ] || continue
          typ=$(printf '%s\n' "$line" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) {print $i; exit}}')
          cmt=$(printf '%s\n' "$line" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) {s = ""; for (j = i + 2; j <= NF; j++) s = s (s == "" ? "" : " ") $j; print s; exit}}')
          opts=""
          case "$line" in
            ssh-*|ecdsa-*|sk-*) ;;
            *) opts=$(printf '%s\n' "${line%%"$typ"*}" | grep -oE '(^|,)(command|from|environment|permitopen|permitlisten|principals|tunnel|restrict|cert-authority|expiry-time|no-[a-z0-9-]+|agent-forwarding|port-forwarding|pty|user-rc|x11-forwarding|verify-required)' \
                 | tr -d ',' | sort -u | paste -sd, - 2>/dev/null) ;;
          esac
          info=$(printf '%s\n' "$line" | t ssh-keygen -l -f - 2>/dev/null | head -1)
          bits=$(printf '%s' "$info" | awk '{print $1}')
          fp=$(printf '%s' "$info" | awk '{print $2}')
          kv key "$u: ${typ:-?} ${bits:-?} бит ${fp:-} ${cmt:+«$(printf '%s' "$cmt" | masksec)»}${opts:+ опции: $opts}"
          if [ "$typ" = ssh-dss ]; then
            fnd ssh-dss-key P1 "у $u ключ ssh-dss (DSA, устарел и небезопасен) ${fp:-}"
          elif [ "$typ" = ssh-rsa ] && isnum "$bits" && [ "$bits" -lt 3072 ]; then
            fnd ssh-rsa-weak P2 "у $u ключ RSA $bits бит (нужно не меньше 3072, лучше ed25519) ${fp:-}"
          fi
        done < <(printf '%s\n' "$content")
      done
    done
  fi
}

# Значение параметра из вывода sshd -T (или из файлов конфигурации).
SSHT=""
sv() {
  local v
  v=$(printf '%s\n' "$SSHT" | awk -v k="$1" 'tolower($1) == k {$1 = ""; sub(/^ /, ""); print; exit}')
  printf '%s' "${v:-${2:-}}"
}

s_ssh() {
  sec ssh
  local sshd="" src="" socket_ports=""
  sshd=$(command -v sshd 2>/dev/null)
  [ -z "$sshd" ] && [ -x /usr/sbin/sshd ] && sshd=/usr/sbin/sshd
  SSHT=""
  if [ -n "$sshd" ] && [ "$ROOT" = 1 ]; then
    SSHT=$(r "$sshd" -T 2>/dev/null)
    [ -n "$SSHT" ] && src="sshd -T"
  fi
  if [ -z "$SSHT" ]; then
    if [ -r /etc/ssh/sshd_config ]; then
      SSHT=$(cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | awk '
        /^[[:space:]]*#/ {next}
        tolower($1) == "match" {m = 1}
        m == 0 && 2 <= NF {k = tolower($1); if (!(k in seen)) {seen[k] = 1; $1 = ""; sub(/^ /, ""); print k " " $0}}')
      src="файлы /etc/ssh (приблизительно)"
      local unread="" cf
      for cf in /etc/ssh/sshd_config.d/*.conf; do
        [ -e "$cf" ] && [ ! -r "$cf" ] && unread="$unread $cf"
      done
      [ -n "$unread" ] && notchk "ssh: без root не читаются$unread (в них может быть PasswordAuthentication no)"
      notchk "ssh: действующая конфигурация (sshd -T) не получена: нужен root или нет sshd; значения взяты из файлов и умолчаний OpenSSH"
    else
      notchk "ssh: нет sshd и /etc/ssh/sshd_config"
      return
    fi
  fi
  kv source "$src"

  local prl pa am kbd pam pub mat x11 au ag pep akf
  prl=$(sv permitrootlogin prohibit-password)
  kv permitrootlogin "$prl"
  case "$prl" in
    yes) fnd ssh-root-login P1 "PermitRootLogin yes: root может входить и по паролю" ;;
    prohibit-password|without-password) fnd ssh-root-key-only INFO "root входит только по ключу (PermitRootLogin $prl)" ;;
  esac

  pa=$(sv passwordauthentication yes)
  am=$(sv authenticationmethods any)
  kv passwordauthentication "$pa"
  kv authenticationmethods "$am"
  if [ "$pa" = yes ]; then
    local second=0
    if [ "$am" != any ]; then
      second=1
      for lst in $am; do
        case "$lst" in *publickey*) ;; *) second=0 ;; esac
      done
    fi
    if [ "$second" = 1 ]; then
      fnd ssh-password-auth INFO "пароль включён только вторым фактором после ключа (AuthenticationMethods $am)"
    elif [ "$src" != "sshd -T" ] && ! printf '%s\n' "$SSHT" | grep -q '^passwordauthentication '; then
      fnd ssh-password-auth P1 "PasswordAuthentication нигде не задан, а по умолчанию OpenSSH пароль разрешает; без root действующую настройку не узнать (запусти от root)"
    else
      fnd ssh-password-auth P0 "PasswordAuthentication yes: вход по паролю открыт, боты перебирают пароли круглые сутки"
    fi
  fi

  kbd=$(sv kbdinteractiveauthentication "")
  [ -z "$kbd" ] && kbd=$(sv challengeresponseauthentication yes)
  pam=$(sv usepam no)
  kv kbdinteractiveauthentication "$kbd"
  kv usepam "$pam"
  if [ "$kbd" = yes ]; then
    if [ "$pam" = yes ]; then
      fnd ssh-kbd-interactive P1 "KbdInteractiveAuthentication yes при UsePAM yes: пароль может спрашиваться даже при PasswordAuthentication no"
    else
      fnd ssh-kbd-interactive P2 "KbdInteractiveAuthentication yes (UsePAM no): лишний способ входа"
    fi
  fi

  pub=$(sv pubkeyauthentication yes)
  kv pubkeyauthentication "$pub"
  [ "$pub" = no ] && fnd ssh-pubkey-disabled INFO "PubkeyAuthentication no: вход по ключам выключен"

  SSH_PORTS=$(printf '%s\n' "$SSHT" | awk 'tolower($1) == "port" {print $2}' | sort -u | paste -sd' ' - 2>/dev/null)
  [ -z "$SSH_PORTS" ] && SSH_PORTS=22
  if have systemctl && [ "$(t systemctl is-active ssh.socket 2>/dev/null)" = active ]; then
    socket_ports=$(t systemctl show ssh.socket -p Listen --value 2>/dev/null | grep -oE ':[0-9]+' | tr -d ':' | sort -u | paste -sd' ' - 2>/dev/null)
    kv ssh_socket "active, порты: ${socket_ports:-?} (Ubuntu 24.04: порт задаёт ssh.socket)"
    [ -n "$socket_ports" ] && SSH_PORTS="$SSH_PORTS $socket_ports"
  fi
  kv port "$SSH_PORTS"

  mat=$(sv maxauthtries 6)
  kv maxauthtries "$mat"
  if isnum "$mat" && [ "$mat" -gt 4 ]; then
    fnd ssh-maxauthtries P2 "MaxAuthTries $mat: на одно соединение даётся больше 4 попыток"
  fi
  x11=$(sv x11forwarding no)
  kv x11forwarding "$x11"
  [ "$x11" = yes ] && fnd ssh-x11-forwarding P2 "X11Forwarding yes: на сервере без графики это лишняя поверхность атаки"
  au=$(sv allowusers ""); ag=$(sv allowgroups "")
  if [ -n "$au$ag" ]; then
    fnd ssh-allowlist INFO "вход по SSH ограничен списком (AllowUsers: ${au:-нет}, AllowGroups: ${ag:-нет})"
  else
    kv allowusers "не задан"
  fi
  pep=$(sv permitemptypasswords no)
  kv permitemptypasswords "$pep"
  [ "$pep" = yes ] && fnd ssh-empty-passwords P0 "PermitEmptyPasswords yes: разрешён вход с пустым паролем"
  akf=$(sv authorizedkeysfile ".ssh/authorized_keys .ssh/authorized_keys2")
  kv authorizedkeysfile "$akf"
  if cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -qiE '^[[:space:]]*Match[[:space:]]'; then
    fnd ssh-match-blocks INFO "в конфигурации есть блоки Match: sshd -T показывает только общие настройки, проверь их вручную"
  fi
}

s_bruteforce() {
  sec brute-force
  local f2b=no cs=no act st banned total csb n
  if have fail2ban-client || [ -d /etc/fail2ban ]; then
    act=$(t systemctl is-active fail2ban 2>/dev/null)
    kv fail2ban_service "${act:-?}"
    if [ "$act" = active ]; then
      f2b=yes
      if needroot "brute-force/fail2ban-client status sshd"; then
        st=$(r fail2ban-client status sshd 2>/dev/null)
        if [ -n "$st" ]; then
          banned=$(printf '%s\n' "$st" | sed -nE 's/.*Currently banned:[[:space:]]*([0-9]+).*/\1/p' | head -1)
          total=$(printf '%s\n' "$st" | sed -nE 's/.*Total banned:[[:space:]]*([0-9]+).*/\1/p' | head -1)
          kv fail2ban_sshd "jail активен, забанено сейчас ${banned:-?}, всего ${total:-?}"
        else
          f2b=partial
          fnd f2b-no-sshd-jail P2 "fail2ban работает, но jail sshd не включён"
        fi
      fi
    fi
  else
    kv fail2ban "не установлен"
  fi
  if have cscli || have crowdsec; then
    act=$(t systemctl is-active crowdsec 2>/dev/null)
    kv crowdsec_service "${act:-?}"
    if [ "$act" = active ]; then
      cs=yes
      csb=$(t systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}' | grep -E '^crowdsec-.*bouncer' | paste -sd, - 2>/dev/null)
      if [ -n "$csb" ]; then
        kv crowdsec_bouncer "$csb"
      else
        fnd crowdsec-no-bouncer P2 "crowdsec работает, но нет запущенного bouncer: атаки замечаются, но не блокируются"
      fi
    fi
  else
    kv crowdsec "не установлен"
  fi
  if [ "$f2b" != yes ] && [ "$cs" != yes ]; then
    fnd no-bruteforce-protection P2 "нет работающего fail2ban (с jail sshd) или crowdsec: перебор входа по SSH ничем не ограничен"
  fi
  if have journalctl; then
    n=$(r journalctl -u ssh -u sshd --since "24 hours ago" --no-pager -q 2>/dev/null | grep -cE 'Failed password|Failed publickey|Invalid user|authentication failure')
    if isnum "$n"; then
      kv failed_ssh_logins_24h "$n"
      [ "$n" -gt 0 ] && fnd ssh-failed-logins INFO "неудачных попыток входа по SSH за сутки: $n"
    else
      notchk "brute-force/журнал входов: journalctl не ответил"
    fi
  else
    notchk "brute-force/журнал входов: нет программы journalctl"
  fi
}

s_network() {
  sec network
  need ss "network" || return
  [ "$ROOT" = 1 ] || notchk "network/процессы: без root не видно, какой процесс слушает порт другого пользователя"
  local L proto state rq sq laddr peer proc port addr pname scope key seen=" " expected
  L=$(r ss -tulpnH 2>/dev/null)
  if [ -z "$L" ]; then
    notchk "network: ss ничего не вернул"
    return
  fi
  kv listening_sockets "$(nlines "$L")"
  while read -r proto state rq sq laddr peer proc; do
    [ -n "${laddr:-}" ] || continue
    port="${laddr##*:}"
    addr="${laddr%:*}"
    addr="${addr#[}"; addr="${addr%]}"; addr="${addr%%\%*}"
    pname=$(printf '%s' "${proc:-}" | sed -nE 's/.*\(\("([^"]+)".*/\1/p')
    pname="${pname:-?}"
    case "$addr" in
      127.*|::1|::ffff:127.*|localhost) scope=local ;;
      0.0.0.0|::|'*'|'') scope=any ;;
      10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|fe80*|fd*|fc*|169.254.*) scope=private ;;
      *) scope=public-ip ;;
    esac
    kv listen "$proto $addr:$port $pname ($scope)"
    case "$scope" in local|private) continue ;; esac
    key="$proto:$port:$pname"
    case "$seen" in *" $key "*) continue ;; esac
    seen="$seen$key "
    if [ "$proto" = tcp ]; then PUBLIC_TCP="$PUBLIC_TCP $port"; fi
    if [ "$proto" = udp ]; then
      case "$port" in 68|546|123|323) continue ;; esac
    fi
    if [ "$proto" = tcp ] && case "$DB_PORTS" in *" $port "*) true ;; *) false ;; esac; then
      fnd db-listens-public P0 "$pname слушает $addr:$port ($proto) на всех адресах: база доступна из интернета, если фаервол не закрывает порт (смотри секцию firewall); привяжи к 127.0.0.1"
      continue
    fi
    case "$port" in
      2375|2376) [ "$proto" = tcp ] && { fnd docker-api-public P0 "API Docker слушает $addr:$port: кто подключится, тот получит root на сервере"; continue; } ;;
      2019) [ "$proto" = tcp ] && { fnd caddy-admin-public P0 "admin API Caddy ($pname) слушает $addr:$port: любой может заменить конфигурацию"; continue; } ;;
    esac
    case " $SSH_PORTS 80 443 " in *" $port "*) continue ;; esac
    expected=0
    case "$pname" in sshd|caddy|nginx|xray|v2ray|sing-box|hysteria|hysteria2|openvpn|wg-quick|tuic*|haproxy|systemd-network|dhclient) expected=1 ;; esac
    if [ "$expected" = 1 ]; then
      fnd public-service-expected INFO "$pname слушает $addr:$port ($proto) на всех адресах (обычно так и задумано: проверь, что порт нужен)"
    else
      fnd service-listens-public P1 "$pname слушает $addr:$port ($proto) на всех адресах; если сервис нужен только локально, привяжи к 127.0.0.1 (фаервол может закрывать порт, смотри секцию firewall)"
    fi
  done < <(printf '%s\n' "$L")
}

# Цепочка INPUT закрыта по умолчанию? Аргумент: вывод iptables -S. Печатает yes/no.
input_closed() {
  local pol catchall
  pol=$(printf '%s\n' "$1" | awk '$1 == "-P" && $2 == "INPUT" {print $3}')
  catchall=$(printf '%s\n' "$1" | awk '$1 == "-A" && $2 == "INPUT"' | grep -E -- '-j (DROP|REJECT)' \
    | grep -vE -- '--dport|--dports|--sport|-s [0-9]|--source|--match-set|INVALID|-p icmp|--icmp' | head -1)
  if [ "$pol" != ACCEPT ] || [ -n "$catchall" ]; then echo yes; else echo no; fi
}

s_firewall() {
  sec firewall
  needroot "firewall" || { DU_STATE=unknown; return; }
  local IPT="" IP6="" NFT="" nft4=no nft6=no pol pol6 du g6 us fw
  if have nft; then
    NFT=$(r nft list ruleset 2>/dev/null)
    kv nft_lines "$(nlines "$NFT")"
    printf '%s\n' "$NFT" | head -200 | while IFS= read -r fw; do [ -n "$fw" ] && printf 'nft: %s\n' "$fw"; done
    fams=$(printf '%s\n' "$NFT" | awk '$1 == "table" {fam = $2} /hook input/ && /policy drop/ {print fam}' | sort -u | paste -sd' ' - 2>/dev/null)
    case " $fams " in *" ip "*|*" inet "*) nft4=yes ;; esac
    case " $fams " in *" ip6 "*|*" inet "*) nft6=yes ;; esac
    kv nft_input_drop "${fams:-нет}"
  fi
  if have iptables; then
    IPT=$(r iptables -S 2>/dev/null)
    pol=$(printf '%s\n' "$IPT" | awk '$1 == "-P" && $2 == "INPUT" {print $3}')
    FWD_POLICY=$(printf '%s\n' "$IPT" | awk '$1 == "-P" && $2 == "FORWARD" {print $3}')
    kv iptables_input_policy "${pol:-?}"
    kv iptables_forward_policy "${FWD_POLICY:-?}"
    printf '%s\n' "$IPT" | grep -E '^-(P|A) INPUT( |$)' | head -60 | while IFS= read -r fw; do printf 'iptables: %s\n' "$fw"; done
    if [ -n "$IPT" ] && [ "$(input_closed "$IPT")" = no ] && [ "$nft4" = no ]; then
      fnd firewall-open P1 "iptables: политика INPUT ACCEPT и нет правила, отбрасывающего остальное: открыт любой слушающий порт"
    fi
    du=$(printf '%s\n' "$IPT" | grep -E '^-A DOCKER-USER ' | grep -vE -- '-j RETURN$')
    if printf '%s\n' "$IPT" | grep -qE '^-N DOCKER-USER'; then
      if [ -n "$du" ]; then DU_STATE=rules; else DU_STATE=empty; fi
      kv docker_user_chain "$DU_STATE ($(nlines "$du") правил)"
    else
      DU_STATE=absent
    fi
  else
    notchk "firewall/iptables: нет программы iptables"
  fi
  if have ip6tables; then
    IP6=$(r ip6tables -S 2>/dev/null)
    pol6=$(printf '%s\n' "$IP6" | awk '$1 == "-P" && $2 == "INPUT" {print $3}')
    kv ip6tables_input_policy "${pol6:-?}"
    printf '%s\n' "$IP6" | grep -E '^-(P|A) INPUT( |$)' | head -40 | while IFS= read -r fw; do printf 'ip6tables: %s\n' "$fw"; done
    if [ -n "$IP6" ] && [ "$(input_closed "$IP6")" = no ] && [ "$nft6" = no ]; then
      g6=""
      have ip && g6=$(t ip -6 addr show scope global 2>/dev/null | grep -c 'inet6')
      if [ "$g6" = 0 ]; then
        fnd firewall-open-ipv6 INFO "ip6tables открыт (INPUT ACCEPT), но глобального IPv6-адреса нет; закрой, пока адрес не появился"
      else
        fnd firewall-open-ipv6 P1 "ip6tables: политика INPUT ACCEPT без отбрасывания: по IPv6 открыты все порты, даже если IPv4 закрыт"
      fi
    fi
  else
    notchk "firewall/ip6tables: нет программы ip6tables"
  fi
  if have ufw; then
    us=$(r ufw status verbose 2>/dev/null)
    kv ufw "$(printf '%s\n' "$us" | head -1)"
    printf '%s\n' "$us" | sed -n '2,40p' | while IFS= read -r fw; do [ -n "$fw" ] && printf 'ufw: %s\n' "$fw"; done
  else
    kv ufw "не установлен"
  fi
  if have netfilter-persistent || [ -d /etc/iptables ]; then
    local en4="нет" en6="нет" npe
    npe=$(t systemctl is-enabled netfilter-persistent 2>/dev/null)
    r test -s /etc/iptables/rules.v4 2>/dev/null && en4="есть"
    r test -s /etc/iptables/rules.v6 2>/dev/null && en6="есть"
    kv netfilter_persistent "${npe:-?}, rules.v4: $en4, rules.v6: $en6"
    if [ "$npe" != enabled ] || [ "$en4" = "нет" ]; then
      fnd firewall-not-persistent P2 "правила iptables не восстанавливаются после перезагрузки (netfilter-persistent: ${npe:-?}, rules.v4: $en4)"
    elif [ "$en6" = "нет" ] && [ -n "$IP6" ]; then
      fnd firewall-not-persistent P2 "нет /etc/iptables/rules.v6: после перезагрузки IPv6 останется открытым"
    fi
  fi
}

s_docker() {
  sec docker
  if ! have docker; then
    kv docker "не установлен"
    return
  fi
  if ! r docker info >/dev/null 2>&1; then
    notchk "docker: нет доступа к демону (нужен root или группа docker) или демон не запущен"
    return
  fi
  local PS name image ports m hp pub="" ids INS n priv user net mounts
  PS=$(r docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null)
  kv containers_running "$( [ -n "$PS" ] && nlines "$PS" || echo 0)"
  while IFS=$'\t' read -r name image ports; do
    [ -n "${name:-}" ] || continue
    kv container "$name | $image | ${ports:-без портов}"
    for m in $(printf '%s' "${ports:-}" | grep -oE '(0\.0\.0\.0|\[::\]|::):[0-9]+' | sort -u); do
      hp="${m##*:}"
      case " $pub " in *" $hp "*) continue ;; esac
      pub="$pub $hp"
      if case "$DB_PORTS" in *" $hp "*) true ;; *) false ;; esac; then
        fnd docker-db-port-public P0 "контейнер $name публикует порт базы $hp на всех адресах: Docker открывает его в обход ufw"
      else
        case "$hp" in 80|443) ;; *) fnd docker-port-public P2 "контейнер $name публикует порт $hp на всех адресах; если он нужен только Caddy, публикуй как 127.0.0.1:$hp" ;; esac
      fi
    done
    case "${image:-}" in
      *@sha256:*) ;;
      *:latest) fnd docker-image-latest INFO "контейнер $name на образе с тегом latest ($image): версия меняется незаметно" ;;
      */*:*|*:*) ;;
      *) fnd docker-image-latest INFO "контейнер $name на образе без тега ($image), то есть latest" ;;
    esac
  done < <(printf '%s\n' "$PS")
  if [ -n "$pub" ]; then
    case "$DU_STATE" in
      empty|absent) fnd docker-bypasses-firewall P1 "Docker публикует порты ($pub ) на всех адресах, а цепочка DOCKER-USER пустая: правила ufw и INPUT к этим портам не применяются" ;;
      unknown) notchk "docker/DOCKER-USER: цепочку не прочитать без root, обход фаервола не проверен" ;;
    esac
  fi
  ids=$(r docker ps -q 2>/dev/null | paste -sd' ' - 2>/dev/null)
  if [ -n "$ids" ]; then
    INS=$(r docker inspect --format '{{.Name}}|{{.HostConfig.Privileged}}|{{.Config.User}}|{{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Source}};{{end}}' $ids 2>/dev/null)
    while IFS='|' read -r n priv user net mounts; do
      [ -n "${n:-}" ] || continue
      n="${n#/}"
      kv inspect "$n privileged=$priv user=${user:-root} network=$net"
      [ "$priv" = true ] && fnd docker-privileged P1 "контейнер $n запущен с --privileged: побег из контейнера даёт root на сервере"
      case "${user:-}" in ''|root|0|0:0|root:root) fnd docker-root-user P2 "контейнер $n работает от root (USER не задан)" ;; esac
      [ "$net" = host ] && fnd docker-host-network INFO "контейнер $n в сети host: его порты не изолированы и не видны в docker ps"
      case "${mounts:-}" in *docker.sock*) fnd docker-sock-mounted P1 "в контейнер $n смонтирован docker.sock: взлом контейнера даёт полный доступ к Docker и серверу" ;; esac
    done < <(printf '%s\n' "$INS")
  fi
}

s_services() {
  sec services
  need systemctl "services" || return
  local RUN CU f unit envl names sn nm efs ef perm mode own owner su exs ex dyn
  RUN=$(t systemctl list-units --type=service --state=running --no-legend --plain --no-pager 2>/dev/null | awk '{print $1}')
  kv running_services "$(nlines "$RUN"): $(printf '%s\n' "$RUN" | head -80 | paste -sd, - 2>/dev/null)"
  CU=$(t find /etc/systemd/system -maxdepth 2 -type f \( -name '*.service' -o -path '*.service.d/*.conf' \) 2>/dev/null | sort)
  if [ -z "$CU" ]; then
    kv own_units "нет unit-файлов в /etc/systemd/system"
    return
  fi
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    case "$f" in
      *.service.d/*) unit=$(basename "$(dirname "$f")"); unit="${unit%.d}" ;;
      *) unit=$(basename "$f") ;;
    esac
    kv unit_file "$f $(stat -c '%a %U:%G' "$f" 2>/dev/null)"
    envl=$(r cat "$f" 2>/dev/null | grep -E '^[[:space:]]*Environment=')
    if [ -n "$envl" ]; then
      names=$(printf '%s\n' "$envl" | sed -E 's/^[[:space:]]*Environment=//' | tr -d '"' | tr ' ' '\n' \
        | sed -nE 's/^([A-Za-z_][A-Za-z0-9_]*)=.*/\1/p' | sort -u | paste -sd, - 2>/dev/null)
      kv env_names "$unit: ${names:-?}"
      sn=""
      for nm in ${names//,/ }; do is_secret_name "$nm" && sn="$sn $nm"; done
      [ -n "$sn" ] && fnd secret-in-unit P1 "в $f в Environment= лежат секреты ($sn ): unit-файлы и systemctl show читают все пользователи сервера; вынеси в EnvironmentFile с правами 600"
    fi
    if r cat "$f" 2>/dev/null | grep -E '^[[:space:]]*ExecStart' | grep -qiE -- '--?(token|password|passwd|secret|api[-_]?key)[= ]'; then
      fnd secret-in-unit P1 "в $f секрет передаётся аргументом ExecStart: его видно в ps всем пользователям"
    fi
    efs=$(r cat "$f" 2>/dev/null | sed -nE 's/^[[:space:]]*EnvironmentFile=-?//p')
    su=$(t systemctl show -p User --value "$unit" 2>/dev/null)
    dyn=$(t systemctl show -p DynamicUser --value "$unit" 2>/dev/null)
    for ef in $efs; do
      if r test -e "$ef" 2>/dev/null; then
        perm=$(r stat -c '%a %U:%G' "$ef" 2>/dev/null)
        mode="${perm%% *}"; own="${perm#* }"; owner="${own%%:*}"
        kv env_file "$unit: $ef $perm, переменные: $(r cat "$ef" 2>/dev/null | env_names)"
        case "$mode" in
          600|640|400|440) ;;
          *) fnd env-file-perms P1 "EnvironmentFile $ef службы $unit с правами $mode: нужно 600 (или 640 для группы службы)" ;;
        esac
        if [ -n "$owner" ] && [ "$owner" != root ] && [ "$owner" != "${su:-root}" ]; then
          fnd env-file-owner P1 "EnvironmentFile $ef принадлежит $owner, а служба $unit работает от ${su:-root}: этот пользователь может подменить настройки службы"
        fi
      else
        kv env_file "$unit: $ef (файла нет)"
      fi
    done
    case "$f" in *.service.d/*) continue ;; esac
    if printf '%s\n' "$RUN" | grep -qxF "$unit"; then
      if { [ -z "$su" ] || [ "$su" = root ] || [ "$su" = 0 ]; } && [ "$dyn" != yes ]; then
        case "$unit" in snap.*|cloud-*|systemd-*|ssh*|getty*|serial-getty*|containerd*|docker*|netfilter-persistent*) ;;
          *) fnd service-runs-as-root INFO "служба $unit работает от root: если это твоё приложение, заведи ему отдельного пользователя" ;;
        esac
      fi
      if have systemd-analyze; then
        ex=$(t systemd-analyze security "$unit" --no-pager 2>/dev/null | tail -1)
        [ -n "$ex" ] && kv exposure "$unit: $(printf '%s' "$ex" | sed -E 's/^.*Overall exposure level for [^:]*: *//')"
      fi
    fi
  done < <(printf '%s\n' "$CU")
}

collect_webroots() {
  local f roots d
  CADDY_FILES=""
  if r test -d /etc/caddy 2>/dev/null; then
    CADDY_FILES=$(r find /etc/caddy -maxdepth 3 -type f \( -name 'Caddyfile*' -o -name '*.caddy' -o -name '*.caddyfile' -o -path '*/conf.d/*' -o -path '*/sites-enabled/*' \) 2>/dev/null | sort | paste -sd' ' - 2>/dev/null)
  fi
  WEBROOTS=""
  for f in $CADDY_FILES; do
    roots=$(r cat "$f" 2>/dev/null | sed 's/#.*$//' | awk '$1 == "root" {for (i = 2; i <= NF; i++) if ($i ~ /^\//) print $i}' | grep -v '[{}]')
    for d in $roots; do
      d="${d%/}"
      case " $WEBROOTS " in *" $d "*) ;; *) WEBROOTS="$WEBROOTS $d" ;; esac
    done
  done
  if [ -d /var/www ]; then
    for d in /var/www/*; do
      [ -d "$d" ] || continue
      case " $WEBROOTS " in *" $d "*) ;; *) WEBROOTS="$WEBROOTS $d" ;; esac
    done
  fi
  WEBROOTS="${WEBROOTS# }"
}

s_secrets_files() {
  sec secrets-files
  [ "$ROOT" = 1 ] || notchk "secrets-files: без root видны только файлы, доступные текущему пользователю (/root и чужие домашние папки не проверены)"
  local list p perm mode b kind cnt=0 wr
  list=$(r find /opt /srv /var/www /home /root /etc/caddy -maxdepth 5 -type f \
    \( -name '.env*' -o -name '*.sqlite*' -o -name '*.db' -o -name '*.pem' -o -name '*.key' -o -name 'id_*' -o -name '*.sql' -o -name '*.dump' \) \
    -not -name '*.pub' -not -path '*/node_modules/*' -not -path '*/.cache/*' -not -path '*/.git/*' \
    -not -path '*/site-packages/*' -not -path '*/.vscode-server/*' -not -path '*/.npm/*' 2>/dev/null | head -300)
  if [ -z "$list" ]; then
    kv found "0"
  fi
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    cnt=$((cnt + 1))
    perm=$(r stat -c '%a %U:%G' "$p" 2>/dev/null)
    mode="${perm%% *}"
    b="${p##*/}"
    case "$b" in
      .env.example|.env.sample|.env.template|.env.dist|.env.*.example) kind=example ;;
      .env*) kind=env ;;
      *.pem|*.key|id_*)
        kind=key
        if r head -c 8192 "$p" 2>/dev/null | grep -q 'CERTIFICATE' && ! r head -c 8192 "$p" 2>/dev/null | grep -q 'PRIVATE KEY'; then kind=cert; fi
        ;;
      *.sqlite*|*.db) kind=db ;;
      *) kind=dump ;;
    esac
    if [ "$kind" = env ]; then
      kv file "$p $perm ($kind), переменные: $(r cat "$p" 2>/dev/null | env_names)"
    else
      kv file "$p $perm ($kind)"
    fi
    world_readable "$mode" || continue
    case "$kind" in example|cert) continue ;; esac
    if { [ "$kind" = env ] || [ "$kind" = key ]; } && in_webroot "$p"; then
      fnd world-readable-secret P0 "$p ($kind) лежит в веб-корне и читается всеми (права $mode)"
    else
      fnd world-readable-secret P1 "$p ($kind) читается всеми пользователями сервера (права $mode): нужно 600 или 640"
    fi
  done < <(printf '%s\n' "$list")
  [ "$cnt" -gt 0 ] && kv found "$cnt"
  for p in /usr/local/etc/xray/config.json /etc/xray/config.json; do
    r test -f "$p" 2>/dev/null || continue
    perm=$(r stat -c '%a %U:%G' "$p" 2>/dev/null)
    kv xray_config "$p $perm"
    if world_readable "${perm%% *}"; then
      fnd world-readable-xray-config P2 "конфигурация xray $p читается всеми (права ${perm%% *}): в ней приватный ключ и UUID клиентов"
    fi
  done
}

s_webroots() {
  sec web-roots
  if [ -z "$WEBROOTS" ]; then
    kv webroots "не найдены (нет root в Caddyfile и нет /var/www)"
    return
  fi
  kv webroots "$WEBROOTS"
  local d hits h b lvl why
  for d in $WEBROOTS; do
    if ! r test -d "$d" 2>/dev/null; then
      kv webroot "$d (каталога нет)"
      continue
    fi
    hits=$(r find "$d" -maxdepth 4 \( -name '.git' -o -name '.env*' -o -name '*.sql' -o -name '*.zip' -o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.7z' -o -name '*.rar' \
      -o -name '*.sqlite*' -o -name '*.db' -o -name '*.bak' -o -name '*.dump' -o -name 'CLAUDE.md' -o -name 'AGENTS.md' -o -name '.claude' \
      -o -name '.htpasswd' -o -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.key' -o -name '.DS_Store' -o -name '.npmrc' -o -name 'docker-compose*.yml' \) \
      -not -path '*/node_modules/*' 2>/dev/null | head -60)
    kv webroot "$d, подозрительных файлов: $( [ -n "$hits" ] && nlines "$hits" || echo 0)"
    while IFS= read -r h; do
      [ -n "$h" ] || continue
      b="${h##*/}"
      lvl=P0; why="файл может скачать любой"
      case "$b" in
        .env.example|.env.sample|.env.template|.DS_Store) lvl=P2; why="раскрывает имена переменных или структуру папок" ;;
        *.zip|*.tar.gz|*.tgz|*.7z|*.rar)
          case "$h" in
            */download*|*/release*|*/files/*) lvl=P1; why="проверь, что это намеренная раздача, а не бэкап сайта" ;;
            *) why="похоже на архив сайта или бэкап, его скачивают сканеры" ;;
          esac ;;
        .git) why="через /.git/ восстанавливается весь исходный код и история с секретами" ;;
      esac
      fnd sensitive-in-webroot "$lvl" "$h лежит в веб-корне: $why (убери из корня или закрой в Caddy через hide или respond 404)"
    done < <(printf '%s\n' "$hits")
  done
}

s_caddy() {
  sec caddy
  if have caddy; then
    kv caddy_version "$(t caddy version 2>/dev/null | head -1)"
    kv caddy_service "$(t systemctl is-active caddy 2>/dev/null)"
  else
    kv caddy "программа caddy не найдена"
  fi
  kv caddy_validate "не запускался: разбирается текст Caddyfile (validate может трогать хранилище сертификатов)"
  if [ -z "$CADDY_FILES" ]; then
    if [ -d /etc/caddy ] && [ "$ROOT" != 1 ]; then
      notchk "caddy: /etc/caddy не прочитан без root"
    else
      kv caddyfile "не найден"
    fi
  fi
  local f all="" c adm body miss=""
  for f in $CADDY_FILES; do
    c=$(r cat "$f" 2>/dev/null)
    kv caddyfile "$f $(r stat -c '%a %U:%G' "$f" 2>/dev/null), строк $(nlines "$c")"
    printf '%s\n' "$c" | head -400 | masksec | sed 's/^/| /'
    all="$all
$(printf '%s\n' "$c" | sed 's/#.*$//')"
  done
  if [ -n "$CADDY_FILES" ]; then
    if printf '%s\n' "$all" | grep -qE '(^|[[:space:]])browse([[:space:]]|$|\{)'; then
      fnd caddy-browse P1 "в Caddyfile включён file_server browse: любой видит список файлов в каталогах"
    fi
    printf '%s\n' "$all" | grep -qi 'Strict-Transport-Security' || miss="$miss Strict-Transport-Security"
    printf '%s\n' "$all" | grep -qi 'Content-Security-Policy' || miss="$miss Content-Security-Policy"
    printf '%s\n' "$all" | grep -qi 'X-Content-Type-Options' || miss="$miss X-Content-Type-Options"
    if [ -n "$miss" ]; then
      fnd caddy-missing-headers INFO "в Caddyfile не заданы заголовки:$miss (живые заголовки проверяет scan_live)"
    else
      kv security_headers "HSTS, CSP и X-Content-Type-Options заданы"
    fi
    adm=$(printf '%s\n' "$all" | awk '$1 == "admin" && ($2 == "off" || $2 ~ /^unix\// || $2 ~ /^(\[[0-9A-Fa-f:]*\]|[0-9A-Za-z.*-]*):[0-9]+$/) {print $2; exit}')
    kv admin "$(printf '%s' "${adm:-по умолчанию localhost:2019}" | masksec)"
    case "${adm:-}" in
      0.0.0.0*|:*|'[::]'*|\**) fnd caddy-admin-public P0 "admin API Caddy открыт на всех адресах (admin $adm): любой может заменить конфигурацию" ;;
    esac
    body=$(printf '%s\n' "$all" | grep -cE '^[[:space:]]*(request_body|max_size)')
    if [ "${body:-0}" = 0 ]; then
      fnd caddy-no-body-limit INFO "не задан request_body max_size: размер загрузок ограничивает только приложение"
    else
      kv request_body_limit "задан"
    fi
    if printf '%s\n' "$all" | grep -qE '(^|[[:space:]])basic_?auth'; then
      fnd caddy-basicauth INFO "есть basicauth (хэши паролей в отчёт не выводятся)"
    fi
    kv hide "$(printf '%s\n' "$all" | grep -cE '^[[:space:]]*hide[[:space:]]') строк hide"
    kv reverse_proxy "$(printf '%s\n' "$all" | awk '$1 == "reverse_proxy" {for (i = 2; i <= NF; i++) if ($i != "{") printf "%s ", $i}' )"
  fi
  if [ -d /etc/nginx ]; then
    local ng
    ng=$(r grep -rhE '^[[:space:]]*(autoindex|server_tokens)[[:space:]]' /etc/nginx 2>/dev/null)
    kv nginx "есть /etc/nginx"
    if printf '%s\n' "$ng" | grep -qE 'autoindex[[:space:]]+on'; then
      fnd nginx-autoindex P1 "в nginx включён autoindex on: открыт листинг каталогов"
    fi
    if ! printf '%s\n' "$ng" | grep -qE 'server_tokens[[:space:]]+off'; then
      fnd nginx-server-tokens INFO "nginx показывает свою версию (нет server_tokens off)"
    fi
  fi
}

s_tls_local() {
  sec tls-local
  local cd="" d crts c end es days name
  for d in /var/lib/caddy/.local/share/caddy/certificates /root/.local/share/caddy/certificates; do
    if r test -d "$d" 2>/dev/null; then cd="$d"; break; fi
  done
  if [ -z "$cd" ]; then
    if have caddy || [ -d /var/lib/caddy ]; then
      if [ "$ROOT" = 1 ]; then
        kv caddy_certificates "каталог сертификатов Caddy не найден (сертификатов ещё нет или хранилище в другом месте)"
      else
        notchk "tls-local: каталог сертификатов Caddy не прочитать без root"
      fi
    else
      kv caddy_certificates "Caddy не установлен"
    fi
    return
  fi
  need openssl "tls-local" || return
  crts=$(r find "$cd" -type f -name '*.crt' 2>/dev/null | head -100)
  kv certificates_dir "$cd, сертификатов: $( [ -n "$crts" ] && nlines "$crts" || echo 0)"
  while IFS= read -r c; do
    [ -n "$c" ] || continue
    name=$(basename "$c" .crt)
    end=$(r openssl x509 -enddate -noout -in "$c" 2>/dev/null | cut -d= -f2)
    es=$(date -d "$end" +%s 2>/dev/null)
    if ! isnum "$es"; then
      kv cert "$name: срок не прочитан"
      continue
    fi
    days=$(( (es - NOW) / 86400 ))
    kv cert "$name: осталось $days дн. (до $end)"
    if [ "$es" -lt "$NOW" ]; then
      fnd tls-cert-expiring P1 "сертификат $name истёк $end: Caddy не смог его продлить (смотри journalctl -u caddy)"
    elif [ "$days" -lt 14 ]; then
      fnd tls-cert-expiring P1 "сертификат $name истекает через $days дн.: Caddy обычно продлевает за 30 дней, значит продление не работает (смотри journalctl -u caddy)"
    fi
  done < <(printf '%s\n' "$crts")
}

s_backups() {
  sec backups
  [ "$ROOT" = 1 ] || notchk "backups: без root видны не все каталоги и файлы"
  local dirs d files ts mode p b own=0 newest=0 newest_f="" enc=0 unenc=0 ro="" nro=0 dcnt age_h txt tools
  dirs="/var/backups"
  dirs="$dirs $(r find /opt /srv /home /root /var /mnt /backup /backups -maxdepth 3 -type d -iname '*backup*' \
    -not -path '/var/backups' -not -path '/var/lib/*' -not -path '/var/cache/*' -not -path '*/node_modules/*' 2>/dev/null | head -20 | paste -sd' ' - 2>/dev/null)"
  for d in $dirs; do
    r test -d "$d" 2>/dev/null || continue
    files=$(r find "$d" -type f -printf '%T@ %m %p\n' 2>/dev/null | head -3000)
    dcnt=0
    while read -r ts mode p; do
      [ -n "${p:-}" ] || continue
      b="${p##*/}"
      if [ "$d" = /var/backups ] && [[ "$b" =~ $SYS_BACKUP_RE ]]; then continue; fi
      dcnt=$((dcnt + 1)); own=$((own + 1))
      ts="${ts%%.*}"
      if isnum "$ts" && [ "$ts" -gt "$newest" ]; then newest="$ts"; newest_f="$p"; fi
      case "$b" in *.age|*.gpg|*.enc|*.asc|*.pgp|*.kdbx|*.aes) enc=$((enc + 1)) ;; *) unenc=$((unenc + 1)) ;; esac
      if world_readable "$mode"; then
        nro=$((nro + 1))
        [ "$nro" -lt 6 ] && ro="$ro $p"
      fi
    done < <(printf '%s\n' "$files")
    kv backup_dir "$d: своих файлов $dcnt"
  done
  if [ "$own" = 0 ]; then
    fnd no-backups P1 "не найдено бэкапов своих данных (в /var/backups только системные файлы, других каталогов backup нет)"
    return
  fi
  age_h=$(( (NOW - newest) / 3600 ))
  kv newest_backup "$newest_f, возраст $age_h ч"
  kv backup_files "всего $own, зашифровано $enc"
  if [ "$age_h" -gt 48 ]; then
    fnd backup-stale P1 "самый свежий бэкап старше 2 суток ($age_h ч, $newest_f): бэкап не делается или сломался"
  fi
  if [ "$nro" -gt 0 ]; then
    fnd backup-world-readable P1 "бэкапы читаются всеми пользователями ($nro файлов:$ro): нужно 600"
  fi
  if [ "$unenc" -gt 0 ]; then
    fnd backup-unencrypted P2 "бэкапов без шифрования: $unenc (нет .age, .gpg или .enc): утечка бэкапа равна утечке базы"
  fi
  txt="$(r cat /etc/crontab 2>/dev/null)
$(r find /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly -type f 2>/dev/null | while IFS= read -r p; do r cat "$p" 2>/dev/null; done)
$(r crontab -l -u root 2>/dev/null)
$(t find /etc/systemd/system -maxdepth 1 -type f \( -name '*.service' -o -name '*.timer' \) 2>/dev/null | while IFS= read -r p; do r cat "$p" 2>/dev/null; done)"
  tools=$(printf '%s\n' "$txt" | grep -v '^[[:space:]]*#' | grep -oE '\b(rclone|restic|borg|borgmatic|rsync|scp|duplicity|kopia|s3cmd|aws s3)\b' | sort -u | paste -sd, - 2>/dev/null)
  if [ -n "$tools" ]; then
    kv offsite_hint "в cron или службах есть: $tools (проверь, что копия уходит вне сервера)"
  else
    fnd backup-local-only INFO "не видно выгрузки бэкапов вне сервера (rclone, restic, borg, rsync, scp): если сервер умрёт или его взломают, бэкапы пропадут вместе с ним"
  fi
}

s_cron() {
  sec cron
  local u c line m all="" f n d
  for u in root $LOGIN_USERS; do
    if [ "$u" != "$(id -un 2>/dev/null)" ] && [ "$ROOT" != 1 ]; then
      notchk "cron/crontab $u: нужен root"
      continue
    fi
    if [ "$u" = "$(id -un 2>/dev/null)" ] && [ "$ROOT" != 1 ]; then
      c=$(t crontab -l 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
    else
      c=$(r crontab -l -u "$u" 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
    fi
    [ -n "$c" ] || continue
    all="$all
$c"
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      m=$(printf '%s\n' "$line" | masksec)
      kv "crontab_$u" "$m"
      [ "$m" != "$line" ] && fnd secret-in-cron P2 "в cron пользователя $u в строке есть секрет (замаскирован): во время запуска его видно в ps, вынеси в файл с правами 600"
    done < <(printf '%s\n' "$c")
  done
  for f in /etc/crontab $(t find /etc/cron.d -maxdepth 1 -type f 2>/dev/null | sort); do
    r test -r "$f" 2>/dev/null || continue
    c=$(r cat "$f" 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
    [ -n "$c" ] || continue
    all="$all
$c"
    while IFS= read -r line; do
      m=$(printf '%s\n' "$line" | masksec)
      kv cron_file "$f: $m"
      [ "$m" != "$line" ] && fnd secret-in-cron P2 "в $f в строке есть секрет (замаскирован): вынеси в файл с правами 600"
    done < <(printf '%s\n' "$c")
  done
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -d "$d" ] || continue
    kv "${d#/etc/}" "$(ls -1 "$d" 2>/dev/null | grep -v '^\.placeholder$' | paste -sd, - 2>/dev/null)"
  done
  if have systemctl; then
    n=$(t systemctl list-timers --all --no-pager --no-legend 2>/dev/null | grep -oE '[A-Za-z0-9@._-]+\.timer' | sort -u | paste -sd, - 2>/dev/null)
    kv timers "${n:-нет}"
  fi
  if printf '%s\n' "$all" | grep -qE '(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|da|z)?sh\b'; then
    fnd cron-pipe-to-shell P1 "в cron код скачивается из сети и сразу передаётся в shell: подмена скрипта на том конце даёт захват сервера"
  fi
}

s_logs() {
  sec logs
  local st
  st=$(cat /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf 2>/dev/null | grep -E '^[[:space:]]*Storage=' | tail -1 | cut -d= -f2)
  kv journald_storage "${st:-auto (по умолчанию)}"
  kv journal_dir "$( [ -d /var/log/journal ] && echo 'есть /var/log/journal (журнал на диске)' || echo 'нет /var/log/journal')"
  if [ "${st:-auto}" = volatile ] || { [ "${st:-auto}" = auto ] && [ ! -d /var/log/journal ]; }; then
    if have journalctl; then
      fnd journald-volatile INFO "журнал systemd хранится только в памяти: после перезагрузки логи пропадут"
    fi
  fi
  if have journalctl; then
    kv journal_disk_usage "$(t journalctl --disk-usage 2>/dev/null | sed -E 's/.*take up ([^ ]+).*/\1/')"
  else
    notchk "logs: нет программы journalctl"
  fi
  if have logrotate || [ -f /etc/logrotate.conf ]; then
    kv logrotate "$(ls -1 /etc/logrotate.d 2>/dev/null | paste -sd, - 2>/dev/null)"
  else
    kv logrotate "не найден"
  fi
  kv auth_log "$( [ -f /var/log/auth.log ] && echo есть || echo нет)"
  if [ -n "$CADDY_FILES" ]; then
    local lg=0 f
    for f in $CADDY_FILES; do
      r cat "$f" 2>/dev/null | sed 's/#.*$//' | grep -qE '^[[:space:]]*log([[:space:]]|$|\{)' && lg=1
    done
    kv caddy_log_dir "$( [ -d /var/log/caddy ] && ls -1 /var/log/caddy 2>/dev/null | head -10 | paste -sd, - 2>/dev/null || echo 'нет /var/log/caddy')"
    if [ "$lg" = 0 ]; then
      fnd caddy-no-access-log INFO "access-логи Caddy не включены (нет директивы log): после инцидента не узнать, кто и что запрашивал"
    else
      kv caddy_access_log "включён"
    fi
  fi
}

s_kernel() {
  sec kernel
  local k v pf
  for k in net.ipv4.ip_forward net.ipv6.conf.all.forwarding kernel.unprivileged_bpf_disabled net.ipv4.conf.all.rp_filter \
           kernel.kptr_restrict kernel.dmesg_restrict net.ipv4.tcp_syncookies net.ipv4.conf.all.accept_redirects \
           net.ipv4.conf.all.send_redirects fs.protected_symlinks fs.protected_hardlinks kernel.yama.ptrace_scope; do
    v=""
    have sysctl && v=$(t sysctl -n "$k" 2>/dev/null)
    if [ -z "$v" ]; then
      pf="/proc/sys/${k//./\/}"
      [ -r "$pf" ] && v=$(cat "$pf" 2>/dev/null)
    fi
    kv "$k" "${v:-?}"
    case "$k" in
      kernel.unprivileged_bpf_disabled) [ "$v" = 0 ] && fnd unprivileged-bpf INFO "kernel.unprivileged_bpf_disabled=0: непривилегированный BPF разрешён (частый путь локального повышения прав)" ;;
      net.ipv4.ip_forward) [ "$v" = 1 ] && [ "$FWD_POLICY" = ACCEPT ] && fnd ip-forward-open INFO "включена пересылка пакетов (нужна Docker и xray), а политика FORWARD ACCEPT: сервер пересылает чужой трафик без фильтра" ;;
    esac
  done
  [ -r /proc/sys/kernel/osrelease ] || have sysctl || notchk "kernel: нет sysctl и /proc/sys"
  if [ -r /sys/module/apparmor/parameters/enabled ]; then
    if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then kv apparmor enabled; else fnd apparmor-disabled INFO "AppArmor выключен"; fi
  elif have aa-status; then
    if t aa-status --enabled 2>/dev/null; then kv apparmor enabled; else fnd apparmor-disabled INFO "AppArmor выключен (или aa-status без root не ответил)"; fi
  else
    notchk "kernel/apparmor: нет aa-status и /sys/module/apparmor"
  fi
}

s_activity() {
  sec accounts-activity
  if have last; then
    t last -n 10 -w 2>/dev/null | grep -vE '^(wtmp|wtmpdb|$)' | head -10 | while IFS= read -r l; do printf 'last: %s\n' "$l"; done
  else
    notchk "accounts-activity/last: нет программы last"
  fi
  if [ "$ROOT" = 1 ]; then
    if have lastb; then
      r lastb -n 10 -w 2>/dev/null | grep -vE '^(btmp|$)' | head -10 | while IFS= read -r l; do printf 'lastb: %s\n' "$l"; done
    else
      kv lastb "нет программы lastb (Ubuntu 24.04: смотри journalctl -u ssh)"
    fi
  else
    notchk "accounts-activity/lastb: нужен root"
  fi
  if have who; then
    t who 2>/dev/null | head -10 | while IFS= read -r l; do printf 'who: %s\n' "$l"; done
  fi
}

s_summary() {
  sec summary
  kv P0 "$C_P0"
  kv P1 "$C_P1"
  kv P2 "$C_P2"
  kv INFO "$C_INFO"
  kv not_checked "$C_NC"
  if [ "$C_P0" -gt 0 ]; then kv verdict "есть P0: исправить немедленно"; else kv verdict "P0 нет"; fi
}

usage() {
  printf '%s
'     "server_audit.sh: проверка VPS только на чтение, отчёт печатается в stdout, на сервере ничего не меняется."     "Запуск с рабочей машины (Git Bash): ssh root@server 'bash -s' < server_audit.sh, вывод сохранить в report.txt"     "Разбор отчёта: python server_audit_parse.py report.txt [--json] [--out FILE]"     "Флаги: -h, --help (эта справка). Других флагов нет."
}

main() {
  case "${1:-}" in
    -h|--help) usage; return 0 ;;
  esac
  have timeout && TMO="timeout 10"
  NOW=$(date +%s 2>/dev/null)
  isnum "$NOW" || NOW=0
  if [ "$(id -u 2>/dev/null)" = 0 ]; then
    ROOT=1; SUDO=""; MODE=root
  elif have sudo && id -nG 2>/dev/null | grep -qwE 'sudo|admin|wheel' && $TMO sudo -n true 2>/dev/null; then
    ROOT=1; SUDO="sudo -n"; MODE="sudo"
  else
    ROOT=0; SUDO=""; MODE="user (без root: часть проверок пропущена)"
  fi
  s_meta
  s_system
  s_updates
  s_users
  s_ssh
  s_bruteforce
  s_network
  s_firewall
  s_docker
  s_services
  collect_webroots
  s_secrets_files
  s_webroots
  s_caddy
  s_tls_local
  s_backups
  s_cron
  s_logs
  s_kernel
  s_activity
  s_summary
}

main "$@" </dev/null
exit 0
