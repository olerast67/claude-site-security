# 05. Сервер, хостинг, DNS, почта домена и аккаунты. Часть A: вход на сервер, обновления, фаервол, порты, панель

Самопроверка своего VPS (Ubuntu, Caddy, Docker, службы systemd) и своих аккаунтов. Все проверки «снаружи» делаются только против своего IP и своих доменов.

Где запускать команды. Команды вида `sudo ...`, `ss`, `systemctl` выполняются на сервере по SSH (bash). Проверки «снаружи» выполняются со своей машины. В Windows PowerShell 5.1 `curl` это псевдоним Invoke-WebRequest, поэтому пишите `curl.exe`; `nmap` ставится официальным установщиком с nmap.org (в winget `Insecure.Nmap` только старая 7.80). PowerShell 5.1 выбрасывает пустые аргументы `""` при вызове внешних программ, для таких команд нужен `--%`.

Регэкспы написаны для Python `re`, проверены `re.compile` и тестовыми строками (совпадение на плохом примере, отсутствие совпадения на хорошем).

### INF-01 · Вход по паролю остался включён через sshd_config.d (P1)
- Стек: Ubuntu 24.04, OpenSSH 9.6, cloud-init образа VPS.
- Что происходит: sshd берёт первое встреченное значение каждого ключа, а строка `Include /etc/ssh/sshd_config.d/*.conf` стоит в начале `/etc/ssh/sshd_config`. Файл `50-cloud-init.conf` с `PasswordAuthentication yes` читается раньше вашей строки `PasswordAuthentication no` в конце основного файла и побеждает. В итоге пароль, выданный панелью при создании сервера, продолжает работать, и подбор или утечка этого пароля дают вход на сервер. PermitRootLogin по умолчанию `prohibit-password`, но если в каком-то файле стоит `yes`, пароль root тоже принимается.
- Почему так делает нейросеть: типичная инструкция от ИИ звучит как «допиши PasswordAuthentication no в конец sshd_config и перезапусти ssh». Она не проверяет каталог `sshd_config.d`, не смотрит эффективный конфиг и на 24.04 путает `ssh.service` и `ssh.socket` (в 24.04 sshd запускается через socket activation).
- Как найти в коде: файлы `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf`, `/etc/cloud/cloud.cfg`, `/etc/cloud/cloud.cfg.d/*.cfg`. Плохо, если совпало `r"(?im)^\s*(PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)\s+yes\b"`, `r"(?im)^\s*PermitRootLogin\s+yes\b"` или в cloud-init `r"(?im)^\s*ssh_pwauth\s*:\s*(true|yes|1)\b"`. Главная проверка это эффективный конфиг, а не файлы: `sudo sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|pubkeyauthentication|authenticationmethods) '`. Плохо, если `passwordauthentication yes` или `kbdinteractiveauthentication yes`.
- Как найти на живом сайте: с рабочей машины к своему серверу `ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no root@<свой IP>`. Плохо, если спрашивает пароль. Хорошо, если сразу `Permission denied (publickey)`. Дополнительно `ssh-audit <свой IP>` покажет версию и алгоритмы.
- Как исправить: положить свой файл, который сортируется раньше cloud-init, и выключить пароль в самом cloud-init. Перед перезапуском проверить синтаксис и не закрывать текущую сессию, пока вход по ключу во втором окне не проверен.
  ```
  # /etc/ssh/sshd_config.d/00-hardening.conf
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  PermitRootLogin prohibit-password
  PubkeyAuthentication yes
  AuthenticationMethods publickey
  ```
  ```
  # /etc/cloud/cloud.cfg.d/99-no-pwauth.cfg
  ssh_pwauth: false
  ```
  Затем `sudo sshd -t && sudo systemctl restart ssh`. Если меняли `Port` или `ListenAddress`, на 24.04 дополнительно `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`.
- Никогда: не считать пароль выключенным, пока `sshd -T` не показал `passwordauthentication no`.
- Источники: https://manpages.ubuntu.com/manpages/noble/man5/sshd_config.5.html , https://github.com/canonical/cloud-init/issues/5934 , https://www.thadaw.com/posts/disable-password-ubuntu-2025 , https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189

### INF-02 · Лишние и неограниченные SSH-ключи, ключ без пароля на рабочей машине (P2)
- Стек: OpenSSH на сервере, OpenSSH-клиент Windows, GitHub Actions для деплоя.
- Что происходит: в `/root/.ssh/authorized_keys` копятся ключи старого ноутбука, ключ, добавленный панелью, ключ CI. Ключ деплоя без ограничений даёт полный root-шелл тому, кто получил секрет Actions. Приватный ключ без пароля в `%USERPROFILE%\.ssh` крадёт любой вредоносный пакет npm или pip: в атаке s1ngularity (август 2025) вредонос в пакете Nx собирал SSH-ключи и токены с машин разработчиков.
- Почему так делает нейросеть: ИИ предлагает `ssh-keygen -N ""` «чтобы не спрашивал пароль», кладёт ключ деплоя в `/root/.ssh/authorized_keys` одной строкой без опций и советует входить в CI под root.
- Как найти в коде: в `authorized_keys` на сервере строки без опций перед типом ключа: `r"(?m)^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+\S+"`. Для личного ключа это нормально, для ключа деплоя плохо. В скриптах и README: `r"ssh-keygen[^\n]*-N\s*(\"\"|'')"`. Команды: `sudo sh -c 'for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do echo "== $f"; ssh-keygen -lf "$f"; done'` (видно тип, длину и комментарий каждого ключа). На Windows проверить, есть ли пароль у ключа (PowerShell 5.1 выбрасывает пустой аргумент `""` при вызове внешней программы, поэтому нужен `--%`): `ssh-keygen --% -y -P "" -f %USERPROFILE%\.ssh\id_ed25519`. Плохо, если команда без запроса пароля вывела публичный ключ; хорошо, если ответ `incorrect passphrase supplied`.
- Как найти на живом сайте: нет.
- Как исправить: удалить неизвестные и старые ключи; личный ключ ed25519 с паролем и служба ssh-agent Windows (в PowerShell от администратора `Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent`, затем от своего пользователя `ssh-add`); для деплоя отдельный пользователь и ключ с ограничениями:
  ```
  # /home/deploy/.ssh/authorized_keys
  restrict,command="/opt/deploy/deploy.sh" ssh-ed25519 AAAA... gha-deploy
  ```
  `restrict` выключает проброс портов, агента, X11 и PTY, `command=` заменяет любую команду клиента на ваш скрипт, `from="..."` добавляет проверку адреса, если он постоянный. До сборки `1:9.6p1-3ubuntu13.19` (USN-8721-1, 3 сентября 2026) sshd не применял `restrict` к пробросу туннеля (CVE-2026-73283), а до `13.18` `DisableForwarding=yes` не побеждал `PermitTunnel=yes` (CVE-2026-59999): обновить openssh-server и не включать `PermitTunnel` (по умолчанию `no`).
- Никогда: не давать ключу из CI вход под root без `restrict` и `command=`.
- Источники: https://manpages.ubuntu.com/manpages/noble/man8/sshd.8.html , https://www.wiz.io/blog/s1ngularity-supply-chain-attack , https://github.com/jtesta/ssh-audit , https://ubuntu.com/security/notices/USN-8721-1 , https://ubuntu.com/security/notices/USN-8533-1

### INF-03 · Автообновления безопасности выключены или не доходят до перезагрузки (P1)
- Стек: Ubuntu 24.04 (unattended-upgrades), Docker-образы, needrestart.
- Что происходит: на Ubuntu Server пакет unattended-upgrades установлен по умолчанию и ставит обновления из `-security` без участия человека. Его часто выключают из-за блокировки dpkg, а новое ядро и библиотеки начинают работать только после перезагрузки (по умолчанию `Unattended-Upgrade::Automatic-Reboot "false"`). Пример цены: regreSSHion CVE-2024-6387 в OpenSSH от 8.5p1 до 9.8p1, исправленный пакет для 24.04 `1:9.6p1-3ubuntu13.3` вышел 1 июля 2024 года, а unattended-upgrades проверяет и ставит обновления безопасности раз в сутки; 13 июля 2026 года USN-8533-1 закрыл ещё 8 уязвимостей OpenSSH (для 24.04 пакет `1:9.6p1-3ubuntu13.18`), 3 сентября 2026 года USN-8721-1 закрыл ещё 3 (пакет `1:9.6p1-3ubuntu13.19`). По умолчанию unattended-upgrades берёт только репозитории Ubuntu security и ESM, поэтому пакеты из сторонних репозиториев (Caddy, Docker, CrowdSec) сами не обновляются, а у Caddy в 2026 году вышла серия исправлений безопасности (2.11.1-2.11.4), у Docker Engine тоже (29.3.1, 29.5.1). Образы Docker (Postgres, Redis, Caddy в контейнере) apt вообще не обновляет.
- Почему так делает нейросеть: ИИ пишет разовое `apt update && apt upgrade` в инструкции по установке, при ошибке «Could not get lock /var/lib/dpkg/lock» советует `systemctl disable unattended-upgrades`, в compose ставит `image: redis:latest` без пересборки или жёсткий тег без плана обновления.
- Как найти в коде: `/etc/apt/apt.conf.d/20auto-upgrades`, плохо `r"(?m)^\s*APT::Periodic::Unattended-Upgrade\s+\"0\"\s*;"`; compose-файлы: образ с `:latest` или вовсе без тега `r"(?im)^\s*image:\s*[\"']?[^\s:\"'@$]+(?::latest)?[\"']?\s*(?:#.*)?$"` (проверить, кто и когда обновляет образ). Команды на сервере: `systemctl is-enabled unattended-upgrades apt-daily-upgrade.timer`, `sudo unattended-upgrade -v --dry-run`, `ls /var/log/unattended-upgrades/`, `test -f /var/run/reboot-required && cat /var/run/reboot-required.pkgs`, `dpkg-query -W openssh-server` (для 24.04 на конец сентября 2026 версия не ниже `1:9.6p1-3ubuntu13.19`; сверять с последним USN на https://ubuntu.com/security/notices?details=openssh), `apt list --upgradable 2>/dev/null` (плохо, если висят caddy, docker-ce, crowdsec), `caddy version` (на сентябрь 2026 не ниже 2.11.4), `docker images --format '{{.Repository}}:{{.Tag}} {{.CreatedSince}}'`.
- Как найти на живом сайте: `ssh-audit <свой IP>` показывает баннер вида `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.x`. Плохо, если номер сборки ниже исправленного.
- Как исправить:
  ```
  # /etc/apt/apt.conf.d/20auto-upgrades
  APT::Periodic::Update-Package-Lists "1";
  APT::Periodic::Unattended-Upgrade "1";
  # /etc/apt/apt.conf.d/52local (свой файл поверх 50unattended-upgrades)
  Unattended-Upgrade::Automatic-Reboot "true";
  Unattended-Upgrade::Automatic-Reboot-Time "04:30";
  ```
  Для сторонних репозиториев: либо добавить их в `Unattended-Upgrade::Origins-Pattern` (origin смотреть в `apt-cache policy caddy`), либо еженедельно обновлять вручную по напоминанию и читать changelog. Для Docker: раз в неделю `docker compose pull && docker compose up -d` по таймеру systemd и подписка на релизы используемых образов. Перед включением авто-перезагрузки проверить, что все службы стартуют сами (`systemctl is-enabled`, `restart: unless-stopped`).
- Никогда: не отключать unattended-upgrades, чтобы «не мешал apt».
- Источники: https://ubuntu.com/server/docs/how-to/software/automatic-updates/ , https://ubuntu.com/blog/ubuntu-regresshion-security-fix , https://ubuntu.com/security/cve-2024-6387 , https://ubuntu.com/security/notices/USN-8533-1 , https://ubuntu.com/security/notices/USN-8721-1 , https://github.com/caddyserver/caddy/security/advisories , https://github.com/moby/moby/security/advisories

### INF-04 · Фаервол закрыт для IPv4, а IPv6 открыт (P1)
- Стек: iptables и ip6tables через netfilter-persistent, VPS с глобальным IPv6-адресом, Docker.
- Что происходит: `iptables` и `ip6tables` это две независимые таблицы, netfilter-persistent хранит их в двух файлах, `/etc/iptables/rules.v4` и `/etc/iptables/rules.v6`. Политика DROP для IPv4 ничего не делает для IPv6, а службы и опубликованные порты Docker по умолчанию слушают и `0.0.0.0`, и `[::]`. Порт 3000, Postgres или Redis, закрытые по IPv4, остаются доступны по IPv6-адресу сервера. Вторая частая ошибка: правила добавили, но не сохранили, и после перезагрузки их нет.
- Почему так делает нейросеть: ИИ пишет правила только через `iptables`, забывает `ip6tables`, «временно» открывает `--dport 3000` для проверки и не возвращает; при переходе на IPv6 советует разрешить всё ICMPv6 или, наоборот, запретить его целиком, и тогда IPv6 ломается.
- Как найти в коде: `/etc/iptables/rules.v4` и `rules.v6`: плохо `r"(?m)^:INPUT\s+ACCEPT\b"` (политика ACCEPT) и `r"(?m)^-A INPUT .*--dports? (?:[\d:,]*,)?(3000|5432|6379|2019|2375|8080|9229)\b.*-j ACCEPT"` (открыты внутренние порты, в том числе в списке `multiport --dports`). Команды: `ip -6 addr show scope global`, `sudo ip6tables -S | head -5` (должно быть `-P INPUT DROP`), `sudo iptables -S | head -5`, `systemctl is-enabled netfilter-persistent`.
- Как найти на живом сайте: с машины, где есть IPv6: `nmap -6 -Pn -p 22,80,443,2019,2375,3000,5432,6379,8080,9229 <свой IPv6>`. Плохо, если открыто что-то кроме 22, 80, 443 и порта xray. То же для IPv4: `nmap -Pn -p- <свой IPv4>`.
- Как исправить: одинаковая политика для обоих протоколов, затем сохранение. В IPv6 нельзя резать ICMPv6 целиком: без него не работает обнаружение соседей.
  ```
  # /etc/iptables/rules.v6 (фрагмент)
  *filter
  :INPUT DROP [0:0]
  :FORWARD DROP [0:0]
  :OUTPUT ACCEPT [0:0]
  -A INPUT -i lo -j ACCEPT
  -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  -A INPUT -p ipv6-icmp -j ACCEPT
  -A INPUT -p tcp -m multiport --dports 22,80,443 -j ACCEPT
  -A INPUT -p udp --dport 443 -j ACCEPT
  COMMIT
  ```
  Порт xray добавить явно, UDP 443 нужен только для HTTP/3. Применить `sudo ip6tables-restore < /etc/iptables/rules.v6`, сохранить `sudo netfilter-persistent save`. Docker добавляет свои цепочки сам, для контейнеров см. INF-08. Осторожно с Docker на том же сервере: `iptables-restore` и `ip6tables-restore` без `--noflush` очищают всю таблицу filter, включая цепочки DOCKER и DOCKER-USER, и сеть контейнеров ломается до `sudo systemctl restart docker`; `netfilter-persistent save` при запущенном Docker записывает в rules.v4 и rules.v6 и его временные правила. Надёжнее править файлы правил вручную (только свои цепочки INPUT), применять их и сразу перезапускать Docker. Перед применением держать открытой вторую SSH-сессию, чтобы не закрыть себе доступ.
- Никогда: не ставить DROP только в iptables, забыв ip6tables.
- Источники: https://manpages.debian.org/bookworm/netfilter-persistent/netfilter-persistent.8.en.html , https://docs.docker.com/engine/network/port-publishing/ , https://www.rfc-editor.org/rfc/rfc4890

### INF-05 · Приложение слушает 0.0.0.0 и доступно в обход Caddy (P1)
- Стек: Next.js (`next start`), Python aiohttp и uvicorn (боты, вебхуки, LLM-ассистент), Node inspector.
- Что происходит: у `next start` адрес по умолчанию `0.0.0.0`, у `aiohttp.web.run_app` без `host` тоже все интерфейсы. Если порт 3000 или 8080 не закрыт фаерволом (IPv6, Docker, забытое правило), сайт отвечает напрямую по HTTP: без TLS, без заголовков и лимитов Caddy, без ограничений на адрес админки. Куки сессии и код TOTP тогда могут идти открытым текстом. Отладчик Node на `--inspect=0.0.0.0` означает выполнение произвольного кода: документация Node прямо предупреждает, что привязка инспектора к публичному адресу небезопасна.
- Почему так делает нейросеть: ИИ пишет `-H 0.0.0.0` и `host="0.0.0.0"`, «чтобы работало в Docker и с телефона», а для отладки на сервере добавляет `--inspect=0.0.0.0:9229`. У uvicorn по умолчанию `127.0.0.1`, поэтому ИИ меняет его на `0.0.0.0` явно.
- Как найти в коде: `package.json`, unit-файлы, `Dockerfile`, `*.py`: `r"(?i)(?:-H|--hostname)\s+0\.0\.0\.0|\bhost\s*=\s*[\"']0\.0\.0\.0[\"']|--inspect(?:-brk)?=0\.0\.0\.0|\bHOSTNAME=0\.0\.0\.0|--host\s+0\.0\.0\.0"` и вызов aiohttp без host `r"web\.run_app\((?![^)]*host=)[^)]*\)"` (при вложенных скобках проверить вручную). На сервере: `sudo ss -tulpn | grep -vE '127\.0\.0\.1|\[::1\]|%lo'`. В выводе должны остаться только sshd (22), caddy (80, 443) и xray; всё остальное объяснить или закрыть.
- Как найти на живом сайте: `curl.exe -m 5 -sS -o NUL -w "%{http_code}\n" http://<свой IP>:3000/`. Плохо, если пришёл любой HTTP-код; хорошо, если таймаут или отказ соединения. То же для 8080, 8000, 9229.
- Как исправить:
  ```
  # systemd unit сайта
  ExecStart=/usr/bin/node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3000
  ```
  ```python
  web.run_app(app, host="127.0.0.1", port=8081)
  ```
  В Caddy `reverse_proxy 127.0.0.1:3000`. Инспектор Node только `--inspect=127.0.0.1:9229` и доступ через `ssh -L 9229:127.0.0.1:9229`. Для служб в Docker см. INF-08.
- Никогда: не запускать отладчик Node на 0.0.0.0.
- Источники: https://nextjs.org/docs/app/api-reference/cli/next , https://docs.aiohttp.org/en/stable/web_advanced.html , https://uvicorn.dev/settings/ , https://nodejs.org/api/cli.html

### INF-06 · fail2ban или CrowdSec стоят, но ничего не блокируют (P3)
- Стек: fail2ban или CrowdSec на Ubuntu 24.04, журналы sshd и Caddy, Docker.
- Что происходит: при входе только по ключу подбор пароля SSH не страшен, но блокировщик снижает шум в журналах и защищает веб-формы (код входа по почте, вход в админку). Частые поломки: пакет fail2ban 1.0.2 в 24.04 сначала не запускался из-за удаления модуля asynchat в Python 3.12 (Launchpad #2055114, исправлено в `1.0.2-3ubuntu0.1`); jail читает `/var/log/auth.log`, а события есть только в journald; CrowdSec без bouncer только обнаруживает и ничего не блокирует; баны в цепочке INPUT не действуют на опубликованные порты Docker; баны ставятся только для IPv4.
- Почему так делает нейросеть: ИИ ставит `apt install crowdsec` и считает дело сделанным, копирует jail.local из старых статей с `logpath = /var/log/auth.log` и `backend = auto`.
- Как найти в коде: `/etc/fail2ban/jail.local`, `/etc/fail2ban/jail.d/*.conf`: проверить `r"(?im)^\s*backend\s*=\s*(auto|pyinotify|polling)\b"` при отсутствии файла журнала. Команды: `systemctl is-active fail2ban crowdsec crowdsec-firewall-bouncer`, `sudo fail2ban-client status sshd` (счётчики должны расти), `sudo cscli bouncers list` (пусто значит блокировки нет), `sudo cscli metrics`, `sudo cscli collections list`.
- Как найти на живом сайте: безопасный самотест без атаки: `sudo cscli decisions add --ip 192.0.2.10 --duration 5m`, затем для iptables-bouncer `sudo ipset list | grep 192.0.2.10` (сам адрес лежит в ipset, а в `iptables -S` видно только правило `--match-set crowdsec...`), для nftables-bouncer `sudo nft list ruleset | grep 192.0.2.10`. Плохо, если адреса нет. После проверки `sudo cscli decisions delete --ip 192.0.2.10`.
- Как исправить: CrowdSec с bouncer и коллекциями под свои службы, или fail2ban с journald. Пакет `crowdsec-firewall-bouncer-iptables` есть только в официальном репозитории CrowdSec, в universe Ubuntu лежит старая сборка crowdsec: сначала подключить их репозиторий по документации (скрипт `install.crowdsec.net` скачать в файл и прочитать, а не запускать через `| sh`).
  ```
  sudo apt install crowdsec crowdsec-firewall-bouncer-iptables
  sudo cscli collections install crowdsecurity/sshd crowdsecurity/caddy
  ```
  ```
  # /etc/fail2ban/jail.d/sshd.local
  [sshd]
  enabled = true
  backend = systemd
  ```
  Для Caddy включить файловый журнал доступа и добавить его в acquisition CrowdSec. Не банить свой IP: добавить его в allowlist.
- Никогда: не считать установленный CrowdSec защитой, пока `cscli bouncers list` пуст.
- Источники: https://docs.crowdsec.net/u/getting_started/installation/linux , https://bugs.launchpad.net/bugs/2055114

### INF-07 · Панель хостинга: 2FA, резервные коды и бессрочные API-ключи (P1)
- Стек: панель управления хостинга, API и Terraform, почта владельца аккаунта.
- Что происходит: из панели можно открыть консоль сервера, сбросить пароль root, загрузить rescue, снять снапшот диска с базами и удалить сервер. Захват панели равен захвату сервера и всех данных, фаервол и ключи SSH тут не помогают. Статический API-токен панели часто не имеет срока жизни и работает на уровне всего аккаунта; для автоматизации безопаснее сервисный пользователь с короткоживущим токеном на один проект. Двухэтапную аутентификацию может отключить владелец, а коды по почте зависят от безопасности этой почты.
- Почему так делает нейросеть: для скриптов и Terraform ИИ предлагает создать статический токен и положить его в `.env` репозитория или в секреты GitHub, не выбирая роль и проект.
- Как найти в коде: во всех репозиториях и на сервере `r"(?i)\b([A-Z]+_API_TOKEN|[A-Z]+_CLOUD_TOKEN|OS_PASSWORD|X-Auth-Token|X-Token)\b\s*[:=]"`, плюс `gitleaks git -v <путь к репо>` по всей истории.
- Как найти на живом сайте: нет. Проверка в панели: профиль, раздел безопасности и входа (включено приложение-аутентификатор, резервные коды сохранены офлайн); раздел управления доступом (список пользователей, сервисных пользователей, статических ключей и их ролей). Плохо, если есть неизвестные пользователи или статические ключи, которые ничем не используются.
- Как исправить: 2FA через приложение, резервные коды в менеджере паролей; у почты владельца аккаунта своя 2FA; удалить неиспользуемые статические токены; для автоматизации сервисный пользователь с ролью только в нужном проекте; ключ не хранить на том сервере, которым он управляет.
- Никогда: не класть токен панели хостинга в репозиторий или на управляемый им сервер.
- Источники: документация хостинга по двухэтапной аутентификации, ролям и API-токенам.
# 05. Сервер, хостинг, DNS, почта домена и аккаунты. Часть B: Docker, базы, права на файлы, systemd, бэкапы, мониторинг

Самопроверка своего VPS и своих контейнеров (LLM-ассистент: Postgres с pgvector, боты, воркер оплат Tribute). Команды на сервере выполняются по SSH, проверки «снаружи» только против своего IP.

### INF-08 · Опубликованный порт Docker обходит фаервол (P0)
- Стек: Docker Engine и Docker Compose на Ubuntu 24.04, iptables или ufw, Postgres, Redis, веб-панели в контейнерах.
- Что происходит: строка `ports: - "5432:5432"` публикует порт на всех адресах хоста, `0.0.0.0` и `[::]`. Docker перенаправляет такой трафик в таблице nat до цепочек INPUT, поэтому правила ufw и ваши правила INPUT к нему не применяются. Документация Docker прямо называет публикацию портов небезопасной по умолчанию: порт доступен не только хосту, но и всему интернету. Итог: база или админка контейнера видна миру при «закрытом» фаерволе. До Docker 28.0.0 порты, опубликованные на 127.0.0.1, были достижимы с соседних хостов того же L2-сегмента; в 28.2.0-28.3.2 перезагрузка firewalld снимала эту защиту (CVE-2025-54388, исправлено в 28.3.3; касается только серверов с firewalld).
- Почему так делает нейросеть: шаблоны compose из статей почти всегда содержат `"5432:5432"` и `"6379:6379"`, «чтобы подключаться DBeaver с ноутбука», а для защиты ИИ советует `ufw deny 5432`, который на контейнеры не действует.
- Как найти в коде: `docker-compose*.yml`, `compose*.yaml`: порт без адреса `r"(?m)^\s*-\s*[\"']?\d{2,5}(?::\d{2,5})?(?:/(?:tcp|udp))?[\"']?\s*(?:#.*)?$"` (ловит и строку с комментарием; числовые элементы других списков отсеять вручную), длинный синтаксис `r"(?m)^\s*published:\s*[\"']?\d+"` (проверить, есть ли рядом `host_ip: 127.0.0.1`), скрипты `r"(?:-p|--publish)(?:\s+|=)[\"']?\d{2,5}:\d{2,5}"`. На сервере: `docker ps --format '{{.Names}}\t{{.Ports}}' | grep -E '0\.0\.0\.0|\[::\]|:::'`, `docker version --format '{{.Server.Version}}'` (на сентябрь 2026 не ниже 29.5.1: там закрыты CVE-2026-41567 и CVE-2026-42306 с выходом из контейнера на хост через `docker cp` и `PUT /containers/{id}/archive`).
- Как найти на живом сайте: с рабочей машины `nmap -Pn -p 5432,6379,8080,8000,9000,3000 <свой IP>` и `nmap -6 ...` по IPv6. Плохо, если любой из этих портов `open`.
- Как исправить: базе порт наружу не нужен. Контейнеры общаются по внутренней сети compose, а если к базе нужен доступ с хоста, публиковать только на loopback. Для доступа с ноутбука использовать SSH-туннель `ssh -L 5432:127.0.0.1:5432 root@<IP>`.
  ```yaml
  services:
    db:
      image: pgvector/pgvector:pg17
      ports:
        - "127.0.0.1:5432:5432"   # или вообще без ports
  ```
  Если контейнер обязан быть публичным, фильтровать его в цепочке DOCKER-USER, которую Docker проверяет раньше своих правил (для IPv6 то же через ip6tables):
  ```
  iptables -I DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 5432 -j DROP
  ```
  `eth0` заменить на имя внешнего интерфейса (`ip -br link`, на VPS бывает `ens3`). Правило в DOCKER-USER само не сохраняется, см. оговорку про netfilter-persistent и Docker в INF-04.
- Никогда: не публиковать порт базы без `127.0.0.1:` и не рассчитывать, что ufw закроет контейнер.
- Источники: https://docs.docker.com/engine/network/packet-filtering-firewalls/ , https://docs.docker.com/engine/network/port-publishing/ , https://docs.docker.com/engine/network/firewall-iptables/ , https://ubuntu.com/security/CVE-2025-54388 , https://docs.docker.com/engine/release-notes/28/ , https://github.com/moby/moby/security/advisories/GHSA-x86f-5xw2-fm2r

### INF-09 · Postgres с trust и Redis без пароля (P0)
- Стек: официальные образы postgres и pgvector, redis, Docker Compose.
- Что происходит: в официальном образе Redis защищённый режим выключен, чтобы к нему ходили соседние контейнеры, и Docker Hub прямо пишет: если опубликовать порт, Redis будет открыт без пароля для всех. `POSTGRES_HOST_AUTH_METHOD=trust` пускает любого без пароля, даже если пароль задан. Вместе с INF-08 это анонимный доступ ко всей базе: чтение, изменение и удаление всех ключей. В Redis 6 и старше `CONFIG SET dir` и `dbfilename` ещё и позволяли писать файлы на диск; с Redis 7.0 эти настройки по умолчанию неизменяемы (`enable-protected-configs no`), и включать их нельзя. 3 октября 2025 года исправлена CVE-2025-49844 (RediShell, CVSS 10.0): use-after-free в Lua, скрипт аутентифицированного клиента выходил из песочницы, а без пароля «аутентифицирован» любой. Wiz на момент публикации насчитал около 330 000 Redis в интернете, из них около 60 000 без аутентификации.
- Почему так делает нейросеть: при ошибке «password authentication failed» ИИ предлагает `POSTGRES_HOST_AUTH_METHOD: trust`; для Redis пишет `command: redis-server --protected-mode no` или просто `image: redis` без пароля; пароли из примеров (`postgres`, `password`) остаются в проде.
- Как найти в коде: compose и `.env`: `r"(?i)POSTGRES_HOST_AUTH_METHOD\s*[:=]\s*[\"']?trust"`, `r"(?im)^\s*protected-mode\s+no\b|--protected-mode\s+no"`, пустой или словарный пароль `r"(?im)^\s*-?\s*(POSTGRES_PASSWORD|REDIS_PASSWORD|MYSQL_ROOT_PASSWORD)\s*[:=]\s*[\"']?(postgres|password|123456|admin|changeme|secret)?[\"']?\s*$"`, `redis.conf`: `r"(?im)^\s*bind\s+(0\.0\.0\.0|\*)"`. На сервере: `docker exec <redis> redis-cli PING` (ответ `PONG` без пароля значит аутентификации нет), `docker exec <redis> redis-cli INFO server | grep redis_version`, `docker exec <db> sh -c 'grep -v "^#" "$PGDATA/pg_hba.conf" | grep -w trust'`.
- Как найти на живом сайте: только порт снаружи, см. INF-08. Если 6379 или 5432 открыт, это P0 независимо от пароля.
- Как исправить: пароль из файла, а не из командной строки (аргументы видны в `ps`), доступ только из внутренней сети, свежий образ.
  ```yaml
  services:
    db:
      environment:
        POSTGRES_PASSWORD_FILE: /run/secrets/pg_password
      secrets: [pg_password]
    redis:
      image: redis:8
      command: ["redis-server", "/usr/local/etc/redis/redis.conf"]
      volumes:
        - ./redis.conf:/usr/local/etc/redis/redis.conf:ro
  secrets:
    pg_password:
      file: ./secrets/pg_password   # права 600
  ```
  ```
  # redis.conf
  aclfile /usr/local/etc/redis/users.acl   # user default off, отдельный пользователь приложения
  ```
  Если Lua не нужен, запретить скрипты через ACL (`-@scripting` у пользователя приложения). Не менять `enable-protected-configs`, `enable-debug-command`, `enable-module-command` с `no`. Проверить `pg_hba.conf`: только `scram-sha-256`.
- Никогда: не ставить trust и не выключать protected-mode, «чтобы подключилось».
- Источники: https://hub.docker.com/_/redis , https://hub.docker.com/_/postgres , https://redis.io/docs/latest/operate/oss_and_stack/management/security/ , https://github.com/redis/redis/blob/unstable/redis.conf (раздел про protected configs) , https://www.wiz.io/blog/wiz-research-redis-rce-cve-2025-49844 , https://redis.io/blog/security-advisory-cve-2025-49844/

### INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста (P1)
- Стек: Docker Compose, LLM-ассистент с инструментами, Watchtower, Portainer и похожие панели.
- Что происходит: владелец сокета Docker это root, и доступ к `/var/run/docker.sock` равен неограниченному root на хосте: через него можно запустить контейнер с `/` хоста внутри. Членство в группе `docker` означает то же самое. `privileged: true` снимает почти все ограничения контейнера. `network_mode: host` открывает контейнеру все сервисы хоста на 127.0.0.1, включая admin API Caddy на 2019 и базу. Для ассистента с инструментами это особенно опасно: текст из письма, страницы или документа может подтолкнуть модель к вызову инструмента, и тогда его права становятся правами того, кто написал этот текст.
- Почему так делает нейросеть: ИИ монтирует сокет «чтобы ассистент мог перезапускать контейнеры» или ради автообновления, ставит `privileged: true` при ошибке прав, выбирает `network_mode: host`, чтобы контейнер «увидел localhost».
- Как найти в коде: compose и скрипты: `r"/(?:var/)?run/docker\.sock"`, `r"(?im)^\s*privileged:\s*true\b|--privileged\b"`, `r"(?im)^\s*network_mode:\s*[\"']?host\b|--network[= ]host\b"`, `r"(?im)^\s*pid:\s*[\"']?host\b"`, монтирование корня в compose и в `docker run -v` `r"(?m)(?:-\s*|(?:-v|--volume)[= ])[\"']?/:/[\w/]*"`. На сервере: `docker inspect --format '{{.Name}} priv={{.HostConfig.Privileged}} net={{.HostConfig.NetworkMode}} user={{.Config.User}} {{range .Mounts}}{{.Source}} {{end}}' $(docker ps -q)`, `getent group docker`.
- Как найти на живом сайте: нет.
- Как исправить: убрать сокет и privileged; запускать от непривилегированного пользователя, срезать capabilities, запретить повышение прав, корень только для чтения; инструментам ассистента дать список разрешённых действий вместо шелла.
  ```yaml
  services:
    helper:
      user: "1000:1000"
      read_only: true
      tmpfs: [/tmp]
      cap_drop: [ALL]
      security_opt: ["no-new-privileges:true"]
      networks: [internal]
  networks:
    internal: {}
  ```
- Никогда: не монтировать docker.sock в контейнер, где работает LLM-агент или код из интернета.
- Источники: https://docs.docker.com/engine/security/ , https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html

### INF-11 · .env, база SQLite и бэкапы читаются любым пользователем сервера (P1)
- Стек: /opt с ботами и сайтом, SQLite (better-sqlite3 и Python), cron-бэкапы в /var/backups.
- Что происходит: при стандартной umask 022 новые файлы получают права 644, то есть чтение для всех. `.env` с токенами ботов, ключами Tribute и Robokassa, `data.db` с почтами и заказами, дампы в `/var/backups` становятся доступны любой службе на сервере. Уязвимость или вредоносная зависимость в одном боте открывает секреты всех остальных проектов и персональные данные покупателей.
- Почему так делает нейросеть: ИИ пишет `cp .env.example .env` без `chmod`, скрипт бэкапа без `umask`, а на ошибку «Permission denied» отвечает `chmod -R 777`.
- Как найти в коде: скрипты деплоя и бэкапа: `r"chmod\s+(?:-R\s+)?(?:0?777|0?666|[ugoa]*[oa][+=][rwxX]*w[rwxX]*)(?=\s|$)"` (числовые 777 и 666, а также `o+w` и `a+rwx`), запись дампов `r"(?m)(pg_dump|mysqldump|sqlite3|tar)\b[^\n]*(/var/backups|/root/backup)"` (проверить, что в начале скрипта есть `umask 077`). На сервере:
  ```
  sudo find /opt /srv /var/backups /etc/caddy -type f \( -name '.env*' -o -name '*.env' -o -name '*.db' -o -name '*.sqlite*' -o -name '*.sql*' -o -name '*.dump' -o -name '*.key' -o -name '*.pem' -o -name '*.tar*' \) -perm /o+r -ls
  sudo find / -xdev -type f -perm -0002 -ls 2>/dev/null
  ```
  Плохо, если первая команда нашла хоть один файл, а вторая нашла файлы вне /tmp.
- Как найти на живом сайте: нет (отдачу файлов веб-сервером см. INF-18).
- Как исправить: у каждой службы свой пользователь и свой каталог.
  ```
  sudo chown -R mybot:mybot /opt/mybot
  sudo chmod 700 /opt/mybot /opt/mybot/data
  sudo chmod 600 /opt/mybot/.env /opt/mybot/data/*.db
  ```
  В начале скрипта бэкапа `umask 077`, в unit-файле службы `UMask=0077`. После исправления прав заменить секреты, которые могли быть прочитаны.
- Никогда: не лечить «Permission denied» через chmod 777.
- Источники: https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html (раздел UMask=), https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html (запуск от непривилегированного пользователя)

### INF-12 · Токены в Environment= unit-файла видны любому пользователю (P2)
- Стек: службы systemd в /opt (боты, воркер оплат, сайт).
- Что происходит: unit-файлы в `/etc/systemd/system` обычно имеют права 644, а значения `Environment=` доступны непривилегированным пользователям через `systemctl show` и D-Bus. Документация systemd прямо говорит, что переменные окружения не подходят для секретов: они видны через D-Bus и наследуются дочерними процессами, и рекомендует `LoadCredential=`, `LoadCredentialEncrypted=` или `SetCredentialEncrypted=`. Незашифрованный `SetCredential=` кладёт секрет прямо в unit-файл, поэтому для токенов не подходит.
- Почему так делает нейросеть: самый короткий unit от ИИ содержит `Environment=BOT_TOKEN=...` прямо в файле службы.
- Как найти в коде: `/etc/systemd/system/*.service`, `*.service` в репозиториях: `r"(?im)^\s*Environment\s*=.*?\b[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|DSN)[A-Z0-9_]*="` (ловит и вторую переменную в одной строке `Environment=NODE_ENV=production BOT_TOKEN=...`), а также `r"(?im)^\s*SetCredential\s*="`. Проверка от имени обычного пользователя: `sudo -u nobody systemctl show -p Environment <служба>`. Плохо, если виден токен.
- Как найти на живом сайте: нет.
- Как исправить: секрет в отдельный файл root:root 600 или в credentials, в unit только ссылка; затем отозвать и выпустить заново все токены, которые лежали в unit (для бота Telegram через BotFather).
  ```
  [Service]
  User=mybot
  EnvironmentFile=/etc/mybot/mybot.env          # root:root 600
  # или лучше:
  LoadCredential=bot_token:/etc/mybot/creds/bot_token
  # в коде читать $CREDENTIALS_DIRECTORY/bot_token
  ```
- Никогда: не писать токены прямо в Environment= unit-файла.
- Источники: https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html

### INF-13 · Службы в /opt работают от root без песочницы systemd (P2)
- Стек: systemd на Ubuntu 24.04, боты на Python, Next.js, воркер оплат Tribute.
- Что происходит: unit без `User=` запускается от root. Любая RCE в боте, зависимости или обработчике картинок сразу даёт root на сервере, доступ к ключам TLS Caddy, бэкапам и всем проектам. `systemd-analyze security` оценивает каждую службу по шкале 0.0-10.0; высокая оценка значит почти полное отсутствие песочницы. Это эвристика: она учитывает только механизмы самого systemd.
- Почему так делает нейросеть: ИИ генерирует минимальный unit из трёх строк (`ExecStart`, `Restart=always`, `WantedBy`) и кладёт код в `/opt` от root через `git clone`.
- Как найти в коде: unit-файлы: `r"(?im)^\s*User\s*=\s*root\s*$"`; список прикладных служб для ручной проверки `r"(?im)^\s*ExecStart\s*=\s*\S*(python3?|node|npm|npx|uvicorn|gunicorn)\b"`. На сервере: `grep -L '^User=' /etc/systemd/system/*.service` (файлы без User=), `systemd-analyze security --no-pager | grep -E 'UNSAFE|EXPOSED'`, `ps -eo user,comm | awk '$1=="root"' | grep -E 'python|node'`.
- Как найти на живом сайте: нет.
- Как исправить: свой пользователь и набор ограничений, после каждого изменения проверить, что служба работает, и снова запустить `systemd-analyze security <служба>`.
  ```
  [Service]
  User=mybot
  Group=mybot
  NoNewPrivileges=yes
  ProtectSystem=strict
  ProtectHome=yes
  PrivateTmp=yes
  PrivateDevices=yes
  ReadWritePaths=/opt/mybot/data
  CapabilityBoundingSet=
  RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
  UMask=0077
  ```
  Для Node и Next.js добавить `AF_NETLINK` в `RestrictAddressFamilies`: без него `os.networkInterfaces()` падает с ошибкой `uv_interface_addresses`, и `next start` может не запуститься. При `ProtectSystem=strict` Next.js пишет кэш оптимизации картинок (sharp) в `.next/cache`, этот каталог тоже добавить в `ReadWritePaths`. Не добавлять `MemoryDenyWriteExecute=yes` к Node: JIT V8 с ним не работает.
- Никогда: не запускать ботов и сайты от root.
- Источники: https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html , https://manpages.debian.org/bookworm/systemd/systemd-analyze.1.en.html

### INF-14 · Бэкапы без шифрования, на том же сервере и без проверки восстановления (P1)
- Стек: cron-бэкапы в /var/backups, SQLite в режиме WAL, Postgres ассистента, шифрование age.
- Что происходит: копия на том же диске пропадает вместе с сервером, при удалении из панели или при взломе. Незашифрованная копия, отправленная «куда-нибудь», это утечка всех почт и заказов. Копирование живого файла SQLite командой `cp` во время транзакции даёт смесь старых и новых страниц, а файл `-wal` с последними изменениями легко забыть. Если ключ age лежит рядом с архивами, шифрования фактически нет. С 1 июля 2025 года ч. 5 ст. 18 152-ФЗ прямо запрещает запись, хранение и извлечение персональных данных граждан РФ в базах за рубежом, поэтому зарубежное хранилище для бэкапов с ПДн требует отдельной юридической оценки.
- Почему так делает нейросеть: ИИ пишет `cp /opt/app/data.db /var/backups/data-$(date +%F).db` или `tar czf` всего `/opt` вместе с `.env`, иногда предлагает хранить бэкап в приватном репозитории GitHub, и никогда не добавляет проверку восстановления.
- Как найти в коде: crontab (`sudo crontab -l`, `/etc/cron.d/*`) и скрипты: `r"(?m)\bcp\s+(-\w+\s+)*\S+\.(db|sqlite3?)\b"`; приватный ключ age рядом с архивами `r"AGE-SECRET-KEY-1[0-9A-Z]{50,}"`. На сервере: `sudo grep -rl 'AGE-SECRET-KEY-1' /root /opt /var/backups /etc 2>/dev/null` (должно быть пусто), `ls -la /var/backups`, дата последнего файла в удалённом хранилище.
- Как найти на живом сайте: нет. Вместо этого регулярная учебная проверка: раз в месяц скачать последний архив на рабочую машину, расшифровать, `sqlite3 restored.db "PRAGMA integrity_check;"` (ожидается `ok`), для Postgres `pg_restore --list dump.pgc`.
- Как исправить: согласованный снимок, шифрование на сервере открытым ключом, копия у другого провайдера в РФ с ключом, который может только записывать, закрытый ключ только у владельца офлайн.
  ```
  #!/bin/sh
  set -eu
  umask 077
  mkdir -p /var/backups/tmp
  rm -f /var/backups/tmp/app.db   # VACUUM INTO падает, если файл уже есть
  sqlite3 /opt/site/data/app.db "VACUUM INTO '/var/backups/tmp/app.db'"
  age -r age1...публичный_ключ -o /var/backups/app-$(date +%F).db.age /var/backups/tmp/app.db
  rm /var/backups/tmp/app.db
  # затем выгрузка .age во внешнее хранилище и пинг мониторинга (INF-15)
  ```
  Для Postgres `pg_dump -Fc` в конвейер с `age`. Хранить несколько поколений (день, неделя, месяц).
- Никогда: не хранить ключ расшифровки бэкапов на том же сервере.
- Источники: https://www.sqlite.org/howtocorrupt.html , https://www.sqlite.org/lang_vacuum.html , https://github.com/FiloSottile/age , https://www.lidings.com/ru/media/legalupdates/localization_pd_update/

### INF-15 · Нет мониторинга, оповещений и журналов: о поломке узнают от пользователей (P2)
- Стек: cron и таймеры systemd, journald, журналы Docker, сертификаты Caddy, Telegram для оповещений.
- Что происходит: бэкап молча падает неделями; журналы контейнеров с драйвером json-file по умолчанию не ротируются (`max-size` не ограничен) и заполняют диск; journald при `Storage=auto` пишет на диск только если есть `/var/log/journal`, иначе журнал пропадает при перезагрузке, и расследовать взлом нечем. Let's Encrypt с 4 июня 2025 года больше не присылает письма об истечении сертификатов.
- Почему так делает нейросеть: ИИ доводит проект до «работает» и не добавляет ни проверки доступности, ни пинга после cron, ни ротации журналов Docker.
- Как найти в коде: `/etc/docker/daemon.json` без `"max-size"`; `/etc/systemd/journald.conf`: плохо `r"(?im)^\s*Storage\s*=\s*(volatile|none)\b"`. На сервере: `ls -d /var/log/journal`, `journalctl --disk-usage`, `docker info --format '{{.LoggingDriver}}'`, `sudo du -sh /var/lib/docker/containers/*/*-json.log | sort -h | tail`, `df -h /`.
- Как найти на живом сайте: внешняя проверка каждые 1-5 минут на `https://example.com/`, статичные сайты и страницу здоровья приложения; плохо, если такой проверки нет вообще или она работает на том же сервере.
- Как исправить:
  ```json
  { "log-driver": "json-file", "log-opts": { "max-size": "10m", "max-file": "3" } }
  ```
  `sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald`; в конце каждого cron-скрипта пинг `curl -fsS -m 10 --retry 3 https://hc-ping.com/<uuid>` (Healthchecks присылает оповещение, если пинг не пришёл вовремя); внешний мониторинг доступности и срока сертификата (Uptime Kuma на другом хосте или сторонний сервис) с оповещением в Telegram. Журналы с IP и почтами хранить ограниченный срок: это персональные данные.
- Никогда: не держать мониторинг только на том сервере, который он проверяет.
- Источники: https://docs.docker.com/engine/logging/drivers/json-file/ , https://manpages.debian.org/bookworm/systemd/journald.conf.5.en.html , https://healthchecks.io/docs/ , https://letsencrypt.org/2025/06/26/expiration-notification-service-has-ended
# 05. Сервер, хостинг, DNS, почта домена и аккаунты. Часть C: Caddy, веб-корень, TLS, реальный IP, DDoS

Самопроверка своего Caddy (обратный прокси для example.com, file_server для заглушки и статичных сайтов). Проверки «снаружи» выполняются с рабочей машины только против своих доменов и своего IP. В PowerShell 5.1 используйте `curl.exe`; `openssl` есть в Git Bash.

### INF-16 · Admin API Caddy доступен локальным процессам, контейнерам или всему интернету (P1)
- Стек: Caddy 2 (пакет или Docker), Next.js и боты на том же сервере, LLM-ассистент с инструментами.
- Что происходит: у Caddy есть admin API, по умолчанию на `localhost:2019`. Запрос `POST /load` целиком заменяет конфигурацию: можно перенаправить трафик сайта, отдать свою страницу входа или раздать файловой системой любой каталог. Документация Caddy предупреждает: этот порт нельзя открывать наружу, иначе кто угодно управляет сервером, а при запуске на сервере чужого кода admin API лучше перевести на unix-сокет с правами. На localhost до API достаёт любой локальный процесс: взломанный бот, SSRF в серверном `fetch` сайта, инструмент «открыть URL» у ассистента в сети хоста. Если Caddy в Docker с `CADDY_ADMIN=0.0.0.0:2019` и опубликованным портом 2019, это P0. В 2026 году у admin API закрыто несколько уязвимостей, например CVE-2026-27589 (GHSA-879p-475x-rqh2): до 2.11.1 без `enforce_origin` API принимал cross-origin запросы `POST /load` со страницы в браузере на той же машине и применял присланную конфигурацию; это важно и для Caddy, запущенного на рабочей машине. В 2.11.3 закрыты обходы авторизации удалённого admin API (CVE-2026-45692 и GHSA-gx7w-56w6-g48x).
- Почему так делает нейросеть: чтобы «перезагружать конфиг из CI» или «из соседнего контейнера», ИИ пишет `admin 0.0.0.0:2019` и добавляет `"2019:2019"` в `ports`.
- Как найти в коде: `Caddyfile`, `caddy.json`, compose: admin на любом адресе, кроме loopback и unix-сокета, `r"(?im)^\s*admin\s+(?!(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?\s*(?:\{|$))\S*:\d+"`, `r"(?i)CADDY_ADMIN\s*[:=]\s*[\"']?(0\.0\.0\.0|\[::\]|:)"`, `r"(?m)^\s*-\s*[\"']?(?:0\.0\.0\.0:)?2019:2019[\"']?\s*$"`. На сервере: `sudo ss -tlnp | grep 2019`; `curl -s localhost:2019/config/ | head -c 200` (если вернулся JSON, API включён на TCP).
- Как найти на живом сайте: `curl.exe -m 5 -s http://<свой IP>:2019/config/`. Плохо, если пришёл JSON с конфигурацией.
- Как исправить: перевести API на unix-сокет в каталоге, куда пишет пользователь caddy, или выключить (тогда изменения конфига только через перезапуск).
  ```
  {
  	admin unix//var/lib/caddy/admin.sock
  }
  ```
  После изменения проверить `sudo systemctl reload caddy` и `sudo ss -tlnp | grep 2019` (должно быть пусто). В Docker порт 2019 не публиковать. Держать Caddy на актуальной версии (`caddy version` против страницы релизов, на сентябрь 2026 не ниже 2.11.4, см. INF-03).
- Никогда: не открывать admin API Caddy на внешний интерфейс и не публиковать порт 2019.
- Источники: https://caddyserver.com/docs/caddyfile/options , https://caddyserver.com/docs/api , https://github.com/advisories/GHSA-879p-475x-rqh2 , https://github.com/caddyserver/caddy/security/advisories

### INF-17 · file_server с browse и корнем шире нужного (P1)
- Стек: Caddy file_server (заглушка, статичные сайты на Astro и HTML, прошивальщик ESP32 с manifest.json и бинарниками).
- Что происходит: `browse` включает листинг каталогов без index-файла, и посетитель видит всё, что лежит рядом: старые сборки, архивы, черновики. Если `root` указывает на весь проект или на `/opt/...`, а не на папку сборки, раздаются исходники и конфиги. По умолчанию Caddyfile скрывает только сам активный файл конфигурации. Опция `hide` сравнивает имена с учётом регистра, и документация Caddy прямо говорит, что это не граница безопасности (обход `hide` через регистр отдельно закрыт в 2.11.4, CVE-2026-77281); символические ссылки внутри корня ведут за его пределы.
- Почему так делает нейросеть: примеры из интернета часто содержат `file_server browse`; для заглушки ИИ ставит `root * /opt/site` или корень репозитория, потому что так «точно найдёт index.html».
- Как найти в коде: `Caddyfile`: `r"(?im)^\s*file_server\s+browse\b|^\s*browse\b"`, корень в каталоге проекта или домашнем `r"(?im)^\s*root\s+(\*\s+)?/(opt|root|home)/\S*"`. На сервере: `sudo find /var/www /srv -type l -ls` (ссылки внутри веб-корня), `ls -la <корень>`: в корне должны быть только файлы сборки.
- Как найти на живом сайте: запросить каталог без index в формате JSON, который отдаёт только листинг `browse`: `curl.exe -s -H "Accept: application/json" https://<свой статичный сайт>/assets/`. Плохо, если пришёл JSON-массив вида `[{"name":...`; обычная страница 404 или HTML сайта это нормально. Для прошивальщика: запросить так же каталог с бинарниками без имени файла.
- Как исправить: корень только на папку сборки, без browse, служебные пути закрыть явным правилом (см. INF-18).
  ```
  stub.example.com {
  	root * /var/www/stub/dist
  	import deny_private
  	file_server
  }
  ```
- Никогда: не включать browse на боевом домене.
- Источники: https://caddyserver.com/docs/caddyfile/directives/file_server

### INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы (P0)
- Стек: Caddy file_server, статичные сайты, `public/` в Next.js и Astro, деплой через git clone или rsync.
- Что происходит: если деплой сделан как `git clone` прямо в раздаваемую папку или `rsync ./` всего проекта, по адресу `/.git/config` и `/.git/HEAD` отдаётся репозиторий целиком: исходники, история с удалёнными секретами, токен в URL remote. В операции EMERALDWHALE (Sysdig, октябрь 2024) из открытых конфигов Git собрали больше 15 000 облачных учётных данных и учётки для более чем 10 000 приватных репозиториев. Всё, что лежит в `public/` у Next.js и Astro, раздаётся как есть: `.env`, `data.db`, `backup.zip`. OWASP WSTG выделяет старые, резервные и неиспользуемые файлы в отдельную проверку.
- Почему так делает нейросеть: самый короткий деплой от ИИ это `git clone https://<token>@github.com/...` в `/var/www/site` или `rsync -avz ./ root@server:/var/www/site`; базу SQLite ИИ иногда кладёт в `public/`, «чтобы проще было скачать».
- Как найти в коде: скрипты деплоя и workflow: `r"git\s+clone\s+https://[^@\s/]+@github\.com"`, синхронизация всей папки `r"(?m)rsync\s+(-[\w-]+\s+)*\./?\s+\S+:\S+"`. В репозитории: `git ls-files public dist | findstr /i /r "\.db$ \.sqlite \.env \.bak$ \.zip$ \.sql$"`. На сервере: `sudo find /var/www /srv -name .git -o -name '.env*' -o -name '*.db' -o -name '*.sqlite*' -o -name '*.bak' -o -name '*.sql*' -o -name '*.zip'`.
- Как найти на живом сайте: для каждого своего домена и поддомена, в PowerShell:
  ```
  foreach ($p in '.git/HEAD','.git/config','.env','.env.local','.env.production','data.db','app.db','db.sqlite','backup.zip','backup.tar.gz','dump.sql') { $c = curl.exe -s -o NUL -w "%{http_code}" "https://example.com/$p"; "$c $p" }
  ```
  Плохо, если код 200. У Next.js с перехватывающим маршрутом 200 может прийти с HTML-страницей: тогда смотреть содержимое, для `.git/HEAD` плохой ответ начинается с `ref: refs/heads/`.
- Как исправить: раздавать только артефакты сборки, клон держать вне веб-корня, в Caddy общий сниппет на все сайты (сопоставление путей в Caddy регистронезависимое):
  ```
  (deny_private) {
  	@private path /.git /.git/* /.env* /.svn/* *.sqlite *.sqlite3 *.db *.db-wal *.db-shm *.bak *.old *.swp *.sql *.sql.gz /backup* /backups/*
  	respond @private 404
  }
  example.com {
  	import deny_private
  	reverse_proxy 127.0.0.1:3000
  }
  ```
  Если `.git` уже раздавался, считать утёкшим всё из истории: заменить секреты, токен из URL remote отозвать.
- Никогда: не делать git clone в каталог, который раздаёт веб-сервер.
- Источники: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information/ , https://www.sysdig.com/blog/emeraldwhale , https://caddyserver.com/docs/caddyfile/matchers , https://caddyserver.com/docs/caddyfile/directives/file_server

### INF-19 · Нет лимита тела запроса и таймаутов на прокси (P2)
- Стек: Caddy перед Next.js (Server Actions с `bodySizeLimit: '12mb'`), вебхуки ботов и воркера оплат, sharp.
- Что происходит: у директивы `request_body` в Caddy лимит по умолчанию не задан. Next.js сам ограничивает тело Server Action (по умолчанию 1MB, у вас 12MB), но маршруты API, вебхуки ботов на aiohttp и статичные сайты такого лимита не имеют. Большие или медленные запросы занимают память и соединения, а загрузки картинок дополнительно нагружают sharp. Это не утечка, а ослабление устойчивости.
- Почему так делает нейросеть: на ошибку «Body exceeded 1 MB limit» ИИ поднимает `bodySizeLimit` и не добавляет такого же лимита на прокси; таймауты сервера Caddy ИИ не трогает.
- Как найти в коде: `next.config.*`: `r"(?i)bodySizeLimit\s*:\s*[\"']?(\d+)\s*mb"` (сравнить значение с лимитом в Caddy); `Caddyfile`: наличие `request_body` в каждом сайте, слишком большой лимит `r"(?im)^\s*max_size\s+\d+\s*[GT]B\b"`.
- Как найти на живом сайте: самотест своего домена с рабочей машины: `fsutil file createnew big.bin 20000000`, затем `curl.exe -s -o NUL -w "%{http_code}" -X POST --data-binary "@big.bin" https://example.com/`. Хорошо, если 413. То же для адреса вебхука бота с лимитом 1MB.
- Как исправить: лимит на прокси чуть выше лимита приложения (Next.js сам советует оставлять запас 10-20 KB на служебные байты multipart), на остальные сайты меньше, таймауты задать явно.
  ```
  {
  	servers {
  		timeouts {
  			read_header 10s
  			read_body 60s
  			idle 2m
  		}
  	}
  }
  example.com {
  	request_body {
  		max_size 13MB
  	}
  	reverse_proxy 127.0.0.1:3000
  }
  hook.example.com {
  	request_body {
  		max_size 1MB
  	}
  	reverse_proxy 127.0.0.1:8081
  }
  ```
- Никогда: не поднимать bodySizeLimit в приложении без такого же лимита на прокси.
- Источники: https://caddyserver.com/docs/caddyfile/directives/request_body , https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions , https://caddyserver.com/docs/caddyfile/options

### INF-20 · Заголовки безопасности есть только у одного сайта, HSTS не задан (P3)
- Стек: Caddy для всех доменов, Next.js, статичные сайты на Astro и HTML, прошивальщик ESP32, Telegram Mini App.
- Что происходит: Caddy сам перенаправляет HTTP на HTTPS, но заголовок Strict-Transport-Security не добавляет. Без HSTS первый заход по `http://` можно перехватить в чужой сети. Заголовки, заданные в `next.config`, не действуют на статичные сайты и заглушку. `Server: Caddy` и `X-Powered-By: Next.js` раскрывают стек. HSTS с `includeSubDomains` ломает поддомены без HTTPS, а `preload` попадает в список браузеров надолго.
- Почему так делает нейросеть: ИИ задаёт заголовки только в `next.config` одного проекта, копирует `preload` из примеров, не понимая последствий, и добавляет `X-Frame-Options DENY`, который ломает Mini App в web.telegram.org.
- Как найти в коде: `Caddyfile` без `Strict-Transport-Security`; `next.config.*` без `r"(?i)poweredByHeader\s*:\s*false"`; осторожно с `r"(?i)Strict-Transport-Security[^\n]*\bpreload\b"`.
- Как найти на живом сайте: для каждого домена `curl.exe -sS -D - -o NUL https://example.com/ | findstr /i "strict-transport x-content-type server: x-powered-by"`. Плохо, если нет `strict-transport-security` или есть `x-powered-by`.
- Как исправить: общий сниппет на все сайты, рамки для Mini App задавать через CSP `frame-ancestors` на её маршруте, а не через X-Frame-Options.
  ```
  (sec_headers) {
  	header {
  		Strict-Transport-Security "max-age=31536000; includeSubDomains"
  		X-Content-Type-Options "nosniff"
  		Referrer-Policy "strict-origin-when-cross-origin"
  		-Server
  		-X-Powered-By
  	}
  }
  ```
  В `next.config` добавить `poweredByHeader: false`. `includeSubDomains` включать, только когда все поддомены отвечают по HTTPS.
- Никогда: не добавлять preload в HSTS, пока каждый поддомен не работает по HTTPS.
- Источники: https://caddyserver.com/docs/caddyfile/directives/header , https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security , https://caddyserver.com/docs/automatic-https

### INF-21 · IP клиента берут из заголовка, который прокси не перезаписывает (P2)
- Стек: Caddy reverse_proxy, Next.js (лимиты на отправку кода входа и на вход в админку), боты на aiohttp и uvicorn.
- Что происходит: Caddy по умолчанию игнорирует входящие `X-Forwarded-For`, `X-Forwarded-Proto` и `X-Forwarded-Host` и ставит свои значения, но все остальные заголовки передаёт в приложение без изменений. Если код берёт IP из `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, клиент подставляет любой адрес. Первый элемент `X-Forwarded-For` за одним Caddy без `trusted_proxies` совпадает с настоящим адресом, но становится подделываемым, как только приложение доступно в обход Caddy (INF-05), в `trusted_proxies` попали широкие диапазоны или перед Caddy встал ещё один прокси: лимит попыток ввода кода и TOTP обходится сменой заголовка, журналы и баны врут. У uvicorn доверенные прокси по умолчанию только 127.0.0.1 и ::1 (или значение `$FORWARDED_ALLOW_IPS`), значение `*` доверяет всем.
- Почему так делает нейросеть: типичная строка от ИИ `headers().get('x-real-ip') ?? headers().get('x-forwarded-for')?.split(',')[0]` и `--forwarded-allow-ips='*'` «для работы за прокси».
- Как найти в коде: `r"(?i)[\"'](x-real-ip|cf-connecting-ip|true-client-ip|x-client-ip)[\"']"`, первый элемент XFF `r"(?is)x-forwarded-for.{0,40}?split\(\s*[\"'],\s*[\"']\s*\)\s*\[\s*0\s*\]"` (проверить, выполнены ли условия выше), доверие всем `r"(?i)forwarded[-_]allow[-_]ips\s*[=:]?\s*[\"']?\*"`, в Caddyfile `r"(?im)^\s*trusted_proxies\s+static\s+[^\n]*(0\.0\.0\.0/0|::/0)"`.
- Как найти на живом сайте: самотест: `curl.exe -s -o NUL -H "X-Real-IP: 203.0.113.77" -H "CF-Connecting-IP: 203.0.113.77" https://example.com/`, затем найти этот запрос в журнале приложения. Плохо, если записан адрес 203.0.113.77, а не ваш настоящий.
- Как исправить: Caddy сам выставляет заголовок с настоящим адресом и вычищает чужие, приложение читает только его.
  ```
  reverse_proxy 127.0.0.1:3000 {
  	header_up X-Real-IP {remote_host}
  	header_up -CF-Connecting-IP
  	header_up -True-Client-IP
  }
  ```
  Если перед Caddy появится CDN, задать `servers { trusted_proxies static <диапазоны CDN> }` и передавать `{client_ip}`; одновременно закрыть прямой доступ к origin (INF-23).
- Никогда: не брать IP клиента из заголовка, который ваш прокси не перезаписывает.
- Источники: https://caddyserver.com/docs/caddyfile/directives/reverse_proxy , https://caddyserver.com/docs/caddyfile/options , https://uvicorn.dev/settings/

### INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask (P2)
- Стек: автоматический HTTPS в Caddy (Let's Encrypt, запасной ZeroSSL), DNS-зона домена.
- Что происходит: Let's Encrypt 4 июня 2025 года прекратил письма об истечении сертификатов, так что о сорванном продлении никто не предупредит. Сроки сокращаются: профиль `tlsserver` выдаёт 45-дневные сертификаты с 13 мая 2026 года, стандартный профиль перейдёт на 64 дня 10 февраля 2027 года и на 45 дней 16 февраля 2028 года. Продление в Caddy срывается, если закрыт порт 80, каталог данных Caddy (`$HOME` пользователя caddy или том `/data` в Docker) не сохраняется, домен переехал или CAA не разрешает УЦ. Caddy по умолчанию пробует Let's Encrypt, а при неудаче ZeroSSL; для ZeroSSL в CAA нужен `sectigo.com`. On-demand TLS без ограничения позволяет любому направить свои домены на ваш IP и заставить Caddy выпускать на них сертификаты. Caddy начиная с 2.7 такую конфигурацию для общих политик не запускает (ошибка «on-demand TLS cannot be enabled without a permission module», в 2.7 «without an 'ask' endpoint»), поэтому реальный риск остаётся на версиях до 2.7 и там, где `ask` отвечает 200 на любой домен.
- Почему так делает нейросеть: ИИ закрывает порт 80 «для безопасности», пишет CAA только с `letsencrypt.org`, для поддоменов пользователей включает `on_demand` без `ask`, в Docker забывает постоянный том для `/data`.
- Как найти в коде: `Caddyfile`: блок без `ask` и без `permission` `r"(?ms)on_demand_tls\s*\{(?:(?!\b(?:ask|permission)\b)[^}])*\}"`, `r"(?im)^\s*on_demand\s*$"`; если `ask` есть, открыть его обработчик и убедиться, что он сверяет домен со списком своих доменов, а не отвечает 200 всем. На сервере: `journalctl -u caddy --since "-14 days" | grep -iE 'obtain|renew|challenge|error'`, `sudo ls /var/lib/caddy/.local/share/caddy/certificates/`, правило фаервола для 80/tcp.
- Как найти на живом сайте: в Git Bash `echo | openssl s_client -connect example.com:443 -servername example.com 2>/dev/null | openssl x509 -noout -enddate` для каждого домена; плохо, если осталось меньше трети срока. На сервере `dig +short CAA example.com`: плохо, если есть CAA без `sectigo.com`, а запасной УЦ в Caddy не отключён. Полная проверка TLS: `docker run --rm -it ghcr.io/testssl/testssl.sh example.com`.
- Как исправить: внешний мониторинг срока сертификатов (INF-15), порт 80 открыт для ACME и перенаправления, CAA под фактические УЦ, `ask` для on-demand.
  ```
  example.com.  CAA 0 issue "letsencrypt.org"
  example.com.  CAA 0 issue "sectigo.com"
  example.com.  CAA 0 issuewild ";"
  ```
  `issuewild ";"` запрещает выпуск wildcard. Если ZeroSSL не нужен, можно оставить только `letsencrypt.org` и задать в Caddy один УЦ глобальной опцией `acme_ca`. Для строгой привязки Let's Encrypt поддерживает в CAA параметры `accounturi` и `validationmethods`.
- Никогда: не включать on-demand TLS без ask, который проверяет домен по своему списку.
- Источники: https://letsencrypt.org/2025/01/22/ending-expiration-emails , https://letsencrypt.org/2025/12/02/from-90-to-45 , https://caddyserver.com/docs/automatic-https , https://github.com/caddyserver/caddy/blob/master/modules/caddytls/automation.go , https://letsencrypt.org/docs/caa/ , https://help.zerossl.com/hc/en-us/articles/360060119753-Invalid-CAA-Records , https://datatracker.ietf.org/doc/html/rfc8659

### INF-23 · Защита от DDoS: Cloudflare в РФ тормозится, прямой адрес сервера открыт (P2)
- Стек: VPS, Caddy, аудитория из России, вариант с CDN или внешней фильтрацией.
- Что происходит: с 9 июня 2025 года российские провайдеры (Cloudflare называет Ростелеком, Мегафон, Вымпелком (Билайн), МТС и МГТС) замедляют доступ к сайтам за Cloudflare: по данным Cloudflare на соединение передаются только первые 16 KB, и сам Cloudflare законно исправить это не может. Для российской аудитории такой прокси делает сайт неработающим. Многие российские хостинги бесплатно защищают свои IP на уровнях L3/L4, а для L7 предлагают платные варианты (DDoS-Guard, Curator, StormWall). Любая внешняя фильтрация бесполезна, если origin отвечает напрямую: адрес выдают старые A-записи, поддомены `mail.`, `dev.` на тот же IP и история DNS.
- Почему так делает нейросеть: ИИ по умолчанию советует «поставить Cloudflare», не учитывая аудиторию из России, и не закрывает прямой доступ к серверу после включения прокси.
- Как найти в коде: экспорт DNS-зоны: поддомены, которые обычно идут мимо прокси, `r"(?im)^\s*(mail|ftp|direct|origin|cpanel|webmail|dev|staging)(?:\.\S*)?\s+(?:\d+\s+)?(?:IN\s+)?(?:A|AAAA)\s+[0-9a-f:.]+"` (полные и относительные имена, IPv4 и IPv6); сравнить их адреса с IP сервера. Правила фаервола для 80 и 443: открыты для всех или только для сетей фильтрации.
- Как найти на живом сайте: проверить загрузку из российской мобильной сети: `curl.exe -s -o NUL -w "%{size_download} %{http_code}\n" https://example.com/<крупный js-файл>`; плохо, если размер обрывается около 16 KB или запрос виснет. При включённой фильтрации: `curl.exe -s -o NUL -w "%{http_code}" --resolve example.com:443:<IP сервера> https://example.com/`; плохо, если origin отвечает напрямую.
- Как исправить: для российской аудитории опираться на бесплатную L3/L4 защиту хостинга, лимиты в Caddy и приложении (INF-19, INF-21) и при необходимости на L7-фильтрацию российского партнёра. При любой внешней фильтрации разрешить 80 и 443 только её сетям и сменить IP сервера после включения, если старый уже светился в DNS.
- Никогда: не включать Cloudflare-прокси для сайта с российской аудиторией без проверки загрузки из российских сетей.
- Источники: https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet/
# 05. Сервер, хостинг, DNS, почта домена и аккаунты. Часть D: DNS, домен, почта, GitHub

Самопроверка своих доменов (example.com и домены статичных сайтов), своей DNS-зоны и своих репозиториев на GitHub. DNS-команды `dig` выполняются на сервере или в WSL; на Windows без WSL подходят `nslookup` и онлайн-проверки своего домена.

### INF-24 · Висячий CNAME: поддомен указывает на удалённый сервис (P1)
- Стек: DNS-зона example.com, поддомены на GitHub Pages, Vercel, Netlify, Tilda и подобных, освобождённые IP у облачного хостинга.
- Что происходит: проект на внешнем хостинге удалили, а запись `docs.example.com CNAME example.github.io` осталась. Любой, кто создаст ресурс с тем же именем у этого провайдера, получает сайт на вашем поддомене: фишинговую страницу «входа» на ваш сайт, раздачу вредоносного файла от вашего имени, а если сессионная кука выдана на `Domain=.example.com`, то и чтение этой куки. То же с A-записью на IP сервера, который вы вернули хостеру и который выдали другому клиенту. GitHub прямо пишет, что захват домена возможен после удаления репозитория, смены тарифа или отключения Pages, если домен не подтверждён.
- Почему так делает нейросеть: при переезде ИИ описывает, как удалить проект у хостинга, но не напоминает удалить DNS-запись; для «общей авторизации на поддоменах» ставит куке `domain: '.example.com'`.
- Как найти в коде: экспорт зоны у DNS-провайдера, CNAME на внешние платформы: `r"(?im)^\S+\s+(?:\d+\s+)?(?:IN\s+)?CNAME\s+\S*(github\.io|vercel\.app|netlify\.app|herokuapp\.com|pages\.dev|tilda\.ws|surge\.sh|azurewebsites\.net|cloudfront\.net|amazonaws\.com)\.?\s*$"`; для каждой найденной записи `dig +short CNAME sub.example.com` и `dig +short <цель>` (пустой ответ или NXDOMAIN у цели означает висячую запись). В коде сайта: `r"(?i)domain\s*[:=]\s*[\"']\.example\.com[\"']"`.
- Как найти на живом сайте: `curl.exe -sI https://<поддомен>.example.com/` для каждого поддомена из зоны. Плохо, если отвечает страница-заглушка провайдера («There isn't a GitHub Pages site here», 404 платформы) или сертификат выдан не на ваш домен.
- Как исправить: удалить или исправить запись; при выводе сервиса из работы сначала убрать DNS-запись, дождаться обновления, и только потом удалять ресурс; подтвердить домен в GitHub Pages TXT-записью `_github-pages-challenge-<логин>.example.com`; не использовать wildcard-записи; куки сессии выдавать без `Domain` и с префиксом `__Host-`.
- Никогда: не удалять внешний ресурс раньше DNS-записи, которая на него указывает.
- Источники: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Subdomain_Takeover/ , https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html , https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/verifying-your-custom-domain-for-github-pages

### INF-25 · Домен: аккаунт регистратора без 2FA, срок оплаты, почта восстановления, DNSSEC (P1)
- Стек: регистратор example.com и доменов статичных сайтов (.com, .ru), DNS-хостинг.
- Что происходит: кто управляет аккаунтом регистратора, тот меняет NS и получает всё: сайты, почту на домене, выпуск TLS-сертификатов на ваше имя, коды входа, которые сайт шлёт письмами. Если почта восстановления аккаунта регистратора живёт на том же домене, при потере домена теряется и доступ к восстановлению. Для .ru и .рф после окончания регистрации делегирование приостанавливается, прежний администратор может продлить домен в течение 30 дней, затем регистрация аннулируется и домен может занять любой. DNSSEC защищает ответы DNS от подмены, но неверная настройка (старая DS-запись после смены DNS-хостинга) делает домен недоступным.
- Почему так делает нейросеть: этот слой ИИ не видит: в репозитории нет следов регистратора, поэтому в автоматических проверках кода он выпадает. При переезде DNS ИИ редко напоминает про DS-запись.
- Как найти в коде: нет. Команды: `whois example.com`, для зоны .ru `whois <домен>.ru`. Срок: `r"(?im)^\s*(paid-till|Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date):\s*\S+"`; блокировка переноса у .com: `r"(?im)^\s*Domain Status:\s*clientTransferProhibited"` (должна быть). DNSSEC: `delv example.com` (ожидается `fully validated`, если DNSSEC включён) или проверка своего домена на dnsviz.net.
- Как найти на живом сайте: те же whois и delv. Плохо, если до окончания оплаты меньше 60 дней без автопродления, нет `clientTransferProhibited`, в whois или у регистратора указана почта на этом же домене.
- Как исправить: 2FA через приложение в аккаунте регистратора и у DNS-хостинга; автопродление или оплата на несколько лет вперёд; контактная почта на другом домене со своей 2FA; блокировка переноса; уведомления об изменениях; DNSSEC включать через DNS-хостинг и регистратора, а при смене DNS-хостинга сначала снимать DS-запись.
- Никогда: не держать почту восстановления регистратора на том же домене, которым она управляет.
- Источники: https://www.ncsc.gov.uk/collection/security-practice-domain-registrars/make-strong-security-available , https://itp.cdn.icann.org/en/files/security-and-stability-advisory-committee-ssac-reports/sac-074-en.pdf , https://cctld.ru/files/pdf/docs/rules_ru-rf.pdf , https://help.reg.ru/support/domains/prodleniye-domena/chto-budet-yesli-ne-prodlit-domen-vovremya , https://help.reg.ru/support/dns-servery-i-nastroyka-zony/dopolnitelnyye-vozmozhnosti/dnssec

### INF-26 · Почта домена: нет DMARC, мягкий SPF, домены без почты не закрыты (P1)
- Стек: DNS example.com (сайт отправляет одноразовые коды входа по почте), домены и поддомены статичных сайтов без почты.
- Что происходит: без DMARC с политикой reject любой может отправить письмо с адресом `@example.com`, например «ваш код входа» или «оплата заказа», и получатель увидит ваш домен. Для ваших пользователей это готовый фишинг. Домены, с которых почта не отправляется совсем, тоже нужно закрыть: `v=spf1 -all`, пустой DKIM-ключ на `*._domainkey`, DMARC `p=reject` и нулевой MX (`MX 0 .`), который сразу отказывает во входящей почте.
- Почему так делает нейросеть: ИИ пишет SPF с `~all` или `+all`, добавляет вторую запись `v=spf1` при подключении нового сервиса (две записи SPF делают проверку недействительной), ставит DMARC `p=none` и не возвращается к нему.
- Как найти в коде: TXT-записи зоны: разрешение всем, в том числе голое `all` без квалификатора (оно равно `+all`) `r"v=spf1(?:[^\"\n]*\s)?[+?]?all\b"`, DMARC в режиме наблюдения `r"(?i)v=DMARC1;[^\"\n]*\bp=none\b"`; число записей `v=spf1` на одном имени больше одной. Команды: `dig +short TXT example.com`, `dig +short TXT _dmarc.example.com`, `checkdmarc example.com`.
- Как найти на живом сайте: те же запросы для каждого своего домена. Плохо, если нет `_dmarc`, стоит `p=none` дольше пары месяцев, SPF содержит `+all`, у домена без почты нет `-all` и `p=reject`.
- Как исправить: для отправляющего домена SPF только с реальными отправителями, DKIM от почтового сервиса, DMARC сначала `p=none` с отчётами, после проверки отчётов `quarantine`, затем `reject`.
  ```
  example.com.          TXT "v=spf1 include:<SPF почтового сервиса> -all"
  _dmarc.example.com.   TXT "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com"
  ```
  Для домена без почты:
  ```
  site.example.         MX  0 .
  site.example.         TXT "v=spf1 -all"
  *._domainkey.site.example. TXT "v=DKIM1; p="
  _dmarc.site.example.  TXT "v=DMARC1; p=reject;"
  ```
- Никогда: не оставлять домен без DMARC, даже если с него не уходит почта.
- Источники: https://www.mailhardener.com/kb/hardening-unused-domains , https://www.rfc-editor.org/rfc/rfc7489 , https://www.rfc-editor.org/rfc/rfc7505 , https://github.com/domainaware/checkdmarc

### INF-27 · GitHub-аккаунт и токены: 2FA, широкие PAT, токен gh CLI на рабочей машине (P1)
- Стек: аккаунт GitHub, gh CLI и git на Windows, токены в `.env` и на сервере.
- Что происходит: аккаунт GitHub открывает все приватные репозитории, историю с секретами и workflow, которые деплоят на сервер. Классический PAT со scope `repo` даёт доступ ко всем репозиториям пользователя и организаций. `gh auth login` запрашивает минимум `repo`, `read:org`, `gist` и хранит токен в системном хранилище учётных данных, а при его недоступности в открытом файле. В атаке s1ngularity (26 августа 2025) вредоносные версии пакета Nx собирали токены GitHub с машин разработчиков, в том числе с помощью установленных ИИ-CLI, а во второй волне делали приватные репозитории жертв публичными. Червь Shai-Hulud (сентябрь и ноябрь 2025) крал токены GitHub и npm через заражённые пакеты npm.
- Почему так делает нейросеть: ИИ предлагает создать classic PAT с `repo` без срока, положить его в `.env` или вставить в URL: `git clone https://<token>@github.com/...`.
- Как найти в коде: во всех репозиториях и на сервере токены `r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"` и `r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"`, токен в remote `r"https://[^@\s/]+@github\.com"`; `gitleaks git -v --redact <репо>` по всей истории; на сервере `sudo git -C /opt/<проект> config --get-regexp 'remote\..*\.url'`; на Windows `gh auth status` (показывает scopes и где хранится токен).
- Как найти на живом сайте: нет. Проверка аккаунта: страницы Settings, Password and authentication (2FA, passkey), Sessions, Security log, Personal access tokens, Applications. Список публичных репозиториев: `gh repo list --visibility public --limit 200`; плохо, если там есть неожиданные.
- Как исправить: TOTP-приложение как основной способ и passkey или ключ безопасности как запасной, коды восстановления офлайн; удалить неиспользуемые классические PAT; для скриптов fine-grained PAT на конкретные репозитории с минимальными правами и сроком действия; на сервере вместо PAT deploy key (INF-28); при подозрении сначала отозвать токены и завершить сессии.
- Никогда: не вставлять токен GitHub в URL git remote и не коммитить его в `.env`.
- Источники: https://docs.github.com/en/authentication/securing-your-account-with-two-factor-authentication-2fa/about-mandatory-two-factor-authentication , https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens , https://cli.github.com/manual/gh_auth_login , https://www.wiz.io/blog/s1ngularity-supply-chain-attack , https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem

### INF-28 · Деплой с GitHub на сервер: ключ root в секретах, deploy key с записью, нет защиты ветки (P2)
- Стек: GitHub Actions, SSH на VPS, deploy keys, environments, ветка main.
- Что происходит: частая схема: workflow по push в main заходит на сервер по SSH под root ключом из секретов и делает `git pull && npm run build`. Тогда любой, кто может запушить в main или изменить workflow (соавтор, украденный токен, скомпрометированный action), получает root на сервере. Deploy key по умолчанию только для чтения и привязан к одному репозиторию, но у него нет срока действия и обычно нет пароля; ключ с правом записи позволяет со взломанного сервера переписать код. Секреты уровня репозитория может прочитать любой с правом записи. Правила защиты веток и rulesets доступны для публичных репозиториев на бесплатном тарифе, а для приватных нужен GitHub Pro, Team или Enterprise. С environments так же: в приватном репозитории на Free их нет совсем, на Pro и Team есть секреты environment и ограничение веток, а обязательное подтверждение (required reviewers) и таймер ожидания для приватных репозиториев доступны только на Enterprise.
- Почему так делает нейросеть: ИИ берёт `appleboy/ssh-action` с `username: root` и ключом `SSH_PRIVATE_KEY`, при ошибке доступа ставит галочку «Allow write access» у deploy key.
- Как найти в коде: `.github/workflows/*.yml`: `r"(?i)uses:\s*appleboy/ssh-action"`, `r"(?im)^\s*username:\s*[\"']?root\b"`, `r"(?i)\b(SSH_PRIVATE_KEY|DEPLOY_KEY|SERVER_SSH_KEY)\b"`. Команда: `gh api repos/<владелец>/<репо>/keys -q '.[] | [.title, .read_only] | @tsv'`; плохо, если `false` во втором столбце.
- Как найти на живом сайте: нет. Проверка в настройках репозитория: Deploy keys, Environments (есть ли `production` с ограничением ветки и обязательным подтверждением), Rules или Branches для main.
- Как исправить: отдельный пользователь `deploy` с ключом `restrict,command="/opt/deploy/deploy.sh"` (INF-02); секрет ключа в environment `production`, разрешённом только для ветки main, с обязательным подтверждением там, где тариф это позволяет (публичный репозиторий или Enterprise); для приватного репозитория на Free, где environments нет, главная защита это ограничения ключа на сервере и то, что писать в репозиторий можете только вы; deploy key только для чтения; на публичных репозиториях ruleset для main (запрет force push и удаления); если сервер сам тянет код, использовать deploy key, а не личный PAT.
- Никогда: не давать workflow вход на сервер под root и не включать запись у deploy key без нужды.
- Источники: https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys , https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets , https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions , https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments

### INF-29 · GitHub Actions: pull_request_target, лишние права GITHUB_TOKEN, action по тегу (P1)
- Стек: GitHub Actions в приватных и публичных репозиториях.
- Что происходит: `pull_request_target` запускается с токеном и секретами базового репозитория; если такой workflow делает checkout кода из форка и запускает его или подставляет данные PR в шелл, это «pwn request». Так в декабре 2024 года скомпрометировали Ultralytics: в workflow на `pull_request_target` имя ветки из PR подставлялось в команду через `${{ }}`, атакующий выполнил свой код, отравил кэш Actions, и релизный workflow выложил в PyPI версии 8.3.41 и 8.3.42 с майнером (затем 8.3.45 и 8.3.46 украденным токеном PyPI). Теги action изменяемы: в марте 2025 года теги tj-actions/changed-files до v45.0.7 перенаправили на коммит, печатавший секреты в журнал (CVE-2025-30066; CISA советует проверять запуски с 12 по 15 марта), а 19-20 марта 2026 года 76 из 77 тегов aquasecurity/trivy-action заменили на похититель учётных данных (CVE-2026-33634). Защита со стороны GitHub: с 8 декабря 2025 года `pull_request_target` всегда берёт workflow из ветки по умолчанию; actions/checkout v7 отказывается забирать код форка в workflow на `pull_request_target` и `workflow_run` без `allow-unsafe-pr-checkout: true`, для поддерживаемых старых мажорных версий с бэкпортом это действует с 20 июля 2026 года, но только при ссылке на плавающий тег вроде `@v4`: action, закреплённый по SHA старой версии, защиту не получает, пока SHA не обновят; с августа 2025 года политика Actions умеет требовать закрепление по полному SHA. GITHUB_TOKEN только для чтения по умолчанию получают репозитории личного аккаунта, созданные после февраля 2023 года; у более старых может остаться запись.
- Почему так делает нейросеть: ИИ меняет `pull_request` на `pull_request_target`, «чтобы в PR были доступны секреты», пишет `permissions: write-all`, использует `@v4` или `@main`, вставляет `${{ github.event.pull_request.title }}` прямо в `run:`.
- Как найти в коде: `.github/workflows/*.yml`: `r"(?m)\bpull_request_target\b"`, `r"(?i)allow-unsafe-pr-checkout:\s*true"`, `r"(?im)^\s*permissions:\s*write-all\b"`, незакреплённый action `r"(?m)uses:\s*[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)\S+"`, подстановка пользовательского текста в шелл `r"\$\{\{\s*github\.event\.(?:pull_request|issue|comment|review|review_comment|discussion|head_commit|commits)[^}]*\.(?:title|body|message|name|label|ref|email)\s*\}\}"` и `r"\$\{\{\s*github\.head_ref\s*\}\}"`. Инструменты: `zizmor .github/workflows/`, `actionlint`.
- Как найти на живом сайте: нет. Настройки репозитория, Actions, General: Workflow permissions должно быть «Read repository contents»; политика закрепления action по SHA включена.
- Как исправить:
  ```yaml
  on: pull_request
  permissions:
    contents: read
  jobs:
    build:
      runs-on: ubuntu-latest
      steps:
        - uses: actions/checkout@<полный 40-символьный SHA> # номер версии в комментарии
          with:
            persist-credentials: false
        - run: echo "$PR_TITLE"
          env:
            PR_TITLE: ${{ github.event.pull_request.title }}
  ```
  Dependabot с экосистемой `github-actions` обновляет закреплённые SHA (так закреплённый checkout получит и защиту v7). Если использовали tj-actions или trivy-action по тегу в даты компрометации, считать секреты этих workflow утёкшими и заменить; для trivy-action безопасна 0.35.0, старые теги пересозданы с префиксом `v`, в своём аккаунте GitHub поискать репозиторий `tpcp-docs`.
- Никогда: не запускать код из PR форка в pull_request_target и не ссылаться на action по тегу.
- Источники: https://docs.github.com/en/actions/reference/security/secure-use , https://github.blog/changelog/2025-11-07-actions-pull_request_target-and-environment-branch-protections-changes/ , https://github.blog/changelog/2026-06-18-safer-pull_request_target-defaults-for-github-actions-checkout/ , https://github.blog/changelog/2025-08-15-github-actions-policy-now-supports-blocking-and-sha-pinning-actions/ , https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction , https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23 , https://blog.yossarian.net/2024/12/06/zizmor-ultralytics-injection , https://github.blog/changelog/2023-02-02-github-actions-updating-the-default-github_token-permissions-to-read-only/

### INF-30 · Публичные репозитории: секреты в истории, выключенный secret scanning, self-hosted runner (P1)
- Стек: публичные репозитории (прошивальщик ESP32, утилиты, примеры кода), GitHub secret scanning, Dependabot, раннеры.
- Что происходит: в публичном репозитории видна вся история: `.env`, токен бота, IP сервера, Caddyfile с адресом админки (значение ADMIN_PATH), дамп базы. Удаление файла новым коммитом ничего не убирает: старые коммиты остаются в клонах, форках и по SHA. GitHub сам советует начинать с отзыва и замены секрета, а переписывание истории считать дополнительным шагом. Secret scanning для публичных репозиториев работает бесплатно и сканирует всю историю, push protection для личного аккаунта включена по умолчанию. Self-hosted runner на своём сервере для публичного репозитория опасен: документация GitHub говорит, что такие раннеры почти никогда не стоит использовать с публичными репозиториями, потому что PR может открыть любой.
- Почему так делает нейросеть: ИИ создаёт репозиторий без `.gitignore` для `.env`, на вопрос «я закоммитил токен» отвечает «удали файл и закоммить», для «бесплатной сборки на своём железе» предлагает self-hosted runner.
- Как найти в коде: `gitleaks git -v --redact <репо>` по каждому публичному репозиторию; токен Telegram-бота `r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"`, адрес админки `r"(?im)^\s*ADMIN_PATH\s*=\s*\S+"`, раннер `r"(?im)runs-on:\s*\[?\s*[\"']?self-hosted"`. Команды: `gh repo list --visibility public --limit 200`, `gh api repos/<владелец>/<репо> -q '.security_and_analysis'`, `gh api repos/<владелец>/<репо>/actions/runners -q '.total_count'` (для публичного репозитория должно быть 0).
- Как найти на живом сайте: нет. Настройки репозитория, Code security: включены secret scanning, push protection, Dependabot alerts и security updates.
- Как исправить: сначала отозвать и заменить найденный секрет (токен бота через BotFather, ключи оплаты, ADMIN_PATH сменить), потом при необходимости чистить историю `git filter-repo --sensitive-data-removal`; включить secret scanning, push protection и Dependabot; `.gitignore` с `.env*`, `*.db`, `*.sqlite*`; pre-commit с gitleaks; сборку публичных репозиториев вести только на раннерах GitHub.
- Никогда: не считать удаление секрета новым коммитом исправлением: сначала отзыв и замена.
- Источники: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository , https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning , https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection , https://docs.github.com/en/actions/reference/security/secure-use , https://github.com/gitleaks/gitleaks

### INF-31 · Docker API открыт по TCP (2375/2376) без TLS (P0)
- Стек: Docker Engine на VPS, Portainer и похожие панели, деплой из CI, LLM-ассистент в Docker Compose.
- Что происходит: по умолчанию dockerd слушает только unix-сокет. Если добавить `-H tcp://0.0.0.0:2375` в unit или `"hosts": ["tcp://0.0.0.0:2375"]` в `/etc/docker/daemon.json`, API без TLS отвечает любому, кто достучится до порта, а доступ к API Docker равен root на хосте: через него запускают контейнер с `/` хоста внутри (INF-10). Документация Docker предупреждает, что без защиты удалённого доступа непривилегированные пользователи получают root на хосте, и называет доступ без TLS не рекомендуемым. Это не опубликованный порт контейнера, поэтому фаервол INPUT его закрывает, но только если правило есть и для IPv6 (INF-04).
- Почему так делает нейросеть: чтобы «подключить Portainer, VS Code или CI к Docker на сервере», ИИ пишет `-H tcp://0.0.0.0:2375`, `DOCKER_HOST=tcp://<IP>:2375` и открывает порт в фаерволе «на время».
- Как найти в коде: `docker.service` и его override в `/etc/systemd/system/docker.service.d/*.conf`, `/etc/docker/daemon.json`, compose, workflow и `.env`: `r"(?i)(?:-H|--host)[= ]\s*[\"']?tcp://|\"hosts\"\s*:\s*\[[^\]]*\"tcp://|\btcp://[^\s\"']*:237[56]\b"`, публикация порта сокета из контейнера-прокси `r"(?m)^\s*-\s*[\"']?(?:0\.0\.0\.0:)?237[56]:237[56][\"']?\s*(?:#.*)?$"`. На сервере: `sudo ss -tlnp | grep -E ':(2375|2376)\b'` (должно быть пусто), `systemctl cat docker | grep -i ExecStart`, `cat /etc/docker/daemon.json`.
- Как найти на живом сайте: с рабочей машины `curl.exe -m 5 -s http://<свой IP>:2375/version` и `nmap -Pn -p 2375,2376 <свой IP>` (и `nmap -6` по IPv6). Плохо, если пришёл JSON с `ApiVersion` или порт `open`.
- Как исправить: убрать `tcp://` из `-H` и `hosts`, для удалённого управления использовать SSH-контекст, при котором клиент ходит к unix-сокету через SSH; TCP допустим только с `--tlsverify` и клиентскими сертификатами и только на 127.0.0.1 или внутреннем интерфейсе VPN.
  ```
  # на рабочей машине
  docker context create vps --docker "host=ssh://deploy@<свой IP>"
  docker --context vps ps
  ```
  Пользователю, через которого идёт контекст, нужен доступ к сокету, а это равно root (INF-10), поэтому его ключ защищать как ключ root. Если API уже был открыт наружу, считать сервер скомпрометированным: проверить `docker ps -a`, незнакомые образы, crontab, `authorized_keys`, надёжнее переустановить систему и заменить все секреты.
- Никогда: не открывать Docker API на TCP без TLS и не публиковать порты 2375 и 2376.
- Источники: https://docs.docker.com/engine/daemon/remote-access/ , https://docs.docker.com/engine/security/protect-access/ , https://docs.docker.com/engine/security/

### INF-32 · Служебные inbound xray (socks, http, API) слушают внешний адрес: открытый прокси (P1)
- Стек: xray-туннель на VPS (Xray-core, конфиг `/usr/local/etc/xray/config.json` при установке через Xray-install), Caddy на 443.
- Что происходит: у inbound xray поле `listen` по умолчанию `0.0.0.0`, то есть все интерфейсы, а `"::"` слушает и IPv6, и IPv4. У inbound `socks` (он же принимает HTTP-прокси) аутентификация по умолчанию `noauth`. Если для проверки или для программы на сервере добавили socks или http inbound без `"listen": "127.0.0.1"`, сервер становится открытым прокси: через него рассылают спам и атакуют чужие сайты, IP попадает в чёрные списки, жалобы приходят хостеру на вас. API xray с `HandlerService` позволяет добавлять пользователей и inbound, `StatsService` показывает трафик: открытый наружу API даёт управление туннелем. Наружу должен слушать только основной inbound (обычно VLESS на 443), остальные нет. Секреты самого конфига (ключ REALITY, UUID) разобраны в SEC-27.
- Почему так делает нейросеть: ИИ копирует конфиги из статей, где socks inbound на 1080 без `listen` «для проверки», включает API статистики с `"listen": "0.0.0.0:10085"`, чтобы смотреть трафик с ноутбука, и открывает этот порт в фаерволе.
- Как найти в коде: `config.json` xray и шаблоны в репозитории: прокси-протоколы `r"(?i)\"protocol\"\s*:\s*\"(?:socks|http|dokodemo-door|tunnel|shadowsocks)\""`, анонимный socks `r"\"auth\"\s*:\s*\"noauth\""`, прослушивание всех адресов `r"\"listen\"\s*:\s*\"(?:0\.0\.0\.0|::|\[::\])(?::\d+)?\""`; у каждого найденного inbound, кроме основного, `listen` должен быть `127.0.0.1` или unix-сокет, а отсутствие `listen` значит `0.0.0.0`. На сервере: `sudo ss -tulpn | grep -i xray` (на внешнем адресе только порт основного inbound), список inbound с адресами `sudo python3 -c "import json;[print(i.get('tag'),i.get('protocol'),i.get('listen','0.0.0.0 по умолчанию'),i.get('port')) for i in json.load(open('/usr/local/etc/xray/config.json'))['inbounds']]"` (если в конфиге есть комментарии, смотреть глазами).
- Как найти на живом сайте: с рабочей машины `nmap -Pn -p 1080,3128,8080,10085,10808,10809 <свой IP>` и то же с `-6`; самотест прокси только против своего же сайта: `curl.exe -m 5 -s -o NUL -w "%{http_code}" -x socks5h://<свой IP>:1080 https://example.com/`. Плохо, если порт открыт или пришёл код 200.
- Как исправить: служебные inbound только на loopback и с паролем, API только на 127.0.0.1 с минимумом сервисов, доступ к нему через `ssh -L 10085:127.0.0.1:10085`; в фаерволе открыт только порт основного inbound (INF-04); служба под `User=nobody` (так ставит Xray-install по умолчанию), конфиг с правами 640.
  ```json
  {
    "api": { "tag": "api", "listen": "127.0.0.1:10085", "services": ["StatsService"] },
    "inbounds": [
      { "tag": "local-socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
        "settings": { "auth": "password", "users": [{ "user": "local", "pass": "<длинный случайный>" }] } }
    ]
  }
  ```
  В старых версиях Xray список пользователей socks называется `accounts`; сверить с документацией своей версии (`xray version`).
- Никогда: не оставлять вспомогательный inbound xray без `"listen": "127.0.0.1"` и не открывать API xray наружу.
- Источники: https://xtls.github.io/en/config/inbound.html , https://xtls.github.io/en/config/inbounds/socks.html , https://xtls.github.io/en/config/api.html , https://github.com/XTLS/Xray-install

### INF-33 · root выполняет то, что может изменить служба: cron, systemd и sudo без пароля (P1)
- Стек: cron-бэкапы (`/etc/cron.d`, crontab root), службы systemd в /opt, пользователь `deploy` (INF-02, INF-28), боты под своими пользователями (INF-11, INF-13).
- Что происходит: после разделения служб по пользователям остаётся обратный путь к root. Crontab root вызывает `/opt/mybot/backup.sh`, а скрипт или его каталог принадлежит `mybot`: взломанный бот дописывает строку в скрипт, и ночью она выполняется от root. То же с unit без `User=` или с `ExecStartPre=`, которые запускают файл из каталога службы, и с root-задачей, которая берёт python из `venv`, принадлежащего пользователю службы. Второй путь через sudoers: `deploy ALL=(ALL) NOPASSWD: ALL` превращает ключ деплоя в root, а правило `NOPASSWD: /usr/bin/systemctl restart *` разрешает любые аргументы: документация sudo предупреждает, что шаблон в аргументах совпадает с чем угодно, включая пробелы. Программы с пейджером или встроенным шеллом (`journalctl`, `systemctl status`, `less`, `vim`, `python3`, `docker`) под sudo дают полноценный root-шелл (GTFOBins).
- Почему так делает нейросеть: ИИ кладёт скрипт бэкапа рядом с кодом бота и добавляет его в `sudo crontab -e`; на ошибку «sudo: a password is required» в CI пишет `deploy ALL=(ALL) NOPASSWD: ALL`; для перезапуска служб из деплоя разрешает `systemctl *`.
- Как найти в коде: `/etc/sudoers`, `/etc/sudoers.d/*`, скрипты установки: полный доступ без пароля `r"(?im)^\s*[^#\s]\S*\s+\S+\s*=\s*(?:\([^)]*\)\s*)?NOPASSWD\s*:\s*ALL\s*$"`, шаблоны и опасные программы `r"(?im)^\s*[^#\s][^\n]*NOPASSWD\s*:[^\n]*(?:\*|/(?:usr/)?s?bin/(?:bash|sh|su|python3?|node|less|vim?|journalctl|tee|cp|chmod|chown|docker)\b(?!\S))"`. На сервере: `sudo -l -U deploy` (что разрешено пользователю), `sudo crontab -l; cat /etc/crontab /etc/cron.d/*` (все задачи root), затем для каждого файла, который запускает root, `namei -l <полный путь>`: каждый каталог пути и сам файл должны принадлежать root и не быть доступны на запись группе и остальным. Быстрый поиск кандидатов: `sudo find /opt /srv /usr/local/bin /usr/local/sbin -type f \( -name '*.sh' -o -name '*.py' \) ! -user root -ls` и сверить со списком root-задач.
- Как найти на живом сайте: нет.
- Как исправить: скрипты, которые выполняет root, держать в `/usr/local/sbin` или `/opt/ops` с владельцем root и правами 755 или 700, а не в каталоге службы; где можно, запускать задачу от пользователя службы (`User=mybot` в паре service и timer или crontab этого пользователя); в sudoers только точные команды без шаблонов, файл править через `visudo`:
  ```
  # sudo visudo -f /etc/sudoers.d/deploy   (права 440)
  deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart mybot.service, /usr/bin/systemctl restart mysite.service
  ```
  Скрипт `/opt/deploy/deploy.sh` из INF-02 тоже должен принадлежать root и быть недоступен на запись пользователю `deploy`.
- Никогда: не давать root выполнять файлы, которые может изменить служба или пользователь деплоя, и не писать `NOPASSWD: ALL`.
- Источники: https://www.sudo.ws/docs/man/sudoers.man/ (раздел Wildcards) , https://gtfobins.github.io/gtfobins/journalctl/ , https://manpages.ubuntu.com/manpages/noble/man1/namei.1.html , https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html

### INF-34 · Проброс агента SSH на сервер: root на сервере пользуется вашими ключами (P2)
- Стек: OpenSSH-клиент Windows и служба ssh-agent (INF-02), вход root на VPS, `git pull` на сервере из GitHub.
- Что происходит: с `ForwardAgent yes` или `ssh -A` на сервере появляется сокет вашего агента (`$SSH_AUTH_SOCK`). Документация ssh_config предупреждает: тот, кто может обойти права на файлы на удалённом хосте (root или процесс, получивший root), через этот сокет выполняет операции вашими ключами, пока вы подключены. Ключ он не получает, но может войти на GitHub как вы, запушить в любой ваш репозиторий или зайти на другие ваши серверы. USN-8721-1 (3 сентября 2026) закрыл ещё и CVE-2026-73281 в обработке проброшенного агента.
- Почему так делает нейросеть: чтобы `git pull` на сервере работал «без deploy key», ИИ советует `ForwardAgent yes` в `~/.ssh/config`, иногда для `Host *`, или `ssh -A`.
- Как найти в коде: `%USERPROFILE%\.ssh\config`, скрипты и README: `r"(?im)^\s*ForwardAgent\s+(?:yes|true)\b|-o\s*[\"']?ForwardAgent[= ](?:yes|true)\b"`, `r"\bssh\s+(?:-[\w]+(?:\s+\S+)?\s+)*?-\w*A\w*\b"`. На сервере во время своей сессии: `echo "$SSH_AUTH_SOCK"` (пусто, если агент не проброшен); `sudo sshd -T | grep -i allowagentforwarding`.
- Как найти на живом сайте: нет.
- Как исправить: `ForwardAgent no` (это и так значение по умолчанию, важно не включать его в `Host *`); на сервере для git deploy key только для чтения (INF-28); для входа через промежуточный хост `ssh -J` (ProxyJump) вместо проброса агента; на сервере `AllowAgentForwarding no` в `/etc/ssh/sshd_config.d/00-hardening.conf` как страховка (документация sshd прямо говорит, что при доступе к шеллу это не защита, главное правило на стороне клиента).
  ```
  # %USERPROFILE%\.ssh\config
  Host myvps
      HostName <свой IP>
      User root
      IdentityFile ~/.ssh/id_ed25519
      IdentitiesOnly yes
      ForwardAgent no
  ```
- Никогда: не пробрасывать агент SSH на сервер ради `git pull`: для этого есть deploy key.
- Источники: https://man.openbsd.org/ssh_config.5#ForwardAgent , https://man.openbsd.org/sshd_config.5#AllowAgentForwarding , https://ubuntu.com/security/notices/USN-8721-1

### INF-35 · Деплой из CI без проверки ключа хоста: StrictHostKeyChecking=no и пустой fingerprint (P2)
- Стек: GitHub Actions, SSH на VPS (INF-28), appleboy/ssh-action и appleboy/scp-action, rsync или scp в workflow.
- Что происходит: с `StrictHostKeyChecking=no` или `UserKnownHostsFile=/dev/null` ssh принимает любой ключ сервера, в том числе изменившийся. Кто окажется между раннером и сервером (подменённая DNS-запись хоста деплоя, старый IP из секрета, который хостер выдал другому клиенту), получит соединение вместо вашего сервера: ему уйдут собранный сайт и команды деплоя, а при входе по паролю и сам пароль. `ssh-keyscan host >> known_hosts` в самом workflow не лучше: ключ принимается без проверки при каждом запуске. У appleboy/ssh-action параметр `fingerprint` необязательный; без него библиотека easyssh-proxy, на которой он построен, использует `InsecureIgnoreHostKey`, то есть ключ хоста не сверяется.
- Почему так делает нейросеть: на ошибку «Host key verification failed» ИИ добавляет `-o StrictHostKeyChecking=no` или `ssh-keyscan` перед деплоем; в его примерах appleboy/ssh-action `fingerprint` пропущен.
- Как найти в коде: `.github/workflows/*.yml` и скрипты деплоя: `r"(?i)StrictHostKeyChecking\s*[= ]\s*[\"']?(?:no|off)\b"`, `r"(?i)UserKnownHostsFile\s*[= ]\s*[\"']?/dev/null"`, `r"ssh-keyscan\b[^\n]*>>?\s*\S*known_hosts"`; шаги `appleboy/ssh-action` и `appleboy/scp-action` без `fingerprint:` проверить вручную.
- Как найти на живом сайте: нет.
- Как исправить: один раз снять отпечаток ключа хоста на самом сервере (по SSH, которому уже доверяете, или через консоль панели хостинга): `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`; строку для known_hosts сохранить в файл в Git Bash `ssh-keyscan -t ed25519 <свой IP> > kh.txt` (в PowerShell 5.1 `>` пишет UTF-16, там `| Out-File -Encoding ascii kh.txt`) и сверить `ssh-keygen -lf kh.txt` с отпечатком, снятым на сервере; положить в секрет и включить строгую проверку.
  ```yaml
  - name: known_hosts
    run: |
      install -m 700 -d ~/.ssh
      printf '%s\n' "$SSH_KNOWN_HOSTS" > ~/.ssh/known_hosts
      ssh -o StrictHostKeyChecking=yes "deploy@$SSH_HOST" true
    env:
      SSH_KNOWN_HOSTS: ${{ secrets.SSH_KNOWN_HOSTS }}
      SSH_HOST: ${{ secrets.SSH_HOST }}
  ```
  Для appleboy/ssh-action добавить `fingerprint: ${{ secrets.SSH_HOST_FINGERPRINT }}` (значение `SHA256:...` из `ssh-keygen -lf`). После переустановки сервера или смены ключа хоста обновить секрет вручную, а не отключать проверку.
- Никогда: не отключать проверку ключа хоста в деплое, чтобы прошёл «Host key verification failed».
- Источники: https://man.openbsd.org/ssh_config.5#StrictHostKeyChecking , https://github.com/appleboy/ssh-action#host-fingerprint-verification , https://github.com/appleboy/easyssh-proxy

## Инциденты

- **xz utils backdoor, CVE-2024-3094 (29 марта 2024).** В xz 5.6.0 и 5.6.1 нашли бэкдор, нацеленный на sshd. В Ubuntu 24.04 он не попал: уязвимая версия была только в noble-proposed и удалена до релиза. Урок: цепочка поставок достаёт и системные пакеты; держать сервер на стабильных репозиториях и быстро ставить обновления безопасности. Источник: https://ubuntu.com/security/CVE-2024-3094
- **regreSSHion, CVE-2024-6387 (1 июля 2024).** RCE без аутентификации в sshd от 8.5p1 до 9.8p1 (не включая 9.8p1) из-за небезопасного обработчика сигнала LoginGraceTime. Для 24.04 исправленный пакет `1:9.6p1-3ubuntu13.3`; unattended-upgrades ставит такие обновления в течение суток. Урок: автообновления безопасности должны работать, а SSH не должен быть единственной линией обороны. Источник: https://ubuntu.com/blog/ubuntu-regresshion-security-fix
- **EMERALDWHALE (опубликовано 30 октября 2024).** Автоматический поиск открытых конфигов Git на веб-серверах: больше 15 000 облачных учётных данных, учётки для более чем 10 000 приватных репозиториев. Урок: `.git` в веб-корне это утечка репозитория и токенов, проверять `/.git/config` на каждом своём домене. Источник: https://www.sysdig.com/blog/emeraldwhale
- **Ultralytics (4-7 декабря 2024).** Workflow на `pull_request_target` подставил имя ветки из PR форка в шелл через `${{ }}`, атакующий выполнил команду, отравил кэш Actions, релиз 8.3.41 и 8.3.42 в PyPI получил майнер; затем злоумышленник выложил 8.3.45 и 8.3.46 украденным токеном PyPI. Урок: не запускать чужой код в привилегированном контексте, проверять workflow через zizmor. Источник: https://blog.yossarian.net/2024/12/06/zizmor-ultralytics-injection
- **tj-actions/changed-files, CVE-2025-30066 (14-15 марта 2025, CISA советует проверять окно с 12 по 15 марта).** Теги до v45.0.7 перенаправили на вредоносный коммит, который печатал секреты в журнал Actions; action использовали более 23 000 репозиториев. Урок: закреплять action по полному SHA и считать секреты утёкшими, если workflow запускался в эти даты. Источник: https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction
- **Замедление Cloudflare в России (с 9 июня 2025).** Российские провайдеры ограничивают загрузку ресурсов через Cloudflare первыми 16 KB. Урок: для российской аудитории не ставить зарубежный CDN-прокси без проверки из российских сетей, опираться на L3/L4 защиту хостера. Источник: https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet/
- **s1ngularity, пакет Nx (26 августа 2025).** Вредоносные версии Nx в npm собирали токены GitHub и npm, SSH-ключи и секреты окружения, используя в том числе ИИ-CLI на машине разработчика; во второй волне приватные репозитории жертв делали публичными. Урок: токены и ключи на рабочей машине это часть периметра сервера, токены с минимальными правами и сроком, ключи SSH с паролем. Источник: https://www.wiz.io/blog/s1ngularity-supply-chain-attack
- **GhostAction (обнаружено 5 сентября 2025).** Через взломанные аккаунты в 817 репозиториев добавили workflow «Add Github Actions Security workflow», который отправлял секреты наружу; украдено 3 325 секретов. Урок: 2FA на аккаунте, защита main и просмотр изменений в `.github/workflows`. Источник: https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/
- **Shai-Hulud (15-23 сентября 2025, вторая волна в ноябре 2025).** Самораспространяющийся червь в npm: больше 500 пакетов в первой волне, кража токенов GitHub и облаков. Урок: сборка и `npm install` на машине с доступом к продакшн-секретам опасны; ротация токенов после установки заражённых версий. Источник: https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem
- **RediShell, CVE-2025-49844 (исправлено 3 октября 2025).** Use-after-free в Lua-движке Redis, CVSS 10.0; на момент публикации около 330 000 Redis в интернете, из них около 60 000 без аутентификации. Урок: Redis не публиковать наружу, включать аутентификацию и обновлять образ. Источник: https://www.wiz.io/blog/wiz-research-redis-rce-cve-2025-49844
- **Trivy и trivy-action, CVE-2026-33634 (19-23 марта 2026).** 19 марта через украденные учётные данные опубликован вредоносный Trivy v0.69.4 (GitHub, deb, rpm, образы), перенаправлены 76 из 77 тегов trivy-action и все 7 тегов setup-trivy; 22 марта в Docker Hub выложены вредоносные образы 0.69.5 и 0.69.6. Это продолжение атаки конца февраля 2026: ротация секретов тогда прошла не одновременно. Урок: даже инструмент безопасности закреплять по SHA и версии, после инцидента менять все секреты затронутых pipeline. Источник: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23
- **USN-8533-1, OpenSSH (13 июля 2026).** Ubuntu закрыла 8 уязвимостей OpenSSH (в том числе обработку MaxAuthTries для GSSAPI и приоритет DisableForwarding над PermitTunnel), для 24.04 пакет `1:9.6p1-3ubuntu13.18`. Урок: сверять версию openssh-server с последним USN, а не с однажды записанной цифрой. Источник: https://ubuntu.com/security/notices/USN-8533-1
- **USN-8721-1, OpenSSH (3 сентября 2026).** Ещё 3 уязвимости: sshd не применял `restrict` из authorized_keys к пробросу туннеля (CVE-2026-73283), обход блокировки ssh-agent при пробросе агента (CVE-2026-73281), use-after-free в клиенте при удалённом пробросе (CVE-2026-73282); для 24.04 пакет `1:9.6p1-3ubuntu13.19`. Урок: ограничения ключа деплоя (INF-02) и отказ от проброса агента (INF-34) работают только на обновлённом OpenSSH. Источник: https://ubuntu.com/security/notices/USN-8721-1

## Инструменты

- **ssh-audit.** Проверка своего SSH-сервера: версия, алгоритмы, соответствие руководству по укреплению для Ubuntu. Установка на Windows: `pip install ssh-audit` (или exe со страницы релизов). Команда: `ssh-audit <свой IP>`.
- **nmap.** Проверка открытых портов своего сервера снаружи по IPv4 и IPv6. Установка на Windows: официальный установщик с https://nmap.org/download.html (в winget под `Insecure.Nmap` лежит только старая 7.80 из 2019 года). Команда: `nmap -Pn -p- <свой IPv4>` и `nmap -6 -Pn -p- <свой IPv6>`.
- **ss, systemd-analyze, sshd -T.** Встроенные средства сервера: слушающие порты, оценка песочницы служб, эффективный конфиг SSH. Установка на Windows: не нужна, запускаются на сервере. Команда: `sudo ss -tulpn; systemd-analyze security --no-pager; sudo sshd -T`.
- **lynis.** Общий аудит укрепления Ubuntu (SSH, права, службы, обновления). Установка на Windows: не нужна, на сервере `sudo apt install lynis`. Команда: `sudo lynis audit system`.
- **CrowdSec (cscli).** Обнаружение перебора и блокировка через bouncer, проверка, что баны реально применяются. Установка на Windows: не нужна, на сервере `sudo apt install crowdsec crowdsec-firewall-bouncer-iptables`. Команда: `sudo cscli metrics; sudo cscli bouncers list`.
- **testssl.sh.** Проверка TLS своих доменов: протоколы, шифры, цепочка, срок сертификата. Установка на Windows: через WSL или Docker Desktop. Команда: `docker run --rm -it ghcr.io/testssl/testssl.sh example.com`.
- **checkdmarc.** Проверка SPF, DMARC, MX, DNSSEC, MTA-STS своих доменов. Установка на Windows: `pip install checkdmarc`. Команда: `checkdmarc example.com`.
- **gitleaks.** Поиск секретов во всех коммитах своих репозиториев и в pre-commit. Установка на Windows: `winget install Gitleaks.Gitleaks`. Команда: `gitleaks git -v --redact .`
- **zizmor.** Статический анализ GitHub Actions: pull_request_target, подстановки, незакреплённые action, лишние права. Установка на Windows: `pipx install zizmor` (или `pip install zizmor`). Команда: `zizmor .github/workflows/`.
- **actionlint.** Проверка синтаксиса и типичных ошибок workflow, включая подстановку недоверенного ввода в `run:`. Установка на Windows: `winget install rhysd.actionlint`. Команда: `actionlint`.
- **gh CLI.** Аудит своих репозиториев: видимость, deploy keys, раннеры, настройки безопасности. Установка на Windows: `winget install GitHub.cli`. Команда: `gh repo list --visibility public --limit 200; gh api repos/<владелец>/<репо>/keys`.
- **Trivy.** Поиск уязвимостей и ошибок конфигурации в образах Docker, Dockerfile и compose. Установка на Windows: `winget install --id AquaSecurity.Trivy`; ставить конкретную версию и сверять её с advisory GHSA-69fq-xp46-6x23 (вредоносными были v0.69.4 во всех каналах и образы 0.69.5, 0.69.6 в Docker Hub; безопасные v0.69.2, v0.69.3 и более поздние выпуски). Команда: `trivy image pgvector/pgvector:pg17` и `trivy config .`.
- **Healthchecks.io.** Оповещение, если cron-бэкап или таймер не отработал вовремя; есть вариант для самостоятельного размещения. Установка на Windows: не нужна, это сервис. Команда: в конце скрипта `curl -fsS -m 10 --retry 3 https://hc-ping.com/<uuid>`.
