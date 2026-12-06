# Внешние инструменты

Скрипты навыка идут первыми: они знают про типичные ошибки нейросетей и пишут общий отчёт. Внешние инструменты добавляют то, чего в скриптах нет: сотни форматов ключей, проверку ключа на живость, анализ потоков данных в коде, глубокий TLS, обход всех страниц сайта. Версии и команды сверены с официальной документацией 06.10.2026.

## Правила

- **Установка только с согласия автора**, отдельно от запуска. В вопросе: что ставится, откуда, куда, нужен ли интернет. Запуск по сети или по сайту тоже с согласия, как прогон скриптов (`references/report.md`, «Вопрос о разрешении»).
- **Без прав администратора**: бинарники в `%USERPROFILE%\bin`, Python-утилиты через pipx или uv в профиль пользователя.
- **Версия закреплена** и записана в отчёт; архив с GitHub сверяется с файлом контрольных сумм релиза: `certutil -hashfile <файл> SHA256` или `Get-FileHash <файл>`. Инструменты безопасности тоже взламывают: Trivy и trivy-action в марте 2026 (05-infra.md).
- **Только свои ресурсы**: домены из `sites.json` или подтверждённые автором, свои репозитории, свой сервер.
- **Секреты в выводе только маской**: у gitleaks `--redact`, у trufflehog фильтр вывода (ниже). Отчёты кладутся в папку аудита, не в проект.
- Находки внешних инструментов попадают в отчёт автору с уликой и названием инструмента, как находки скриптов. Родной формат их отчётов `audit.py merge` не принимает (ему нужен общий формат навыка: объект с `tool` и списком `findings`, у каждой находки `rule` и `level`), поэтому итог дописывается в `report.md` аудита руками.

## Машина автора

Перед установкой Claude проверяет, что есть на машине: `winget`, `scoop`, `pipx`, `uv`, Docker, Node.js, Python, `gh`, Git Bash. В Windows LTSC нет Microsoft Store и `winget`, там команды `winget install` из справочников заменяются на `scoop` или бинарник из релизов.

Подготовка, один раз и с согласия:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\bin" | Out-Null
$u = [Environment]::GetEnvironmentVariable('Path', 'User')
[Environment]::SetEnvironmentVariable('Path', "$u;$env:USERPROFILE\bin", 'User')
py -m pip install --user pipx
py -m pipx ensurepath
# затем открыть новый терминал
```

## Сводка

| Инструмент | Что добавляет к скриптам | Сеть | Публикует результат |
|---|---|---|---|
| gitleaks | сотни правил и энтропия, все ветки, папки вне git, pre-commit | нет | нет |
| trufflehog | проверка, живой ли найденный ключ | да, ключ уходит в API его сервиса | нет |
| semgrep | анализ кода с потоками данных | да, загрузка правил | нет (с `--metrics=off`) |
| osv-scanner | больше форматов lock-файлов, образы Docker | да, api.osv.dev | нет |
| pip-audit | полное дерево зависимостей Python | да, PyPI или OSV | нет |
| npm audit | дерево npm и подписи реестра | да, реестр npm | нет |
| testssl.sh | протоколы, шифры, цепочка, уязвимости TLS | только свой сайт | нет |
| nuclei | тысячи шаблонов открытых файлов и ошибок конфигурации | только свой сайт | нет (с `-ni`) |
| ZAP baseline | обход всех страниц и пассивные проверки каждого ответа | только свой сайт | нет |
| Lynis | укрепление Ubuntu сверх `server_audit.sh` | ставится на сервер | нет |
| HTTP Observatory | оценка заголовков по методике Mozilla | внешний сервис | история сканов домена публична (веб-версия) |
| SSL Labs | TLS снаружи, совместимость с клиентами | внешний сервис | да, без `hideResults=on` |
| internet.nl | IPv6, DNSSEC, RPKI, почта (DMARC, DKIM, SPF, STARTTLS, DANE) | внешний сервис | отчёт по постоянной ссылке |
| securityheaders.com | оценка набора заголовков | внешний сервис | да, без «Hide results» |
| crt.sh | все выпущенные сертификаты и поддомены | внешний сервис, к сайту не обращается | данные и так публичны |
| GitHub secret scanning | оповещения о ключах в публичных репозиториях, блок пуша | GitHub | нет |

---

## gitleaks

- **Сверх скриптов.** `scan_code.py` ищет секреты по своему набору форматов. gitleaks знает сотни форматов, умеет энтропию и декодирование, сканирует все ветки (`--log-opts="--all"`), любые папки вне git (транскрипты агента `~/.claude/projects`, выгрузки, бэкапы на рабочей машине) и работает как pre-commit хук.
- **Версия.** 8.30.1 (21.03.2026). Автор объявил проект завершённым: дальше только исправления безопасности, сам перешёл на Betterleaks. Для поиска секретов gitleaks остаётся рабочим.
- **Установка.** `scoop install gitleaks` или `gitleaks_8.30.1_windows_x64.zip` со страницы https://github.com/gitleaks/gitleaks/releases в `%USERPROFILE%\bin`.
- **Запуск.**
  ```powershell
  gitleaks git D:\sites\example_com --redact -v --log-opts="--all" --report-path <папка аудита>\gitleaks-git.json
  gitleaks dir D:\sites\example_com --redact -v --report-path <папка аудита>\gitleaks-dir.json
  gitleaks dir "$env:USERPROFILE\.claude\projects" --redact -v
  ```
  Pre-commit без лишних зависимостей: файл `.git/hooks/pre-commit` в проекте (правка проекта, с согласия):
  ```sh
  #!/bin/sh
  gitleaks git --pre-commit --staged --redact -v
  ```
- **Шум.** Ключи из документации и тестов, примеры в README, хэши и UUID с высокой энтропией. Исключение конкретной находки: её `Fingerprint` в `.gitleaksignore`; старые находки после ротации: `--baseline-path` с прошлым отчётом.
- **Ограничения.** Без `--redact` секреты печатаются целиком: флаг обязателен. Находку не проверяет на живость (это trufflehog).

## trufflehog

- **Сверх скриптов.** Проверяет найденный ключ запросом к API сервиса (verification): сразу видно, какой ключ рабочий и ротируется первым. Умеет сканировать репозитории и организации GitHub удалённо и Docker-образы.
- **Версия.** 3.98.0 (05.10.2026).
- **Установка.** `scoop install trufflehog` или `trufflehog_3.98.0_windows_amd64.tar.gz` со страницы https://github.com/trufflesecurity/trufflehog/releases, распаковать встроенным `tar -xzf` в `%USERPROFILE%\bin`.
- **Запуск.** Встроенной маскировки вывода нет: в выводе поле `Raw` с полным секретом. Поэтому только JSON и фильтр, который оставляет детектор, место и статус:
  ```powershell
  trufflehog git file://D:/sites/example_com --results=verified,unknown --json 2>$null |
    python -c "import sys,json; [print(d['DetectorName'], 'verified' if d.get('Verified') else 'unverified', json.dumps(d.get('SourceMetadata'), ensure_ascii=False)) for d in map(json.loads, sys.stdin) if d.get('DetectorName')]"
  trufflehog filesystem D:\sites\example_com --results=verified,unknown --json 2>$null | <тот же фильтр>
  ```
  Без согласия на отправку ключей сервисам: `--no-verification` (тогда фильтр `--results` не указывать, иначе вывод пустой).
- **Сеть.** Проверка отправляет найденный ключ в API его сервиса. Для своих ключей это тот же провайдер, но решение за автором.
- **Шум.** `unverified` много; `verified` почти без ложных. Ключ `unknown`: проверка не удалась (сеть, лимит), считать живым до ротации.

## semgrep

- **Сверх скриптов.** `scan_code.py` работает регулярными выражениями по строкам. semgrep понимает синтаксис JS/TS/Python и прослеживает, откуда пришло значение: ввод из запроса в SQL, в `dangerouslySetInnerHTML`, в `subprocess`, отключённая проверка TLS в нескольких строках от места.
- **Статус на Windows.** В документации semgrep Windows помечен как beta (`Windows (beta)`); колесо `win_amd64` выходит с каждым релизом, последнее 1.179.0 от 02.10.2026. Перед установкой нужна переменная `PYTHONUTF8=1`, иначе ошибки кодировки.
- **Установка.**
  ```powershell
  [Environment]::SetEnvironmentVariable('PYTHONUTF8', '1', 'User')
  pipx install semgrep==1.179.0
  ```
- **Запуск.**
  ```powershell
  semgrep scan --metrics=off --config p/default --config p/secrets --config p/typescript --config p/react --config p/python --json -o <папка аудита>\semgrep.json D:\sites\example_com
  ```
  `--config auto` с `--metrics=off` не запускается, а набора `p/nextjs` по сути нет (02-auth.md): брать явные наборы.
- **Сеть.** Наборы правил скачиваются с semgrep.dev; код проекта с `--metrics=off` не отправляется.
- **Шум.** Средний: срабатывания на тестах и на безопасных обёртках. Авторизацию и чужие объекты по id (AUTH-01, AUTH-02) почти не находит: это ручная проверка.

## osv-scanner

- **Сверх скриптов.** `scan_deps.py` тоже спрашивает OSV, поэтому osv-scanner прежде всего сверка. Добавляет: больше форматов lock-файлов (pnpm, yarn, poetry, uv и другие), сканирование Docker-образов (`scan image`), офлайн-базу.
- **Версия.** 2.6.0 (14.09.2026).
- **Установка.** `scoop install osv-scanner` или `osv-scanner_windows_amd64.exe` со страницы https://github.com/google/osv-scanner/releases (переименовать в `osv-scanner.exe`, положить в `%USERPROFILE%\bin`).
- **Запуск.**
  ```powershell
  osv-scanner scan source -r D:\sites\example_com
  osv-scanner scan source -r D:\sites\example_com --format json --output-file <папка аудита>\osv.json
  ```
  Офлайн: один раз `--download-offline-databases`, затем `--offline-vulnerabilities`.
- **Сеть.** В api.osv.dev уходят имена и версии пакетов, код не уходит.
- **Шум.** Порога серьёзности нет, падает на любой находке; уязвимости dev-зависимостей и недостижимого кода. Осознанные исключения с причиной в `osv-scanner.toml`.

## pip-audit

- **Сверх скриптов.** Разрешает полное дерево зависимостей Python из `requirements.txt` или `pyproject.toml`, включая транзитивные, которых нет в файле.
- **Версия.** 2.10.1 (10.06.2026), нужен Python 3.10+.
- **Установка.** `pipx install pip-audit==2.10.1`. Через uv без установки: `scoop install uv`, затем `uvx pip-audit@2.10.1 ...`.
- **Запуск.**
  ```powershell
  pip-audit -r D:\sites\shop_bot\requirements.txt --no-deps --disable-pip   # все версии закреплены точно
  pip-audit -r requirements.txt --require-hashes                       # файл с хэшами
  pip-audit D:\sites\helper                                                   # проект с pyproject.toml
  ```
- **Безопасность.** Без `--no-deps` pip-audit ставит зависимости во временное окружение, при этом выполняется код установки пакетов. Документация: «If you wouldn't `pip install` it, you should not `pip audit` it». Вредоносные пакеты он не ищет (это `scan_deps.py`, `malicious-package`).
- **Сеть.** По умолчанию база уязвимостей PyPI, `-s osv` для OSV.
- **Шум.** Низкий. Код выхода 1 при любой находке.

## npm audit

- **Сверх скриптов.** Встроен в npm, читает `package-lock.json` целиком. `npm audit signatures` проверяет подписи реестра и аттестации установленных пакетов: подменённый в пути пакет не пройдёт.
- **Установка.** Не нужна.
- **Запуск** (в папке проекта, нужен lock-файл):
  ```powershell
  npm audit --omit=dev --audit-level=high
  npm audit --omit=dev --json > <папка аудита>\npm-audit.json
  npm audit signatures
  ```
  В PowerShell 5.1 `>` пишет UTF-16; для JSON, который будет читать скрипт, запускать через `cmd /c "npm audit --omit=dev --json > ..."`.
- **Сеть.** В реестр npm уходит описание зависимостей (имена и версии).
- **Шум.** Уязвимости в инструментах сборки, транзитивные без исправления, ReDoS в dev-утилитах. `npm audit fix --force` не запускать: ставит мажорные версии вне диапазона (SUP-04).

## testssl.sh

- **Сверх скриптов.** `scan_live.py` проверяет срок и цепочку сертификата, редирект и TLS 1.0/1.1. testssl.sh перебирает протоколы и шифры, проверяет известные уязвимости TLS, OCSP, заголовки, и всё это по каждому адресу сервера.
- **Версия.** Ветка 3.2 (стабильная), разработка в 3.3dev.
- **Windows.** README называет среди поддерживаемых MSYS2, Cygwin и WSL; Git for Windows построен на MSYS2, но Git Bash в документации отдельно не назван: первый запуск `bash testssl.sh --version` покажет, работает ли. Документация предупреждает: под Windows-эмуляцией Linux он медленный. Docker и WSL на этой машине без прав администратора недоступны.
- **Установка** (Git Bash):
  ```bash
  git clone --depth 1 --branch 3.2 https://github.com/testssl/testssl.sh.git ~/tools/testssl.sh
  ```
- **Запуск** (Git Bash):
  ```bash
  bash ~/tools/testssl.sh/testssl.sh --quiet --warnings batch --jsonfile <папка аудита>/testssl.json https://example.com
  bash ~/tools/testssl.sh/testssl.sh --quiet -p -S -h https://example.com    # быстрее: протоколы, сертификат, заголовки
  ```
  `-6` добавляет проверку по IPv6, `--ip one` ограничивает первым адресом.
- **Сеть.** Сотни TLS-соединений к своему серверу за несколько минут.
- **Шум.** Низкий; находки про устаревшие шифры на Caddy с настройками по умолчанию редки. Часть пунктов зависит от локального OpenSSL: testssl показывает в начале вывода, каким пользуется.

## nuclei

- **Сверх скриптов.** `scan_live.py` бережно проверяет несколько десятков служебных путей (`data/live_probes.json`). nuclei проверяет тысячи шаблонов: открытые панели, файлы конфигурации, бэкапы, известные CVE по признакам версии, ошибки конфигурации.
- **Версия.** 3.11.1 (08.08.2026).
- **Установка.** `nuclei_3.11.1_windows_amd64.zip` со страницы https://github.com/projectdiscovery/nuclei/releases в `%USERPROFILE%\bin`. Первый запуск скачивает шаблоны в `%USERPROFILE%\nuclei-templates`.
- **Запуск** только по своим доменам и только безопасными шаблонами:
  ```powershell
  nuclei -u https://example.com -tags exposure,misconfig,config,backup -etags intrusive,dos,fuzz,bruteforce -es info -ni -rl 3 -c 2 -o <папка аудита>\nuclei.txt
  nuclei -u https://example.com -id CVE-2025-29927 -ni -rl 3        # обход middleware Next.js (02-auth.md)
  ```
  По умолчанию nuclei уже исключает теги `dos`, `local`, `fuzz`, `bruteforce`, `txt-service` (файл `.nuclei-ignore` шаблонов); `-etags` дублирует это явно. `-ni` выключает OAST: без него часть шаблонов отправляет данные о сайте на внешний сервер interactsh. `-rl 3 -c 2`: до 3 запросов в секунду (по умолчанию 150).
- **Шум.** Средний: определения технологий, версии по косвенным признакам, срабатывания на страницах, которые на любой путь отвечают 200. Каждую находку подтвердить своим запросом `curl.exe -sI`.
- **Ограничения.** Даже бережный прогон это тысячи запросов: fail2ban с правилами на 404 может забанить IP автора, сначала уточнить. Чужие домены запрещены, включая «просто посмотреть».

## ZAP baseline

- **Сверх скриптов.** Паук обходит все страницы сайта (по умолчанию 1 минуту), пассивные правила проверяют каждый ответ: куки без флагов на любой странице, заголовки, утечки в комментариях, смешанный контент. Атак не делает.
- **Версия.** ZAP 2.17.0.
- **С Docker** (на машине автора его нет; Docker Desktop ставится с правами администратора):
  ```powershell
  docker run --rm -v "${PWD}:/zap/wrk/:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://example.com -r zap-report.html
  ```
- **Без Docker.** Кроссплатформенный пакет ZAP (zip, нужна Java 17+; переносимая Java из zip ставится без администратора) и Automation Framework с планом из трёх заданий, без активного сканирования:
  ```yaml
  env:
    contexts:
      - name: site
        urls: ["https://example.com"]
    parameters:
      failOnError: true
      progressToStdout: true
  jobs:
    - type: spider
      parameters:
        maxDuration: 1
    - type: passiveScan-wait
    - type: report
      parameters:
        reportDir: <папка аудита>
        reportFile: zap-baseline
  ```
  ```powershell
  .\zap.bat -cmd -autorun D:\path\baseline.yaml
  ```
  Задание `activeScan` в план не добавлять: это уже атака.
- **Шум.** Много информационных предупреждений (раскрытие времени, «современное веб-приложение»), дубли по каждой странице.
- **Ограничения.** Паук ходит по ссылкам GET: одноразовые ссылки входа и `/order/<token>` гасятся, если попадутся (BR-33); запускать без входа в аккаунт, по публичной части.

## Lynis (на сервере)

- **Сверх скриптов.** `server_audit.sh` проверяет то, что важно для стека автора. Lynis проходит сотни пунктов укрепления Ubuntu: параметры ядра, PAM, права системных файлов, учёт и журналирование, наличие сканеров вредоносов.
- **Установка меняет сервер**: только с согласия автора в этом разговоре. Пакет из репозитория Ubuntu (может отставать от последнего выпуска CISOfy) или архив в домашнюю папку; любой вариант оставляет файлы на сервере.
  ```bash
  ssh myvps 'apt-get install -y lynis'
  ```
- **Запуск** (вывод сохраняется на рабочей машине; Git Bash):
  ```bash
  ssh -o ForwardAgent=no myvps 'lynis audit system --quick --no-colors' > <папка аудита>/lynis.txt
  ```
  Lynis пишет журнал `/var/log/lynis.log` и отчёт `/var/log/lynis-report.dat`; `--no-log` выключает журнал.
- **Запретная зона.** Lynis читает конфиги Caddy, iptables и других служб, но его советы по ним не применяются Claude: службы из запретной зоны `SERVER.md` меняет автор.
- **Шум.** Высокий для одного VPS: отдельные разделы под `/tmp` и `/var`, USB, компиляторы, auditd. «Hardening index» не оценка безопасности: смотреть предупреждения (warnings) и выбирать советы, которые закрывают реальные риски из vps.md.

---

## Онлайн-сервисы

Запросы к сайту идут с серверов сервиса, а не с машины автора. Каждый запуск с согласия: часть сервисов публикует результат.

### Mozilla HTTP Observatory

- **Что добавляет.** Оценку заголовков и кук по методике Mozilla (CSP, HSTS, редиректы, SRI, префиксы кук). Нынешняя версия на MDN TLS и сертификат не проверяет (FAQ). Пересекается с `scan_live.py`, полезен как второе мнение и для сравнения с другими сайтами.
- **Публичность.** Веб-версия: https://developer.mozilla.org/en-US/observatory; по FAQ история сканов каждого домена публична, скан не чаще раза в 60 секунд.
- **Локально, без публикации.** CLI запускает тот же сканер с машины автора:
  ```powershell
  npx @mdn/mdn-http-observatory example.com
  ```
  Вывод JSON с оценкой и результатами тестов. Версию пакета закрепить: `npm view @mdn/mdn-http-observatory version`, затем `npx @mdn/mdn-http-observatory@<версия>`.

### SSL Labs

- **Что добавляет.** Взгляд на TLS снаружи, симуляцию рукопожатия популярных клиентов (какие старые устройства не откроют сайт), подробную цепочку.
- **Публичность.** Без галочки «Do not show the results on the boards» результат попадает в публичные списки. В ссылке всегда `hideResults=on`:
  ```text
  https://www.ssllabs.com/ssltest/analyze.html?d=example.com&hideResults=on
  ```
  Скрытый результат не показывается в списках, пока лежит в кэше; ссылки на результат пересылать тоже с `hideResults=on`.
- **Ограничения.** Несколько минут на домен; только порт 443.

### internet.nl

- **Что добавляет.** Одним прогоном: IPv6 сайта и почты, проверка DNSSEC, HTTPS и заголовки, RPKI; для почты DMARC, DKIM, SPF, STARTTLS, DANE. `scan_live.py` смотрит SPF, DMARC, CAA и состояние DNSSEC, но не IPv6, RPKI, STARTTLS и DANE.
- **Публичность.** По политике конфиденциальности имена доменов хранятся в базе, отчёт доступен по постоянной ссылке и может попасть в Hall of Fame. Срок хранения не указан.
- **Запуск.** https://internet.nl, тест сайта и тест почты.

### securityheaders.com

- **Что добавляет.** Оценку набора заголовков буквой; почти полностью пересекается с `scan_live.py`.
- **Состояние.** API закрыт в апреле 2026, веб-версия работает. Сервис принадлежит Snyk.
- **Публичность.** Галочка «Hide results» (параметр `hide=on`) убирает результат из списка на главной странице.

### crt.sh

- **Что добавляет.** Журналы Certificate Transparency: все сертификаты, выпущенные на домен и поддомены. Видны забытые поддомены (staging, старые сервисы) для проверки висячих CNAME (`scan_live.py --subdomains`, INF-24) и сертификаты, которые автор не заказывал: признак захвата DNS или сервера.
- **Публичность.** Данные CT публичны и так; к сайту запросов нет.
- **Запуск** (PowerShell):
  ```powershell
  curl.exe -s "https://crt.sh/?q=%25.example.com&output=json" -o crt.json
  python -c "import json; names={n.strip().lower() for r in json.load(open('crt.json',encoding='utf-8')) for n in r['name_value'].split('\n')}; print('\n'.join(sorted(names)))"
  ```
  `%25` это закодированный `%`, шаблон «любой поддомен».
- **Ограничения.** Сервис часто отвечает 502 или долго: повторить позже.

### GitHub secret scanning

- **Что добавляет.** Для публичных репозиториев сканирование бесплатное и автоматическое. Ключи партнёров GitHub сообщает их сервису, тот может отозвать ключ сам. Push protection для пользователя включена по умолчанию и блокирует пуш поддерживаемых секретов в публичные репозитории.
- **Ограничения.** Личные приватные репозитории не сканируются (функция для организаций с GitHub Secret Protection и для Enterprise). Токены Telegram: Telegram не партнёр, у шаблона нет push protection, GitHub только покажет оповещение (SEC-05). Поэтому gitleaks в pre-commit остаётся нужен.
- **Проверка** (своё репо; поле с самим секретом в вывод не попадает):
  ```powershell
  gh api repos/OWNER/REPO/secret-scanning/alerts --jq '.[] | {number, state, secret_type_display_name, created_at, html_url}'
  ```
  Настройки: репозиторий, Settings, раздел безопасности кода (secret scanning, push protection); личная защита: Settings аккаунта, Code security, «Push protection for yourself».

---

## Ещё инструменты из справочников

Описаны в разделах «Инструменты» файлов threats: zizmor и actionlint (GitHub Actions, 06-supply.md), hadolint и Trivy (Docker, 05-infra.md; у Trivy сверять версию с GHSA-69fq-xp46-6x23), ssh-audit, nmap, checkdmarc (сервер и домен, 05-infra.md), bandit и promptfoo (Python и LLM, 08-ai-risks.md), regexploit и oha (ReDoS и рейт-лимиты на своём стенде, 09-abuse-payments.md). Команды `winget` из этих разделов на машине автора заменять на scoop или архив релиза.

## Источники

- gitleaks: https://github.com/gitleaks/gitleaks (README: статус проекта, `--redact`, `.gitleaksignore`, baseline)
- trufflehog: https://github.com/trufflesecurity/trufflehog (verification, `--results`, `--no-verification`)
- semgrep: https://docs.semgrep.dev/getting-started/quickstart (Windows beta, `PYTHONUTF8`); файлы релиза 1.179.0 на PyPI
- osv-scanner: https://google.github.io/osv-scanner/installation/ , https://google.github.io/osv-scanner/usage/
- pip-audit: https://github.com/pypa/pip-audit (Security model, `--no-deps`, `--disable-pip`, `--require-hashes`)
- npm audit: https://docs.npmjs.com/cli/v11/commands/npm-audit
- testssl.sh: https://github.com/testssl/testssl.sh , man-страница ветки 3.2 (флаги, платформы, медленность под Windows)
- nuclei: https://docs.projectdiscovery.io/opensource/nuclei/running ; исключения по умолчанию: https://github.com/projectdiscovery/nuclei-templates/blob/main/.nuclei-ignore
- ZAP: https://www.zaproxy.org/docs/docker/baseline-scan/ , https://www.zaproxy.org/docs/automate/automation-framework/ , https://www.zaproxy.org/download/
- Lynis: https://cisofy.com/documentation/lynis/get-started/ ; параметры: https://github.com/CISOfy/lynis/blob/master/include/parameters
- HTTP Observatory: https://developer.mozilla.org/en-US/observatory/docs/faq , https://github.com/mdn/mdn-http-observatory
- SSL Labs, скрытие результата: https://blog.qualys.com/product-tech/2010/10/07/private-assessment-option-added-to-the-ssl-server-test
- internet.nl, хранение отчётов: https://internet.nl/privacy/
- securityheaders.com, закрытие API: https://thechels.uk/snyk-is-shutting-down-the-securityheaders.com-api
- GitHub secret scanning и push protection: https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning , https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection
