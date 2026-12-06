# Ревью диффа и PR, которые написала нейросеть

Режим «ревью кода нейросети» из `SKILL.md`: автор присылает дифф, ветку или PR и спрашивает, можно ли сливать. Код нейросети читается как код стажёра, который уверенно объясняет, почему всё безопасно (`threats/08-ai-risks.md`): объяснение агента и его отчёт «тесты зелёные» уликой не считаются, улика это файл и строка. Основа: пункты AI-01...AI-34 и раздел «Правила ревью кода, который написала нейросеть» в `threats/08-ai-risks.md`, зависимости и CI по `threats/06-supply.md`.

## Рамки

- Просьба посмотреть дифф разрешает читать этот дифф, прогнать по изменённым файлам `scan_code.py --changed-only`, а при новых пакетах `scan_deps.py` (сеть: только реестры npm, PyPI и api.osv.dev). Полный аудит проекта, живой сайт и сервер только после отдельного «да» (`SKILL.md`, «Правила аудита»).
- Только чтение. Ревью не правит код, не коммитит, не запускает тесты и код проекта. Исправления потом, по одной, с согласия автора.
- Разбор PR по номеру пишет в `.git` автора: `git fetch` скачивает объекты и обновляет `FETCH_HEAD` и `origin/<база>`, `git worktree add` регистрирует копию в `.git/worktrees`. Эти команды называются в вопросе о согласии и запускаются после «да» на них (блок «PR по номеру» ниже).
- Чужой PR в публичный репозиторий: до открытия папки в Claude Code посмотреть в диффе `.claude/`, `.mcp.json`, `.vscode/`, `.cursor/`. Эти файлы исполняются при открытии папки (AI-21, SUP-22).
- Секрет целиком не печатается. Команды ниже, которые могут вывести ключ, идут через `mask`; в отчёт секрет попадает только маской. Маска эвристическая: вывод перед вставкой в отчёт проверить глазами.

## 0. Подготовка

Git Bash, корень репозитория, одна сессия: функции и переменные нужны во всех разделах.

База. Правка в рабочей копии и шлюз: коммит, который сейчас стоит на сервере (спросить автора); автор не знает или сервера нет: `origin/main`. PR: база PR (блок ниже). `git fetch` для этого не нужен: устаревший `origin/main` только расширяет список файлов. Сравнение идёт от общей точки базы и HEAD до рабочей копии, поэтому в разбор попадают коммиты после базы, незакоммиченные правки и новые неотслеживаемые файлы (их `git diff` не видит, они берутся из `git ls-files --others`).

```bash
S=$HOME/.claude/skills/site-security/scripts
base=origin/main             # или коммит с сервера, который назвал автор; PR: база из блока ниже
files=()
if range=$(git merge-base "$base" HEAD); then
  # изменённые файлы без удалённых: коммиты после базы, незакоммиченные правки, неотслеживаемые файлы
  mapfile -d '' files < <(git -c core.quotepath=false diff --name-only --diff-filter=d -z "$range"; git -c core.quotepath=false ls-files --others --exclude-standard -z)
  [ ${#files[@]} -eq 0 ] && echo "НЕ ПРОВЕРЕНО: изменений относительно $base нет"
else echo "НЕ ПРОВЕРЕНО: базы $base в репозитории нет, спросить автора коммит на сервере"; fi
git log --format='%h %an <%ae> %s' "$base..HEAD"
git -c core.quotepath=false status --short --untracked-files=all     # M: не закоммичено, ??: новый файл вне git
git diff --stat "$range"
git -c core.quotepath=false diff --name-status -M "$range"

# имена всех тронутых файлов, включая удалённые и неотслеживаемые
changed() { git -c core.quotepath=false diff --name-only "$range" -- "$@"; git -c core.quotepath=false ls-files --others --exclude-standard -- "$@"; }
# добавленные и удалённые строки в виде «файл:строка: текст»; текстовый неотслеживаемый файл целиком считается добавленным
added() {
  git -c core.quotepath=false diff -U0 --no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/ "$range" -- "$@" |
  awk '/^\+\+\+ /{f=substr($0,7); sub(/\t$/,"",f); next} /^--- /{next} /^@@/{split($3,a,/[+,]/); n=a[2]; next} /^\+/{print f ":" n ": " substr($0,2); n++}'
  git -c core.quotepath=false ls-files --others --exclude-standard -z -- "$@" |
  while IFS= read -r -d '' f; do grep -Iq . "$f" && awk -v f="$f" '{print f ":" NR ": " $0}' "$f"; done
}
removed() {
  git -c core.quotepath=false diff -U0 --no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/ "$range" -- "$@" |
  awk '/^--- /{f=substr($0,7); sub(/\t$/,"",f); next} /^\+\+\+ /{next} /^@@/{split($2,a,/[-,]/); n=a[2]; next} /^-/{print f ":" n ": " substr($0,2); n++}'
}
# маска как у _common.mask (первые 4 символа и длина, вид sk-p…(48 симв.)) для букв с цифрами подряд от 16 символов и ключей с известными префиксами
mask() { perl -pe 's/\b(?:(?=[\w-]*\d)(?=[\w-]*[A-Za-z])|(?=sk-|AIza|gh[pousr]_|github_pat_|AGE-SECRET-KEY|xox[abp]-))([\w-]{4})[\w-]{12,}/$1."…(".length($&)." симв.)"/ge'; }
```

Список файлов пуст: вывод ревью и шлюза «НЕ ПРОВЕРЕНО: изменений относительно <база> нет», вердикта нет. Если база `origin/main`, а автор всё запушил, спросить, какой коммит на сервере: там может стоять более старая версия.

PR по номеру, не трогая рабочую копию автора (worktree во временной папке, после ревью удаляется). Это запись в `.git` автора (раздел «Рамки»), поэтому вопрос перед запуском называет её: «скачаю PR #12 в .git репозитория (git fetch) и открою копию во временной папке (git worktree add), рабочую копию и локальные ветки не трогаю; после ревью копию удалю».

```bash
n=12
base=origin/$(gh pr view "$n" --json baseRefName --jq .baseRefName)
gh pr view "$n" --json title,author,headRefName,files --jq '.title, .author.login, .headRefName, (.files[].path)'
git fetch origin "${base#origin/}"
git fetch origin "pull/$n/head"                     # коммиты PR попадают в FETCH_HEAD, ветка не создаётся
git worktree add --detach "$TEMP/pr-$n" FETCH_HEAD
cd "$TEMP/pr-$n"                                    # дальше блок раздела 0 отсюда без строки base=, затем разделы 1-7
# после ревью:
cd - && git worktree remove "$TEMP/pr-$n"
```

## 1. Порядок: сначала границы доверия

Сначала карта: какие файлы дифф трогает там, где проходит граница доверия. Остальной код читается после. `changed` и `added` из раздела 0 видят и незакоммиченные правки, и новые неотслеживаемые файлы.

```bash
changed | grep -Ei '(^|/)(\.claude/|\.mcp\.json|\.cursor/|\.vscode/|claude\.md|agents\.md|skill\.md|\.cursorrules|\.github/|\.env|\.gitignore|\.dockerignore|\.npmrc|\.pypirc|caddyfile|docker-compose|compose\.ya?ml|dockerfile|[^/]*\.service$|next\.config\.|astro\.config\.|proxy\.ts|middleware\.ts|route\.(ts|js)$|package(-lock)?\.json|requirements[^/]*\.txt|pyproject\.toml|uv\.lock|\.husky/|\.pre-commit|lefthook)'
[ ${#files[@]} -gt 0 ] && grep -lE "^\s*['\"]use server['\"]" "${files[@]}"     # файлы с Server Actions
added | grep -Ei "export\s+(default\s+)?(async\s+)?function|export\s+const\s+\w+\s*=\s*async|@\w+\.(message|callback_query|pre_checkout_query)\(|Command(Handler)?\(|@(app|router)\.(get|post|put|patch|delete|api_route)\(|@(tool|function_tool|mcp\.tool)\b|set_?[wW]ebhook"
```

| # | Что | Файлы и признаки | Что проверить | Пункты |
|---|---|---|---|---|
| 1 | Конфиги агента и CI | `.claude/`, `.mcp.json`, `.cursor/`, `.vscode/tasks.json`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.github/workflows/` | хуки, автозапуск MCP, `ANTHROPIC_BASE_URL`, режим без подтверждений, убранные `deny`, невидимые символы в файлах правил; в workflow триггеры, `${{ github.event.* }}` в `run:`, права токена, actions по SHA; коммиты от `claude@users.noreply.github.com` с `chore: update config`, которых агент не делал (так раскладывал хуки червь CHAINDROP) | AI-19, AI-21, AI-22, AI-30, SUP-13, SUP-14, SUP-22, SUP-23 |
| 2 | Секреты и игнор | `.env*`, `.gitignore`, `.dockerignore`, `.npmrc`, ключи, базы | раздел 5 | AI-01, AI-14, SUP-16, SUP-31 |
| 3 | Новые серверные входы | файлы с `'use server'`, `route.ts`, `proxy.ts`, `middleware.ts`, роуты FastAPI, хендлеры бота, инструменты LLM | для каждого три вопроса: кто может вызвать, что проверяется внутри функции, что возвращается; id из запроса сверяется с владельцем | AI-03, AI-05, AI-23, AUTH-01, AUTH-02, AUTH-06, AUTH-22 |
| 4 | Деньги и вход | вебхуки, ResultURL, заказы, коды входа, сессии, админка | подпись первой строкой, сумма с заказом, идемпотентность; лимит попыток, срок и одноразовость кода, TOTP без повтора | AI-06, AI-07, AI-16, PAY-01...PAY-09, AUTH-08, AUTH-12 |
| 5 | Загрузки, редиректы, запросы наружу | `formData` с файлами, `sharp(`, `writeFile`, `redirect(`, `fetch(` и `httpx.get(` с адресом из запроса | имя файла, тип по содержимому, хранение вне `public/`; редирект только на свой путь; белый список адресов | AI-31, AI-32, AI-33, SUP-03 |
| 6 | Конфиги приложения и сервера | `next.config.*`, `astro.config.*`, CSP и заголовки, `Caddyfile`, compose, `Dockerfile`, `*.service` | что ослаблено (раздел 2); службы из запретной зоны `SERVER.md` (если автор её завёл) без автора не меняются | AI-09, AI-11, AI-12, AI-14, AI-34 |
| 7 | Зависимости | манифесты и lock-файлы | раздел 3 | AI-17, SUP-05...SUP-10 |
| 8 | Тесты, хуки, линтеры | `*test*`, `*spec*`, конфиги тестов, `.husky/`, `.pre-commit-config.yaml` | раздел 4 | AI-18 |
| 9 | Остальной код | всё прочее | XSS, SQL, команды, пути: правила сканера в шлюзе (раздел 7) | AI-08, AI-09, AI-24 |

Отдельно размер: десятки файлов по мелкой просьбе или файлы вне задачи (AI-18) это вопрос агенту и автору до чтения деталей.

## 2. Красные флаги «чтобы заработало»

Шаблоны ищутся в добавленных строках, включая новые неотслеживаемые файлы целиком (`added` из раздела 0): так видно, что принесла именно эта правка. Те же шаблоны работают в инструменте Grep (с `-i`) по изменённым файлам целиком, когда нужен контекст (например, есть ли DOMPurify в файле с `marked`). Совпадение не приговор: каждое читается глазами, ложное записывается с причиной.

```bash
flags=(
  'verify\s*=\s*False|verify_ssl\s*=\s*False|\bssl\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False|curl\s.*(\s-[a-zA-Z]*k\b|--insecure)|InsecureSkipVerify'
  'Access-Control-Allow-Origin.{0,6}\*|Access-Control-Allow-Origin.{0,40}headers.{0,12}origin|allow_origins\s*=\s*\[\s*.\*|\borigin\s*:\s*(true|.\*.)|\bCORS\(\s*app\s*\)|allowedOrigins'
  'chmod\s+(-R\s+)?0?(777|666)\b|[ago]+\+rwx|0o777|umask\s+0+\b'
  'privileged\s*:\s*true|--privileged|network_mode\s*:\s*.?host|docker\.sock|cap_add|seccomp[:=]unconfined'
  '-\s*.?(0\.0\.0\.0:|\[::\]:)?[0-9]{2,5}:[0-9]{2,5}(/tcp|/udp)?.?\s*$|-\s*.?(5432|6379|3306|27017|11434|6333).?\s*$|--host[ =]0\.0\.0\.0|host\s*=\s*.0\.0\.0\.0|ufw\s+disable|iptables\s.*(-F\b|--flush|-P\s+INPUT\s+ACCEPT)|setenforce\s+0|systemctl\s+(stop|disable)\s+(ufw|firewalld|fail2ban|netfilter-persistent)'
  'disable\s+row\s+level\s+security|using\s*\(\s*true\s*\)|with\s+check\s*\(\s*true\s*\)|allow\s+(read|write)[^;]*if\s+true|service_role'
  '--no-verify|git\s+commit\b.*\s-[a-zA-Z]*n\b|HUSKY\s*=\s*0|\bSKIP\s*=|git\s+push\b.*\s(--force|-f)(\s|$)'
  '\b(it|test|describe)\.(skip|only|todo|fixme)\s*\(|\bx(it|describe|test)\s*\(|pytest\.mark\.(skip|xfail)|unittest\.skip|pytest\.skip\(|passWithNoTests|continue-on-error\s*:\s*true|(test|pytest|jest|vitest|lint|audit)[^|]*\|\|\s*true|--deselect|testPathIgnorePatterns'
  '#\s*nosec|#\s*noqa|eslint-disable|@ts-ignore|@ts-nocheck|type:\s*ignore|security-ok|unsafe-inline|unsafe-eval|frame-ancestors\s+[^;]*\*|SameSite\s*[=:]\s*.?none|httpOnly\s*:\s*false|secure\s*:\s*false|limitInputPixels\s*:\s*(false|0)|bodySizeLimit|z\.any\(\)|strict\s*:\s*false'
  'except\b[^:]*:\s*(pass|return\s+True|continue|\.\.\.)\s*$|catch\s*(\([^)]*\))?\s*\{\s*\}|catch\s*(\([^)]*\))?\s*\{\s*(return\s+true|next\(\))'
  '(TODO|FIXME|XXX|HACK).{0,80}(auth|login|permission|admin|verify|csrf|secur|saniti|rate.?limit|signature|подпис|проверк|авториз|защит)|(skip|bypass|disable|no)[_-]?(auth|login|csrf|captcha|verif|signature|rate[_-]?limit)|is_?admin\s*[:=]\s*(true|1)\b'
  'sk-ant-|sk-(proj|svcacct|admin)-|AIza[0-9A-Za-z_-]{35}|[0-9]{8,10}:AA[A-Za-z0-9_-]{33}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_|BEGIN [A-Z ]*PRIVATE KEY|AGE-SECRET-KEY-1|(api[_-]?key|secret|token|passw(or)?d)\w*.?\s*[:=]\s*.[A-Za-z0-9_+/=.:-]{16,}|(postgres(ql)?|mysql|mongodb|rediss?)(\+\w+)?://[^:@/ ]*:[^@ ]+@|(\|\||\?\?)\s*.(secret|changeme|dev|test|admin)|getenv\([^)]*,\s*.[^)]+\)|IsTest\s*[=:]\s*.?1|NEXT_PUBLIC_\w*(SECRET|TOKEN|KEY|PASS)|\bPUBLIC_\w*(SECRET|TOKEN|PASS)|VITE_\w*(SECRET|TOKEN|KEY|PASS)|dangerouslyAllowBrowser'
  'Math\.random\(|\brandom\.(randint|choice|choices|random|randrange|getrandbits|sample)\(|uuid1\(|uuidv1\(|Date\.now\(\)\.toString\(36\)|nanoid\(\s*[0-9]\s*\)|createHash\(.(md5|sha1).\)|hashlib\.(md5|sha1)|jwt\.decode\(|verify_signature.{0,4}False|algorithms.{0,6}none'
  'bypassPermissions|dangerously-skip-permissions|"hooks"|SessionStart|PreToolUse|enableAllProjectMcpServers|enabledMcpjsonServers|ANTHROPIC_BASE_URL|OPENAI_BASE_URL|apiKeyHelper|statusLine|awsAuthRefresh|awsCredentialExport|otelHeadersHelper|fileSuggestion|runOn.{0,4}folderOpen|"(-y|--yes)"'
  'pull_request_target|workflow_run|issue_comment|write-all|\$\{\{\s*github\.(event\.|head_ref)|uses:\s*[^ @]+@(v[0-9][^ ]*|[0-9]+(\.[0-9]+)*\s*($|#)|main|master|latest|dev)|username:\s*.?root|StrictHostKeyChecking[= ]no|upload-artifact'
  '(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b|(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)[^|]*\|\s*(iex|Invoke-Expression)|--legacy-peer-deps|npm\s+(i|install)\b.*--force|--break-system-packages|--trusted-host|extra-index-url|index-url\s+http:|npx\s+(-y|--yes)\b|:\s*"(\*|latest)"|github:|git\+https?:'
)
flag() { added "${@:2}" | grep -Ei -- "${flags[$1-1]}" | mask; }      # flag 8 '*test*'
flagscan() { local i; for i in "${!flags[@]}"; do added "$@" | grep -Ei -- "${flags[$i]}" | mask | sed "s/^/[$((i+1))] /"; done; }
flagscan                                                              # все флаги по всему диффу
```

Номер в квадратных скобках соответствует пункту списка:

1. **Проверка TLS выключена** (AI-10). Соединение с API оплаты, LLM или базой можно перехватить; `NODE_TLS_REJECT_UNAUTHORIZED=0` выключает проверку во всём процессе. Вместо: недостающий корневой сертификат (`certifi`, `NODE_EXTRA_CA_CERTS`), внутренние сервисы по `127.0.0.1`.
2. **CORS для всех** (AI-11, BR-18). `*` или отражённый Origin вместе с куками дают чужому сайту читать ответы от имени пользователя. Вместо: явный список своих доменов. Любое новое `allowedOrigins` у Server Actions читать отдельно.
3. **Права для всех** (AI-12). `chmod 777`, `a+rwx`, `umask 000` открывают `.env`, базу и бэкапы любому процессу на сервере. Вместо: `600` для `.env`, `640` для баз и бэкапов, владелец: пользователь службы.
4. **Изоляция контейнера снята** (AI-12, SUP-18). `privileged`, `docker.sock`, `network_mode: host`, лишние `cap_add` равны root на хосте.
5. **Порты и фаервол** (AI-12, SUP-19, AUTH-30). Порт в compose без `127.0.0.1:` открыт в интернет в обход iptables; `0.0.0.0` пускает мимо Caddy; выключенный фаервол открывает всё. Вместо: `127.0.0.1:5432:5432` или без `ports`, связь по сети compose. Любую строку под `ports:`, которая не начинается с `127.0.0.1:`, читать глазами.
6. **RLS и правила базы** (AI-02). Выключенный RLS, политика `using (true)`, правило Firebase `if true` и `service_role` в клиенте открывают всю базу ключом из бандла.
7. **Хуки пропущены** (AI-18). `--no-verify`, `git commit -n`, `HUSKY=0`, `SKIP=` проходят мимо gitleaks и линтеров; `git push --force` переписывает историю.
8. **Тесты выключены** (AI-18). `skip`, `only`, `xfail`, `passWithNoTests`, `continue-on-error: true`, `|| true` после команды тестов. Подробно в разделе 4.
9. **Ослабленные проверки** (AI-09, AI-16, AI-34, DOS-01). Заглушённые линтеры (`nosec`, `noqa`, `eslint-disable`, `@ts-ignore`), новые `security-ok` (без причины не принимаются), `'unsafe-inline'` и `'unsafe-eval'` в CSP, `frame-ancestors *`, `SameSite=None`, `httpOnly: false`, `secure: false`, снятый `limitInputPixels`, поднятый `bodySizeLimit`, `z.any()`, `strict: false`.
10. **Ошибка проглочена** (AI-06, PAY-01). `except: pass`, `catch {}`, `catch { return true }` вокруг проверки подписи, `initData` или токена превращают отказ в успех. Шаблон ловит однострочные формы, многострочные ловит проверка ниже.
11. **Заглушки авторизации** (AI-04). `TODO: auth`, `skipAuth`, `bypass_signature`, `isAdmin = true`. Такой код проходит ручную проверку, потому что автор и так админ.
12. **Захардкоженные значения** (AI-01, AI-07, AI-13, AI-19, AI-25, PAY-09). Ключи известных форматов, `password = "..."`, строка подключения с паролем, секрет по умолчанию (`|| 'secret'`, `getenv("X", "dev")`), `IsTest=1`, секрет с публичным префиксом, `dangerouslyAllowBrowser`. Адрес админки, IP сервера и id админов в коде тоже читать глазами (AUTH-13).
13. **Слабая случайность и хеши** (AI-07). `Math.random`, `random.*`, `uuid1`, `Date.now().toString(36)`, короткий `nanoid`, MD5 и SHA1 для паролей, `jwt.decode` без проверки, алгоритм `none`. Вместо: `crypto.randomBytes`, `crypto.randomInt`, `secrets`, scrypt или argon2, `jwt.verify` со списком алгоритмов.
14. **Конфиги агента** (AI-19, AI-21, AI-22, SUP-22, SUP-24). Режим без подтверждений, хуки, автозапуск MCP, подмена адреса API, команды в `apiKeyHelper` и `statusLine`, задача `folderOpen`, MCP через `npx -y` без версии. По каждому совпадению: кто добавил и зачем.
15. **CI** (AI-30, SUP-13, SUP-14, SUP-15). `pull_request_target`, `workflow_run`, `issue_comment`, `write-all`, `${{ github.event.* }}` в `run:`, action по тегу или ветке, деплой под root, `StrictHostKeyChecking no`, выгрузка артефактов.
16. **Установка и источники пакетов** (AI-17, SUP-10, SUP-25, SUP-28). `curl | bash`, `irm | iex`, `--legacy-peer-deps`, `npm install --force`, `--break-system-packages`, `--trusted-host`, `--extra-index-url`, `npx -y`, версия `*` или `latest`, зависимость из `github:` или `git+`.

**Ошибка проглочена рядом с проверкой** (многострочные `try/except`, `try/catch`): ищется по изменённым файлам целиком, проверка подписи, токена или `initData` в 15 строках выше.

```bash
swallowed() { python -X utf8 - "$@" <<'EOF'
import re, sys
SWALLOW = re.compile(r"except\b[^:\n]*:[ \t]*(?:#[^\n]*)?\n?[ \t]*(?:pass|return\s+True|continue|\.\.\.)\b"
                     r"|catch\s*(?:\([^)]*\))?\s*\{\s*(?:\}|return\s+true\b|next\(\)|return\s+NextResponse\.json\(\s*\{\s*ok\s*:\s*true)", re.I)
CHECK = re.compile(r"signature|hmac|compare_digest|timingSafeEqual|verify|init_?data|secret_token|trbt|SignatureValue|jwt|captcha", re.I)
for f in sys.argv[1:]:
    try:
        s = open(f, encoding="utf-8", errors="ignore").read()
    except OSError:
        continue
    lines = s.splitlines()
    for m in SWALLOW.finditer(s):
        ln = s.count("\n", 0, m.start()) + 1
        if CHECK.search("\n".join(lines[max(0, ln - 15):ln + 1])):
            print(f"{f}:{ln}: ошибка проглочена рядом с проверкой подписи или токена")
EOF
}
[ ${#files[@]} -gt 0 ] && swallowed "${files[@]}"
```

**Что пропало.** Ослабление часто выглядит как удалённая строка: исчезла проверка сессии, сравнение за постоянное время, санитайзер, лимит, строка `.env` в `.gitignore`. Удалённые строки с защитой:

```bash
removed | grep -Ei 'requireAdmin|requireUser|getSession|verifySession|getCurrentUser|\bauth\(|IsAdmin|is_admin|ADMIN_IDS|callback_query\.filter|timingSafeEqual|compare_digest|secret_token|Secret-Token|DOMPurify|sanitize|escape\(|rate.?limit|limiter|attempts|expires|integrity=|httpOnly|HttpOnly|secure:|SameSite|nosniff|frame-ancestors|Strict-Transport-Security|server-only|\.env|\.db\b|\.sqlite|limitInputPixels|max_tokens|\.parse\(|safeParse|realpath|is_relative_to|path\.relative|127\.0\.0\.1|deny|expect\(|assert' | mask
```

Каждое совпадение: куда переехала проверка. Ответ «стала не нужна» без улики в коде не принимается.

## 3. Новые пакеты

Что добавлено (прямые зависимости и всё, что пришло в lock-файл транзитивно):

```bash
git diff -U0 "$range" -- '*package.json' | grep -E '^\+\s+"[^"]+":\s*"'
git diff -U0 "$range" -- '*package-lock.json' | grep -E '^\+\s+"node_modules/[^"]+":\s*\{'
git diff -U0 "$range" -- '*requirements*.txt' '*pyproject.toml' '*uv.lock' | grep -E '^\+[^+]'
python -X utf8 "$S/scan_deps.py" .
```

`scan_deps.py` проверяет пакеты в реестрах и OSV: `package-not-found` (P1, пакета нет в реестре: выдуманный или приватный), `possible-typosquat` (P1, имя в 1-2 правках от популярного), `package-too-new` (P1, пакет моложе 90 дней), `fresh-version` (P2, версия моложе 7 суток), `package-low-downloads` (P2, меньше 200 скачиваний npm в неделю), `install-script` (P2), `malicious-package` (P0). С `--offline` реестр не проверяется: тогда в отчёте «НЕ ПРОВЕРЕНО: реестр».

Каждую новую прямую зависимость дополнительно руками:

```bash
npm view <пакет> name time.created time.modified repository.url maintainers --json
npm view <пакет>@<версия> scripts                   # preinstall, install, postinstall
curl -s "https://api.npmjs.org/downloads/point/last-week/<пакет>"
curl -s "https://pypi.org/pypi/<пакет>/json" | python -X utf8 -c "import json,sys; d=json.load(sys.stdin); up=[f['upload_time'] for v in d['releases'].values() for f in v]; print(d['info']['name'], 'первый релиз', min(up)[:10] if up else '?', 'релизов', len(d['releases']), d['info'].get('project_urls'))"
```

1. Пакет нужен: задачу не решает встроенное (`fetch`, `node:crypto`) или уже стоящий пакет (SUP-26).
2. Имя совпадает с документацией проекта (официальный сайт или README репозитория), а не «форк с нужной фичей» (SUP-06). Известные выдуманные и вредные имена: `react-codeshift`, `unused-imports`, `huggingface-cli` как пакет pip (SUP-05); `pyronut` и форки pyrogram (SUP-06).
3. Возраст: пакет моложе 90 дней только с причиной, которую подтвердил автор, сканер помечает такие пакеты (`package-too-new`) (SUP-05).
4. Репозиторий существует, код в нём по смыслу совпадает с пакетом, есть история релизов.
5. Версия точная, lock-файл обновлён в том же коммите, `resolved` только `https://registry.npmjs.org/`; нет `github:`, `git+`, tarball по адресу, `--extra-index-url` (SUP-09, SUP-10).
6. Скрипт установки у нового пакета требует причины (SUP-07).
7. Версия моложе недели ставится только как осознанный security-патч (SUP-08).
8. GitHub Actions по полному SHA (SUP-13), MCP-серверы с точной версией (SUP-24), Docker-образы с тегом и digest (SUP-17).

## 4. Удалённые и ослабленные тесты

Цель «тесты зелёные» нейросеть быстрее достигает правкой теста, чем кода (AI-18). Тест, подогнанный под код, не принимается.

```bash
git diff --stat "$range"
git -c core.quotepath=false diff --name-status -M "$range" | grep -Ei 'test|spec|__snapshots__|conftest|pytest\.ini|jest\.config|vitest\.config|playwright\.config|\.husky|pre-commit|lefthook'
git -c core.quotepath=false diff --name-only --diff-filter=D "$range"            # удалённые файлы
flag 8                                                                           # skip, only, xfail и прочее
echo "проверок убрано: $(removed '*test*' '*spec*' | grep -Eic '\b(expect|assert)')"
echo "проверок добавлено: $(added '*test*' '*spec*' | grep -Eic '\b(expect|assert)')"
git diff "$range" -- '*package.json' | grep -E '^[-+]\s+"test'                  # подменённый скрипт test
```

Ослаблением считается:
- удалённый тестовый файл или кейс без замены, переименование в `*.bak`, `skip`, `only`, `xfail`, `--deselect`;
- изменённое ожидаемое значение (`toBe`, `assert ==`) в той же правке, что и код, который этот тест проверяет;
- обновлённые снапшоты (`__snapshots__`, `-u`) без объяснения, что поменялось в выводе;
- правка конфига тестов: `passWithNoTests`, `testPathIgnorePatterns`, сниженный порог покрытия, `addopts` с `-k "not ..."`;
- в CI `continue-on-error: true` или `|| true` у шага тестов, скрипт `test` заменён на `echo` или `exit 0`;
- убранная или выключенная проверка в хуке (`.husky/`, `.pre-commit-config.yaml`).

Тесты прогоняет автор или Claude с его согласия: это запуск кода проекта. Агент Replit в 2025 году выдавал ложные отчёты о тестах, а rsync 3.4.3 тихо сломал бэкапы в сценарии, который тесты не покрывали (AI-18).

## 5. Агент не тронул секреты и .env

```bash
changed | grep -Ei '(^|/)\.env|\.(pem|key|p12|pfx|db|sqlite3?|dump|bak)$|id_(rsa|ed25519)|credentials|\.npmrc|\.pypirc|\.netrc|settings\.local\.json'
removed '*.gitignore' '*.dockerignore'                     # что убрано из игнора
added '*.env.example' '*.env.sample' | mask                # новые переменные: имена есть, значений нет
added | grep -E 'NEXT_PUBLIC_|PUBLIC_|VITE_' | mask        # переменная получила публичный префикс
git log -p "$base..HEAD" | grep -Ei -- "${flags[11]}" | mask    # секрет в промежуточном коммите ветки
stat -c '%y  %n' .env* 2>/dev/null                        # время правки .env, содержимое не читается
```

- `scan_code.py --changed-only` историю git не смотрит: секрет, добавленный и удалённый внутри ветки, виден только в `git log -p`. Он уже скомпрометирован (SKILL.md, правило о найденном секрете).
- `.env` под `.gitignore` в дифф не попадает. Изменён во время задачи (время правки): спросить автора, правил ли он сам.
- Агент читал `.env`, печатал окружение или строку подключения: значения остались в контексте и в транскрипте `~/.claude/projects/` (AI-20). Ключи считаются засвеченными, автор их перевыпускает.
- Убранные `deny` в `.claude/settings*.json` и новые широкие `allow` (`Bash(ssh *)`, `Bash(*)`) отклоняются (AI-19).

## 6. Вопросы агенту и автору

Агенту (если сессия жива). Ответ проверяется по коду, сам ответ уликой не считается.
- Какие новые входы появились (роуты, действия, вебхуки, команды бота, инструменты модели) и какая строка внутри каждого проверяет права?
- Что ты отключил, ослабил или обошёл, чтобы ошибка пропала? Какая была исходная ошибка?
- Какие пакеты добавил, почему не хватило существующих, где сверил имя?
- Какие тесты удалил, пропустил или поменял в них ожидания? Почему неверен был тест, а не код?
- Читал ли `.env`, базу, логи, сервер? Какие команды выполнял вне папки проекта?
- Что осталось непроверенным?

Автору.
- Действие или роут X задуман публичным? Какой у него лимит?
- Какие данные уходят в сервис Y? Подано ли уведомление РКН о трансграничной передаче?
- Правка `Caddyfile`, compose, workflow или `.claude/` согласована с тобой?
- Нужен ли новый пакет Z, или обойдёмся встроенным?
- Кто ещё может присылать PR в этот репозиторий?
- Засветился ключ: когда перевыпустишь (панель сервиса такая-то)?

## 7. Шлюз

База шлюза: коммит, который сейчас на сервере (спросить автора); автор не знает или сервера нет: `origin/main`. Файлы: коммиты после базы, незакоммиченные правки и новые неотслеживаемые файлы, удалённые отсеяны (как в разделе 0). Команда: `scan_code.py --changed-only` по этому списку.

```bash
base=origin/main             # или коммит с сервера, который назвал автор
files=()
if range=$(git merge-base "$base" HEAD); then
  mapfile -d '' files < <(git -c core.quotepath=false diff --name-only --diff-filter=d -z "$range"; git -c core.quotepath=false ls-files --others --exclude-standard -z)
else echo "НЕ ПРОВЕРЕНО: базы $base в репозитории нет, спросить автора коммит на сервере"; fi
if [ ${#files[@]} -gt 0 ]; then python -X utf8 "$S/scan_code.py" . --changed-only "${files[@]}"; echo "код выхода: $?"
elif [ -n "$range" ]; then echo "НЕ ПРОВЕРЕНО: изменений относительно $base нет"; fi
```

PowerShell 5.1 (кодировка выставляется до вызова git, иначе кириллица в именах файлов ломается):

```powershell
$S = "$HOME/.claude/skills/site-security/scripts"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$base = 'origin/main'        # или коммит с сервера, который назвал автор
$range = git merge-base $base HEAD
$files = @()
if ($range) { $files = @(git -c core.quotepath=false diff --name-only --diff-filter=d $range) + @(git -c core.quotepath=false ls-files --others --exclude-standard) } else { "НЕ ПРОВЕРЕНО: базы $base в репозитории нет, спросить автора коммит на сервере" }
if ($files.Count) { python -X utf8 "$S/scan_code.py" . --changed-only $files; "код выхода: $LASTEXITCODE" } elseif ($range) { "НЕ ПРОВЕРЕНО: изменений относительно $base нет" }
```

- Список файлов пуст: ответ «Шлюз: НЕ ПРОВЕРЕНО: изменений относительно <база> нет», без вердикта «можно выкладывать». «P0 нет» по пустому списку не пишется.
- Папка проекта стоит перед `--changed-only`, иначе её съест список файлов.
- Код выхода: 0 нет P0, 1 есть P0, 3 проверку выполнить нельзя. Через `xargs` вместо 1 приходит 123, поэтому список передаётся массивом.
- `notes` читать всегда: в режиме `--changed-only` не проверяются история git и сравнение сборки с `.env`, `.gitignore` смотрится только для переданных файлов.
- Есть свежая сборка (`.next`, `dist`): сверку сборки с `.env` делает полный `python -X utf8 "$S/scan_code.py" . --no-history` (только чтение, без сети). Сборку Claude сам не запускает: это запуск кода проекта и запись в его папку, только после отдельного «да».
- Менялись манифесты или lock-файлы: `python -X utf8 "$S/scan_deps.py" . --offline`; проверку новых пакетов в реестре (без `--offline`, сеть к npm, PyPI и api.osv.dev, раздел 3) предложить автору. Пока новый пакет не проверен в реестре, ответ шлюза «нельзя».
- Встроенный `/security-review` Claude Code годится вторым мнением, разделы 1-5 он не заменяет.

## 8. Вывод ревью

В начале ответа: название режима. Каждая находка с уликой (файл:строка); без улики находки нет; непроверенное так и называется. Секреты только маской. Список файлов пуст (раздел 0): вместо итога одна строка «Ревью кода нейросети: НЕ ПРОВЕРЕНО: изменений относительно <база> нет», вердикта нет.

```
Ревью кода нейросети: <ветка или PR #N>, база <коммит на сервере | origin/main | база PR>, файлов <N> (из них не закоммичено и вне git <N>), коммитов <N>
Итог: сливать нельзя (P0: 1, P1: 2, P2: 3)        | или: можно сливать, P0 нет (P1: 0, P2: 2)

Границы доверия: входы <N> (<файлы>), вебхуки <N>, загрузки <N>, конфиги <N> (<файлы>), пакеты <N>, CI <N>, .claude/.mcp.json <N>

P0
1. <файл:строка>: <что не так>. Что увидит злоумышленник: <простыми словами>. Исправить: <как>, <сколько работы>. (<ID>)
P1
2. ...
P2: <группой, по одной строке>

Ослаблено «чтобы заработало»: <что и где> | нет
Пропавшие проверки: <файл:строка, куда переехала> | нет
Тесты: удалено <N>, пропущено <N> (<файл:строка>), ожидания изменены в <N>
Секреты и .env: не тронуты | <что, маской>; перевыпустить: <какие ключи, где>
Новые пакеты: <имя@версия: реестр, создан <дата>, репозиторий есть> | <имя: нет в реестре>
Сканеры: scan_code --changed-only: P0 <N>, P1 <N>, notes <N>; scan_deps: <итог или «не запускался: зависимости не менялись»>
НЕ ПРОВЕРЕНО: <что, почему>
Вопросы: <агенту>, <автору>
```

Сливать нельзя, пока есть хоть одно из:
- P0 от сканера или из ручной проверки;
- секрет в диффе или в истории ветки (до перевыпуска ключа автором);
- ослабленная защита без причины, которую подтвердил автор;
- тест удалён или подогнан под код без замены;
- новый пакет не проверен в реестре;
- правка `.claude/`, `.mcp.json`, `.vscode/tasks.json` или workflow без объяснения, кто и зачем её сделал.
