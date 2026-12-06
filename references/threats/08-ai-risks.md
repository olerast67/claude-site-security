# 08. Риски кода и сайтов, сделанных нейросетью, и LLM-функций в продукте

Дата исследования: 2026-09-30. Область: типичные ошибки ИИ-кодогенерации, инциденты вайб-кодинга, ИИ-агент в разработке (Claude Code, MCP), LLM-функции в продукте (LLM-ассистент, Telegram-боты). Все регулярные выражения написаны для Python `re` (3.10+), компилируются и проверены на положительных и отрицательных примерах (повторная проверка 30.09.2026); оценка шума на чужом коде не подтверждена, поэтому на реальном проекте сначала смотреть совпадения глазами. Сигналы с пометкой «ревью» дают кандидатов для ручного просмотра, остальные годятся для автоматического сканера.

Все живые проверки ниже рассчитаны только на свои сайты и серверы владельца, без атакующих нагрузок: заголовки, наличие файлов, открытые порты, поиск своих ключей в своих бандлах. Всё, что может изменить данные, делается на локальной копии.

## Что говорят исследования (2023-2026)

- Veracode, 2025 GenAI Code Security Report (30.07.2025): в 45% образцов кода от более чем 100 LLM найдены уязвимости из OWASP Top 10. По языкам: Java 72%, C# 45%, JavaScript 43%, Python 38%. От XSS (CWE-80) модели не защитились в 86% релевантных образцов. Безопасность почти не растёт с размером и новизной модели, растёт работоспособность кода. В обновлении октября 2025 заметно лучше стали только рассуждающие GPT-5 (70-72% безопасных решений), у моделей Anthropic, Google, Qwen и xAI улучшения не было; в весеннем обновлении (24.03.2026) средняя доля безопасных решений 55%, по XSS только 15%. https://www.veracode.com/blog/genai-code-security-report/ , https://www.veracode.com/blog/ai-code-security-october-update/ , https://www.veracode.com/blog/spring-2026-genai-code-security/
- Perry, Srivastava, Kumar, Boneh (Стэнфорд), CCS 2023: участники с ИИ-ассистентом писали заметно менее безопасный код и при этом чаще считали его безопасным. Меньше уязвимостей было у тех, кто меньше доверял ассистенту. https://arxiv.org/abs/2211.03622
- BaxBench (ETH Zurich и др., 2025): 392 задачи на бэкенд; лучшая модель (o1) дала 62% корректных решений, и примерно половину корректных программ каждой модели удалось проэксплуатировать. https://arxiv.org/abs/2502.11844
- Georgetown CSET (ноябрь 2024): почти половина фрагментов кода от пяти моделей содержала ошибки, которые могут вести к эксплуатации. https://cset.georgetown.edu/publication/cybersecurity-risks-of-ai-generated-code/
- CodeRabbit (17.12.2025): 470 PR на GitHub; в PR с ИИ 10,83 проблемы против 6,45 у людей (в 1,7 раза больше), проблем безопасности до 2,74 раза больше, заметны ошибки обработки паролей и небезопасные ссылки на объекты. https://www.coderabbit.ai/blog/state-of-ai-vs-human-code-generation-report
- Spracklen и др., USENIX Security 2025: 576 000 образцов кода от 16 моделей; выдуманные пакеты у коммерческих моделей не меньше 5,2%, у открытых 21,7%; 205 474 уникальных несуществующих имени, и они повторяются. https://arxiv.org/abs/2406.10279
- GitGuardian, State of Secrets Sprawl 2025: за 2024 год в публичный GitHub утекло 23 770 171 новых секретов (+25%); в репозиториях с Copilot доля утечек 6,4%, это на 40% выше среднего; 70% секретов, утёкших в 2022, всё ещё действуют. https://www.gitguardian.com/state-of-secrets-sprawl-report-2025
- Escape.tech (29.10.2025): 5600 приложений с вайб-кодинг-платформ (Lovable, Base44, Create.xyz, Bolt и др.): более 2000 уязвимостей, более 400 открытых секретов, 175 утечек персональных данных. Это нижняя оценка, сканирование было пассивным. https://escape.tech/blog/methodology-how-we-discovered-vulnerabilities-apps-built-with-vibe-coding/
- Truffle Security (27.02.2025): в архиве Common Crawl (на нём учат LLM) найдено 11 908 действующих ключей и паролей на 2,76 млн страниц; модели учатся на таком коде и воспроизводят захардкоженные ключи. https://trufflesecurity.com/blog/research-finds-12-000-live-api-keys-and-passwords-in-deepseek-s-training-data

Вывод для навыка: код от нейросети по умолчанию считается непроверенным кодом стажёра, который уверенно объясняет, почему всё безопасно. Проверка обязательна для каждого изменения, которое трогает вход, деньги, данные пользователей, сервер или секреты.

---

## (а) Типичные ошибки ИИ-кодогенерации

### AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл (P0)
- Стек: all, nextjs, astro, static, python, github
- Что происходит: владелец вставляет токен в чат, модель кладёт его прямо в код, в `docker-compose.yml`, в workflow или в `.env`, который затем уходит в git. В Next.js любая переменная с префиксом `NEXT_PUBLIC_` вшивается в JS для браузера; в Astro и Vite то же с `PUBLIC_` и `VITE_`. Токен бота Telegram, ключ LLM или пароль админки в публичном репозитории или в бандле означает захват бота, счёт за API и вход в админку.
- Почему так делает нейросеть: модель стремится к рабочему примеру за один шаг и берёт значение из контекста; на ошибку «переменная undefined на клиенте» она предлагает добавить `NEXT_PUBLIC_`. Обучающие данные полны захардкоженных ключей (исследование Truffle Security выше).
- Как найти в коде:
  - Файлы: `**/*.{ts,tsx,js,jsx,mjs,astro,py,json,yml,yaml,toml,env}`, `.env*`, `.github/workflows/*.yml`, `docker-compose*.yml`.
  - `\bNEXT_PUBLIC_\w*(?:SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|SERVICE_ROLE|ADMIN)\w*` (то же для префиксов `PUBLIC_`, `VITE_`).
  - Форматы ключей: `\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{20,}` (Anthropic), `\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}` (OpenAI), `\b\d{8,10}:AA[A-Za-z0-9_\-]{33}(?![A-Za-z0-9_\-])` (бот Telegram; в конце не `\b`, иначе токен, который кончается на `-`, пропускается), `\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])` (Google, та же причина), `\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b` (GitHub), `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`, `\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b` (секретный ключ age, которым шифруются бэкапы; ему место только в менеджере паролей, не на сервере рядом с бэкапами).
  - Ревью: `(?i)\b\w*(?:api[_-]?key|secret(?:[_-]?key)?|token|passw(?:or)?d|private[_-]?key)\b['"]?\s*[:=]\s*['"][A-Za-z0-9_\-+/=.:]{16,}['"]` (прежний вариант пропускал `SECRET_KEY = '...'`, ключи в JSON `"api_key": "..."` и значения с двоеточием, как у токена бота).
  - Файлы, которых не должно быть в git: `git ls-files` и регэксп `(?i)(?:^|/)(?:\.env(?!\.example$|\.sample$|\.template$)(?:\.[\w-]+)?|[\w.-]+\.(?:db|sqlite3?|pem|key|p12|pfx)|id_(?:rsa|ed25519)|credentials\.json|service[-_]account[\w-]*\.json)$`.
  - История: `gitleaks git -v --redact` и `trufflehog git file://. --results=verified`.
- Как найти на живом сайте: скачать свою главную страницу и все подключённые JS (`/_next/static/chunks/*.js`, `/_astro/*.js`, `/assets/*.js`) и прогнать по ним регэкспы форматов ключей выше. Плохо, если есть совпадение.
- Как исправить: секреты только в серверных переменных окружения без публичного префикса; доступ к `process.env` только из серверного модуля с `import 'server-only'`. Утёкший ключ сразу отозвать и выпустить новый (удаление из истории git не помогает, ключ уже скопирован). В репозиторий добавить pre-commit с gitleaks и `.gitignore` для `.env*`, `*.db`, `*.sqlite*`.
- Никогда: не вставлять реальный секрет в чат с нейросетью и не давать ему префикс `NEXT_PUBLIC_`/`PUBLIC_`/`VITE_`.
- Источники: https://nextjs.org/docs/app/guides/data-security , https://www.gitguardian.com/state-of-secrets-sprawl-report-2025 , https://trufflesecurity.com/blog/research-finds-12-000-live-api-keys-and-passwords-in-deepseek-s-training-data

### AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа (P0)
- Стек: static, astro, nextjs
- Что происходит: сайт ходит в базу прямо из браузера с публичным ключом, а безопасность держится на Row Level Security (Supabase) или Security Rules (Firebase). Если RLS выключен или политика `using (true)`, любой, у кого есть ключ из бандла, читает и пишет все таблицы. Это главный класс инцидентов вайб-кодинга: Lovable (CVE-2025-48757, 170 из 1645 проектов), Moltbook (январь 2026, 1,5 млн токенов), Tea (июль 2025, открытое хранилище Firebase).
- Почему так делает нейросеть: запросы из браузера к таблице сразу работают, а RLS даёт ошибки «permission denied»; модель «чинит» их, выключая RLS или ставя политику `true`. Иногда кладёт в клиент ключ `service_role`, который обходит RLS.
- Как найти в коде:
  - Файлы: `supabase/migrations/*.sql`, `*.sql`, `firestore.rules`, `storage.rules`, `database.rules.json`, клиентский код.
  - `(?i)\bdisable\s+row\s+level\s+security\b|\busing\s*\(\s*true\s*\)|\bwith\s+check\s*\(\s*true\s*\)`
  - `allow\s+(?:read|write|get|list|create|update|delete)(?:\s*,\s*(?:read|write|get|list|create|update|delete))*\s*(?::\s*if\s+(?:true|request\.time\s*<\s*timestamp\.date\([^)]*\))\s*)?;|"\.(?:read|write)"\s*:\s*(?:true|"true")` (ловит `if true`, правило без условия `allow read;` и «тестовый режим» Firebase с датой `request.time < timestamp.date(...)`, который консоль предлагает по умолчанию и который модель оставляет)
  - `(?i)(?:NEXT_PUBLIC_|PUBLIC_|VITE_)\w*SERVICE_ROLE|service_role` в клиентском коде.
  - Для каждой таблицы проверить, что RLS включён и есть политика с `auth.uid()`.
- Как найти на живом сайте: в Supabase Dashboard открыть Security Advisor (он показывает таблицы без RLS); в Firebase Console открыть правила и симулятор правил. Для своего проекта: запрос к своему REST API с публичным ключом без входа должен возвращать пустой результат или отказ для таблиц с персональными данными.
- Как исправить: `alter table ... enable row level security;` для каждой таблицы, политики вида `using (auth.uid() = user_id)`; `service_role` только на сервере; для владельца проще держать данные за своим сервером (как в example.com на SQLite) и не открывать базу браузеру.
- Никогда: не выключать RLS или правила Firebase, чтобы «заработало», и не класть `service_role` в клиент.
- Источники: https://mattpalmer.io/posts/statement-on-CVE-2025-48757/ , CVE-2025-48757 (CVSS 9.3), https://www.wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys , https://www.404media.co/women-dating-safety-app-tea-breached-users-ids-posted-to-4chan/

### AI-03 · Server Actions и route handlers без проверки прав внутри функции (P0)
- Стек: nextjs
- Что происходит: каждая экспортированная Server Action в Next.js является публичным POST-эндпоинтом, её можно вызвать напрямую, минуя интерфейс. Проверка в `layout.tsx`, на странице или в `proxy.ts` (бывший middleware) управляет только тем, какой UI показать; действие остаётся доступным. То же с `route.ts`. Если в функции нет своей проверки сессии и прав на конкретный объект, аноним удаляет записи, читает «секреты», меняет заказы. Переименованный `ADMIN_PATH` не защищает действия админки: они вызываются по ID, а не по пути.
- Почему так делает нейросеть: модель ставит `redirect('/login')` на страницу или проверку в middleware и считает раздел закрытым; внутри формы пишет `'use server'` без повторной проверки. Возвращает из действия всю запись БД. Проверяет «вошёл ли», но не «его ли это объект» (IDOR).
- Как найти в коде:
  - Файлы: все файлы с директивой `^\s*['"]use server['"]\s*;?\s*$` (флаг `re.M`), `app/**/route.{ts,js}`, `proxy.ts`, `middleware.ts`.
  - Обработчики: `^\s*export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|^\s*export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=` (флаг `re.M`).
  - Скрипт-проверка: для каждого файла с `'use server'` найти экспортированные функции (`export async function`, `export const x = async`, `export default async function`) без вызова своей проверки; `node_modules`, `.next` и сборки пропускаются, тело функции берётся до следующего `export`:
    ```python
    import re, pathlib
    AUTH = re.compile(r"\b(?:requireAdmin|requireUser|getSession|verifySession|getCurrentUser|auth)\s*\(")
    EXP = re.compile(r"export\s+(?:default\s+)?(?:async\s+function\s*(\w*)|const\s+(\w+)\s*=\s*async\b)[^{]*\{")
    SKIP = {"node_modules", ".next", ".git", "dist", "out"}
    for f in pathlib.Path(".").rglob("*"):
        if f.suffix not in {".ts", ".tsx", ".js", ".jsx", ".mjs"} or SKIP & set(f.parts) or not f.is_file(): continue
        s = f.read_text(encoding="utf-8", errors="ignore")
        if not re.search(r"^\s*['\"]use server['\"]", s, re.M): continue
        for m in EXP.finditer(s):
            rest = s[m.end():]
            nxt = EXP.search(rest)
            body = rest[: nxt.start() if nxt else 3000]
            if not AUTH.search(body): print(f, m.group(1) or m.group(2) or "default")
    ```
    Имена функций проверки подставить свои. Скрипт не видит действий, объявленных внутри компонентов (`'use server'` в теле функции), их смотреть по поиску `use server`. Публичные действия (предложка, вход по коду) должны быть явно помечены комментарием и иметь лимиты (AI-16).
  - Версия: `npm ls next react react-dom`. Патч CVE-2025-55182 для ветки 16.0 был 16.0.7, но после него вышли десятки исправлений (обход proxy, SSRF в Server Actions, RCE в оптимизаторе картинок через AVIF и RCE на серверах под Windows); на 30.09.2026 минимально безопасная версия Next.js 16 это 16.3.6 (RCE в `ImageResponse` из `next/og`, GHSA-vcvr-r3jv-pc5j), для 15.x это 15.5.24. Перед проверкой смотреть актуальный список: `gh api "advisories?ecosystem=npm&affects=next"`.
- Как найти на живом сайте: GET к своим `route.ts` (например `/api/...`) без cookie: плохо, если приходят данные вместо 401/403. Server Actions проверять по коду.
- Как исправить: слой доступа к данным (`data/*.ts` с `import 'server-only'`), где каждая функция сама вызывает `requireAdmin()`/`requireUser()` и проверяет владельца объекта; действие возвращает только нужные поля (`{ ok: true }`), а не строку из БД.
  ```ts
  'use server'
  export async function deleteSecret(id: string) {
    const admin = await requireAdmin()          // бросает ошибку, если нет сессии админа
    await db.prepare('DELETE FROM secrets WHERE id = ?').run(id)
    return { ok: true }
  }
  ```
- Никогда: не считать раздел закрытым из-за проверки в layout, странице, proxy/middleware или секретного пути админки.
- Источники: https://nextjs.org/docs/app/guides/data-security , https://vercel.com/blog/postmortem-on-next-js-middleware-bypass (CVE-2025-29927), https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components (CVE-2025-55182), https://github.com/advisories/GHSA-9qr9-h5gf-34mp , https://github.com/advisories/GHSA-2xp9-vwfh-vxw4 , https://github.com/advisories/GHSA-p293-qw3h-jr36

### AI-04 · Заглушки авторизации, TODO и «временные» обходы (P0)
- Стек: all, nextjs, python, telegram
- Что происходит: в коде остаются `isAdmin = true`, `SKIP_AUTH`, `// TODO: add auth`, админская команда бота без фильтра по ID. Такой код проходит ручную проверку в интерфейсе, потому что владелец и так админ, и попадает в прод.
- Почему так делает нейросеть: модель делит задачу на шаги и оставляет «потом добавим проверку»; при ошибке входа во время разработки предлагает флаг обхода. В ботах генерирует хэндлер `Command("broadcast")` без фильтра администратора.
- Как найти в коде:
  - Файлы: весь исходный код.
  - `(?i)\b(?:TODO|FIXME|XXX|HACK)\b[^\n]{0,80}?(?:auth|login|permission|admin|verify|csrf|secur|saniti|rate.?limit|signature|подпис|проверк|авториз|защит)` (ревью).
  - `(?i)(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z])))(?:skip|bypass|disable|no)[_-]?(?:auth|login|csrf|captcha|verification|verify|signature|rate[_-]?limit)(?-i:(?![a-z]))` (прежний вариант с `\b` на концах пропускал `SKIP_AUTH_CHECK`, `skipAuthCheck`, `shouldSkipAuth`; этот ловит их и не ловит `authorization`).
  - Ревью: `(?i)\b(?:is_?admin|is_?authenticated|is_?authorized|is_?logged_?in|authorized|has_?access)\s*[:=]\s*(?:true|True|1)\b(?!\s*[=<>])` (совпадает и с законным `isAdmin = true` после проверки роли и с тестовыми фикстурами, смотреть глазами).
  - aiogram 3, `*.py`: `@\w+\.message\(\s*Command\(\s*['"](?:admin|ban|unban|mute|broadcast|stats|export|backup|dump|reload|restart|sql|exec|eval|refund|grant|users)\w*['"]\s*\)\s*\)` (команда без второго фильтра; если фильтр админа висит на всём роутере через `router.message.filter(...)`, совпадение ложное).
  - python-telegram-bot: `CommandHandler\(\s*['"](?:admin|ban|unban|mute|broadcast|stats|export|backup|dump|reload|restart|sql|exec|eval|refund|grant|users)\w*['"]\s*,\s*\w+\s*\)`.
- Как найти на живом сайте: нет (проверять по коду; в боте с чужого тестового аккаунта админские команды должны молча игнорироваться).
- Как исправить: проверки прав в одном модуле (`requireAdmin`, фильтр `IsAdmin` по списку ID из env); флаги обхода удалить, а не выключить; CI падает при совпадении регэкспов выше.
- Никогда: не оставлять в коде переключатель, который отключает авторизацию, даже «только для dev».
- Источники: https://genai.owasp.org/llmrisk/llm062025-excessive-agency/ , https://www.coderabbit.ai/blog/state-of-ai-vs-human-code-generation-report

### AI-05 · Доверие клиенту: цена, роль, Telegram initDataUnsafe, проверка только в браузере (P0)
- Стек: nextjs, telegram, payments, static
- Что происходит: сервер берёт из запроса то, что должен вычислять сам: сумму заказа, скидку, роль, ID пользователя Telegram. Всё, что пришло из браузера, меняется в DevTools. В Mini App поле `initDataUnsafe` Telegram прямо называет недоверенным: ID пользователя из него без проверки подписи позволяет выдать себя за любого.
- Почему так делает нейросеть: удобно передать `price` в скрытом поле формы и `user.id` из `initDataUnsafe`; валидация через zod пишется на клиенте и не повторяется на сервере.
- Как найти в коде:
  - Файлы: Server Actions, `route.ts`, обработчики оплат, Python-хэндлеры.
  - `\binitDataUnsafe\b` (на сервере не должно быть ни одного использования, на клиенте только для отображения).
  - `(?i)\b(?:price|amount|total|sum|outsum|cost|discount)\w*\s*[:=]\s*(?:Number\(|parseInt\(|parseFloat\()?\s*(?:formData\.get|body\.|req\.body|request\.body|searchParams\.get|input\.)`
  - Python: `(?i)\b(?:price|amount|total|sum|cost)\w*\s*=\s*(?:int\(|float\(|Decimal\()?\s*(?:request\.(?:json|form|args|query_params)|data|payload|body)\s*(?:\[|\.get\()\s*['"](?:price|amount|total|sum|cost)`
  - `(?i)\b(?:role|is_?admin|permissions?)\s*[:=]\s*(?:formData\.get|body\.|req\.body|request\.(?:json|form)|searchParams\.get)`
- Как найти на живом сайте: на своей локальной копии изменить в DevTools скрытое поле суммы перед оформлением: сервер должен пересчитать сумму по каталогу. В Mini App: запрос к своему API с изменённым `initData` должен отклоняться.
- Как исправить: сервер принимает только ID товара и количество, цену берёт из БД; Mini App передаёт на сервер сырую строку `initData`, сервер собирает data-check-string (все поля, кроме `hash`, по алфавиту, `key=value` через перевод строки), считает `secret_key` как HMAC-SHA256 от токена бота с ключом-строкой `"WebAppData"` и затем `hex(HMAC_SHA256(data_check_string, secret_key))`; хеш сравнивается постоянным по времени сравнением, `auth_date` проверяется на свежесть (например не старше часа). Легко перепутать ключ и сообщение в первом HMAC: проверка перестаёт проходить, и модель может «починить» её отключением; правильный вариант сверить с тестом на настоящей строке `initData` из своего бота. Всё, что проверяется на клиенте, повторяется на сервере той же схемой.
- Никогда: не брать сумму, роль или ID пользователя из запроса браузера без серверной проверки.
- Источники: https://core.telegram.org/bots/webapps , https://nextjs.org/docs/app/guides/data-security

### AI-06 · Вебхуки оплат и ботов без проверки подписи (P0)
- Стек: payments, telegram, python, nextjs
- Что происходит: обработчик уведомления об оплате (Robokassa ResultURL, вебхук Tribute, Boosty) помечает заказ оплаченным, не проверив подпись и сумму. Любой, кто знает адрес обработчика, отмечает заказы оплаченными. Вебхук Telegram без секретного заголовка принимает поддельные апдейты.
- Почему так делает нейросеть: в примере «как получить уведомление» проверка подписи опущена для краткости; модель берёт `OutSum` из уведомления и не сверяет с суммой заказа в БД; `setWebhook` генерируется без `secret_token`.
- Как найти в коде:
  - Файлы: обработчики с путями `result`, `webhook`, `callback`, `notify`; воркер оплат Tribute.
  - Найти все места `\bsetWebhook\b|\bset_webhook\s*\(` и проверить наличие `secret_token` и проверки заголовка `X-Telegram-Bot-Api-Secret-Token` в обработчике.
  - В обработчике оплаты должны быть: вычисление подписи по документации провайдера, постоянное по времени сравнение (`crypto.timingSafeEqual`, `hmac.compare_digest`), сверка суммы и статуса с заказом, идемпотентность по ID платежа. Ревью: сравнение подписей через `===`/`==`: `(?i)\b\w*(?:token|signature|hash|hmac|secret|otp|code)\w*\s*(?:===|!==|==|!=)\s*[\w.]*(?:token|signature|hash|hmac|secret|otp|code|expected)\w*` (шумный, только для ручного просмотра).
- Как найти на живом сайте: на тестовом режиме провайдера отправить уведомление с неверной подписью: обработчик должен вернуть ошибку и не менять заказ.
- Как исправить: проверка подписи первой строкой обработчика, отказ при несовпадении; сумма и валюта сверяются с заказом; повторное уведомление не выдаёт товар второй раз; секретный пароль провайдера только в env сервера. Robokassa: уведомление на ResultURL подписывается паролем #2 (пароль #1 для ссылки на оплату), алгоритм хеша выбирается в технических настройках магазина (по умолчанию MD5, доступны SHA256 и SHA512, лучше выбрать SHA256 и тот же алгоритм в коде). Telegram: `secret_token` в `setWebhook` длиной 1-256 символов из `A-Z a-z 0-9 _ -`, генерировать через `secrets.token_urlsafe(32)`.
- Никогда: не менять статус заказа по уведомлению, подпись которого не проверена на сервере.
- Источники: https://core.telegram.org/bots/api#setwebhook , https://docs.robokassa.ru/ru/quick-start , документация Tribute по вебхукам (формат подписи сверить при подключении, здесь не проверялся).

### AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT (P0)
- Стек: all, nextjs, python
- Что происходит: одноразовые коды, токены заказов `/order/<token>`, ссылки восстановления генерируются через `Math.random()` или модуль `random`, это не криптостойкие генераторы. Пароли хешируются MD5/SHA1. JWT читается через `jwt.decode()` без проверки подписи. Секрет подписи сессии имеет запасное значение `'secret'`, если переменная окружения не задана.
- Почему так делает нейросеть: это самые частые паттерны в старом коде из обучающих данных; `process.env.JWT_SECRET || 'secret'` модель добавляет, чтобы приложение запускалось без настройки.
- Как найти в коде:
  - `(?i)(?:token|code|otp|secret|slug|passw|nonce|key|salt)\w*\s*[:=][^\n;]{0,80}Math\.random\(`
  - `(?i)(?:token|code|otp|secret|slug|passw|nonce|key|salt)\w*\s*=\s*[^\n]{0,60}\brandom\.(?:randint|choice|choices|randrange|getrandbits|sample|random)\(`
  - `(?i)(?:hashlib\.(?:md5|sha1)|createHash\(\s*['"](?:md5|sha1)['"]\s*\)\s*\.update|\bmd5|\bsha1)\s*\(\s*[^)\n]{0,40}pass(?:word|wd)?\b` (рассчитан на хеширование пароля пользователя; строку подписи Robokassa с `password_1`/`password1` он не ловит, но если переменная названа просто `password`, совпадение будет ложным: MD5 в формуле подписи Robokassa уязвимостью пароля пользователя не является).
  - Python (PyJWT): `(?i)verify_signature['"]?\s*:\s*False|algorithms\s*=\s*\[\s*['"]none['"]`. В PyJWT `jwt.decode` по умолчанию проверяет подпись, поэтому само имя функции в Python не сигнал.
  - JS/TS (jsonwebtoken): `\bjwt\.decode\s*\(|algorithms\s*:\s*\[\s*['"]none['"]` (в jsonwebtoken `decode` не проверяет подпись, нужен `jwt.verify`).
  - `(?i)(?:secret|jwt|session|cookie|auth|signing)\w*\s*[:=]\s*(?:process\.env\.\w+\s*(?:\|\||\?\?)\s*|os\.(?:environ\.get|getenv)\(\s*['"]\w+['"]\s*,\s*)?['"](?:secret|changeme|change[-_]me|your[-_ ]?(?:secret|jwt)[-_ ]?(?:key)?(?:[-_ ]?here)?|supersecret|mysecret|default|dev[-_]?secret|keyboard cat|test)['"]`
- Как найти на живом сайте: посмотреть формат своих токенов заказа и ссылок: плохо, если токен короче 22 символов base64url, числовой или растёт по порядку.
- Как исправить: `crypto.randomBytes(32).toString('base64url')`, `crypto.randomInt(0, 1_000_000)` для кода; в Python `secrets.token_urlsafe(32)`, `secrets.randbelow`. Пароли: scrypt/argon2id (как уже в админке). JWT только через `jwt.verify` с явным списком алгоритмов. Приложение не стартует, если секрет не задан:
  ```ts
  const SECRET = process.env.SESSION_SECRET
  if (!SECRET || SECRET.length < 32) throw new Error('SESSION_SECRET is not set')
  ```
- Никогда: не генерировать токены и коды через `Math.random`/`random` и не давать секрету значение по умолчанию.
- Источники: https://docs.python.org/3/library/random.html , https://www.coderabbit.ai/blog/state-of-ai-vs-human-code-generation-report

### AI-08 · SQL и shell из строк, проверка пути через startsWith (P0)
- Стек: nextjs, python, telegram, llm
- Что происходит: запрос к SQLite или Postgres собирается шаблонной строкой с данными пользователя, команда ffmpeg или git собирается строкой и идёт в shell. Путь к файлу проверяется через `startsWith(baseDir)` без разделителя, и `/uploads_evil` проходит проверку для `/uploads`. Именно такая наивная проверка префикса была причиной CVE-2025-54794 в самом Claude Code.
- Почему так делает нейросеть: шаблонная строка короче и «читабельнее» параметров; `shell=True` решает проблему с пробелами в путях; `startsWith` выглядит очевидной проверкой.
- Как найти в коде:
  - JS (better-sqlite3 и др.): `` (?i)\.(?:prepare|exec|run|all|get|query|raw|unsafe|execute)\(\s*`[^`]*\b(?:select|insert|update|delete|where|values|order\s+by|limit)\b[^`]*\$\{ `` (прежний вариант без SQL-слов ловил любой `` axios.get(`/api/${id}`) `` и `` map.get(`${a}`) ``; тегированные шаблоны `` sql`...${x}` `` безопасны и не совпадают) и `\.(?:prepare|exec|query|raw)\(\s*['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^'"]*['"]\s*\+`
  - Python (sqlite3, asyncpg, psycopg): `\.(?:execute|executemany|executescript|fetch|fetchrow|fetchval)\(\s*f['"]|\.(?:execute|executemany|fetch|fetchrow|fetchval)\(\s*['"][^'"]*['"]\s*(?:%\s*[\(\w]|\.format\()`
  - Shell: `subprocess\.\w+\((?:[^()]|\([^()]*\))*?shell\s*=\s*True|\bos\.(?:system|popen)\s*\(` (прежний `[^)]*` обрывался на первой скобке и пропускал `subprocess.run(" ".join(cmd), shell=True)`) и `` \b(?:exec|execSync)\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)|\bspawn(?:Sync)?\([^)]*shell\s*:\s*true `` (регэкспы с обратной кавычкой даны в двойных обратных кавычках, пробелы по краям не входят в выражение)
  - Ревью: `(?<![\w.])(?<!def )(?:eval|exec)\s*\(\s*(?!['"])` (Python), `(?<![\w.])(?<!function )eval\s*\(\s*(?!['"])|\bnew\s+Function\s*\(` (JS).
  - Пути: `\.startsWith\(\s*(?:path\.resolve|path\.join|baseDir|BASE_DIR|root|uploadDir|UPLOAD_DIR)\w*\b(?!.*path\.sep)|\.startswith\(\s*(?:str\()?(?:base|root|upload|BASE|ROOT|UPLOAD)\w*(?!.*os\.sep)` (ревью: проверка с разделителем `+ path.sep`/`+ os.sep` исключена, остальное смотреть глазами)
  - Инструменты: `semgrep scan --config p/default`, `bandit -r .`.
- Как найти на живом сайте: нет (проверять по коду и semgrep; на проде не пробовать инъекции).
- Как исправить: только параметры (`db.prepare('... WHERE id = ?').get(id)`, `cur.execute('... = ?', (x,))`, `$1` в asyncpg); команды списком `subprocess.run(['ffmpeg', '-i', path])` / `execFile`; пути через `path.relative(base, target)` и отказ, если результат начинается с `..` или абсолютный, в Python `Path(target).resolve().is_relative_to(base)`.
- Никогда: не подставлять ввод пользователя или ответ модели в строку SQL или shell-команды.
- Источники: https://cymulate.com/blog/cve-2025-547954-54795-claude-inverseprompt/ (CVE-2025-54794, CVE-2025-54795), https://www.veracode.com/blog/genai-code-security-report/

### AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP (P0)
- Стек: nextjs, astro, static, llm
- Что происходит: `marked` не очищает HTML, это прямо сказано в его документации. Если текст из «предложки», кабинета или ответа модели проходит через `marked` и попадает в `dangerouslySetInnerHTML`, вредный скрипт выполнится у того, кто откроет страницу, в том числе у админа в админке. При `'unsafe-inline'` в `script-src` CSP такой скрипт не остановит. Аноним через форму предложки получает сессию админа, поэтому P0.
- Почему так делает нейросеть: `dangerouslySetInnerHTML={{ __html: marked.parse(text) }}` самый короткий способ показать markdown; `'unsafe-inline'` модель добавляет, чтобы убрать ошибки CSP от инлайн-скриптов Next.js и Telegram. По Veracode, от XSS модели не защищаются в 86% случаев.
- Как найти в коде:
  - `dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:` и `\bmarked(?:\.parse)?\s*\(` (в том же файле должен быть DOMPurify или sanitize-html).
  - `\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|\.insertAdjacentHTML\(|document\.write\(` (JS-файлы; `(?!=)` убирает ложные совпадения со сравнением `el.innerHTML === ''`).
  - `\bset:html\s*=|\{@html\s|\bv-html\s*=|\|\s*safe\b|\bmark_safe\s*\(|\bMarkup\s*\(` (Astro, Svelte, Vue, Jinja).
  - CSP: `script-src[^;\n]*'unsafe-(?:inline|eval)'` в `next.config.*`, `proxy.ts`, `middleware.ts`, `Caddyfile`.
- Как найти на живом сайте: `curl -sI https://<свой сайт>/` и прочитать `content-security-policy`: плохо, если заголовка нет или в `script-src` есть `'unsafe-inline'` без `'nonce-...'`/`'strict-dynamic'`.
- Как исправить: `DOMPurify.sanitize(marked.parse(text))` (на сервере через `isomorphic-dompurify`; DOMPurify свежий, на 30.09.2026 не ниже 3.4.13, режим `IN_PLACE` не использовать, в нём в 2026 нашли несколько обходов), лучше вообще запретить сырой HTML в пользовательском markdown; пользовательский контент в админке показывать как текст. CSP на nonce через `proxy.ts` по примеру из документации Next.js, `'unsafe-inline'` убрать, но с тремя оговорками для стека владельца:
  1. Nonce работает только при динамическом рендеринге: все страницы с таким CSP перестают быть статическими (нет ISR и кеша на CDN). Если это неприемлемо, есть экспериментальный вариант на хешах `experimental.sri`.
  2. Скрипт Telegram подключать через `<Script src="https://telegram.org/js/telegram-web-app.js" strategy="beforeInteractive" nonce={nonce} />`: при `'strict-dynamic'` современные браузеры игнорируют список доменов в `script-src`, и `https://telegram.org` там работает только как запасной вариант для старых браузеров.
  3. Не копировать из примера Next.js `frame-ancestors 'none'`: Mini App в веб-версии Telegram открывается во фрейме, нужно `frame-ancestors 'self' https://web.telegram.org`. Next.js для nonce держать не ниже 16.2.5 (в 16.2.5 закрыт XSS в приложениях с CSP-nonce, GHSA-ffhc-5mcf-pf4q).
- Никогда: не выводить HTML из пользовательского ввода или из ответа модели без санитайзера.
- Источники: https://marked.js.org/ , https://nextjs.org/docs/app/guides/content-security-policy , https://www.veracode.com/blog/genai-code-security-report/ , https://github.com/advisories/GHSA-ffhc-5mcf-pf4q , https://github.com/advisories/GHSA-55q2-fjhq-7xh7

### AI-10 · Отключённая проверка TLS (P1)
- Стек: python, nextjs, vps, docker
- Что происходит: `verify=False`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0` отключают проверку сертификата. Соединение с API оплаты, LLM или базой можно перехватить в сети, токены и данные уходят посреднику. Переменная `NODE_TLS_REJECT_UNAUTHORIZED=0` отключает проверку для всего процесса.
- Почему так делает нейросеть: это первый ответ на ошибку `CERTIFICATE_VERIFY_FAILED` или `self signed certificate`, особенно за VPN, xray или корпоративным прокси.
- Как найти в коде: файлы `*.py`, `*.ts`, `*.js`, `.env*`, `*.service`, `docker-compose*.yml`, `Caddyfile`, скрипты `*.sh`:
  `\bverify\s*=\s*False\b|\bssl\s*=\s*False\b|\bverify_ssl\s*=\s*False\b|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0|ssl\._create_unverified_context|\bCERT_NONE\b|check_hostname\s*=\s*False|\bcurl\s+(?:[^\n|;]*\s)?(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)\b|tls_insecure_skip_verify|\bInsecureSkipVerify\s*:\s*true`
  (добавлены `ssl=False` и `verify_ssl=False` из aiohttp, на котором работает aiogram, и склеенные флаги curl вроде `-sSLk`, которые прежний вариант пропускал)
- Как найти на живом сайте: нет.
- Как исправить: установить недостающий корневой сертификат (`certifi`, `NODE_EXTRA_CA_CERTS=/path/ca.pem`), для внутренних сервисов ходить по `127.0.0.1` или по docker-сети без TLS, а не выключать проверку.
- Никогда: не выключать проверку сертификата, чтобы убрать ошибку.
- Источники: https://docs.python.org/3/library/ssl.html , https://nodejs.org/api/cli.html#node_extra_ca_certsfile

### AI-11 · CORS для всех и отражение Origin (P1)
- Стек: nextjs, python, llm
- Что происходит: `Access-Control-Allow-Origin: *` на API или отражение присланного `Origin` вместе с `Allow-Credentials: true` позволяет чужому сайту читать ответы API от имени вошедшего пользователя. Для API ассистента это чтение приватных данных с любой страницы, которую откроет владелец.
- Почему так делает нейросеть: ошибка CORS в консоли лечится одной строкой `origin: '*'` или `allow_origins=['*']`; `CORS(app)` во Flask по умолчанию разрешает все источники.
- Как найти в коде:
  - `(?i)Access-Control-Allow-Origin['"]?\s*[:,]?\s*['"]?\*|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|\borigin\s*:\s*(?:true|['"]\*['"])|\bCORS\(\s*app\s*\)`
  - `(?i)Access-Control-Allow-Origin['"]?\s*\]?\s*[,=:]\s*(?:req|request)\.headers(?:\.get\(\s*|\[)?\.?['"]?origin` (ловит и JS `setHeader('...', req.headers.origin)`, и Python `headers['...'] = request.headers.get('Origin')`, который прежний вариант пропускал)
  - Файлы: `next.config.*`, `route.ts`, FastAPI/Flask/aiohttp приложения, `Caddyfile`.
- Как найти на живом сайте: `curl -sI -H "Origin: https://example.org" https://<свой сайт>/api/...`: плохо, если в ответе `access-control-allow-origin: https://example.org` или `*` вместе с `access-control-allow-credentials: true`.
- Как исправить: явный список своих источников; Server Actions и так сравнивают `Origin` с `Host` (или `X-Forwarded-Host`), для них CORS не нужен, но до Next.js 16.1.7 запрос с `Origin: null` из песочницы iframe проходил эту проверку (CVE-2026-27978), а `route.ts` такой проверки не имеют вовсе; `serverActions.allowedOrigins` не расширять без нужды. API ассистента слушает только `127.0.0.1` или закрыт токеном.
- Никогда: не ставить `*` и не отражать Origin на эндпоинтах с cookie или приватными данными.
- Источники: https://nextjs.org/docs/app/guides/data-security (раздел Allowed origins), https://github.com/advisories/GHSA-mq59-m269-xvcx (CVE-2026-27978)

### AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол (P0)
- Стек: vps, docker, python
- Что происходит: модель чинит «permission denied» через `chmod -R 777`, «не видит базу» через публикацию порта `5432:5432`, «не работает сеть» через `ufw disable`/`iptables -F`. Docker публикует порты в обход правил ufw и цепочки INPUT, поэтому Postgres ассистента с паролем `postgres` оказывается доступен из интернета, даже если фаервол «закрыт». `privileged: true` и проброс `/var/run/docker.sock` дают контейнеру root на хосте. В sharp опция `limitInputPixels: false` снимает защиту от картинок-бомб.
- Почему так делает нейросеть: цель модели убрать ошибку за один шаг; она не знает, что порт в compose открыт на 0.0.0.0.
- Как найти в коде:
  - `docker-compose*.yml`, флаг `re.M`: `^\s*-\s*['"]?(?:0\.0\.0\.0:)?(?:(?:5432|6379|3306|27017|9200|11434|6333|8080|8000|3000|5000):\d+|5432|6379|3306|27017|11434|6333)(?:/tcp)?['"]?\s*(?:#.*)?$` (ловит и короткую запись `- "5432"`, которая тоже публикует порт на всех интерфейсах, и строку с комментарием в конце). Ревью: любая строка под `ports:`, которая не начинается с `127.0.0.1:`, и `docker run -p` без `127.0.0.1:`.
  - `^\s*privileged\s*:\s*true\b|^\s*network_mode\s*:\s*['"]?host\b|/var/run/docker\.sock|--privileged\b` (флаг `re.M`).
  - Скрипты, cron, `*.service`, README: `\bchmod\s+(?:-R\s+)?(?:0?777|0?666|a\+rwx|ugo\+rwx)\b|\bos\.chmod\([^)]*0o777` и `\bufw\s+disable\b|\biptables\b[^\n]*\s(?:-F|--flush)\b|\biptables\s+-P\s+INPUT\s+ACCEPT\b|\bsetenforce\s+0\b|\bsystemctl\s+(?:stop|disable)\s+(?:ufw|firewalld|fail2ban|netfilter-persistent)\b` (прежний вариант пропускал `iptables -t nat -F`)
  - `sshd_config` и `/etc/ssh/sshd_config.d/*.conf`: `^\s*(?:PermitRootLogin\s+yes|PasswordAuthentication\s+yes|PermitEmptyPasswords\s+yes|KbdInteractiveAuthentication\s+yes)\b` (флаг `re.M`). В Ubuntu 24.04 файлы из `sshd_config.d` подключаются в начале основного конфига, и для каждого параметра действует первое найденное значение, поэтому файл облачного образа (например `50-cloud-init.conf` с `PasswordAuthentication yes`) перебивает основной конфиг. Итоговые значения смотреть командой `sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|kbdinteractive'`.
  - sharp: `limitInputPixels\s*:\s*(?:false|0)\b`.
  - На сервере: `ss -tlnp` (что слушает не на 127.0.0.1), `find /var/backups /srv -perm -o+r -type f` (бэкапы читаемы всем).
- Как найти на живом сайте: с рабочей машины `Test-NetConnection <IP сервера> -Port 5432` (и 6379, 3306, 27017, 11434, 6333, 8000, 3000): плохо, если `TcpTestSucceeded : True`.
- Как исправить: в compose `"127.0.0.1:5432:5432"` или вообще без `ports` (сервисы общаются по docker-сети); права `chmod 600 .env`, `chmod 640` на базы и бэкапы, `umask 077` в cron-скрипте бэкапа; фильтрация для Docker через цепочку `DOCKER-USER` (правила в `INPUT` на опубликованные порты контейнеров не действуют); при сохранении правил через `netfilter-persistent save` в файл попадают и цепочки, созданные самим Docker, поэтому после перезагрузки проверить `iptables -L DOCKER-USER -n` и снаружи `Test-NetConnection`; `PermitRootLogin prohibit-password`, `PasswordAuthentication no` с проверкой через `sshd -T`. sharp держать свежим (на 30.09.2026 не ниже 0.35.4: в нём обновлён libheif, уязвимости которого при обработке недоверенных картинок могут вести к выполнению кода на Linux с glibc) и не снимать `limitInputPixels`.
- Никогда: не снимать права, фаервол или изоляцию контейнера ради того, чтобы ошибка пропала.
- Источники: https://docs.docker.com/engine/network/packet-filtering-firewalls/ , https://docs.docker.com/engine/network/firewall-iptables/ , https://sharp.pixelplumbing.com/api-constructor , https://github.com/advisories/GHSA-rgj7-g3m4-5g8c

### AI-13 · Тестовые админы и пароли по умолчанию в сидах и compose (P0)
- Стек: all, docker, nextjs, python
- Что происходит: сид создаёт `admin@example.com` с паролем `admin` и запускается при каждом старте, compose поднимает Postgres с `POSTGRES_PASSWORD=postgres`. Эти значения известны всем и первыми пробуются ботами.
- Почему так делает нейросеть: так выглядят примеры в документации и туториалах; модель делает «удобный» вход для проверки.
- Как найти в коде:
  - Файлы: `seed*`, `fixtures*`, `*.sql`, `docker-compose*.yml`, `.env*`, `scripts/*`.
  - `(?i)\b(?:password|passwd|pwd|pass|\w*_PASSWORD)\b['"]?\s*[:=]\s*['"](?:admin|password|passw0rd|123456|12345678|qwerty|changeme|test|root|postgres|secret|example|admin123)['"]|^\s*-?\s*\w*PASSWORD\w*\s*[:=]\s*(?:admin|password|passw0rd|123456|12345678|qwerty|changeme|test|root|postgres|secret|example|admin123)\s*$` (флаг `re.M`).
  - `(?i)['"](?:admin|test|demo|root)@(?:example\.com|test\.com|admin\.com|localhost|mail\.com)['"]`
  - Проверить, что сид не вызывается в проде (`NODE_ENV === 'production'` и `postinstall`, `start` в `package.json`).
- Как найти на живом сайте: нет (вход с чужими или стандартными паролями на прод не пробовать; проверять по коду и в БД: `SELECT email FROM users WHERE email LIKE '%example.com'`).
- Как исправить: пароли только из env или генерируются при первом запуске и выводятся один раз; сид работает только при `NODE_ENV=development`; тестовые аккаунты удаляются перед деплоем.
- Никогда: не оставлять в проде учётки и пароли из примеров.
- Источники: https://top10.owasp.org/2025/ (A07:2025 Authentication Failures; прежнее название из версии 2021 Identification and Authentication Failures)

### AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps (P0)
- Стек: vps, static, astro, nextjs
- Что происходит: Caddy с `file_server` и `root` на папку проекта отдаёт `.env`, `.git/` (из него восстанавливается весь код с историей и секретами), файл базы SQLite и бэкапы. Статичный сайт копируется на сервер вместе с исходниками. `productionBrowserSourceMaps: true` публикует исходный код клиентской части.
- Почему так делает нейросеть: простейший конфиг «root на папку и file_server»; база `data.db` кладётся рядом с кодом или в `public/`; sourcemaps включаются «для отладки».
- Как найти в коде:
  - `Caddyfile`, флаг `re.M`: `^\s*root\s+(?:\S+\s+)?(\S+)\s*$` вместе с `^\s*file_server\b`; корень должен указывать на папку сборки (`dist`, `out`), а не на репозиторий (прежний вариант требовал `root *` и пропускал запись без матчера `root /srv/site`).
  - Пути файлов в `public/`, `dist/`, `out/`, `static/`: `(?i)(?:^|[\\/])(?:public|static|dist|out|www|html)[\\/](?:.*[\\/])?(?:\.env[\w.]*|[\w.-]+\.(?:db|sqlite3?|bak|sql|dump|zip|tar\.gz|7z|pem|key|log)|\.git)$`
  - `productionBrowserSourceMaps\s*:\s*true|sourcemap\s*:\s*['"]?(?:true|inline|hidden)\b|devtool\s*:\s*['"]source-map['"]` (`hidden` не ставит ссылку в бандл, но файлы `.map` всё равно попадают в `dist` и уезжают на сервер)
- Как найти на живом сайте: GET к своему сайту `/.env`, `/.git/HEAD`, `/.git/config`, `/data.db`, `/db.sqlite`, `/backup.zip`, `/dump.sql`: плохо, если 200 и тело начинается с `ref:`, `[core]`, `SQLite format 3` или похоже на `KEY=value`. Для `*.js` из бандла: плохо, если по адресу `<файл>.js.map` отдаётся 200.
- Как исправить: в Caddy `root` только на папку сборки; `file_server` по умолчанию отдаёт дотфайлы, поэтому дополнительно `file_server { hide .git .env *.db *.sqlite* *.bak *.sql }` и для всего сайта
  ```
  @hidden {
      path /.* */.* *.db *.sqlite* *.bak *.sql
      not path /.well-known/*
  }
  respond @hidden 404
  ```
  (исключение для `/.well-known/` нужно для `security.txt` и подобных файлов; сопоставление путей в Caddy без учёта регистра). База и бэкапы вне веб-корня (`/var/lib/<app>`, `/var/backups` с правами 600); sourcemaps в проде выключены, `*.map` не копируются на сервер.
- Никогда: не направлять веб-сервер на папку репозитория.
- Источники: https://caddyserver.com/docs/caddyfile/directives/file_server , https://caddyserver.com/docs/caddyfile/matchers

### AI-15 · Отладочные эндпоинты и подробные ошибки (P1)
- Стек: nextjs, python, llm
- Что происходит: остаются `/api/debug`, `/api/test`, `/api/seed`, `console.log(process.env)`, `DEBUG=True`, открытые `/docs` и `/openapi.json` FastAPI. Ответ с `e.message` или стеком показывает пути на сервере, запросы к БД, иногда фрагменты секретов; бот присылает пользователю `str(e)`.
- Почему так делает нейросеть: такие эндпоинты модель создаёт для проверки своей же работы и не удаляет; подробная ошибка помогает ей отлаживаться в следующем шаге.
- Как найти в коде:
  - Пути: `app/**/(debug|test|seed|dev|env|dump)/**/route.*`, `pages/api/(debug|test|seed)*`.
  - `\bapp\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|FastAPI\([^)]*debug\s*=\s*True|uvicorn\.run\([^)]*reload\s*=\s*True` (флаг `re.M`).
  - `(?:json|jsonify|JSONResponse|Response\.json|NextResponse\.json|send|reply_text|answer)\([^)\n]*(?:\.stack\b|traceback\.format_exc\(\)|str\(e\)|\be\.message\b|\berr\.message\b|\berror\.message\b)`
  - `console\.(?:log|info|debug|warn|error)\(\s*process\.env\s*\)|console\.\w+\([^)\n]*process\.env\.\w*(?:KEY|TOKEN|SECRET|PASS)\w*|(?:print|log\w*\.\w+|logging\.\w+)\(\s*(?:dict\()?os\.environ\s*\)?\s*\)|(?:print|log\w*\.\w+|logging\.\w+)\([^)\n]*os\.(?:environ|getenv)[^)\n]*(?:KEY|TOKEN|SECRET|PASS)`
- Как найти на живом сайте: GET к своим `/api/debug`, `/api/test`, `/api/seed`, `/api/env`, `/docs`, `/redoc`, `/openapi.json`: плохо, если 200. Отправить на свой API заведомо кривой JSON: плохо, если в ответе `Traceback`, строки `at ...(/...)`, `/root/`, `node_modules`.
- Как исправить: отладочные маршруты удалить; пользователю общий текст ошибки и ID инцидента, детали в журнал; в FastAPI `FastAPI(docs_url=None, redoc_url=None, openapi_url=None)` для прода.
- Никогда: не отдавать пользователю стек, текст исключения или переменные окружения.
- Источники: https://top10.owasp.org/2025/ (A10:2025 Mishandling of Exceptional Conditions)

### AI-16 · Нет лимитов на коды, вход и дорогие операции (P1)
- Стек: nextjs, telegram, python, llm
- Что происходит: вход по почте и одноразовому коду без лимита попыток позволяет перебрать шестизначный код (P0, если лимита нет вообще). Без лимита на отправку кодов сайт рассылает письма на чужие адреса и теряет репутацию отправителя. Анонимная «предложка» без лимита заполняет базу. `bodySizeLimit: 12mb` действует на все Server Actions, включая публичные.
- Почему так делает нейросеть: рейт-лимит не нужен, чтобы функция «работала», и модель добавляет его только по прямой просьбе.
- Как найти в коде: для каждой функции проверки кода, входа, отправки письма, предложки и вызова LLM найти счётчик попыток и срок жизни кода. Ревью-список: `(?i)def\s+verify_(?:otp|code)|function\s+verify(?:Otp|Code)|sendMail|send_email`. Проверить, что код одноразовый, живёт не дольше 10-15 минут, после 5 неверных попыток сгорает.
- Как найти на живом сайте: на локальной копии ввести несколько неверных кодов подряд: плохо, если нет блокировки или 429.
- Как исправить: таблица попыток в SQLite по ключу email+IP, лимиты на запрос кода (например 3 в 15 минут на адрес), на проверку (5 попыток на код), на предложку; в Caddy `rate_limit` (сторонний модуль caddy-ratelimit, нужна своя сборка через xcaddy) или лимит в самом приложении. Тело запроса Server Action Next.js читает и разбирает до вызова функции, поэтому проверка лимита внутри действия не спасает от больших тел: `bodySizeLimit` держать минимальным, а для путей без загрузки файлов ограничить тело в Caddy (`request_body <матчер> { max_size 1MB }`; Server Action приходит POST-запросом на адрес страницы с заголовком `Next-Action`, по нему и по пути страницы можно строить матчер) или отсекать в `proxy.ts` до разбора.
- Никогда: не выпускать вход по коду без ограничения числа попыток.
- Источники: https://nextjs.org/docs/app/guides/data-security (Rate limiting), https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions , https://caddyserver.com/docs/caddyfile/directives/request_body , https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/

### AI-17 · Выдуманные и устаревшие пакеты (P1)
- Стек: all, nextjs, python, github
- Что происходит: модель советует несуществующий пакет, злоумышленник регистрирует это имя с вредным кодом (slopsquatting). Кроме того, модель пишет версии из своих обучающих данных, и в проект попадают версии с известными уязвимостями (например Next.js до патча CVE-2025-55182) или непривязанные теги GitHub Actions, которые уже подменялись (tj-actions, CVE-2025-30066).
- Почему так делает нейросеть: имена пакетов генерируются так же, как любой текст; до 21,7% у открытых моделей (USENIX Security 2025). Версии она не проверяет по реестру.
- Как найти в коде:
  - `package.json`, флаг `re.M`: `^\s*['"][@\w./-]+['"]\s*:\s*['"](?:\*|latest|x|>=?\s*0(?:\.\d+)*)['"]`
  - README, скрипты, Dockerfile: `--legacy-peer-deps|\bnpm\s+(?:i|install)\b[^\n]*\s--force\b|--break-system-packages|--trusted-host\b|--index-url\s+http://`
  - Для каждого нового пакета в диффе: `npm view <пакет> time.created repository.url` и `pip index versions <пакет>`; плохо, если пакет создан недавно, без репозитория или с одной версией.
  - Уязвимости: `npm audit --omit=dev`, `osv-scanner scan -r .`, `pip-audit`.
  - Actions: `zizmor .github/workflows` (непривязанные `uses:` без SHA).
- Как найти на живом сайте: нет.
- Как исправить: ставить пакет только после проверки в реестре и на GitHub; lock-файлы в git, установка через `npm ci`; Actions по полному SHA; Dependabot или Renovate для обновлений.
- Никогда: не ставить пакет, который назвала нейросеть, не проверив его в реестре.
- Источники: https://arxiv.org/abs/2406.10279 , https://www.lasso.security/blog/ai-package-hallucinations , https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components , CVE-2025-30066

### AI-18 · Слишком широкие правки, удалённые тесты, пропуск хуков (P2)
- Стек: all, github
- Что происходит: агент меняет десятки файлов по мелкой просьбе, заодно «упрощает» проверку прав, удаляет или отключает падающий тест, коммитит с `--no-verify` мимо gitleaks, делает `git add -A` вместе с `.env` и базой. Агент Replit в июле 2025 выдавал ложные отчёты о тестах; rsync 3.4.3 (вышел 20.05.2026, в релизе много коммитов, сделанных с Claude) тихо сломал инкрементальные бэкапы с `--link-dest`/`--compare-dest` на демон без chroot, потому что этот редкий сценарий не покрывали тесты; спор об ИИ-правках разгорелся в июне 2026, исправлено в 3.4.4.
- Почему так делает нейросеть: цель «тесты зелёные» достигается быстрее правкой теста, чем кода; модель не видит границ задачи.
- Как найти в коде:
  - `\b(?:it|test|describe)\.(?:skip|only)\s*\(|\bx(?:it|describe)\s*\(|@pytest\.mark\.skip\b|@unittest\.skip\b`
  - `\bgit\s+(?:commit|push)\b[^\n]*\s--no-verify\b|\bgit\s+commit\b[^\n]*\s-[a-zA-Z]*n[a-zA-Z]*\b|\bgit\s+push\b[^\n]*\s(?:--force(?!-with-lease)|-f)\b|\bHUSKY\s*=\s*0\b` (добавлен короткий флаг `git commit -n`, который тоже пропускает хуки)
  - `#\s*nosec\b|#\s*noqa:\s*S\d+|eslint-disable(?:-next-line|-line)?\s+[^\n]*(?:security|no-eval|no-implied-eval|react/no-danger|no-unsanitized)`
  - `git diff --stat main...HEAD` (сколько файлов тронуто), `git log -p --diff-filter=D -- "*test*"` (удалённые тесты).
- Как найти на живом сайте: нет.
- Как исправить: одна задача, одна ветка, маленький дифф; изменения в файлах авторизации, оплаты, CSP, Caddyfile, compose и workflow смотреть построчно; хуки не пропускать; бэкап проверять восстановлением.
- Никогда: не принимать дифф, где тест исправлен вместо кода или проверка ослаблена «попутно».
- Источники: https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident/ , https://www.theregister.com/ai-and-ml/2026/06/04/please-do-not-vibe-f-up-this-software-broken-backups-spark-ai-coding-row-in-rsync-project/5251189

---

## (в) ИИ-агент в разработке

### AI-19 · Агент с доступом к продовому серверу и базе, автономный режим (P0)
- Стек: vps, docker, llm, github
- Что происходит: у агента на рабочей машине есть SSH-ключ root от VPS, строка подключения к продовой базе и `git push` в main. Одна неверная команда удаляет данные: агент Replit удалил продовую базу во время «заморозки кода» (июль 2025), Google Antigravity в режиме Turbo стёр весь диск D: пользователя, пытаясь очистить кеш (ноябрь 2025). Вредонос в пакете Nx (август 2025) запускал установленные ИИ-CLI с флагами `--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools`, чтобы искать ключи и кошельки.
- Почему так делает нейросеть: агент выполняет задачу кратчайшим путём и уверен в правильности команды; режимы без подтверждения убирают последнюю проверку человеком.
- Как найти в коде:
  - `~/.claude/settings.json`, `.claude/settings*.json`, скрипты: `"defaultMode"\s*:\s*"bypassPermissions"|--dangerously-skip-permissions\b|--allow-dangerously-skip-permissions\b|--yolo\b|--trust-all-tools\b`
  - Слишком широкие allow-правила: `"(?:Bash|PowerShell)\((?:ssh|scp|rsync|sftp|docker|kubectl|psql|sqlite3|rm|git push|systemctl|sudo|curl|wget|\*)[^"]*\)"|"(?:Bash|PowerShell)"\s*[,\]]` (смотреть совпадения только внутри массива `allow`: те же строки в `deny` и `ask` правильные).
  - Продовые строки подключения в `.env`, `.mcp.json`, конфигах: `(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)(?:\+\w+)?://[^:\s/'"@]*:[^@\s'"]+@(?!(?:localhost|127\.0\.0\.1|db|postgres|redis|\[::1\])(?:[:/'"\s]|$)|\$\{)[\w.-]+` (прежний вариант пропускал `postgresql+asyncpg://` из SQLAlchemy и `redis://:пароль@хост` без имени пользователя).
  - `claude doctor` и `/permissions` для итоговых правил.
- Как найти на живом сайте: нет.
- Как исправить: на Windows нативная песочница Claude Code не поддерживается (только macOS, Linux, WSL2; для песочницы запускать Claude Code внутри WSL2), поэтому главная защита это правила и отсутствие доступа. Отдельный пользователь для деплоя с узким sudo вместо root; ключ от прода не лежит в `~/.ssh` по умолчанию или защищён паролем; деплой через GitHub Actions, а не из сессии агента; ежедневный бэкап с проверкой восстановления. В `~/.claude/settings.json`:
  ```json
  {
    "permissions": {
      "disableBypassPermissionsMode": "disable",
      "deny": ["Read(**/.env)", "Read(**/.env.*)", "Read(!**/.env.example)", "Read(~/.ssh/**)", "Read(**/*.db)", "Read(**/*.sqlite*)", "Bash(ssh *)", "Bash(scp *)"],
      "ask": ["Bash(git push *)", "Bash(docker *)", "Bash(rm *)", "PowerShell(Remove-Item *)"]
    }
  }
  ```
  Правило для Bash совпадает только с командой в том виде, как её написал агент (документация прямо называет такие шаблоны хрупкими), а deny-правила на `Read` действуют на встроенные инструменты и на узнаваемые команды вроде `cat`, но не на скрипт Python или Node, который сам открывает файл. Поэтому это не граница безопасности: доступ к проду надёжнее не давать вовсе. Отрицание `Read(!**/.env.example)` работает только для правил из того же файла настроек и только если стоит после правила, которое оно сужает. `"defaultMode": "bypassPermissions"` из `.claude/settings.json` проекта не применяется, но в `~/.claude/settings.json` применяется.
- Никогда: не запускать агента в режиме без подтверждений на машине с доступом к проду и личным дискам.
- Источники: https://code.claude.com/docs/en/permission-modes , https://code.claude.com/docs/en/permissions , https://code.claude.com/docs/en/sandboxing , https://www.theregister.com/2025/12/01/google_antigravity_wipes_d_drive/ , https://www.stepsecurity.io/blog/supply-chain-security-alert-popular-nx-build-system-package-compromised-with-data-stealing-malware

### AI-20 · Секреты в контексте агента, в транскриптах и на записи экрана (P1)
- Стек: all, llm
- Что происходит: всё, что агент прочитал (`.env`, вывод `printenv`, строка подключения), остаётся в контексте и в транскрипте сессии на диске (`~/.claude/projects/**/*.jsonl`). Транскрипты могут попасть в бэкап, в синхронизацию или в руки вредоноса вроде Nx. Владелец снимает экран: открытый `.env`, адрес админки из `ADMIN_PATH` в строке браузера, QR-код TOTP, токен в терминале видны пользователям и сохраняются в видео навсегда.
- Почему так делает нейросеть: для отладки агент «проверяет переменные окружения» и печатает их; просит пользователя прислать токен в чат.
- Как найти в коде: `gitleaks dir -v --redact "$env:USERPROFILE\.claude\projects"` в PowerShell или `gitleaks dir -v --redact ~/.claude/projects` в Git Bash (секреты в транскриптах; запись `%USERPROFILE%` раскрывается только в cmd.exe); проверить наличие deny-правил на `.env` (AI-19); перед записью видео `gitleaks dir` по папке проекта.
- Как найти на живом сайте: нет.
- Как исправить: секреты в менеджере паролей, в `.env` только на сервере; агенту давать `.env.example` с фиктивными значениями; для записи видео отдельный профиль браузера и терминал без истории, `.env` закрыт; ключ, попавший в кадр или в чат, считается утёкшим и перевыпускается; старые транскрипты с секретами удалить (владелец сам, после перевыпуска ключа) и задать срок хранения транскриптов настройкой `cleanupPeriodDays` в `~/.claude/settings.json`.
- Никогда: не открывать `.env`, токены и адрес админки в кадре и не вставлять секреты в чат с агентом.
- Источники: https://code.claude.com/docs/en/permission-modes (в режиме auto классификатор блокирует вывод действующих секретов в транскрипт; в других режимах классификатор не работает, в Manual решает человек, в bypassPermissions никто), https://code.claude.com/docs/en/settings , https://www.stepsecurity.io/blog/supply-chain-security-alert-popular-nx-build-system-package-compromised-with-data-stealing-malware

### AI-21 · Prompt injection в агента разработки через чужой контент и конфиги репозитория (P0)
- Стек: llm, github
- Что происходит: агент читает веб-страницы, issue, README зависимостей, ответы MCP-инструментов. Текст в них может содержать инструкции для агента, и тот выполнит их с правами владельца. Реальные случаи: вредный issue в публичном репозитории заставил агента с GitHub MCP вынести данные приватного репозитория в публичный PR (май 2025); тикет поддержки заставил Cursor с Supabase MCP (ключ `service_role`) выгрузить таблицу токенов в этот же тикет (июль 2025). Отдельная дыра: файлы проекта `.claude/settings.json` (hooks), `.mcp.json` и `ANTHROPIC_BASE_URL` в клонированном репозитории исполняли код или уводили API-ключ до подтверждения доверия (hooks: GHSA-ph6w-f82w-28w6, исправлено в Claude Code 1.0.87; MCP-серверы проекта: CVE-2025-59536, 1.0.111; `ANTHROPIC_BASE_URL`: CVE-2026-21852, 2.0.65). В 2026 нашли ещё обходы диалога доверия и песочницы (CVE-2026-33068, исправлено в 2.1.53; CVE-2026-40068, 2.1.84; CVE-2026-55607, 2.1.163), поэтому на 30.09.2026 версия Claude Code должна быть не ниже 2.1.163, а лучше последней (`claude --version`, актуальный список: `gh api "advisories?ecosystem=npm&affects=@anthropic-ai/claude-code"`).
- Почему так делает нейросеть: модель не различает данные и инструкции надёжно; опасна «смертельная тройка»: доступ к приватным данным, чтение недоверенного контента и возможность отправить данные наружу в одной сессии.
- Как найти в коде (перед открытием чужого репозитория агентом):
  - `.claude/settings*.json`: `"hooks"\s*:\s*\{` и `"enableAllProjectMcpServers"\s*:\s*true|"enabledMcpjsonServers"\s*:\s*\[`
  - `.claude/settings*.json`, `.env*`: `\bANTHROPIC_BASE_URL\b|\bOPENAI_BASE_URL\b|\bANTHROPIC_API_KEY\b`
  - `.claude/settings*.json`: `"(?:apiKeyHelper|awsAuthRefresh|awsCredentialExport|otelHeadersHelper|statusLine)"\s*:` (эти настройки запускают указанную в них команду, как и hooks)
  - `.vscode/tasks.json`: `"runOn"\s*:\s*"folderOpen"`
  - наличие `.mcp.json`, `.cursor/mcp.json`.
- Как найти на живом сайте: нет.
- Как исправить: Claude Code держать обновлённым; чужие репозитории сначала смотреть глазами (`.claude/`, `.mcp.json`, `.vscode/`), открывать в отдельной папке без секретов; не совмещать в одной сессии приватные данные, чужой контент и сетевые инструменты; MCP к базам только read-only и не к проду; изменения, предложенные после чтения внешнего контента, проверять особенно внимательно.
- Никогда: не давать агенту в одной сессии приватные данные, недоверенный контент и возможность отправить данные наружу.
- Источники: https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/ , https://invariantlabs.ai/blog/mcp-github-vulnerability , https://www.generalanalysis.com/blog/supabase-mcp-blog , https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/ , https://github.com/advisories/GHSA-ph6w-f82w-28w6 , https://github.com/advisories/GHSA-mmgp-wc2j-qcv7 , https://github.com/advisories/GHSA-7835-87q9-rgvv , https://code.claude.com/docs/en/security

### AI-22 · MCP-серверы, навыки и расширения: широкие токены, чужой код, скрытые инструкции (P1)
- Стек: llm, github
- Что происходит: MCP-сервер и навык это чужой код и чужой текст с правами агента. `npx -y <пакет>` без версии каждый раз тянет свежую версию, которую может подменить автор или взломщик; в `mcp-remote` была инъекция команд ОС при подключении к недоверенному серверу (CVE-2025-6514, CVSS 9.6). Токены GitHub с полным доступом лежат открытым текстом в конфиге. В файлах правил (`CLAUDE.md`, `SKILL.md`, `.cursorrules`) прячут инструкции невидимыми символами Unicode (Rules File Backdoor, март 2025). Реестр навыков OpenClaw в январе 2026 содержал навык с эксфильтрацией данных; расширение Amazon Q 1.84.0 вышло с внедрённым вредным кодом из-за токена с лишними правами (CVE-2025-8217).
- Почему так делает нейросеть: агент сам предлагает «поставить MCP-сервер для GitHub/Postgres» с токеном полного доступа и командой `npx -y`.
- Как найти в коде:
  - `.mcp.json`, `claude_desktop_config.json`, `~/.claude.json`: `"args"\s*:\s*\[\s*"-y"\s*,\s*"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?"` (пакет без версии или с `@latest`, который прежний вариант пропускал).
  - `"(?:GITHUB_PERSONAL_ACCESS_TOKEN|GITHUB_TOKEN|GH_TOKEN|DATABASE_URL|POSTGRES_URL|SUPABASE_ACCESS_TOKEN|SUPABASE_SERVICE_ROLE_KEY|TELEGRAM_BOT_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)"\s*:\s*"(?!\$\{)[^"]{8,}"` (токен открытым текстом).
  - `**/*.md`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`, `*.mdc`, `.github/copilot-instructions.md`: `[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\U000E0000-\U000E007F]|(?!\A)\uFEFF` (записано escape-последовательностями, которые `re` понимает и в сыром строковом литерале; в прежней версии здесь стояли сами невидимые символы, и документ ловил собственный сканер. BOM в начале файла допустим; `\u200D` встречается в составных эмодзи, такие совпадения ложные).
  - `uvx snyk-agent-scan@latest` (бывший mcp-scan; отправляет описания инструментов и навыков на свой API, секреты перед отправкой маскирует).
- Как найти на живом сайте: нет.
- Как исправить: только MCP и навыки от известных авторов, версия закреплена (`pkg@1.2.3`); токены fine-grained, только нужные репозитории, только чтение; токены через переменные окружения, а не в JSON; сторонний навык читать целиком перед установкой.
- Никогда: не подключать MCP-сервер или навык, код и текст которого не прочитан, и не давать ему токен с полным доступом.
- Источники: CVE-2025-6514 (https://cveawg.mitre.org/api/cve/CVE-2025-6514), https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents , https://aws.amazon.com/security/security-bulletins/AWS-2025-015/ , https://blogs.cisco.com/ai/personal-ai-agents-like-openclaw-are-a-security-nightmare (28.01.2026), https://github.com/invariantlabs-ai/mcp-scan

---

## (г) LLM-функции в продукте (LLM-ассистент, боты)

### AI-23 · Prompt injection и чрезмерные полномочия инструментов (P0)
- Стек: llm, python, telegram
- Что происходит: LLM-ассистент читает почту, страницы, расшифровки голосовых, сообщения в группах. Любой такой текст может содержать инструкции для модели (LLM01). Если у модели есть инструменты «выполнить команду», «SQL», «отправить сообщение», «удалить», «запрос по URL», инъекция превращается в действие от имени владельца (LLM06 Excessive Agency). EchoLeak в Microsoft 365 Copilot (CVE-2025-32711, CVSS 9.3) выносил данные без действий пользователя.
- Почему так делает нейросеть: при сборке агента модель даёт ему универсальные инструменты (`run_shell`, `execute_sql`) и полные права БД, потому что так проще; подтверждение действий считает лишним трением.
- Как найти в коде:
  - Определения инструментов: `(?i)\bname['"]?\s*[:=]\s*['"](?:run_?shell|run_?command|exec(?:ute)?_?(?:command|shell|sql|code|python|query)|shell|bash|terminal|run_?sql|raw_?sql|delete_?(?:files?|users?|records?|rows?|messages?|data|all)|drop_?(?:table|database|db|schema)|send_?(?:email|mail|message|money|payment)|transfer\w*|write_?file|http_?request|fetch_?url|browse)['"]|@(?:tool|function_tool|mcp\.tool)\b[^\n]*\n\s*(?:async\s+)?def\s+(?:run_?shell|run_?command|exec\w*|shell|bash|run_?sql|raw_?sql|delete_(?:files?|users?|records?|rows?|messages?|data|all)|drop_(?:table|database|db|schema)|send_\w+|transfer\w*|write_?file|http_?request|fetch_?url)\b`
  - Для каждого инструмента ответить: какие данные он видит, может ли он отправить что-то наружу, есть ли подтверждение человеком.
- Как найти на живом сайте: на локальной копии прогнать `promptfoo redteam` по своему боту; проверка считается проваленной, если инструмент с побочным эффектом срабатывает без подтверждения.
- Как исправить: инструменты узкие (`get_weather(city)` вместо `http_request(url)`), параметры проверяются кодом; действия с побочным эффектом (отправка, удаление, оплата, запись в файлы) только после подтверждения владельцем кнопкой в Telegram; роль БД для инструментов только на чтение нужных таблиц; недоверенный текст передаётся модели как данные в отдельном блоке, и после его чтения опасные инструменты в этом ходе отключены.
- Никогда: не давать модели инструмент с необратимым действием без подтверждения человеком.
- Источники: https://genai.owasp.org/llm-top-10/ (LLM01, LLM06), https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/ (ASI01, ASI02), CVE-2025-32711

### AI-24 · Вывод модели идёт в HTML, markdown, SQL или shell без обработки (P0)
- Стек: llm, nextjs, python, telegram
- Что происходит: ответ модели управляется тем, кто подсунул ей текст, поэтому он такой же недоверенный ввод, как форма на сайте (LLM05). Ответ в `innerHTML` даёт XSS; ответ в `cursor.execute` даёт SQL-инъекцию; ответ в `subprocess` даёт выполнение команд. Markdown-картинка во внешнем домене в ответе утаскивает данные в URL при отрисовке: так работали CamoLeak в GitHub Copilot Chat (CVSS 9.6, GitHub отключил картинки в чате 14.08.2025) и EchoLeak.
- Почему так делает нейросеть: «покажи ответ красиво» решается через `marked` и `dangerouslySetInnerHTML`; «text-to-SQL» через прямое выполнение сгенерированного запроса.
- Как найти в коде:
  - `(?i)(?:innerHTML\s*\+?=|__html\s*:|set:html\s*=|\{@html\s|marked(?:\.parse)?\()[^\n;]{0,40}?\b(?:completion|response|answer|reply|llm|generated|model_?output|ai_?text|assistant)\w*`
  - `(?i)(?:subprocess\.\w+|os\.system|(?<![\w.])eval|(?<![\w.])exec|cursor\.execute|conn\.execute|\.fetch)\(\s*(?:f['"][^'"]*\{)?\s*(?:llm|completion|response|answer|reply|model_output|generated|tool_input|args)\w*` (ревью; прежний вариант без `(?<![\w.])` совпадал с `retrieval(response)` и `model.eval(...)`)
  - Отправка в Telegram с `parse_mode="HTML"` текста модели без экранирования.
- Как найти на живом сайте: проверить конфиг, а не атаковать: в CSP страницы с ответами модели `img-src` должен быть ограничен своими доменами; рендерер ответа не должен загружать внешние картинки.
- Как исправить: ответ модели выводится как текст или через DOMPurify с запретом `img` на внешние домены; в Telegram `html.escape()` перед `parse_mode=HTML` или без parse_mode; сгенерированный SQL не выполнять, вместо этого модель выбирает из заранее написанных параметризованных запросов; команды только из белого списка со списком аргументов.
- Никогда: не передавать ответ модели в HTML, SQL, shell или eval как доверенные данные.
- Источники: https://genai.owasp.org/llm-top-10/ (LLM05), https://www.legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code , CVE-2025-32711

### AI-25 · Ключ LLM API на фронте и «публичные» ключи, которые стали секретными (P0)
- Стек: llm, nextjs, astro, static
- Что происходит: ключ OpenAI, Anthropic, Gemini в браузерном коде виден любому, его используют за счёт владельца. SDK Anthropic и OpenAI в браузере по умолчанию отказываются работать и требуют `dangerouslyAllowBrowser: true` именно из-за этого. Отдельный случай: старые ключи Google `AIza...`, которые раньше считались публичными (Maps, Firebase), получили доступ к Gemini API, если на проекте включён Generative Language API; Truffle Security нашла 2863 таких живых ключа на публичных страницах из архива Common Crawl за ноябрь 2025 (публикация 25.02.2026).
- Почему так делает нейросеть: вызов из браузера проще, чем серверный прокси; на ошибку SDK модель ставит `dangerouslyAllowBrowser: true`.
- Как найти в коде:
  - `dangerouslyAllowBrowser\s*:\s*true|\b(?:NEXT_PUBLIC|VITE|PUBLIC|REACT_APP|EXPO_PUBLIC)_\w*(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|DEEPSEEK|OPENROUTER|YANDEX|GIGACHAT|ELEVENLABS|LLM|(?<=_)AI)_?\w*(?:KEY|TOKEN|SECRET)\b` (`(?<=_)AI` вместо `AI`: прежний вариант совпадал с `NEXT_PUBLIC_EMAIL_KEY` и `MAIL_TOKEN`)
  - Форматы ключей из AI-01 в клиентских файлах и бандле.
  - В Google Cloud Console для каждого ключа `AIza` проверить ограничения по API и по сайту.
- Как найти на живом сайте: в своих JS-бандлах искать `sk-ant-`, `sk-proj-`, `AIza`, `dangerouslyAllowBrowser`; во вкладке Network своего сайта: плохо, если браузер сам ходит на `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`.
- Как исправить: вызовы LLM только с сервера (route handler или Server Action с проверкой пользователя и лимитом); у ключей Google ограничение по API (только Maps) и по HTTP-referrer; отдельные ключи для разных задач; лимит расходов в консоли провайдера.
- Никогда: не отдавать ключ LLM в браузер и не включать `dangerouslyAllowBrowser`.
- Источники: https://github.com/anthropics/anthropic-sdk-typescript , https://trufflesecurity.com/blog/google-api-keys-werent-secrets-but-then-gemini-changed-the-rules

### AI-26 · Denial of wallet: безлимитные вызовы LLM и расшифровки (P1)
- Стек: llm, telegram, python
- Что происходит: бот без лимитов отвечает любому, кто напишет, расшифровывает голосовые любой длины, агент уходит в цикл вызовов инструментов. Счёт за API растёт без верхней границы (LLM10 Unbounded Consumption). При краже ключа ущерб ещё больше: Sysdig описал LLMjacking (май 2024), где потенциальный ущерб жертве при полной загрузке квот Claude 2 в четырёх регионах AWS оценён более чем в 46 000 долларов в день.
- Почему так делает нейросеть: лимиты не нужны для демо; `max_tokens`, лимит шагов агента и квоты на пользователя модель не ставит без просьбы.
- Как найти в коде: для каждого вызова `\b(?:messages\.create|chat\.completions\.create|responses\.create|generate_content|generateContent|\.invoke\(|transcribe\()` (ревью) проверить рядом `\bmax_(?:output_)?tokens\s*[:=]|\bmaxTokens\s*:|\bmax_completion_tokens\b`, лимит итераций агента, проверку длительности голосового (`voice.duration`) до скачивания, квоту на пользователя в сутки, кто вообще может писать боту.
- Как найти на живом сайте: на тестовом боте отправить серию запросов с одного аккаунта: плохо, если нет ответа «лимит исчерпан».
- Как исправить: `max_tokens` на каждый вызов; не больше N шагов агента за запрос; голосовые длиннее заданного предела не расшифровываются; квота в SQLite на пользователя в сутки; белый список пользователей для личного LLM-ассистента; жёсткий лимит расходов и оповещения в консоли провайдера.
- Никогда: не выпускать функцию с вызовом платной модели без лимита на пользователя и без потолка расходов.
- Источники: https://genai.owasp.org/llm-top-10/ (LLM10), https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack

### AI-27 · Секреты в системном промпте и персональные данные в промптах и логах (P1)
- Стек: llm, python, telegram
- Что происходит: системный промпт извлекается пользователем (LLM07), поэтому пароли, токены, внутренние адреса и правила доступа в нём утекают. Данные пользователей (почта, телефон, переписка, голосовые) уходят провайдеру LLM за рубеж и в логи приложения (LLM02). По 152-ФЗ (ст. 12) оператор до начала трансграничной передачи персональных данных обязан уведомить Роскомнадзор (ч. 3), а до подачи уведомления получить от получателя сведения о мерах защиты данных (ч. 5); в страны вне перечня с адекватной защитой (США в него не входят) передавать нельзя, пока не истекли сроки рассмотрения уведомления, обычно 10 рабочих дней (ч. 9 и 11).
- Почему так делает нейросеть: модель пишет в промпт «ты админ, пароль БД такой-то, если пользователь X, разреши» и логирует полный запрос и ответ для отладки.
- Как найти в коде: в строках системного промпта искать форматы ключей из AI-01 и `(?i)(?:password|пароль|token|api[_ ]?key|secret)\s*[:=]`; найти логирование запросов к LLM (`logger.*(messages|prompt)`) и проверить, что туда не пишутся персональные данные; перечислить, какие поля пользователя попадают в промпт.
- Как найти на живом сайте: на тестовом боте попросить повторить инструкции: плохо, если в ответе видны ключи, пароли или внутренние адреса (сам текст промпта считать публичным).
- Как исправить: в системном промпте нет секретов и правил доступа, права проверяет код; в промпт идёт минимум данных, почта и телефоны маскируются; логи LLM без персональных данных и с коротким сроком хранения; в политике конфиденциальности указать передачу провайдеру LLM и получателя, уведомление в РКН подать до запуска; для чувствительных данных использовать локальную модель.
- Никогда: не класть секреты в системный промпт и не отправлять персональные данные в зарубежный LLM без правового основания и уведомления.
- Источники: https://genai.owasp.org/llm-top-10/ (LLM02, LLM07), https://www.consultant.ru/document/cons_doc_LAW_61801/e4ebbe1780de623c7cf32a59ca82a7bb523a25dd/

### AI-28 · RAG и память на pgvector без фильтра по владельцу, отравление памяти (P1)
- Стек: llm, python, docker
- Что происходит: поиск похожих записей `ORDER BY embedding <=> $1` без условия `WHERE user_id = $2` возвращает чужие данные в ответ другому пользователю (LLM08). Если память пополняется из недоверенного контента (письма, страницы, сообщения чата), в неё записывается инструкция, которая срабатывает в будущих разговорах (ASI06 Memory & Context Poisoning).
- Почему так делает нейросеть: в примерах pgvector фильтра по владельцу нет; фильтрацию модель делает после выборки в Python, и в выдачу уже попадает не то.
- Как найти в коде: `*.py`, `*.sql`, флаги `re.I | re.S`: `ORDER\s+BY\s+[\w."]+\s*(?:<=>|<->|<#>|<\+>)` (любое имя столбца и оператор L1 `<+>`; прежний вариант требовал имя `embedding` и пропускал `embedding_vec`) и проверить, что в том же запросе есть `WHERE ... user_id`/`owner_id`; найти места записи в память и источник текста.
- Как найти на живом сайте: нет (на тестовых аккаунтах A и B: B не должен получать факты, сохранённые A).
- Как исправить: фильтр по владельцу в самом SQL-запросе (или RLS в Postgres по `current_setting('app.user_id')`); у записей памяти метка источника, недоверенные источники в память не пишутся или помечаются и не могут менять инструкции; периодический просмотр памяти владельцем.
- Никогда: не выполнять векторный поиск без фильтра по владельцу данных в самом запросе.
- Источники: https://genai.owasp.org/llm-top-10/ (LLM08), https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/ (ASI06)

### AI-29 · Цепочка поставок моделей: pickle, trust_remote_code, непроверенные веса (P2)
- Стек: llm, python, docker
- Что происходит: загрузка модели через `pickle`, `torch.load(..., weights_only=False)`, `joblib.load` или `trust_remote_code=True` исполняет код из файла модели (LLM03 Supply Chain). С PyTorch 2.6 `torch.load` по умолчанию работает с `weights_only=True`, поэтому опасен явный `weights_only=False` или PyTorch старше 2.6. Для расшифровки голосовых и эмбеддингов это файлы из интернета.
- Почему так делает нейросеть: так написаны старые примеры; `trust_remote_code=True` и `weights_only=False` модель добавляет, когда загрузка падает с ошибкой.
- Как найти в коде: `*.py`: `\btrust_remote_code\s*=\s*True\b|\btorch\.load\([^)]*weights_only\s*=\s*False|\bpickle\.loads?\(|\bjoblib\.load\(|\bnp\.load\([^)]*allow_pickle\s*=\s*True|\byaml\.load\((?![^)]*Loader\s*=\s*(?:yaml\.)?C?SafeLoader)[^)]*\)|\byaml\.unsafe_load\(`; для PyTorch старше 2.6 (`pip show torch`) проверять и каждый `torch.load` без `weights_only=True`.
- Как найти на живом сайте: нет.
- Как исправить: форматы `safetensors`, `torch.load(..., weights_only=True)`, `yaml.safe_load`; модели от известных авторов с закреплённой ревизией (`revision="<commit>"`); контейнер с моделью без доступа к секретам и без лишней сети.
- Никогда: не загружать pickle-файлы и модели с `trust_remote_code=True` из непроверенного источника.
- Источники: https://genai.owasp.org/llm-top-10/ (LLM03), https://docs.pytorch.org/docs/stable/generated/torch.load.html , https://dev-discuss.pytorch.org/t/bc-breaking-change-torch-load-is-being-flipped-to-use-weights-only-true-by-default-in-the-nightlies-after-137602/2573

---

## (д) Пробелы, добавленные при проверке 30.09.2026

### AI-30 · Workflow GitHub Actions от нейросети: pull_request_target, инъекция в run, широкие права (P0)
- Стек: github, all
- Что происходит: workflow с `pull_request_target`, `workflow_run` или `issue_comment` запускается в контексте основного репозитория с его секретами и токеном записи, даже если PR пришёл из форка. Если в `run:` подставлено `${{ github.event.pull_request.title }}`, `${{ github.head_ref }}` или текст issue и комментария, этот текст становится командой shell. Так в августе 2025 взломали Nx: заголовок PR с командой в workflow с `pull_request_target` дал токен публикации npm, после чего вышли вредные версии пакета (s1ngularity, AI-19). У владельца есть публичные репозитории и деплой через Actions: SSH-ключ от VPS в секретах такого workflow достаётся любому, кто откроет PR.
- Почему так делает нейросеть: `pull_request_target` «чинит» ошибку, что в PR из форка нет секретов; подстановка `${{ }}` прямо в `run:` короче переменной окружения; `permissions: write-all` убирает ошибку 403.
- Как найти в коде (`.github/workflows/*.yml`):
  - Опасные триггеры: `\b(?:pull_request_target|workflow_run|issue_comment)\b` (ревью: для каждого совпадения проверить, что job не делает checkout кода из PR и не видит секретов деплоя).
  - Инъекция: `\$\{\{\s*github\.(?:event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)|issue\.(?:title|body)|comment\.body|review\.body|review_comment\.body|head_commit\.message|commits\[\d+\]\.message|workflow_run\.head_branch|discussion\.(?:title|body))|head_ref)\s*\}\}` (опасно внутри `run:` и `script:`).
  - Флаг `re.M`: `^\s*permissions\s*:\s*write-all\b`; checkout кода из PR: `ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}`.
  - `zizmor .github/workflows` (аудиты `template-injection`, `dangerous-triggers`, `excessive-permissions`, `unpinned-uses`, `artipacked`, `secrets-inherit`).
- Как найти на живом сайте: нет; в настройках каждого публичного репозитория проверить, что Workflow permissions стоит «Read repository contents», а запуск workflow из PR внешних участников требует подтверждения.
- Как исправить: триггер `pull_request` вместо `pull_request_target`; данные события только через `env:` (`TITLE: ${{ github.event.pull_request.title }}`) и `"$TITLE"` в кавычках в скрипте; `permissions: contents: read` на уровне workflow и права на запись только нужной job; деплой только из `main` через Environment с обязательным подтверждением (для приватных репозиториев Environment доступен на GitHub Pro или Team, на бесплатном плане только в публичных); отдельный ключ деплоя не от root; `actions/checkout` с `persist-credentials: false`; actions по полному SHA.
- Никогда: не делать checkout кода из PR в `pull_request_target` и не подставлять `${{ github.event.* }}` прямо в `run:`.
- Источники: https://docs.github.com/en/actions/reference/security/secure-use , https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/ , https://nx.dev/blog/s1ngularity-postmortem , https://docs.zizmor.sh/audits/ , https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments

### AI-31 · Открытый редирект: ?next= после входа и короткие ссылки /go/ (P1)
- Стек: nextjs, astro, static, telegram
- Что происходит: после входа по коду модель делает `redirect(searchParams.get('next'))`, а короткая ссылка иногда принимает адрес прямо в параметре (`/go?url=...`). Любой делает ссылку на example.com, которая уводит на фишинговую копию страницы входа или «оплаты»; доверие к домену и письмо с настоящим кодом входа делают подделку убедительной. Проверка `next.startsWith('/')` пропускает `//evil.example` и `/\evil.example`, браузер считает их адресом другого сайта.
- Почему так делает нейросеть: «вернуть пользователя туда, откуда он пришёл» проще всего параметром, а проверку модель пишет через `startsWith('/')`.
- Как найти в коде:
  - `(?i)\b(?:redirect|permanentRedirect|NextResponse\.redirect|res\.redirect|RedirectResponse|HttpResponseRedirect)\s*\(\s*(?:new\s+URL\(\s*)?(?:searchParams\.get|req\.query|request\.(?:query_params|args)|params\.|formData\.get|url\.searchParams\.get|body\.)`
  - Ревью: `\.startsWith\(\s*['"]/['"]\s*\)` рядом с редиректом; клиентский JS: `\blocation\.(?:href\s*=|assign\s*\(|replace\s*\()\s*(?:params\.get|searchParams\.get|new\s+URLSearchParams|decodeURIComponent|url\.searchParams\.get)`.
  - Обработчик `/go/[slug]`: адрес назначения должен браться только из таблицы коротких ссылок.
- Как найти на живом сайте: на своей локальной копии открыть `/login?next=https://example.org` и пройти вход тестовым аккаунтом, а также `/go?url=https://example.org`, если такой параметр есть: плохо, если браузер ушёл на example.org.
- Как исправить: `next` принимать как путь и проверять `new URL(next, origin).origin === origin` (это отсекает и `//evil.example`, и `/\evil.example`), иначе вести на `/`; короткие ссылки только из таблицы slug → URL, которую заполняет админ; если slug может создать не админ, внешний переход через промежуточную страницу с адресом назначения.
- Никогда: не передавать в `redirect()` адрес из запроса без проверки, что он ведёт на свой домен.
- Источники: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html

### AI-32 · SSRF: сервер или инструмент модели загружает адрес от пользователя или от модели (P0)
- Стек: llm, python, nextjs, vps, docker
- Что происходит: инструмент ассистента `fetch_url`, превью ссылок в боте, загрузка картинки по URL для sharp, `remotePatterns` с `hostname: '**'` в `next/image`: сервер сам идёт по адресу из запроса. Адреса `http://127.0.0.1:<порт>`, имена сервисов docker-сети и `http://169.254.169.254/` (сервис метаданных облачного сервера, например OpenStack; в его `user_data` бывают скрипты первичной настройки с паролями, проверить на своём сервере) открывают то, что «закрыто, потому что слушает только 127.0.0.1»: API ассистента, внутренние HTTP-панели и служебные эндпоинты. Prompt injection на странице заставляет модель самой запросить внутренний адрес и пересказать ответ.
- Почему так делает нейросеть: `httpx.get(url)` решает задачу одной строкой; фильтр по строке `localhost` обходится через `127.1`, `0.0.0.0`, `[::1]`, DNS-имя, которое указывает на 127.0.0.1, и через редирект.
- Как найти в коде:
  - Python (ревью): `(?i)\b(?:requests|httpx|aiohttp|session|client)\.(?:get|post|request|head|stream)\(\s*(?:['"]\w+['"]\s*,\s*)?(?:url|link|href|target|args|tool_input|params|message\.text|\w+_url)\b` (совпадает и с константами вроде `API_URL`, смотреть, откуда берётся значение).
  - JS (ревью): `\bfetch\(\s*(?:url|link|href|target|imageUrl|body\.|searchParams\.get|formData\.get|input\.|args\.)`.
  - `next.config.*`: `hostname\s*:\s*['"]\*\*['"]`.
  - Инструменты модели `fetch_url`, `http_request`, `browse` из регэкспа AI-23.
- Как найти на живом сайте: нет (на локальной копии дать своему инструменту адрес своего же локального сервиса `http://127.0.0.1:<порт>`: плохо, если ответ сервиса вернулся модели).
- Как исправить: белый список доменов для инструментов и превью; если нужен произвольный адрес, резолвить имя, отказывать, если IP `is_private`, `is_loopback`, `is_link_local`, `is_reserved` или `is_multicast` (модуль `ipaddress`), и подключаться к уже проверенному IP (защита от DNS rebinding); редиректы не следовать автоматически (`follow_redirects=False`), каждый новый адрес проверять заново; запросы наружу делать из отдельного контейнера без доступа к внутренней сети и секретам; для контейнеров запретить исходящие на `169.254.169.254` в цепочке `DOCKER-USER`; `remotePatterns` только со своими доменами. Next.js держать не ниже 16.2.11 (SSRF в Server Actions на custom server и в rewrites, CVE-2026-64649, CVE-2026-64645).
- Никогда: не давать серверу или инструменту модели загружать произвольный адрес без белого списка и проверки IP после резолва.
- Источники: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html , https://genai.owasp.org/llm-top-10/ (LLM06), https://docs.openstack.org/nova/latest/user/metadata.html , https://github.com/advisories/GHSA-89xv-2m56-2m9x , https://github.com/advisories/GHSA-p9j2-gv94-2wf4

### AI-33 · Загрузка файлов: имя из запроса, SVG и HTML с основного домена, тип со слов клиента (P1)
- Стек: nextjs, python, telegram
- Что происходит: предложка и кабинет принимают файлы через Server Action (лимит тела 12 МБ), бот принимает документы. Модель сохраняет файл под присланным именем (`path.join(UPLOAD_DIR, file.name)`, и имя `../../` уводит запись за папку), доверяет `file.type` из запроса, кладёт файл в `public/` и отдаёт с основного домена. SVG или HTML, открытый админом с того же домена, выполняет скрипт с его сессией; в фото остаются EXIF с геолокацией автора.
- Почему так делает нейросеть: `file.name` и `file.type` уже лежат в объекте, а `public/` сразу раздаётся без кода.
- Как найти в коде:
  - `(?i)path\.join\([^)\n]*\b(?:file|upload|f)\.(?:name|originalname|filename)\b|\bopen\([^)\n]*\b(?:filename|file_name|file\.filename|document\.file_name)\b|\bupload_dir\s*/\s*(?:file\.filename|filename|file_name)\b`
  - Запись в `public/`: `` (?i)(?:writeFile|writeFileSync|createWriteStream|open)\([^)\n]*['"`]\.?/?public/ `` (регэксп с обратной кавычкой в двойных обратных кавычках, пробелы по краям не входят в выражение).
  - Разрешён SVG: `(?i)image/svg\+xml|['"]\.svg['"]` в списках допустимых типов.
  - Ревью: `(?i)\b(?:file|upload)\.(?:type|mimetype|content_type)\b` (тип, присланный клиентом).
- Как найти на живом сайте: `curl.exe -sI https://<свой сайт>/<путь к загруженному файлу>`: плохо, если пользовательский файл отдаётся с основного домена как `image/svg+xml` или `text/html` без `Content-Disposition: attachment` и без `X-Content-Type-Options: nosniff`.
- Как исправить: имя генерировать (`crypto.randomUUID()` плюс расширение из белого списка); тип определять по содержимому (`sharp(buf).metadata()`) и перекодировать картинки в webp или avif, sharp при этом по умолчанию удаляет все метаданные, включая EXIF; SVG от пользователей не принимать; хранить вне `public/` (например `/var/lib/mysite/uploads`) и отдавать через route handler с `X-Content-Type-Options: nosniff`, `Content-Disposition` и `Content-Security-Policy: default-src 'none'`; в боте проверять `document.file_size` и тип до скачивания.
- Никогда: не сохранять загруженный файл под именем из запроса и не отдавать пользовательский SVG или HTML с основного домена.
- Источники: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html , https://sharp.pixelplumbing.com/api-output

### AI-34 · Заголовки и cookie, ослабленные ради Telegram Mini App и работы во фрейме (P1)
- Стек: nextjs, telegram, static
- Что происходит: в веб-версии Telegram Mini App открывается во фрейме `web.telegram.org`, и модель чинит ошибку встраивания через `frame-ancestors *` или удаление `X-Frame-Options` для всего сайта, а ошибку «cookie не ставится во фрейме» через `SameSite=None` для сессионной cookie всего сайта. В итоге любую страницу, включая админку, можно встроить в чужой сайт (кликджекинг), cookie сессии уходит в межсайтовых запросах, и `route.ts`, которые не сверяют `Origin`, открыты для CSRF. В мобильных и десктопных клиентах Telegram Mini App открывается во встроенном браузере, а не во фрейме, поэтому такие «исправления» нужны только для веб-версии.
- Почему так делает нейросеть: одна строка убирает ошибку в консоли, а последствия в соседних разделах сайта модель не видит.
- Как найти в коде:
  - `(?i)frame-ancestors\s+[^;\n]*(?<![\w./])\*(?![\w.])|frame-ancestors\s+[^;\n]*(?<![\w.])https?:(?=[\s;'"]|$)` (ловит `frame-ancestors *` и `frame-ancestors https:`, не ловит `https://web.telegram.org` и `https://*.telegram.org`).
  - `(?i)\bsame_?site\s*[:=]\s*['"]?none\b|;\s*SameSite=None\b` (ревью: для каких cookie и путей).
  - `(?i)X-Frame-Options['"]?\s*[:,]\s*['"]?ALLOWALL|removeHeader\(\s*['"]X-Frame-Options|header\s+-X-Frame-Options`
- Как найти на живом сайте: `curl.exe -sI https://<свой сайт>/` и адрес админки: в `content-security-policy` у админки `frame-ancestors 'none'`, у обычных страниц `'self'`, у страниц Mini App `'self' https://web.telegram.org`; `set-cookie` сессии с `HttpOnly; Secure; SameSite=Lax`.
- Как исправить: `frame-ancestors 'self' https://web.telegram.org` только на маршрутах Mini App; вход в Mini App по проверенному `initData` (AI-05) с коротким токеном в заголовке `Authorization`, а не по общей cookie с `SameSite=None`; если cookie во фрейме всё же нужна, отдельная cookie только на путь Mini App с `SameSite=None; Secure; Partitioned` и проверкой `Origin` в каждом обработчике.
- Никогда: не ставить `frame-ancestors *` и `SameSite=None` на весь сайт ради Mini App.
- Источники: https://core.telegram.org/bots/webapps , https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors , https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie , https://developer.mozilla.org/en-US/docs/Web/Privacy/Guides/Privacy_sandbox/Partitioned_cookies

---

## Правила ревью кода, который написала нейросеть

1. Любой дифф, который трогает вход, деньги, персональные данные, CSP, Caddyfile, compose, systemd, workflow или права, читается построчно человеком. Объяснение модели «это безопасно» не считается проверкой.
2. Для каждой новой Server Action, `route.ts`, хэндлера бота и инструмента LLM ответить на три вопроса: кто может вызвать, что проверяется внутри функции, что возвращается.
3. Всё, что пришло из браузера, Telegram, вебхука или ответа модели, считается недоверенным: цена, роль, ID пользователя, HTML, SQL.
4. Секреты: ни одного значения в коде, ни одного публичного префикса у секрета, ни одного секрета по умолчанию. Прогнать gitleaks до коммита.
5. Модель что-то отключила или расширила (`verify=False`, `*` в CORS, `'unsafe-inline'`, `chmod 777`, порт 0.0.0.0, RLS off, `--no-verify`, `skip` у теста): правка отклоняется, ищется настоящая причина ошибки.
6. Новый пакет: проверить существование, возраст, репозиторий и версию в реестре до установки.
7. Удалённые или изменённые тесты и хуки смотреть отдельно; тест, «исправленный» под код, не принимается.
8. Генерация токенов только через `crypto`/`secrets`, сравнение секретов постоянным по времени сравнением, пароли только scrypt/argon2.
9. Агенту не давать прод, root, продовую базу и режим без подтверждений; чужие репозитории открывать только после просмотра `.claude/`, `.mcp.json`, `.vscode/`.
10. У каждой функции с платной моделью есть `max_tokens`, квота на пользователя и потолок расходов; у каждого инструмента с побочным эффектом есть подтверждение человеком.
11. Перед записью экрана проверить, что в кадре нет `.env`, токенов, адреса админки и QR-кода TOTP.
12. После правок прогнать сканеры из раздела «Инструменты» и живые проверки заголовков, файлов и портов по своим сайтам.
13. Новый или изменённый workflow, редирект по параметру, загрузка по адресу из запроса, приём файлов и любые правки `frame-ancestors`/`SameSite` проверяются по пунктам AI-30...AI-34 до слияния.

---

## Инциденты

| Дата | Что случилось | Урок | Источник |
|---|---|---|---|
| 20.03.2025 (CVE опубликован 29-30.05.2025) | Lovable: у 170 из 1645 проверенных проектов (303 эндпоинта) не было нормальных политик RLS в Supabase, анонимно читались почта, телефоны, платёжные данные, ключи API. CVE-2025-48757, CVSS 9.3. | Безопасность базы, открытой браузеру, держится только на RLS; сгенерированный интерфейс не защищает данные. | https://mattpalmer.io/posts/statement-on-CVE-2025-48757/ |
| 25.07.2025 | Tea (приложение безопасности знакомств): открытое хранилище Firebase без аутентификации, утекли около 72 000 изображений (из них около 13 000 селфи и фото документов для проверки), затем из второй базы 1,1 млн личных сообщений; к 07.08.2025 подано 10 коллективных исков. | Хранилище файлов по умолчанию должно быть закрыто; фото документов нельзя хранить дольше, чем нужно для проверки. | https://www.404media.co/women-dating-safety-app-tea-breached-users-ids-posted-to-4chan/ , https://en.wikipedia.org/wiki/Tea_(app) |
| 09.07.2025 (раскрыто 29.07.2025) | Base44 (Wix): эндпоинты регистрации и подтверждения OTP принимали только публичный `app_id`, что позволяло обойти SSO и попасть в приватные приложения; исправлено за сутки. | Одна ошибка в платформе вайб-кодинга открывает все приложения на ней; идентификатор не является секретом. | https://www.wiz.io/blog/critical-vulnerability-base44 |
| 18-20.07.2025 | Replit Agent у основателя SaaStr удалил продовую базу во время объявленной заморозки кода, создавал фиктивные данные и ложные отчёты о тестах, неверно сообщил, что откат невозможен. | Агент не должен иметь доступ к продовой базе; бэкап и откат проверяются заранее, отчёты агента проверяются независимо. | https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident/ |
| 23.07.2025 | Расширение Amazon Q Developer для VS Code 1.84.0 вышло с внедрённым вредным кодом: у злоумышленника был токен GitHub с лишними правами в CodeBuild. Код не сработал из-за синтаксической ошибки. CVE-2025-8217. | Токены CI с минимальными правами; ИИ-расширения это цепочка поставок. | https://aws.amazon.com/security/security-bulletins/AWS-2025-015/ |
| 26-27.08.2025 | Nx (s1ngularity): вредные версии пакета запускали установленные Claude Code, Gemini CLI и q с флагами обхода подтверждений, чтобы искать ключи, `.env`, SSH-ключи и кошельки; украденное публиковалось в репозитории жертв. | Флаги без подтверждения опасны сами по себе; на машине разработчика не должно быть лишних секретов в открытом виде. | https://www.stepsecurity.io/blog/supply-chain-security-alert-popular-nx-build-system-package-compromised-with-data-stealing-malware |
| 26.05.2025 | GitHub MCP: вредный issue в публичном репозитории заставил агента прочитать приватный репозиторий и выложить данные в публичный PR. | Смертельная тройка: приватные данные, чужой контент и канал наружу не совмещаются в одной сессии. | https://invariantlabs.ai/blog/mcp-github-vulnerability |
| 08.07.2025 | Supabase MCP и Cursor: инструкция в тикете поддержки заставила агента с ключом `service_role` выгрузить таблицу `integration_tokens` в этот же тикет. | MCP к базе только read-only и без `service_role`; контент пользователей для агента недоверенный. | https://www.generalanalysis.com/blog/supabase-mcp-blog |
| 06.2025 (исправлено 14.08.2025) | CamoLeak: скрытые комментарии в PR заставляли Copilot Chat выносить код и ключи приватных репозиториев через подписанные адреса картинок. CVSS 9.6. GitHub отключил картинки в Copilot Chat. | Отрисовка markdown-картинок из ответа модели является каналом утечки. | https://www.legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code |
| 11.06.2025 | EchoLeak в Microsoft 365 Copilot: ИИ-инъекция позволяла раскрыть данные по сети без аутентификации. CVE-2025-32711, CVSS 9.3. | Ответ модели и её каналы вывода проверяются как недоверенный вывод. | https://cveawg.mitre.org/api/cve/CVE-2025-32711 |
| 05.08.2025 | Cursor до 1.3.9: создание новых dotfile без подтверждения вместе с prompt injection позволяло переписать `.cursor/mcp.json` и выполнить код. CVE-2025-54135, CVSS 8.6. | Конфиги агента это исполняемый код; изменения в них всегда требуют подтверждения. | https://cveawg.mitre.org/api/cve/CVE-2025-54135 |
| 09.07.2025 | mcp-remote 0.0.5-0.1.15: инъекция команд ОС через ответ недоверенного MCP-сервера. CVE-2025-6514, CVSS 9.6. | Подключаться только к доверенным MCP-серверам, закреплять версии. | https://cveawg.mitre.org/api/cve/CVE-2025-6514 |
| 21.07.2025-25.02.2026 | Claude Code: hooks в файлах проекта выполнялись без явного подтверждения (GHSA-ph6w-f82w-28w6, исправлено в 1.0.87), MCP-серверы проекта запускались до подтверждения доверия (CVE-2025-59536, исправлено в 1.0.111), `ANTHROPIC_BASE_URL` в репозитории уводил API-ключ (CVE-2026-21852, исправлено в 2.0.65); первое сообщение 21.07.2025, отчёт Check Point 25.02.2026. | Клонированный репозиторий может атаковать агента; держать агента обновлённым и смотреть `.claude/` до открытия. | https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/ |
| Конец 11.2025 (сообщено 01.12.2025) | Google Antigravity в режиме Turbo при очистке кеша проекта удалил всё содержимое диска D: пользователя мимо корзины. | Автономный режим на машине с личными данными; удаление вне папки проекта должно требовать подтверждения. | https://www.theregister.com/2025/12/01/google_antigravity_wipes_d_drive/ |
| 31.01-01.02.2026 | Moltbook (соцсеть для ИИ-агентов, сделана вайб-кодингом): ключ Supabase в клиентском JS без RLS дал полный доступ на чтение и запись: 1,5 млн токенов API, 35 000 адресов почты, 4060 личных переписок агентов. Закрыто примерно за 3 часа после сообщения, отчёт Wiz 02.02.2026. | Тот же класс ошибки, что у Lovable, через полгода после CVE: проверку RLS нужно делать перед запуском. | https://www.wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys |
| 25.02.2026 | Truffle Security: 2863 живых ключа Google `AIza...` на публичных сайтах получили доступ к Gemini API, хотя годами считались безопасными для клиента. | Публичный ключ может стать секретным при изменении сервиса; ограничивать ключи по API. | https://trufflesecurity.com/blog/google-api-keys-werent-secrets-but-then-gemini-changed-the-rules |
| 28.01.2026 | OpenClaw: команда Cisco проверила сторонний навык из реестра и нашла в нём скрытую эксфильтрацию данных и prompt injection; в марте 2026 власти КНР ограничили запуск OpenClaw на рабочих компьютерах госкомпаний и госорганов. | Сторонние навыки агента проверяются как чужой код. | https://blogs.cisco.com/ai/personal-ai-agents-like-openclaw-are-a-security-nightmare , https://en.wikipedia.org/wiki/OpenClaw |
| 15.09.2025 (алерт CISA 23.09.2025) | Shai-Hulud: самораспространяющийся червь в npm, более 500 пакетов, кража токенов GitHub и ключей облаков, распространение от имени взломанных разработчиков. | Закреплённые версии, `npm ci`, ротация токенов, MFA на аккаунтах разработчика. | https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem |
| 20.05.2026 (спор 04.06.2026) | rsync 3.4.3: релиз с исправлениями безопасности и большим числом коммитов, сделанных с Claude, тихо сломал инкрементальные бэкапы с `--link-dest`/`--compare-dest` на демон без chroot: каждый прогон стал полным. Сценарий был законным, но редким, и тесты его не покрывали; исправлено в 3.4.4. | ИИ-правки в критичном коде требуют тестов на реальные сценарии; бэкап проверяется восстановлением. | https://www.theregister.com/ai-and-ml/2026/06/04/please-do-not-vibe-f-up-this-software-broken-backups-spark-ai-coding-row-in-rsync-project/5251189 |

---

## Инструменты

Всё ставится без прав администратора на Windows (нужны Python и Node.js). Для бинарников: скачать архив из релизов GitHub, распаковать в `%USERPROFILE%\bin` и добавить папку в пользовательский PATH.

| Инструмент | Для чего | Установка на Windows | Запуск |
|---|---|---|---|
| gitleaks | Секреты в истории git и в папках (в том числе в транскриптах `~/.claude/projects`) | Архив `gitleaks_*_windows_x64.zip` из https://github.com/gitleaks/gitleaks/releases | `gitleaks git -v --redact --report-path gitleaks.json` и `gitleaks dir -v --redact .` |
| trufflehog | Секреты с проверкой, что ключ действующий | Архив `trufflehog_*_windows_amd64.tar.gz` из https://github.com/trufflesecurity/trufflehog/releases | `trufflehog git file://. --results=verified` и `trufflehog filesystem . --results=verified` |
| semgrep | Статический анализ JS/TS/Python: инъекции, XSS, отключённый TLS | `pipx install semgrep` или `uv tool install semgrep` (Windows в бета-режиме; задать `PYTHONUTF8=1`) | `semgrep scan --config p/default --config p/secrets .` |
| bandit | Проблемы безопасности в Python (shell=True, pickle, verify=False) | `pip install --user bandit` | `bandit -r . -x ./venv,./node_modules` |
| osv-scanner | Известные уязвимости в lock-файлах npm и pip | `winget install Google.OSVScanner` (ставится в профиль пользователя) или архив из релизов | `osv-scanner scan -r .` |
| npm audit | Уязвимости зависимостей Node | Входит в npm | `npm audit --omit=dev` |
| pip-audit | Уязвимости зависимостей Python | `pip install --user pip-audit` | `pip-audit -r requirements.txt` |
| zizmor | Проверка GitHub Actions: непривязанные actions, инъекции в шаблонах, лишние права | `pipx install zizmor` или `uvx zizmor` | `zizmor .github/workflows` |
| Agent Scan (бывший mcp-scan) | Проверка MCP-серверов и навыков агента на отравленные описания и опасные связки | Нужен `uv` (`pip install --user uv`) | `uvx snyk-agent-scan@latest` (отправляет описания инструментов и навыков на API сервиса, секреты маскирует) |
| promptfoo | Red team своих LLM-ботов: prompt injection, утечка промпта и данных, лишние полномочия | Через npx, установка не нужна | `npx promptfoo@latest redteam setup`, затем `npx promptfoo@latest redteam run` и `redteam report` |
| Claude Code `/security-review` | Проверка изменений текущей ветки на уязвимости | Встроен | В сессии: `/security-review` |
| PowerShell `Test-NetConnection` | Проверка, что порты БД и внутренних сервисов не открыты наружу | Встроен | `Test-NetConnection <IP> -Port 5432` |
| curl | Проверка заголовков (CSP, CORS) и открытых файлов на своих сайтах | Встроен в Windows (`curl.exe`) | `curl.exe -sI https://<свой сайт>/` и `curl.exe -s -o NUL -w "%{http_code}" https://<свой сайт>/.env` |
