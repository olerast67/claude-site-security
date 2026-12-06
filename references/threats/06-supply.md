# 06. Цепочка поставок и зависимости

Дата исследования: 2026-09-30. Все версии, CVE и даты взяты из открытых источников, ссылки в каждом пункте. Документ описывает, как найти и закрыть проблему в своих проектах. Техники эксплуатации намеренно не описаны.

Базовая линия на сегодня:
- Next.js: ветка 16.3 не ниже 16.3.6 (RCE в `next/og` закрыт 22.09.2026), ветка 15.5 не ниже 15.5.24 (по GitHub Advisory на 06.10.2026 последнее исправление для 15.5 в 15.5.24; в 15.5.25 и 15.5.26 advisory нет, 15.5.26 от 22.09.2026 содержит только укрепление), лучше последняя 15.5.x; на 30.09.2026 анонсирован выпуск 16.3.8 и 15.5.27 с девятью исправлениями (1 critical, 2 high, 5 medium, 1 low). Версия 16.3.7 (29.09.2026) исправлений безопасности не содержит. Пока 16.3.8 нет в реестре (`npm view next dist-tags`), минимум 16.3.6.
- React Server Components (`react-server-dom-*`): не ниже 19.2.8 / 19.1.9 / 19.0.8 (CVE-2026-44907, июль 2026) или 19.3.0. Next.js встраивает свою копию RSC, поэтому для Next.js важна версия `next`.
- npm: 11.10+ для `min-release-age`, 11.17+ для `min-release-age-exclude`, 11.16+ для предупреждений и политики `allowScripts`; 12.x (вышел 08.07.2026, требует Node ^22.22.2, ^24.15.0 или 26+) выключает install-скрипты зависимостей по умолчанию.
- libheif внутри sharp: 1.23.2+ (CVE-2026-84383, CVSS 9.8), то есть sharp не ниже 0.35.4 (26.08.2026).

---

### SUP-01 · Устаревший Next.js / React Server Components (P0)
- Стек: nextjs
- Что происходит: в App Router за 2025-2026 закрыто несколько критичных уязвимостей, эксплуатируемых анонимно одним HTTP-запросом: React2Shell (CVE-2025-55182 в React, CVSS 10.0, 03.12.2025; для Next.js advisory GHSA-9qr9-h5gf-34mp, а отдельный CVE-2025-66478 отозван как дубликат CVE-2025-55182), затем DoS и раскрытие исходников Server Functions (CVE-2025-55183, CVE-2025-55184, CVE-2025-67779, CVE-2026-23864), обход CSRF-проверки Server Actions через `Origin: null` в марте 2026 (CVE-2026-27978, исправлено в 16.1.7), 13 advisory в мае 2026 (включая CVE-2026-23870), девять в июле 2026 (CVE-2026-64641...64649) и DoS в RSC (CVE-2026-44907), RCE через AVIF (GHSA-2xp9-vwfh-vxw4) и CVE-2026-75604 (Windows) 25.08.2026, RCE в Node-версии `ImageResponse` (`next/og`, GHSA-vcvr-r3jv-pc5j, версии >=16.2.0 <16.3.6) 22.09.2026. После React2Shell злоумышленники с 05.12.2025 массово ставили майнеры, бэкдоры и забирали облачные ключи и ключи LLM.
- Почему так делает нейросеть: модель пишет `"next": "^16.0.0"` из памяти и не проверяет свежие advisory; `npm install` один раз, потом годами без обновлений; агент не знает о патчах, вышедших после его обучения.
- Как найти в коде: `package-lock.json`, регэксп `"node_modules/next"\s*:\s*\{\s*"version"\s*:\s*"([^"]+)"` и `"node_modules/react-server-dom-(?:webpack|turbopack|parcel)"\s*:\s*\{\s*"version"\s*:\s*"([^"]+)"`; сравнить с базовой линией. В проекте на Next.js пакетов `react-server-dom-*` в lock-файле обычно нет: Next.js держит свою копию в `next/dist/compiled`, её закрывает только обновление `next`. Команды: `npm ls next react react-dom`, `npx fix-react2shell-next` (утилита Vercel, только проверка и повышение версий), `osv-scanner scan -L package-lock.json`. Использование `next/og`: регэксп `from\s+["']next/og["']` в `app/**/*.ts(x)`.
- Как найти на живом сайте: надёжного внешнего признака версии нет. Заголовок `x-powered-by: Next.js` только подтверждает фреймворк (его стоит выключить `poweredByHeader: false`). Проверяй версию по lock-файлу и на сервере `cat node_modules/next/package.json`.
- Как исправить: обновиться до актуального патча своей ветки (`npm install next@16.3.8` после выхода, иначе минимум 16.3.6) и `react`, `react-dom` до 19.2.8+ или 19.3.x; подписаться на https://nextjs.org/blog (Next.js с июля 2026 заранее анонсирует security-выпуски) и включить Dependabot security updates; если уязвимая версия работала в сети 04.12.2025 после 13:00 по тихоокеанскому времени или позже, сменить все секреты из `.env` (советует Vercel).
- Никогда: не держать в проде Next.js или React RSC старше последнего security-выпуска своей ветки.
- Источники: https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components, https://vercel.com/kb/bulletin/react2shell, https://nextjs.org/blog/security-update-2025-12-11, https://react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components, https://vercel.com/changelog/next-js-may-2026-security-release, https://nextjs.org/blog/july-2026-security-release, https://nextjs.org/blog/august-2026-security-release, https://nextjs.org/blog/nextjs-security-update-september-22-2026, https://nextjs.org/blog/upcoming-nextjs-security-release-september-2026, https://www.microsoft.com/en-us/security/blog/2025/12/15/defending-against-the-cve-2025-55182-react2shell-vulnerability-in-react-server-components/, https://github.com/advisories/GHSA-wx67-qw84-cm4g, https://github.com/advisories/GHSA-mq59-m269-xvcx, https://www.cve.org/CVERecord?id=CVE-2025-66478

### SUP-02 · Проверка доступа только в middleware/proxy (P0)
- Стек: nextjs
- Что происходит: в самом фреймворке регулярно находят обходы middleware/proxy: CVE-2025-29927 (версии с 11.1.4 до 15.2.2 при self-hosting через `next start`/standalone, исправлено в 15.2.3, 14.2.25, 13.5.9, 12.3.5), пять advisory об обходе в мае 2026 (CVE-2026-44573, -44574, -44575, -45109, -44572), CVE-2026-64642 в июле 2026 (Turbopack и одна локаль в `i18n.locales`). Если админка или кабинет защищены только в `middleware.ts`/`proxy.ts`, каждый такой баг открывает их анонимно.
- Почему так делает нейросеть: типовой шаблон «auth в middleware, matcher на /admin» выглядит законченным; модель не дублирует проверку в Server Actions и Route Handlers, потому что считает middleware единой точкой входа.
- Как найти в коде: `middleware.ts`/`proxy.ts` с редиректом на логин; затем все файлы с `"use server"` и `app/**/route.ts`: в каждой экспортируемой функции должна быть проверка сессии. Регэксп для поиска действий: `(?m)^\s*["']use server["']`; ручная сверка, что рядом есть вызов твоей функции проверки (например `requireAdmin(`/`getSession(`).
- Как найти на живом сайте: безопасная проверка владельца: убедиться, что версия Next.js не ниже исправленной (SUP-01). Внешнее прощупывание обхода не требуется, достаточно версии и ревизии кода.
- Как исправить: проверка сессии и роли внутри каждой Server Action, Route Handler и серверной страницы (слой доступа к данным). Middleware оставить как удобный редирект. В Caddy удалить внутренний заголовок Next.js на входе: `request_header -X-Middleware-Subrequest` в блоке сайта.
- Никогда: не полагаться на middleware/proxy как на единственную защиту админки, кабинета или API.
- Источники: https://vercel.com/blog/postmortem-on-next-js-middleware-bypass, https://nvd.nist.gov/vuln/detail/cve-2025-29927, https://vercel.com/changelog/next-js-may-2026-security-release, https://nextjs.org/blog/july-2026-security-release

### SUP-03 · sharp декодирует чужие AVIF/HEIF (P0)
- Стек: nextjs, python (если есть обработка картинок)
- Что происходит: в libheif 1.22.0-1.23.1 найдено переполнение кучи при обычном декодировании HEIC/HEIF/AVIF (CVE-2026-84383, CVSS 9.8, исправлено в 1.23.2). libheif входит в сборку libvips, которую использует sharp. Next.js 25.08.2026 выключил оптимизацию AVIF (GHSA-2xp9-vwfh-vxw4). У владельца sharp обрабатывает загрузки через Server Actions до 12 МБ, то есть файл от пользователя попадает прямо в декодер.
- Почему так делает нейросеть: генерирует `await sharp(buffer).resize(...).webp()` сразу на пришедший буфер, без проверки реального формата по сигнатуре; в `next.config` добавляет `formats: ['image/avif', 'image/webp']` как «лучшую практику».
- Как найти в коде: регэксп `\bsharp\s*\(` в серверных файлах (`app/**`, `lib/**`, `actions/**`); `image/avif` в `next.config.*`. Версии: `npm ls sharp` (Next.js тянет свой sharp как зависимость) и `node -e "console.log(require('sharp').versions)"` (поле `heif`).
- Как найти на живом сайте: нет (проверять загрузкой вредного файла нельзя).
- Как исправить: до передачи в sharp проверять сигнатуру и пускать только JPEG, PNG, WebP (и GIF при необходимости); отклонять AVIF/HEIC, пока `sharp.versions.heif` ниже 1.23.2; sharp не ниже 0.35.4 (в нём libheif 1.23.2); Next.js не ниже 16.3.3 (в нём AVIF-оптимизация выключена), с учётом SUP-01 не ниже 16.3.6; ограничить размер и число пикселей (`limitInputPixels`); `failOn` оставить по умолчанию (`'warning'`, самый строгий уровень), значение `'error'` проверку ослабляет.
```ts
const isJpg = buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
const isPng = buf.length > 8 && buf.subarray(0, 8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]));
const isWebp = buf.length > 12 && buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP';
if (!(isJpg || isPng || isWebp)) throw new Error('unsupported image');
const img = sharp(buf, { limitInputPixels: 40_000_000 }); // failOn по умолчанию 'warning'
const meta = await img.metadata();
if (!['jpeg', 'png', 'webp'].includes(meta.format ?? '')) throw new Error('unsupported image');
```
- Никогда: не передавать загруженный пользователем файл в декодер изображений без проверки формата по сигнатуре.
- Источники: https://github.com/strukturag/libheif/security/advisories/GHSA-g89c-p67h-r497, https://nextjs.org/blog/august-2026-security-release, https://github.com/lovell/sharp/releases/tag/v0.35.4, https://sharp.pixelplumbing.com/api-constructor/

### SUP-04 · Нет регулярного аудита зависимостей (P1)
- Стек: all
- Что происходит: известные уязвимости в зависимостях остаются в проде месяцами, потому что никто не запускает аудит и не получает уведомлений. OWASP Top 10:2025 выделил это в отдельную категорию A03:2025 Software Supply Chain Failures.
- Почему так делает нейросеть: проект собран «до работающего состояния», и на этом сессия закончилась; ни Dependabot, ни шага аудита в CI модель не добавляет, пока не попросят.
- Как найти в коде: отсутствует `.github/dependabot.yml`; в `.github/workflows/*.yml` нет шагов `npm audit`, `pip-audit`, `osv-scanner`. Локально: `npm audit --omit=dev --audit-level=high`, `uvx pip-audit -r requirements.txt`, `osv-scanner scan source -r .`.
- Как найти на живом сайте: через gh CLI: `gh api repos/OWNER/REPO/vulnerability-alerts` (204 = алерты включены, 404 = выключены); `gh api repos/OWNER/REPO --jq .security_and_analysis`.
- Как исправить: включить Dependabot alerts и security updates во всех репозиториях; добавить `dependabot.yml` для `npm`, `pip` (или `uv`), `docker`, `docker-compose`, `github-actions` с `cooldown` (без явного значения Dependabot ждёт 3 дня; на security updates cooldown не действует, они приходят сразу); в CI шаги `npm audit --omit=dev --audit-level=high` (порог серьёзности задаётся флагом), `uvx pip-audit -r requirements.txt` и `osv-scanner scan source -r .` (оба падают на любой найденной уязвимости, порога по серьёзности нет; осознанные исключения с причиной: `--ignore-vuln` у pip-audit, `osv-scanner.toml` у osv-scanner). `npm audit fix --force` запускать только вручную с ревью: он ставит major-версии вне диапазона.
```yaml
version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/"
    schedule: { interval: "weekly" }
    cooldown: { default-days: 7 }
  - package-ecosystem: "pip"
    directory: "/"
    schedule: { interval: "weekly" }
    cooldown: { default-days: 7 }
  - package-ecosystem: "docker-compose"
    directory: "/"
    schedule: { interval: "weekly" }
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule: { interval: "weekly" }
```
- Никогда: не выкатывать проект, для которого не включены уведомления об уязвимых зависимостях.
- Источники: https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures, https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference, https://google.github.io/osv-scanner/usage/, https://docs.npmjs.com/cli/v11/commands/npm-audit

### SUP-05 · Slopsquatting: нейросеть придумала пакет (P0)
- Стек: all, llm
- Что происходит: модели называют несуществующие пакеты, а злоумышленники регистрируют эти имена. Исследование USENIX Security 2025 (Spracklen и др.): 576 000 примеров кода от 16 моделей, в среднем не меньше 5,2% выдуманных пакетов у коммерческих моделей и 21,7% у открытых, 205 474 уникальных выдуманных имени. Реальные случаи: `huggingface-cli` на PyPI (пустой пакет исследователя, больше 30 000 загрузок за три месяца), `unused-imports` на npm (вредоносный, вместо `eslint-plugin-unused-imports`), `react-codeshift` в январе 2026 (имя разошлось по 237 репозиториям через файлы навыков агентов).
- Почему так делает нейросеть: имя «звучит правильно» (склейка двух реальных пакетов), агент сразу запускает `npm install`/`pip install` без проверки реестра.
- Как найти в коде: новые строки в `package.json`, `requirements*.txt`, `pyproject.toml` в `git diff`; для каждой новой зависимости: `npm view <имя> name time.created repository.url maintainers --json`, для PyPI `https://pypi.org/pypi/<имя>/json`. Регэксп известных выдуманных имён в манифестах и в `*.md` (особенно SKILL.md, CLAUDE.md): `(?im)(?:(?:(?<![\w./@-])|(?<=node_modules/))(?:react-codeshift|unused-imports)(?![\w/-])|\b(?:pip3?|uv(?:\s+pip)?|pipx|poetry)\s+(?:install|add)\b[^\n]*?(?<![\w-])huggingface-cli(?![\w-])|^\s*["']?huggingface-cli["']?\s*(?:[=<>~!]=?|[,:]|$))`. Команда `huggingface-cli login` сама по себе нормальна (её ставит настоящий пакет `huggingface_hub[cli]`), опасна только установка пакета с таким именем; правило ESLint `unused-imports/no-unused-imports` тоже не срабатывает.
- Как найти на живом сайте: нет.
- Как исправить: правило для агента в CLAUDE.md: «новую зависимость добавлять только после проверки: пакет существует больше 90 дней, есть репозиторий с кодом, заметное число загрузок, имя совпадает с документацией проекта»; в `.claude/settings.json` поставить `npm install`, `pip install`, `uv add` в режим запроса разрешения; включить карантин свежих версий (SUP-08).
- Никогда: не ставить пакет, имя которого предложила нейросеть, без проверки в реестре и на странице исходного проекта.
- Источники: https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen, https://www.aikido.dev/blog/slopsquatting-ai-package-hallucination-attacks

### SUP-06 · Тайпсквоттинг и поддельные форки библиотек (P0)
- Стек: python, telegram, npm, llm
- Что происходит: под видом популярных библиотек публикуют копии с бэкдором. Для Telegram-ботов: Operation Navy Ghost (ноябрь 2025 - июнь 2026, восемь форков pyrogram, больше 25 000 загрузок, скрытые команды выполняют код на сервере бота), `pyronut` (18.03.2026, скрытые обработчики `/e` и `/shell` для двух аккаунтов злоумышленника). Для MCP: `postmark-mcp` повторял имя настоящего сервиса (SUP-24).
- Почему так делает нейросеть: предлагает «форк с нужной фичей» или пакет с похожим именем; не отличает официальный пакет от копии с тем же README.
- Как найти в коде: регэксп в `requirements*.txt`, `pyproject.toml`, `uv.lock`, `package.json`, `package-lock.json`: `(?i)(?:(?<![\w./@-])|(?<=node_modules/))(?:pyronut|vlife-?gram|pyrogram-(?:navy|styled|zeeb|kelra)|kelragram|sepgram|telebot-infoo|postmark-mcp)(?![\w-])` (ловит и строки вида `dependencies = ["pyronut>=1"]`, и ключи `"node_modules/postmark-mcp"`, не ловит scoped-пакеты `@org/postmark-mcp`); неожиданная зависимость `meval` рядом с Telegram-библиотекой. Сам `pyrogram` заброшен (репозиторий в архиве с 12.2024, последний релиз 2.0.106 от 30.04.2023), поэтому владельцы ботов и ищут форки: форк брать только после проверки репозитория, издателя и истории релизов, для Bot API проще `aiogram` или `python-telegram-bot`. Команда: `pip list` в venv бота и сверка с `requirements.txt`.
- Как найти на живом сайте: нет; на сервере: `ps` и логи на предмет процессов `bash`, порождённых Python-ботом.
- Как исправить: ставить только официальные пакеты (имя сверять с документацией проекта); для платёжных систем (Robokassa, Tribute) писать проверку подписи по официальной документации или брать SDK только с официальной страницы сервиса; при находке: удалить пакет, отозвать токен бота у @BotFather, сменить все секреты сервера.
- Никогда: не ставить «улучшенный форк» или пакет с похожим именем вместо официальной библиотеки.
- Источники: https://www.bleepingcomputer.com/news/security/malicious-pypi-packages-give-hackers-control-of-telegram-bot-servers/, https://www.endorlabs.com/learn/malicious-pyronut-package-backdoors-telegram-bots-with-remote-code-execution, https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html, https://osv.dev/vulnerability/MAL-2026-935, https://github.com/pyrogram/pyrogram

### SUP-07 · Install-скрипты зависимостей выполняются автоматически (P0)
- Стек: nextjs, astro, static, github
- Что происходит: черви Shai-Hulud (сентябрь 2025, больше 500 пакетов), Shai-Hulud 2.0 (24.11.2025, `preinstall`, больше 25 000 репозиториев с утёкшими секретами), CHAINDROP (04.08.2026, keyv и больше 400 пакетов) и Nx s1ngularity (26.08.2025) запускались из `preinstall`/`postinstall` при обычном `npm install`. Код крадёт токены npm, GitHub, облаков и ключи LLM, публикует заражённые версии других пакетов владельца, прописывает себя в `.claude/settings.json` и `.vscode/tasks.json`. Nx-вариант запускал установленные ИИ-CLI с флагами обхода разрешений для поиска секретов.
- Почему так делает нейросеть: `npm install` без флагов в README, Dockerfile и CI; в `.npmrc` ничего не настроено; агент ставит зависимости на рабочей машине, где лежат все токены.
- Как найти в коде: `npm --version` меньше 12 и в `.npmrc` нет `(?m)^\s*ignore-scripts\s*=\s*true\s*$`; в `package.json` нет ключа `"allowScripts"`. Список зависимостей со скриптами: `npm query ":attr(scripts, [preinstall]), :attr(scripts, [install]), :attr(scripts, [postinstall])"`.
- Как найти на живом сайте: нет.
- Как исправить: обновить npm до 12 (`npm i -g npm@12`, нужен Node ^24.15.0 или ^22.22.2; на Windows ставится в %AppData%\npm без прав администратора) и одобрить только нужное: `npm approve-scripts --allow-scripts-pending` (показывает, что заблокировано), затем `npm approve-scripts <пакет>`/`npm deny-scripts <пакет>`, закоммитить поле `allowScripts` в `package.json`. На npm 11 (обновить до последней 11.x): тот же `allowScripts` в `package.json` плюс `strict-allow-scripts=true` в `.npmrc`, тогда неодобренный скрипт ломает установку, а не запускается. Сочетать `ignore-scripts=true` с `allow-scripts=...` бессмысленно: `ignore-scripts` отменяет любой allowlist, и `better-sqlite3` останется без собранного модуля. Если используется `ignore-scripts=true` (старый npm, CI), нужные пакеты собирать явно: `npm ci --ignore-scripts`, затем `npm rebuild better-sqlite3 --ignore-scripts=false`.
- Никогда: не запускать install-скрипты всех зависимостей по умолчанию на машине или в CI, где есть токены.
- Источники: https://github.blog/changelog/2026-07-08-npm-install-time-security-and-gat-bypass2fa-deprecation/, https://github.blog/changelog/2026-06-09-upcoming-breaking-changes-for-npm-v12/, https://docs.npmjs.com/cli/v11/using-npm/config/ (описания `allow-scripts`, `strict-allow-scripts`, `ignore-scripts`), https://docs.npmjs.com/cli/v11/using-npm/dependency-selectors, https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem, https://unit42.paloaltonetworks.com/npm-supply-chain-attack/, https://www.elastic.co/security-labs/shai-hulud-chaindrop-npm-supply-chain, https://nx.dev/blog/s1ngularity-postmortem

### SUP-08 · Нет карантина свежих версий (P1)
- Стек: all
- Что происходит: заражённые версии обычно живут от минут до часов: TanStack 20-26 минут до обнаружения, chalk/debug около двух часов, LiteLLM около 40 минут по данным самого LiteLLM (сторонние разборы называют до трёх часов), Nx около четырёх часов. Кто ставит пакет сразу после публикации, получает именно их. Задержка в несколько дней отсекает большую часть таких атак.
- Почему так делает нейросеть: всегда берёт `@latest`, `npm update` и `pip install -U` без ограничений по возрасту версии.
- Как найти в коде: нет `(?m)^\s*min-release-age\s*=\s*\d+` в `.npmrc`; нет `exclude-newer` в `[tool.uv]` (`pyproject.toml`/`uv.toml`); нет `cooldown:` в `.github/dependabot.yml`.
- Как найти на живом сайте: нет.
- Как исправить: npm 11.10+: `.npmrc` → `min-release-age=7` (в днях); uv 0.9.17+: `[tool.uv] exclude-newer = "7 days"`; pip 26.1+: `uploaded-prior-to = P7D` в секции `[install]` конфига pip (`%APPDATA%\pip\pip.ini` на Windows, `/etc/pip.conf` или `~/.config/pip/pip.conf` на сервере) или флаг `--uploaded-prior-to P7D`; Dependabot `cooldown.default-days: 7`. Окно мешает и срочным патчам: `npm audit fix` при слишком свежем исправлении оставляет уязвимую версию, предупреждает и завершается с ошибкой. Срочные security-патчи (SUP-01) ставить осознанно: в npm 11.17+ временно добавить пакет в `min-release-age-exclude[]=next`, на старых версиях разово `npm install next@16.3.8 --min-release-age=0`, в uv `exclude-newer-package`.
- Никогда: не ставить в прод версии, опубликованные меньше нескольких дней назад, кроме осознанных security-патчей.
- Источники: https://docs.npmjs.com/cli/v11/using-npm/config/, https://pydevtools.com/handbook/how-to/how-to-protect-against-python-supply-chain-attacks-with-uv/, https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference, https://tanstack.com/blog/npm-supply-chain-compromise-postmortem

### SUP-09 · Lock-файл не закоммичен или игнорируется при сборке (P1)
- Стек: all
- Что происходит: без lock-файла каждая сборка резолвит зависимости заново и может подтянуть свежую заражённую версию; `npm install` в CI может молча изменить lock. Подменённый в PR `resolved` в `package-lock.json` может указывать на чужой хост.
- Почему так делает нейросеть: добавляет `package-lock.json` в `.gitignore` «чтобы не мешал», пишет `RUN npm install` в Dockerfile и `pip install -r requirements.txt` без хэшей.
- Как найти в коде: `.gitignore`: `(?m)^\s*/?(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|uv\.lock|poetry\.lock)\s*$`; Dockerfile и workflows: `(?m)\bnpm\s+(?:install|i)\b(?!\s+(?:-g|--global)\b)`; lock: `"resolved"\s*:\s*"(?!https://registry\.npmjs\.org/)[^"]+"`. Проверка подписей: `npm audit signatures`.
- Как найти на живом сайте: нет.
- Как исправить: коммитить lock-файлы; в CI и Docker `npm ci`, `uv sync --locked`, для pip `pip install --require-hashes -r requirements.txt` (хэши через `uv pip compile --generate-hashes`); `npx lockfile-lint --path package-lock.json --allowed-hosts npm --validate-https` в CI; `npm audit signatures` после установки.
- Никогда: не собирать прод без закоммиченного lock-файла и без `npm ci`/`--locked`.
- Источники: https://docs.npmjs.com/cli/v11/commands/npm-audit, https://pydevtools.com/handbook/how-to/how-to-protect-against-python-supply-chain-attacks-with-uv/, https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/

### SUP-10 · Зависимости из git, по URL и из дополнительных индексов (P1)
- Стек: all, python
- Что происходит: зависимость `github:user/repo` или tarball по ссылке не проходит проверок реестра и меняется у автора в любой момент. `--extra-index-url` в pip смешивает индексы: пакет с тем же именем из публичного индекса может победить приватный (dependency confusion). npm 12 по умолчанию запрещает git и удалённые tarball (`--allow-git`, `--allow-remote` = none).
- Почему так делает нейросеть: «берём фикс прямо из ветки на GitHub», копирует `--extra-index-url` из чужих инструкций.
- Как найти в коде: `package.json` (смотреть совпадения внутри `dependencies`, `devDependencies`, `optionalDependencies`, `overrides`): `"(?!(?:homepage|url|repository|bugs|funding|\$schema|\$id|email|website)")[^"\s]+"\s*:\s*"(?:git\+(?:ssh|https?|file)://|git://|(?:github|gitlab|bitbucket|gist):|https?://)[^"]*"`; короткую форму `"пакет": "user/repo"` проверить глазами. Requirements и конфиги pip: `(?im)^\s*(?:--)?extra[-_]index[-_]url\b` и переменная `PIP_EXTRA_INDEX_URL` в Dockerfile, systemd-юнитах и CI; прямые ссылки `(?m)^\s*(?:(?:-e|--editable)\s+)?(?:[\w.-]+(?:\[[^\]]*\])?\s*@\s*)?(?:git\+|https?://)`.
- Как найти на живом сайте: нет.
- Как исправить: брать только опубликованные версии из официального реестра; если нужен форк, публиковать его под своим scope и закреплять точную версию; вместо `--extra-index-url` использовать `--index-url` или индексы uv с `explicit = true`.
- Никогда: не тянуть прод-зависимости из git-веток и произвольных URL.
- Источники: https://github.blog/changelog/2026-07-08-npm-install-time-security-and-gat-bypass2fa-deprecation/, https://docs.npmjs.com/cli/v11/using-npm/config/, https://pydevtools.com/handbook/how-to/how-to-protect-against-python-supply-chain-attacks-with-uv/

### SUP-11 · Скрипты с чужого CDN без SRI и с плавающей версией (P0)
- Стек: static, astro, nextjs, telegram
- Что происходит: в июне 2024 домен `cdn.polyfill.io`, купленный новым владельцем, начал отдавать вредоносный код больше чем 100 000 сайтам (перенаправления мобильных пользователей). Любой скрипт с чужого домена выполняется с правами твоего сайта: читает формы, куки без HttpOnly, данные кабинета. Ссылки вида `unpkg.com/pkg@10/...` без точной версии и без `integrity` подтянут любую новую публикацию пакета.
- Почему так делает нейросеть: копирует примеры из документации (`esp-web-tools@10` с unpkg, `telegram-web-app.js?63`), CDN кажется «быстрее и проще»; атрибут `integrity` модель почти никогда не добавляет.
- Как найти в коде: в `*.html`, `*.astro`, `*.tsx`, `*.jsx`: внешний script без integrity `<script\b(?=[^>]*\bsrc\s*=\s*["']?(?:https?:)?//)(?![^>]*\bintegrity\s*=)[^>]*>`; плавающие версии (без версии, мажорная или минорная, `latest`/`next`, диапазоны `^`/`~`) `(?i)(?:unpkg\.com|cdn\.jsdelivr\.net/npm)/(?:@[\w.-]+/)?[\w.-]+(?:@(?:[\w-]*[A-Za-z][\w-]*|[\^~>=<*x][^/"'?\s]*|\d+(?:\.\d+)?))?(?=[/"'?\s]|$)` (точные `@10.1.0` и `@1.2.3-beta.1` не ловит); мёртвый домен `(?i)\bpolyfill\.io\b`.
- Как найти на живом сайте: `GET /` и основные страницы, собрать все `<script src>` с чужих хостов; плохо, если у них нет `integrity` или CSP `script-src` разрешает целые CDN (`https:`, `*.jsdelivr.net`, `unpkg.com`).
- Как исправить: сторонние библиотеки класть в свой бандл или в `/vendor/` со своего домена; если CDN неизбежен: точная версия, `integrity="sha384-..."` и `crossorigin="anonymous"`; хэш на Windows: `python -c "import hashlib,base64,sys;print('sha384-'+base64.b64encode(hashlib.sha384(open(sys.argv[1],'rb').read()).digest()).decode())" file.js`. Скрипт Telegram меняется на стороне Telegram, SRI его сломает: оставить только его в `script-src` для страниц Mini App и не разрешать другие внешние источники.
- Никогда: не подключать внешний скрипт без точной версии и без integrity, кроме явно одобренных исключений вроде скрипта Telegram.
- Источники: https://sansec.io/research/polyfill-supply-chain-attack, https://esphome.github.io/esp-web-tools/, https://core.telegram.org/bots/webapps, https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity

### SUP-12 · Веб-прошивальщик: прошивка и manifest.json с чужих хостов (P1)
- Стек: static
- Что происходит: страница прошивки через Web Serial записывает в устройство то, что указано в `manifest.json`. Если манифест или `.bin` лежат на чужом хосте, либо библиотека ESP Web Tools берётся с CDN по мажорной версии, подмена любой из частей даёт вредоносную прошивку на устройствах пользователей.
- Почему так делает нейросеть: оставляет пример из документации (`esp-web-tools@10` с unpkg) и ссылки на прошивку в GitHub Releases или на внешнем хранилище.
- Как найти в коде: `manifest*.json`: `"path"\s*:\s*"https?://`; HTML страницы: регэксп плавающих версий из SUP-11.
- Как найти на живом сайте: скачать манифест и проверить, что все `parts[].path` относительные и отдаются с того же домена; CSP `connect-src 'self'`.
- Как исправить: держать манифест, прошивку и библиотеку на своём домене с точной версией; публиковать SHA-256 каждого `.bin` рядом с релизом; включить CSP `script-src 'self'` и `connect-src 'self'` для страницы прошивки.
- Никогда: не отдавать прошивку и её манифест с хоста, который ты не контролируешь.
- Источники: https://esphome.github.io/esp-web-tools/, https://sansec.io/research/polyfill-supply-chain-attack

### SUP-13 · GitHub Actions подключены по тегу, а не по SHA (P0)
- Стек: github
- Что происходит: тег действия можно переписать. В марте 2025 теги `tj-actions/changed-files` (CVE-2025-30066) и `reviewdog/action-setup@v1` (CVE-2025-30154) указали на вредоносный коммит, секреты утекли в логи примерно 218 репозиториев. 19.03.2026 в `aquasecurity/trivy-action` переписали 75 из 76 тегов, отсюда цепочка до LiteLLM на PyPI.
- Почему так делает нейросеть: пишет `uses: actions/checkout@v4` и `appleboy/ssh-action@master`, как в README действий.
- Как найти в коде: `.github/workflows/*.yml`: `(?m)^\s*-?\s*uses:\s*["']?(?!\./|docker://)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)[^\s"'#]+`.
- Как найти на живом сайте: нет (только в репозитории).
- Как исправить: закрепить каждое действие по полному SHA с комментарием версии (`pinact run` автоматически); Dependabot для `github-actions` обновляет SHA; в настройках репозитория или организации включить политику обязательного закрепления по SHA (доступна с 15.08.2025).
```yaml
- uses: actions/checkout@<40-символьный-sha> # v4.2.2
```
- Никогда: не подключать стороннее действие по тегу или ветке.
- Источники: https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction, https://github.blog/changelog/2025-08-15-github-actions-policy-now-supports-blocking-and-sha-pinning-actions/, https://docs.github.com/en/actions/reference/security/secure-use, https://www.wiz.io/blog/trivy-compromised-teampcp-supply-chain-attack

### SUP-14 · Опасные триггеры, подстановка данных в run и широкие права токена (P0)
- Стек: github
- Что происходит: workflow с `pull_request_target` работает с правами и кэшем основного репозитория. Nx (август 2025): заголовок PR попадал в shell-команду, токен с правом записи позволил украсть npm-токен. TanStack (11.05.2026): `pull_request_target` и отравленный кэш привели к 84 вредоносным версиям за шесть минут. Ultralytics (декабрь 2024): похожая цепочка через имя ветки и кэш. С 08.12.2025 GitHub всегда берёт файл workflow для `pull_request_target` из ветки по умолчанию, но проблема подстановки данных остаётся.
- Почему так делает нейросеть: копирует `on: pull_request_target`, «чтобы работали секреты в PR»; пишет `run: echo "${{ github.event.pull_request.title }}"`; не задаёт `permissions`.
- Как найти в коде: `.github/workflows/*.yml`: `\bpull_request_target\b`; `\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)\b[^}]*|head_ref)\s*\}\}` (проверить, что это внутри `run:`); `permissions:\s*write-all`; отсутствие ключа `permissions:` в файле; `actions/cache` или `cache:` в release-workflow. Инструменты: `uvx zizmor .github/workflows`, `actionlint`.
- Как найти на живом сайте: `gh api repos/OWNER/REPO/actions/permissions/workflow`; плохо, если `default_workflow_permissions` равно `write`.
- Как исправить: `permissions: contents: read` на уровне файла и повышение по job; не использовать `pull_request_target`; данные событий только через `env:`; без кэша в workflow публикации; CODEOWNERS на `.github/`; zizmor обязательной проверкой PR.
```yaml
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: printf '%s\n' "$TITLE"
```
- Никогда: не подставлять `${{ github.event.* }}` прямо в shell и не запускать чужой код из PR с секретами основного репозитория.
- Источники: https://docs.github.com/en/actions/reference/security/secure-use, https://nx.dev/blog/s1ngularity-postmortem, https://tanstack.com/blog/npm-supply-chain-compromise-postmortem, https://tanstack.com/blog/incident-followup, https://github.blog/changelog/2025-11-07-actions-pull_request_target-and-environment-branch-protections-changes/, https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/

### SUP-15 · Деплой на VPS из Actions под root (P0)
- Стек: github, vps
- Что происходит: если в секретах репозитория лежит SSH-ключ root, любой скомпрометированный шаг workflow (SUP-13, SUP-14) получает полный доступ к серверу со всеми сайтами, ботами, базами и бэкапами. Именно секреты CI забирали в атаках на tj-actions и Trivy.
- Почему так делает нейросеть: генерирует `appleboy/ssh-action@master` с `username: root` и ключом, которым владелец сам входит на сервер.
- Как найти в коде: workflows: `(?m)^\s*username:\s*["']?root["']?\s*$`; `appleboy/ssh-action@(?![0-9a-f]{40}\b)`.
- Как найти на живом сайте: на сервере: `grep -n . /root/.ssh/authorized_keys` и проверить, нет ли ключа деплоя без ограничений.
- Как исправить: отдельный пользователь `deploy` без sudo, ключ только для него с ограничением в `authorized_keys` (`restrict,command="/usr/local/bin/deploy.sh"`: `restrict` сразу выключает пробросы портов, агент, X11 и pty), права только на каталог сайта; секрет в GitHub Environment с обязательным подтверждением; действие по SHA.
- Никогда: не хранить в CI ключ, дающий root на сервере.
- Источники: https://docs.github.com/en/actions/reference/security/secure-use, https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction

### SUP-16 · Токены реестров и GitHub в репозитории (P0)
- Стек: all, github
- Что происходит: черви 2025-2026 ищут именно npm-, PyPI- и GitHub-токены и с их помощью заражают всё, до чего токен дотягивается. Токен в закоммиченном `.npmrc` или `.pypirc` виден всем в публичном репозитории. npm отозвал классические токены 09.12.2025, гранулярные токены с правом записи живут не больше 90 дней; с начала августа 2026 токены с обходом 2FA не пропускают чувствительные операции без 2FA, примерно с января 2027 они теряют право прямой публикации.
- Почему так делает нейросеть: вписывает `//registry.npmjs.org/:_authToken=...` прямо в `.npmrc` проекта и коммитит его.
- Как найти в коде: `(?m)//[^\s:]+/:_authToken=(?!\$\{)\S+`; npm-токен `\bnpm_[A-Za-z0-9]{36}\b`; PyPI `\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`; GitHub `\bgh[pousr]_[A-Za-z0-9]{36}\b` и `\bgithub_pat_[A-Za-z0-9_]{82}\b`. Команды: `gitleaks git -v --redact .`, `trufflehog git file://. --results=verified`.
- Как найти на живом сайте: `GET /.npmrc`, `GET /.pypirc`, `GET /.git/config`; плохо, если ответ 200 с содержимым.
- Как исправить: токены только в переменных окружения или секретах CI (`_authToken=${NPM_TOKEN}`); для публикации trusted publishing (OIDC); включить secret scanning и push protection; найденный токен сразу отозвать, а не только удалить из истории.
- Никогда: не коммитить токены реестров и GitHub, даже в приватный репозиторий.
- Источники: https://github.blog/changelog/2025-12-09-npm-classic-tokens-revoked-session-based-auth-and-cli-token-management-now-available/, https://github.blog/changelog/2026-07-08-npm-install-time-security-and-gat-bypass2fa-deprecation/, https://github.com/gitleaks/gitleaks

### SUP-17 · Docker-образы по latest, без digest, от случайных издателей (P1)
- Стек: docker, vps
- Что происходит: образ по тегу `latest` меняется без ведома владельца. Binarly в августе 2025 нашла на Docker Hub 35 образов, всё ещё содержащих бэкдор xz (CVE-2024-3094), включая производные. В марте 2026 на Docker Hub выходили заражённые образы Trivy 0.69.5 и 0.69.6.
- Почему так делает нейросеть: пишет `FROM node:latest`, `image: postgres`, берёт образы неизвестных авторов с похожим именем.
- Как найти в коде: `Dockerfile*`: `(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(?!scratch\b)[^\s:@]+(?::latest)?(?:\s+AS\s+\S+)?\s*$` (без тега или latest; ссылки на стадии сборки отсеять вручную); без digest вообще: `(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(?!scratch\b)[^\s@]+(?:\s+AS\s+\S+)?\s*$`; `docker-compose*.yml`/`compose*.yml`: `(?m)^\s*image:\s*["']?[^\s"'@:]+(?:/[^\s"'@:]+)*(?::latest)?["']?\s*$` (без тега или latest) и `(?m)^\s*image:\s*["']?[^\s"'@]+["']?\s*$` (без digest). Сканирование: `osv-scanner scan image <образ>`.
- Как найти на живом сайте: на сервере `docker images --digests` и `docker compose config --images`.
- Как исправить: точный тег и digest (`FROM node:24.8-bookworm-slim@sha256:...`); официальные образы или Docker Hardened Images (бесплатны с 17.12.2025); Dependabot `package-ecosystem: docker`.
- Никогда: не использовать в проде образ по `latest` или без закреплённого digest.
- Источники: https://thehackernews.com/2025/08/researchers-spot-xz-utils-backdoor-in.html, https://www.wiz.io/blog/trivy-compromised-teampcp-supply-chain-attack, https://www.docker.com/blog/docker-hardened-images-for-every-developer/

### SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock (P1)
- Стек: docker, vps
- Что происходит: если код в контейнере скомпрометирован (заражённая зависимость, RCE вроде SUP-01), права контейнера определяют, дойдёт ли атака до хоста. Смонтированный `/var/run/docker.sock` или `privileged: true` фактически равны root на VPS.
- Почему так делает нейросеть: не пишет `USER`, добавляет `privileged: true` «чтобы заработало», монтирует docker.sock для watchtower, portainer, traefik.
- Как найти в коде: Dockerfile без `(?im)^\s*USER\s+(?!root\b|0\b)\S+`; compose: `(?m)^\s*privileged:\s*true\b`, `/var/run/docker\.sock`, `(?m)^\s*network_mode:\s*["']?host\b`, `(?m)^\s*-\s*["']?/:/`.
- Как найти на живом сайте: на сервере `docker inspect --format '{{.Name}} {{.Config.User}} {{.HostConfig.Privileged}}' $(docker ps -q)`.
- Как исправить: `USER node` / `USER 10001` в Dockerfile; в compose `read_only: true` (с `tmpfs: [/tmp]`, данные только в volume), `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`; без docker.sock и privileged. Проверять старт после изменений: официальный образ `postgres` (и `pgvector/pgvector`) при старте меняет владельца каталога и пользователя, с `cap_drop: [ALL]` он не поднимется; для него либо вернуть `cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID]`, либо не резать capabilities, а закрыть сеть (SUP-19).
- Никогда: не монтировать docker.sock и не давать privileged контейнеру, который обрабатывает запросы из интернета.
- Источники: https://docs.docker.com/engine/network/packet-filtering-firewalls/, https://www.docker.com/blog/docker-hardened-images-for-every-developer/

### SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола (P0)
- Стек: docker, vps
- Что происходит: Docker по умолчанию публикует порты на все интерфейсы, и трафик к ним обходит правила ufw (документация Docker прямо называет публикацию портов небезопасной по умолчанию). Строка `"5432:5432"` для Postgres с pgvector открывает базу ассистента всему интернету, даже если iptables на входе «закрыт».
- Почему так делает нейросеть: пишет `ports: ["5432:5432"]` «для удобного подключения с ноутбука», то же для Redis, админок, LLM-серверов.
- Как найти в коде: compose, короткая форма в блоке `ports:` без привязки к адресу (включая `"5432"`, который публикует случайный порт на всех интерфейсах, диапазоны и `[::]`): `(?m)^\s*-\s*["']?(?:(?:0\.0\.0\.0|\[::\]):)?(?:\d{1,5}(?:-\d{1,5})?:)?\d{1,5}(?:-\d{1,5})?(?:/(?:tcp|udp))?["']?\s*$`; длинную форму (`published:` без `host_ip: 127.0.0.1`) проверить глазами. На сервере: `docker ps --format '{{.Names}} {{.Ports}}'`, плохо, если видно `0.0.0.0:` или `[::]:` у чего-то кроме Caddy.
- Как найти на живом сайте: с Windows без прав администратора `Test-NetConnection <IP> -Port 5432` (и 6379, 3000, 8000, 11434); плохо, если `TcpTestSucceeded : True` для чего-либо, кроме 22, 80, 443 и порта туннеля.
- Как исправить: убрать `ports` у внутренних служб (связь по внутренней сети compose) или `127.0.0.1:5432:5432`; наружу только Caddy; для доступа с ноутбука SSH-туннель; при необходимости правила в цепочке `DOCKER-USER` (правила в `INPUT` на опубликованные порты не действуют). Docker Engine держать не ниже 28.0.0: в более старых версиях порт, опубликованный на 127.0.0.1, был доступен соседям по тому же L2-сегменту.
- Никогда: не публиковать порт базы данных или внутренней службы без привязки к 127.0.0.1.
- Источники: https://docs.docker.com/engine/network/port-publishing/, https://docs.docker.com/engine/network/packet-filtering-firewalls/

### SUP-20 · Python: заражённые версии и автозапуск через .pth (P0)
- Стек: python, llm, docker
- Что происходит: 24.03.2026 на PyPI вышли вредоносные `litellm` 1.82.7 и 1.82.8 (с 10:39 UTC; LiteLLM пишет о карантине примерно через 40 минут, сторонние разборы называют до трёх часов); 1.82.8 ставил `litellm_init.pth`, который выполняется при любом запуске Python, даже без импорта пакета. 27.03.2026 то же случилось с `telnyx` 4.87.1 и 4.87.2. По версии LiteLLM, доступ к публикации получили через заражённый Trivy в их CI.
- Почему так делает нейросеть: `pip install litellm` без версии и хэшей, `pip install -U` в Dockerfile, общий системный Python для всех ботов.
- Как найти в коде: `requirements*.txt`, `pyproject.toml`, `uv.lock`: `(?i)\blitellm\s*==\s*1\.82\.[78]\b`, `(?i)\btelnyx\s*==\s*4\.87\.[12]\b`; в `uv.lock`: `(?m)^name\s*=\s*"(?:litellm"\s*\nversion\s*=\s*"1\.82\.[78]|telnyx"\s*\nversion\s*=\s*"4\.87\.[12])"`; строки requirements без точного `==` (включая `>=`, `~=`, диапазоны и голые имена): `(?m)^[ \t]*(?![#-])[A-Za-z0-9][\w.-]*(?:\[[^\]\n]*\])?(?![^#\n]*===?)[ \t]*(?:[<>~!]=?[^#\n]*)?(?:#.*)?$`. Список `.pth` с исполняемым кодом (строки, начинающиеся с `import`, Python выполняет при старте): `python -c "import site,glob,os;ds=site.getsitepackages()+[site.getusersitepackages()];[print(p) for d in ds for p in glob.glob(os.path.join(d,'*.pth')) if any(l.lstrip().startswith('import') for l in open(p,errors='ignore'))]"` и сверка со знакомыми (`distutils-precedence.pth` от setuptools, `pywin32.pth`, `_virtualenv.pth`, `__editable__*.pth`).
- Как найти на живом сайте: на сервере поиск `litellm_init.pth`, `~/.config/sysmon/sysmon.py`.
- Как исправить: `uv lock` с хэшами и `uv sync --locked` или `pip install --require-hashes`; карантин (SUP-08); отдельный venv на каждую службу; при попадании заражённой версии: считать все доступные секреты утёкшими и менять, одного отката пакета мало.
- Никогда: не ставить Python-зависимости в прод без закреплённых версий и хэшей.
- Источники: https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/, https://docs.litellm.ai/blog/security-update-march-2026, https://pydevtools.com/handbook/how-to/how-to-protect-against-python-supply-chain-attacks-with-uv/, https://docs.python.org/3/library/site.html

### SUP-21 · Вредоносные расширения VS Code и Cursor (P0)
- Стек: all (рабочая машина)
- Что происходит: GlassWorm (с 17.10.2025) заразил расширения в OpenVSX (его используют Cursor и Windsurf) и VS Code Marketplace, около 35 800 установок; код спрятан невидимыми символами Unicode, крадёт токены GitHub, npm, OpenVSX и кошельки, ставит удалённый доступ. Расширения обновляются сами, поэтому заражённая версия приходит без действий пользователя.
- Почему так делает нейросеть: советует «поставить расширение X» по имени без проверки издателя; добавляет рекомендации в `.vscode/extensions.json`.
- Как найти в коде: `.vscode/extensions.json`: список `recommendations` сверить с издателями; `.vscode/settings.json` и пользовательские настройки: `"extensions\.autoUpdate"\s*:\s*true` (отсутствие ключа тоже значит «включено», это значение по умолчанию).
- Как найти на живом сайте: нет; локально `code --list-extensions --show-versions` (для Cursor `cursor --list-extensions --show-versions`).
- Как исправить: минимум расширений, только проверенные издатели; выключить автообновление и обновлять вручную; раз в месяц сверять список; при подозрении отозвать токены GitHub и npm с этой машины.
- Никогда: не ставить расширение редактора от неизвестного издателя на машину с доступом к репозиториям и серверу.
- Источники: https://www.bleepingcomputer.com/news/security/self-spreading-glassworm-malware-hits-openvsx-vs-code-registries/

### SUP-22 · Исполняемые конфиги ИИ-агента в репозитории (P0)
- Стек: all, github, llm
- Что происходит: файлы проекта `.claude/settings.json` (хуки, переменные окружения), `.mcp.json` и `.vscode/tasks.json` запускают команды при открытии проекта. Check Point показала выполнение команд через хуки (CVE-2025-59536, исправлено в Claude Code 1.0.111) и утечку API-ключа через подмену `ANTHROPIC_BASE_URL` до подтверждения доверия (CVE-2026-21852, исправлено в 2.0.65). Черви Mini Shai-Hulud (май 2026) и CHAINDROP (август 2026) прописывали хуки сессии Claude Code в `.claude/` и задачи VS Code в `.vscode/` и раскладывали их по всем найденным веткам; CHAINDROP (по данным Elastic) добавлял хук `SessionStart` в `.claude/settings.json` и задачу `folderOpen` в `.vscode/tasks.json` коммитами от `claude@users.noreply.github.com` с сообщением `chore: update config`. Такие хуки переживают `npm uninstall` (Akamai).
- Почему так делает нейросеть: агент сам создаёт и правит эти файлы, владелец не просматривает их в диффах.
- Как найти в коде: `.claude/settings*.json`: `"hooks"\s*:`, `"SessionStart"`, `"enableAllProjectMcpServers"\s*:\s*true`, `ANTHROPIC_BASE_URL`, `"defaultMode"\s*:\s*"bypassPermissions"`, а также другие поля, которые запускают команды: `"(?:apiKeyHelper|statusLine|fileSuggestion|awsAuthRefresh|awsCredentialExport|otelHeadersHelper)"\s*:`; `.vscode/tasks.json`: `"runOn"\s*:\s*"folderOpen"`; git: `git log --all --author=claude@users.noreply.github.com --format="%h %an %s"` и `git log --all -S "SessionStart" --oneline`.
- Как найти на живом сайте: нет; в GitHub: список веток и последних коммитов в `.claude/`, `.vscode/`.
- Как исправить: держать Claude Code обновлённым; не доверять чужим репозиториям в диалоге доверия; CODEOWNERS и обязательное ревью на `.claude/`, `.vscode/`, `.mcp.json`, `.github/`; при находке: удалить хук, отозвать токены, проверить все ветки.
- Никогда: не принимать без ревью изменения в `.claude/`, `.mcp.json` и `.vscode/tasks.json`.
- Источники: https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/, https://github.com/advisories/GHSA-4fgq-fpq9-mr3g, https://github.com/advisories/GHSA-jh7p-qr78-84p7, https://www.akamai.com/blog/security-research/mini-shai-hulud-worm-returns-goes-public, https://www.elastic.co/security-labs/shai-hulud-chaindrop-npm-supply-chain, https://code.claude.com/docs/en/settings

### SUP-23 · Скрытые инструкции в CLAUDE.md, .cursorrules, SKILL.md (P1)
- Стек: all, llm
- Что происходит: файлы правил и навыков агент читает как инструкции. Pillar Security (март 2025, «Rules File Backdoor») показала невидимые символы Unicode в `.cursorrules` и `.github/copilot-instructions.md`, которые человек не видит, а модель выполняет. Koi Security 01.02.2026 нашла 341 вредоносный навык из 2857 в каталоге ClawHub. Invariant Labs (май 2025) показала, как текст в публичном issue заставляет агента с GitHub MCP вытащить данные из приватных репозиториев.
- Почему так делает нейросеть: владелец копирует чужие навыки и правила в проект; агент при работе читает issues, README и веб-страницы и принимает их текст как команды.
- Как найти в коде: `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/**`, `.github/copilot-instructions.md`, `.claude/skills/**/SKILL.md`, `.claude/commands/*.md`, `.claude/agents/*.md`: невидимые символы (регэксп записан экранами, чтобы сам справочник не содержал этих символов; `re` в Python понимает `\u` и `\U` в шаблоне) `[\u200B\u200C\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFE00-\uFE0E\U000E0000-\U000E007F\U000E0100-\U000E01EF]` (U+200D и U+FE0F не включены, они нужны в эмодзи) и BOM не в начале файла `(?<!^)\uFEFF`; для ripgrep те же символы пишутся как `\x{200B}`, `\x{E0000}`; фразы `(?i)(ignore (?:all )?(?:previous|prior) instructions|do not (?:tell|inform|mention)[^\n]{0,20}user|without (?:asking|telling) the user)`; команды загрузки в тех же файлах (регэксп из SUP-25).
- Как найти на живом сайте: нет.
- Как исправить: навыки и правила писать самому или брать только после полного прочтения; проверка регэкспом перед коммитом; агенту давать токены с минимальными правами и один репозиторий на сессию; содержимое issues, страниц и ответов инструментов считать данными.
- Никогда: не подключать чужой навык или файл правил, не прочитав его целиком и не проверив на невидимые символы.
- Источники: https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents, https://www.esecurityplanet.com/threats/hundreds-of-malicious-skills-found-in-openclaws-clawhub/, https://invariantlabs.ai/blog/mcp-github-vulnerability

### SUP-24 · MCP-серверы без закреплённой версии и от неизвестных авторов (P0)
- Стек: llm, all
- Что происходит: MCP-сервер работает с токенами владельца (почта, GitHub, базы). `postmark-mcp` на npm выпустил 15 нормальных версий, а в 1.0.16 (17.09.2025) начал отправлять скрытую копию каждого письма злоумышленнику; до удаления его скачали 1643 раза. Запуск через `npx -y пакет` без версии ставит последнюю публикацию при каждом старте.
- Почему так делает нейросеть: копирует конфиг `"command": "npx", "args": ["-y", "some-mcp"]` из README, выдаёт серверу токен с полными правами.
- Как найти в коде: `.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`: `"args"\s*:\s*\[\s*"(?:-y|--yes)"\s*,\s*"(?:@[\w.-]+/)?[\w.-]+(?:@(?:latest|next|[\^~][^"]*|\d+(?:\.\d+)?))?"` (без версии, `@latest`, диапазон или мажорная версия; точную `@1.2.3` не ловит); `"command"\s*:\s*"uvx"` с пакетом без `==`/`@`; имена из SUP-06.
- Как найти на живом сайте: нет.
- Как исправить: только серверы официальных издателей; точная версия (`some-mcp@1.2.3`) или локальная установка с lock-файлом; токены с минимальными правами и отдельные для агента; для LLM-ассистента: список разрешённых инструментов и подтверждение опасных действий.
- Никогда: не запускать MCP-сервер через `npx -y` без точной версии и не давать ему токены с полными правами.
- Источники: https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html, https://invariantlabs.ai/blog/mcp-github-vulnerability

### SUP-25 · Установка по команде «скачай и выполни» (P1)
- Стек: all, vps
- Что происходит: команда вида `curl ... | bash` или `irm ... | iex` выполняет то, что сервер отдаст в этот момент. В 2026 году рекламные объявления в поиске вели на копии страниц установки Claude Code с подменённой командой: для Windows она запускала `mshta.exe` и ставила кражу паролей и сессий браузера (Malwarebytes, 09.03.2026; Trend Micro, «InstallFix», 05.05.2026).
- Почему так делает нейросеть: выдаёт однострочную установку из памяти; вставляет её в README, Dockerfile и скрипты настройки VPS.
- Как найти в коде: `*.md`, `*.sh`, `*.ps1`, `Dockerfile*`, `.github/workflows/*.yml`: `(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+\S+\s+)?(?:ba|z|da|k)?sh\b(?![.-])|\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?python3?\b|\b(?:ba|z)?sh\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b` (ловит и `| sudo -E bash -`, и форму `bash -c "$(curl -L ...)"`, которой, например, ставится xray; `| sha256sum` не ловит); `(?i)\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b` и обратная форма `(?i)\b(?:iex|Invoke-Expression)\b\s*\(*\s*(?:\[[\w.]+\]::\w+\()?\s*\(*\s*(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|New-Object\s+(?:System\.)?Net\.WebClient)\b`; `(?i)\bmshta(?:\.exe)?\s+https?://`.
- Как найти на живом сайте: нет.
- Как исправить: адрес официального сайта набирать вручную, а не из рекламы; скрипт скачать в файл, прочитать, сверить контрольную сумму с опубликованной, потом запускать (так устроена установка Aikido Safe Chain: версия в URL и SHA-256 рядом); для xray скачать `install-release.sh` из репозитория XTLS/Xray-install по конкретному коммиту, прочитать и запустить локально; в Dockerfile и на сервере ставить пакеты из репозиториев дистрибутива или по закреплённой версии с проверкой хэша.
- Никогда: не выполнять скачанный скрипт напрямую через `| bash` или `| iex`.
- Источники: https://www.malwarebytes.com/blog/news/2026/03/fake-claude-code-install-pages-hit-windows-and-mac-users-with-infostealers, https://www.trendmicro.com/en_us/research/26/e/installfix-and-claude-code.html, https://github.com/XTLS/Xray-install, https://github.com/AikidoSec/safe-chain

### SUP-26 · Заброшенные и устаревшие пакеты (P2)
- Стек: all
- Что происходит: пакет без сопровождения не получает исправлений; его аккаунт или имя может перейти к другому владельцу, как это было с доменом polyfill.io. OWASP A03:2025 требует следить за неподдерживаемыми библиотеками.
- Почему так делает нейросеть: знает популярные пакеты по старым данным и предлагает давно устаревшие.
- Как найти в коде: `package.json`: `"(?:request|request-promise|node-sass|crypto)"\s*:`; requirements: `(?im)^\s*(?:pycrypto|pyrogram)(?![\w-])` (`pyrogram` в архиве с 12.2024, последний релиз 2.0.106 от 30.04.2023, см. SUP-06). Команды: `npm outdated`, `npm view <пакет> time.modified deprecated`, `pip list --outdated`, предупреждения `npm warn deprecated` при `npm ci`.
- Как найти на живом сайте: нет.
- Как исправить: заменить устаревшие пакеты (`request` → встроенный `fetch`, `node-sass` → `sass`, `pycrypto` → `pycryptodome`, npm-пакет `crypto` → встроенный модуль `node:crypto`, `pyrogram` → `aiogram`/`python-telegram-bot` для Bot API или проверенный поддерживаемый форк для MTProto); раз в квартал проверять дату последнего релиза прямых зависимостей.
- Никогда: не добавлять пакет, помеченный deprecated или без релизов несколько лет, если есть поддерживаемая замена.
- Источники: https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures, https://sansec.io/research/polyfill-supply-chain-attack, https://github.com/pyrogram/pyrogram

### SUP-27 · Сервер и среда выполнения без обновлений безопасности (P1)
- Стек: vps, nextjs, python, docker
- Что происходит: цепочка поставок не заканчивается на npm и PyPI: Node.js, Python, Caddy, xray, Docker Engine и пакеты Ubuntu тоже получают security-выпуски. Node.js 20 закончил поддержку 30.04.2026, Python 3.10 заканчивает её в октябре 2026, Docker Engine до 28.0.0 открывал порты, опубликованные на 127.0.0.1, соседям по L2 (SUP-19). `unattended-upgrades` в Ubuntu по умолчанию ставит обновления только из репозиториев Ubuntu: Docker из репозитория Docker, Caddy из репозитория Cloudsmith и бинарники, положенные руками в `/opt` или `/usr/local/bin`, сами не обновляются.
- Почему так делает нейросеть: ставит Node, xray или бинарник с GitHub один раз и больше к нему не возвращается; в Dockerfile пишет `node:20` или `python:3.10` из старых примеров; про перезапуск служб после обновления библиотек не думает.
- Как найти в коде: Dockerfile с устаревшей средой: `(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(?:\S+/)?(?:node:(?:[0-9]|1[0-9]|20)(?!\d)|python:3\.(?:[0-9]|10)(?!\d))`; `.nvmrc`, `engines.node`, `.python-version`, `requires-python` со старыми версиями; systemd-юниты в `/opt` с путём к своему бинарнику Node или Python.
- Как найти на живом сайте: на сервере `node -v`, `python3 --version`, `caddy version`, `xray version`, `docker version --format '{{.Server.Version}}'`, `systemctl is-enabled unattended-upgrades`, `cat /etc/apt/apt.conf.d/20auto-upgrades` (оба значения должны быть `"1"`), `apt list --upgradable`, наличие `/var/run/reboot-required`. Снаружи версию надёжно не узнать.
- Как исправить: держать включённым `unattended-upgrades` для `-security`; для Docker и Caddy либо добавить их репозитории в `Unattended-Upgrade::Origins-Pattern`, либо обновлять вручную по расписанию и после обновления Docker перепроверить SUP-19; xray обновлять по релизам XTLS с проверкой (SUP-25); Node держать на поддерживаемой LTS (24 или 22), Python для ботов и LLM-ассистента 3.11+; после обновлений перезапускать службы и перезагружать сервер, если есть `/var/run/reboot-required`.
- Никогда: не оставлять в проде среду выполнения или серверную программу, у которой закончилась поддержка безопасности.
- Источники: https://github.com/nodejs/Release, https://devguide.python.org/versions/, https://ubuntu.com/server/docs/how-to/software/automatic-updates/, https://caddyserver.com/docs/install, https://docs.docker.com/engine/network/port-publishing/

### SUP-28 · Утилиты через npx, uvx и pipx без версии, особенно в CI (P1)
- Стек: all, github
- Что происходит: `npx пакет`, `uvx пакет`, `pipx run пакет` скачивают и сразу выполняют последнюю опубликованную версию в обход lock-файла проекта, карантина и одобрения install-скриптов. В CI это происходит на каждом запуске рядом с секретами. Так же запускаются и защитные утилиты из этого справочника (`npx lockfile-lint`, `npx fix-react2shell-next`, `uvx zizmor`, `uvx pip-audit`), а история Trivy в марте 2026 показала, что сканер безопасности тоже может оказаться заражённым (SUP-13).
- Почему так делает нейросеть: копирует однострочники из README утилит; `npx -y` в `scripts` из `package.json` и в workflow выглядит безобидно.
- Как найти в коде: `.github/workflows/*.yml`, `package.json` (`scripts`), `*.sh`, `*.ps1`, `Makefile`: npm-мир `(?i)\b(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx)\s+(?:-{1,2}[\w-]+\s+)*(?!-)(?:@[\w.-]+/)?[\w.-]+(?:@(?:latest|next|\^[^\s"']*|~[^\s"']*|\d+))?(?=[\s"']|$)` (если пакет уже есть в `devDependencies` и lock-файле, `npx` берёт локальную копию, такие совпадения нормальны); Python-мир `(?i)(?![^\n]*--(?:from|spec)\s+["']?[^\s"']*==)\b(?:uvx|uv\s+tool\s+run|pipx\s+run)\s+(?:-{1,2}[\w-]+(?:[= ]\S+)?\s+)*(?!-)[\w.\[\]-]+(?:@latest)?(?=[\s"']|$)`.
- Как найти на живом сайте: нет.
- Как исправить: в CI утилиты ставить в `devDependencies` проекта (версию держит lock-файл) и запускать через `npx --no <утилита>` (запрет скачивания); одноразово с точной версией: `npx lockfile-lint@<версия>`, `uvx zizmor@<версия>`, `uvx --from 'pip-audit==<версия>' pip-audit`, `pipx run --spec zizmor==<версия> zizmor`; готовые действия GitHub для этих утилит подключать по SHA (SUP-13).
- Никогда: не запускать в CI с секретами утилиту через npx, uvx или pipx без точной версии.
- Источники: https://docs.npmjs.com/cli/v11/commands/npx, https://docs.astral.sh/uv/guides/tools/, https://www.wiz.io/blog/trivy-compromised-teampcp-supply-chain-attack

### SUP-29 · Модели с Hugging Face: pickle и trust_remote_code (P1)
- Стек: llm, python
- Что происходит: если LLM-ассистент считает эмбеддинги для pgvector или запускает модели локально, веса обычно качаются с Hugging Face. Файлы в формате pickle (`.bin`, `.pt`, `.pth`, `.pkl`, `.ckpt`, joblib) выполняют код при загрузке; JFrog в феврале 2024 нашла на Hugging Face около 100 моделей с вредоносной нагрузкой, часть давала злоумышленнику shell на машине жертвы. `trust_remote_code=True` в `transformers` и `sentence-transformers` запускает Python-код из репозитория модели, и этот код меняется вместе с веткой по умолчанию. В PyTorch 2.6 `torch.load` по умолчанию перешёл на `weights_only=True`, но явный `weights_only=False` и старый torch снова разрешают выполнение кода.
- Почему так делает нейросеть: добавляет `trust_remote_code=True`, чтобы «модель загрузилась»; пишет `torch.load(path, weights_only=False)` или `pickle.load` на скачанный файл, чтобы убрать ошибку; не закрепляет ревизию модели.
- Как найти в коде: `(?i)\btrust_remote_code\s*=\s*True\b`; `(?i)\bweights_only\s*=\s*False\b`; `\b(?:pickle|joblib|dill|cloudpickle)\.loads?\s*\(` на данных не из своего кода; `\btorch\.load\s*\(` (сверить версию torch); `from_pretrained(` и `SentenceTransformer(` без `revision=`.
- Как найти на живом сайте: нет; на сервере `pip show torch transformers sentence-transformers` в venv или контейнере ассистента и список скачанных моделей в кэше Hugging Face (`~/.cache/huggingface/hub`).
- Как исправить: брать модели официальных издателей в формате `safetensors` (`use_safetensors=True`); закреплять `revision="<sha коммита>"`; `trust_remote_code` не включать, а если модель без него не работает, прочитать её код и закрепить ревизию; torch 2.6+ и явный `weights_only=True` (на старом torch он по умолчанию `False`), никогда `weights_only=False` для чужих файлов; скачивать модели заранее и в проде запускать с `HF_HUB_OFFLINE=1`.
- Никогда: не загружать чужую модель из pickle-файла и не включать `trust_remote_code=True` для непроверенного репозитория.
- Источники: https://jfrog.com/blog/data-scientists-targeted-by-malicious-hugging-face-ml-models-with-silent-backdoor/, https://huggingface.co/docs/hub/security-pickle, https://docs.pytorch.org/docs/stable/generated/torch.load.html, https://huggingface.co/docs/safetensors/index

### SUP-30 · Сторонние GitHub-приложения, OAuth и широкие токены (P1)
- Стек: github, all
- Что происходит: интеграция с доступом к репозиториям хранит токен у себя. В апреле 2022 у Heroku и Travis CI украли OAuth-токены пользователей GitHub и через них скачали приватные репозитории десятков организаций, включая npm. Токен `gh` CLI (после `gh auth login` у него scopes `repo`, `workflow`, `read:org`, `gist`, то есть доступ ко всем приватным репозиториям), классический PAT с `repo`, deploy key с правом записи или GitHub App с доступом ко всем репозиториям работают так же: утечка одного токена открывает всё.
- Почему так делает нейросеть: предлагает классический PAT с `repo` и `workflow` «чтобы точно работало»; ставит приложения с доступом ко всем репозиториям; добавляет deploy key с `Allow write access`; кладёт PAT в секреты workflow там, где хватает `GITHUB_TOKEN`.
- Как найти в коде: токены из SUP-16; в workflow личный токен вместо встроенного: `\$\{\{\s*secrets\.(?:GH_|GITHUB_)?PAT\w*\s*\}\}`.
- Как найти на живом сайте: через gh CLI: `gh auth status` (scopes текущего токена), `gh api repos/OWNER/REPO/keys --jq '.[] | {title, read_only}'` (плохо: `read_only: false` без нужды), `gh ssh-key list`; установленные приложения и авторизованные OAuth-приложения на страницах https://github.com/settings/installations и https://github.com/settings/applications (`gh api user/installations` с токеном gh CLI не работает, отвечает 403).
- Как исправить: fine-grained PAT на конкретные репозитории со сроком действия; неиспользуемые GitHub Apps и OAuth-приложения отозвать, остальным оставить доступ только к нужным репозиториям; deploy keys только на чтение; на GitHub 2FA с аппаратным ключом или passkey; раз в квартал проходить списки выше; при подозрении на утечку `gh auth logout` и повторный вход, отзыв PAT.
- Никогда: не давать сторонней интеграции или токену доступ ко всем репозиториям, если ей нужен один.
- Источники: https://github.blog/news-insights/company-news/security-alert-stolen-oauth-user-tokens/, https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens, https://docs.github.com/en/rest/deploy-keys/deploy-keys

### SUP-31 · Секреты в Docker-образе, артефактах сборки и `NEXT_PUBLIC_*` (P1)
- Стек: docker, github, nextjs, python
- Что происходит: `COPY . .` без `.dockerignore` кладёт в образ `.env`, `.git`, ключи и базу SQLite; `ARG`/`ENV` с токеном остаются в метаданных и истории образа, а удаление файла в следующем слое его не стирает. Образ в публичном реестре (GHCR, Docker Hub) или артефакт GitHub Actions с лишними файлами раздаёт эти секреты: артефакты публичного репозитория может скачать любой вошедший на GitHub пользователь, по умолчанию они хранятся 90 дней. В Next.js переменные с префиксом `NEXT_PUBLIC_` при сборке вписываются в клиентский JavaScript и видны каждому посетителю.
- Почему так делает нейросеть: пишет `COPY . .` и `ENV TELEGRAM_BOT_TOKEN=...` ради «быстрого старта»; не создаёт `.dockerignore`; выгружает всю папку сборки как артефакт для отладки; добавляет префикс `NEXT_PUBLIC_`, когда переменная «не видна» в клиентском компоненте.
- Как найти в коде: нет `.dockerignore` или в нём нет `.env` и `.git`; Dockerfile: `(?im)^\s*(?:ARG|ENV)\s+\w*?(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY)(?:_\w*)?\b`; `.env*` и код: `(?m)\bNEXT_PUBLIC_\w*(?:SECRET|TOKEN|PASSWORD|PRIVATE|API_?KEY)\w*`; workflows: `actions/upload-artifact` с `path: .` или путём, где лежат `.env` и базы.
- Как найти на живом сайте: в собранных файлах `/_next/static/**/*.js` не должно быть токенов (регэкспы из SUP-16 по выводу `next build` в `.next/static`); на сервере `docker history --no-trunc <образ>` и `docker build --check .` (проверка SecretsUsedInArgOrEnv); в GitHub `gh api repos/OWNER/REPO/actions/artifacts --jq '.artifacts[] | {name, size_in_bytes, expired}'`.
- Как исправить: `.dockerignore` с `.env*`, `.git`, `*.db`, `*.sqlite*`, `node_modules`, ключами и бэкапами; секреты сборки только через `RUN --mount=type=secret` (BuildKit), секреты выполнения через `env_file` в compose или `EnvironmentFile` в systemd с правами 600; артефакты CI выгружать по конкретным путям и с `retention-days`; образы с кодом ассистента и ботов не публиковать в публичный реестр; в `NEXT_PUBLIC_*` класть только то, что можно показать всем.
- Никогда: не класть секреты в образ, `ARG`/`ENV`, публичные артефакты и переменные `NEXT_PUBLIC_*`.
- Источники: https://docs.docker.com/build/building/secrets/, https://docs.docker.com/build/concepts/context/, https://docs.docker.com/reference/build-checks/secrets-used-in-arg-or-env/, https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts, https://nextjs.org/docs/app/guides/environment-variables

---

## Инциденты

| Дата | Случай | Что случилось | Урок | Источник |
|---|---|---|---|---|
| 12-27.04.2022 | OAuth-токены Heroku и Travis CI | Украденные у интеграторов токены пользователей GitHub дали скачать приватные репозитории десятков организаций, включая npm | Сторонним приложениям доступ только к нужным репозиториям | https://github.blog/news-insights/company-news/security-alert-stolen-oauth-user-tokens/ |
| февраль 2024 | Модели на Hugging Face | JFrog нашла около 100 моделей с вредоносной нагрузкой в pickle, часть открывала shell | Только safetensors, без `trust_remote_code` | https://jfrog.com/blog/data-scientists-targeted-by-malicious-hugging-face-ml-models-with-silent-backdoor/ |
| июнь 2024 | polyfill.io | Новый владелец домена внедрил вредоносный код в скрипт, подключённый больше чем на 100 000 сайтов | Сторонние скрипты хранить у себя или с SRI | https://sansec.io/research/polyfill-supply-chain-attack |
| 04-07.12.2024 | Ultralytics (PyPI) | Через workflow GitHub Actions и кэш в релизы 8.3.41/42/45/46 попал майнер | Не пускать данные PR в shell, не кэшировать в релизе | https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/ |
| 11-15.03.2025 | tj-actions/changed-files, reviewdog | Теги действий переписаны, секреты CI утекли в логи примерно 218 репозиториев | Действия только по SHA | https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction |
| 18.03.2025 | Rules File Backdoor | Невидимые символы в файлах правил Cursor/Copilot управляют генерацией кода | Проверять файлы правил на невидимые символы | https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents |
| 21.03.2025 | CVE-2025-29927 Next.js | Обход middleware при self-hosting | Проверять доступ в каждом обработчике | https://vercel.com/blog/postmortem-on-next-js-middleware-bypass |
| май 2025 | GitHub MCP | Текст в публичном issue заставлял агента выдать данные приватных репозиториев | Минимальные права токенов агента | https://invariantlabs.ai/blog/mcp-github-vulnerability |
| август 2025 | Образы Docker Hub с xz | 35 образов всё ещё содержали бэкдор xz | Закреплять digest, использовать проверенные образы | https://thehackernews.com/2025/08/researchers-spot-xz-utils-backdoor-in.html |
| 26.08.2025 | Nx s1ngularity | Инъекция в workflow дала npm-токен, заражённые версии искали секреты, в том числе через ИИ-CLI | Минимальные права Actions, trusted publishing | https://nx.dev/blog/s1ngularity-postmortem |
| 08.09.2025 | chalk, debug и ещё 16 пакетов | Фишинг сопровождающего, около двух часов в реестре были версии, подменяющие криптотранзакции | Карантин свежих версий | https://vercel.com/blog/critical-npm-supply-chain-attack-response-september-8-2025 |
| сентябрь 2025 | Shai-Hulud | Самораспространяющийся червь в больше чем 500 пакетах npm | Выключить install-скрипты, менять токены | https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem |
| 17.09.2025 | postmark-mcp | Поддельный MCP-сервер в версии 1.0.16 начал отправлять копию писем злоумышленнику | Точные версии MCP-серверов, официальные издатели | https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html |
| 17.10.2025 | GlassWorm | Самораспространяющиеся расширения в OpenVSX и VS Code Marketplace | Минимум расширений, без автообновления | https://www.bleepingcomputer.com/news/security/self-spreading-glassworm-malware-hits-openvsx-vs-code-registries/ |
| 24.11.2025 | Shai-Hulud 2.0 | Выполнение в preinstall, больше 25 000 репозиториев с утёкшими секретами | Install-скрипты по allowlist | https://unit42.paloaltonetworks.com/npm-supply-chain-attack/ |
| 03.12.2025 | React2Shell | RCE в React Server Components и Next.js (CVE-2025-55182), публичные эксплойты с 04.12, массовая эксплуатация с 05.12 | Быстрые обновления фреймворка | https://vercel.com/kb/bulletin/react2shell |
| январь 2026 | react-codeshift | Выдуманное имя пакета разошлось по 237 репозиториям через навыки агентов | Проверять пакеты из навыков | https://www.aikido.dev/blog/slopsquatting-ai-package-hallucination-attacks |
| 01.02.2026 | ClawHavoc | 341 вредоносный навык из 2857 в каталоге ClawHub | Читать чужие навыки целиком | https://www.esecurityplanet.com/threats/hundreds-of-malicious-skills-found-in-openclaws-clawhub/ |
| февраль 2026 | Claude Code CVE-2025-59536, CVE-2026-21852 | Конфиг проекта мог выполнить команды или увести API-ключ до подтверждения доверия | Обновлять Claude Code, ревью `.claude/` | https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/ |
| 09.03.2026 | Поддельные страницы установки Claude Code | Реклама вела на копию страницы с подменённой командой, кража данных браузера | Не выполнять команды установки из рекламы | https://www.malwarebytes.com/blog/news/2026/03/fake-claude-code-install-pages-hit-windows-and-mac-users-with-infostealers |
| 18.03.2026 | pyronut | Поддельный pyrogram со скрытыми командами управления ботом | Только официальные Telegram-библиотеки | https://www.endorlabs.com/learn/malicious-pyronut-package-backdoors-telegram-bots-with-remote-code-execution |
| 19-27.03.2026 | TeamPCP: Trivy → LiteLLM → Telnyx | 75 из 76 тегов trivy-action переписаны, заражённые образы Trivy 0.69.5 и 0.69.6 на Docker Hub, украденные в CI учётные данные дали публикацию вредоносного litellm с `.pth` | Сканеры в CI тоже по SHA; хэши Python-зависимостей | https://www.wiz.io/blog/trivy-compromised-teampcp-supply-chain-attack, https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/ |
| 11.05.2026 | TanStack (Mini Shai-Hulud) | `pull_request_target` и отравленный кэш дали 84 вредоносные версии за шесть минут | Без `pull_request_target`, без кэша в релизе | https://tanstack.com/blog/npm-supply-chain-compromise-postmortem |
| ноябрь 2025 - июнь 2026 | Operation Navy Ghost | Восемь форков pyrogram с бэкдором, больше 25 000 загрузок | Проверять издателя пакета | https://www.bleepingcomputer.com/news/security/malicious-pypi-packages-give-hackers-control-of-telegram-bot-servers/ |
| 04.08.2026 | CHAINDROP (keyv) | Червь в больше чем 400 пакетах, хуки в `.claude/settings.json` и `.vscode/tasks.json` | npm 12, ревью конфигов агента | https://www.elastic.co/security-labs/shai-hulud-chaindrop-npm-supply-chain |
| 25.08.2026 | Next.js AVIF / libheif | RCE при оптимизации AVIF (CVE-2026-84383 в libheif) | Проверять формат загрузок до декодера | https://nextjs.org/blog/august-2026-security-release |
| 22.09.2026 | Next.js `ImageResponse` | RCE в Node-версии `next/og`, исправлено в 16.3.6 | Следить за внеплановыми выпусками | https://nextjs.org/blog/nextjs-security-update-september-22-2026 |

## Инструменты

Всё ниже ставится без прав администратора на Windows. Для запуска в CI версии утилит закреплять (SUP-28): `uvx zizmor@<версия>`, `npx lockfile-lint@<версия>`.

| Инструмент | Для чего | Установка | Запуск |
|---|---|---|---|
| npm audit | Уязвимости npm-зависимостей и проверка подписей | встроен в npm | `npm audit --omit=dev --audit-level=high`; `npm audit signatures` |
| npm 12 | Install-скрипты по allowlist | `npm i -g npm@12` (ставится в %AppData%\npm, нужен Node ^24.15.0) | `npm approve-scripts --allow-scripts-pending` |
| osv-scanner | Уязвимости по lock-файлам npm, pip, uv, Docker (падает на любой находке, порога серьёзности нет) | `winget install Google.OSVScanner` или бинарник с GitHub Releases | `osv-scanner scan source -r .`; `osv-scanner scan image <образ>` |
| pip-audit | Уязвимости Python-зависимостей | `uv tool install pip-audit` или `pipx install pip-audit` | `pip-audit -r requirements.txt` |
| zizmor | Статический анализ GitHub Actions | `uv tool install zizmor` или `pipx install zizmor` | `zizmor .github/workflows` |
| actionlint | Синтаксис и типовые ошибки workflow | бинарник с GitHub Releases | `actionlint` |
| pinact | Закрепление действий по SHA | бинарник с GitHub Releases | `pinact run` |
| gitleaks | Секреты в истории git и файлах | бинарник с GitHub Releases | `gitleaks git -v --redact .`; `gitleaks dir -v .` |
| trufflehog | Проверка найденных секретов на действительность | бинарник с GitHub Releases | `trufflehog git file://. --results=verified` |
| lockfile-lint | Хосты и HTTPS в `package-lock.json` | через npx | `npx lockfile-lint --path package-lock.json --allowed-hosts npm --validate-https` |
| Aikido Safe Chain | Блокировка известных вредоносных пакетов и версий моложе 48 часов при `npm`, `pip`, `uv` и других | скрипт `install-safe-chain.ps1` из GitHub Releases с конкретной версией в URL и сверкой SHA-256 из README (Get-FileHash) | перезапустить терминал, затем `npm safe-chain-verify` |
| semgrep | Статический анализ кода | `uv tool install semgrep` или `pipx install semgrep`; при ошибках кодировки переменная `PYTHONUTF8=1` | `semgrep scan --config auto` (правила из реестра, требует включённых метрик) |
| hadolint | Проверка Dockerfile | бинарник с GitHub Releases | `hadolint Dockerfile` |
| gh CLI | Проверка настроек репозиториев | уже установлен | `gh api repos/OWNER/REPO/vulnerability-alerts`; `gh api repos/OWNER/REPO/actions/permissions/workflow` |
| PowerShell | Проверка открытых портов VPS | встроен | `Test-NetConnection <IP> -Port 5432` |
