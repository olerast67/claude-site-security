# 09. Злоупотребления, платежи, доступность, реагирование

Дата исследования: 2026-09-30. Область: рейт-лимиты и спам, платёжные уведомления и логика заказов, отказ в обслуживании на VPS 2 ГБ, бэкапы и восстановление, мониторинг, журнал аудита, план на первый час после взлома, короткие ссылки, пользовательский контент.

Проверки рассчитаны на типичные стеки сайтов, которые собирают с нейросетью: Next.js (App Router, Server Actions), Astro и статичные сайты, Python-бэкенды и Telegram-боты, LLM-функции, VPS на Ubuntu с Caddy или nginx, GitHub Actions.

Как читать сигналы: регулярные выражения даны в синтаксисе Python `re`, проверены на примерах. Сигналы с пометкой «локатор» не являются уязвимостью сами по себе: они показывают место, которое нужно открыть и проверить по описанию. Живые проверки делать только на своих сайтах и своих тестовых аккаунтах и заказах.

Серьёзность: P0 прямая утечка или захват, анонимно; P1 серьёзно при дополнительном условии; P2 ослабление защиты; P3 гигиена.

Сводка:

| id | Название | P |
|---|---|---|
| ABU-01 | Перебор кода входа, пароля и TOTP без лимита попыток | P0 |
| ABU-02 | Почтовая бомбёжка и платные каналы через форму кода | P1 |
| ABU-03 | Рейт-лимит по подделываемому IP или только в памяти | P1 |
| ABU-04 | Спам в формах и предложке, публикация без модерации | P2 |
| ABU-05 | Перечисление аккаунтов и парсинг ботами | P2 |
| PAY-01 | Уведомление об оплате без проверки подписи | P0 |
| PAY-02 | Оплата по SuccessURL или сигналу из браузера | P0 |
| PAY-03 | Сумма, цена, скидка приходят с клиента | P0 |
| PAY-04 | Повторные и обратные события оплаты | P1 |
| PAY-05 | Гонки: купоны, остатки, баланс | P1 |
| PAY-06 | Telegram Stars, Payments и Mini App | P1 |
| PAY-07 | Ручное подтверждение заказов | P1 |
| PAY-08 | Предсказуемые и утекающие токены заказов | P1 |
| PAY-09 | Подпись на клиенте, пароли магазина в бандле, тест в проде | P0 |
| DOS-01 | bodySizeLimit 12 МБ на все Server Actions | P1 |
| DOS-02 | Картинки без лимитов: sharp, next/image, Pillow | P1 |
| DOS-03 | ReDoS и тяжёлый markdown | P1 |
| DOS-04 | Дорогие запросы к SQLite | P2 |
| DOS-05 | VPS 2 ГБ без лимитов памяти и таймаутов | P2 |
| DOS-06 | Next.js ниже патча с DoS-уязвимостями | P1 |
| DOS-07 | LLM и расшифровка голосовых без квот | P1 |
| BAK-01 | Копия SQLite через cp при работающей базе | P1 |
| BAK-02 | Бэкапы только на сервере, без шифрования и проверки | P1 |
| BAK-03 | Бэкапы и дампы доступны из веба или Git | P0 |
| BAK-04 | Агент или приложение могут удалить прод и копии | P1 |
| MON-01 | Нет мониторинга аптайма, сертификата, cron | P2 |
| MON-02 | Нет журнала аудита админки и оповещений | P2 |
| MON-03 | Секреты, коды и ПДн в логах | P1 |
| IR-01 | Нет плана на первый час после взлома | P1 |
| LNK-01 | Короткие ссылки как инструмент фишинга | P2 |
| UGC-01 | Загрузки пользователей раздаются с основного домена как HTML/SVG | P1 |
| UGC-02 | Markdown из предложки через marked без санитайзера | P1 |
| UGC-03 | Картинки через уязвимый sharp/libheif и оптимизатор Next.js: RCE | P0 |
| ABU-06 | Telegram-боты: флуд, старые кнопки, лимиты рассылки | P2 |
| DOS-08 | Диск заканчивается: логи Docker и journald, WAL, кэш, бэкапы | P2 |

---

## Злоупотребления и рейт-лимиты

### ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток (P0)
- Стек: nextjs, python, telegram
- Что происходит: код из 6 цифр это миллион вариантов. Если у выданного кода нет счётчика неверных попыток, скрипт с ротацией прокси подбирает его и входит в чужой кабинет без пароля, анонимно. Лимит только по IP не спасает: в случае Trello (январь 2024) атакующий обошёл лимиты ротацией прокси. В админке scrypt защищает пароль при утечке базы, но не от онлайн-перебора, а TOTP с окном ±1 принимает 3 кода из миллиона на каждую попытку, и без лимита это минуты при тысяче запросов в секунду.
- Почему так делает нейросеть: генерирует таблицу `login_codes(email, code, expires_at)` и проверку `WHERE email = ? AND code = ?`, но без поля attempts; код часто из `Math.random()`; лимит, если есть, лежит в `Map` по IP; переименованный ADMIN_PATH считает защитой.
- Как найти в коде:
  - локатор схемы: `(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["\[]?\w*(?:otp|login_code|auth_code|email_code|verification)\w*` в `**/*.{ts,js,sql,py}`. У таблицы должны быть `attempts`, `expires_at`, код хранится хэшем.
  - слабый генератор: `Math\.random\(\)` в файлах `*auth*`, `*otp*`, `*login*`, `*session*`, `*token*` (`.ts`, `.tsx`, `.js`); в Python `\brandom\.(?:randint|randrange|choice|choices|random)\(`.
  - широкое окно TOTP: `\b(?:window|valid_window)\s*[:=]\s*(?:[2-9]|\d{2,})\b` (otplib, pyotp) только в файлах, где импортирован TOTP: у рейт-лимитеров тоже бывает `window = 60`.
  - вручную: открыть Server Action проверки кода и Server Action входа в админку. Лимит должен быть внутри функции, а не в layout или proxy.ts: каждая Server Action это публичный POST-эндпоинт.
- Как найти на живом сайте: на своём тестовом адресе запросить код, отправить 8 неверных, затем верный. Плохо: нет 429 или блокировки, верный код после серии ошибок принят. Для админки 10 неверных паролей подряд: плохо, если нет задержки, 429 или блокировки.
- Как исправить: код `crypto.randomInt(0, 1_000_000)` с `padStart(6, '0')`, в базе `sha256(code + PEPPER)`, TTL 10 минут, 5 попыток на код, затем код удаляется, новый запрос перезаписывает старый. Отдельно лимит по почте: 10 неудачных проверок в час, затем блок на час. Админка: 5 попыток за 15 минут по IP и глобально на учётную запись, окно TOTP 1, запоминать последний принятый шаг TOTP (запрет повторного кода), уведомление в Telegram о входе и о серии ошибок; на ADMIN_PATH в Caddy можно добавить ограничение по IP.
  ```ts
  const row = db.prepare('SELECT code_hash, attempts, expires_at FROM login_codes WHERE email = ?').get(email);
  if (!row || row.expires_at < Date.now() || row.attempts >= 5) return fail();
  db.prepare('UPDATE login_codes SET attempts = attempts + 1 WHERE email = ?').run(email); // до сравнения
  const ok = timingSafeEqual(Buffer.from(row.code_hash, 'hex'), Buffer.from(hashCode(code), 'hex'));
  if (!ok) return fail();
  db.prepare('DELETE FROM login_codes WHERE email = ?').run(email);
  ```
  better-sqlite3 синхронный, поэтому инкремент до сравнения в одном процессе не даёт гонки параллельных попыток.
- Никогда: не проверять одноразовый код или пароль без счётчика попыток, привязанного к аккаунту, а не только к IP.
- Источники: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html , https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption , https://www.bleepingcomputer.com/news/security/trello-api-abused-to-link-email-addresses-to-15-million-accounts/ , https://nextjs.org/docs/app/guides/data-security

### ABU-02 · Почтовая бомбёжка и платные каналы через форму отправки кода (P1)
- Стек: nextjs, python, telegram
- Что происходит: форма «получить код» отправляет письмо на любой введённый адрес. Злоумышленник подписывает чужой ящик на сотни писем. Microsoft в мае 2024 описал такую бомбёжку (link listing) как первый шаг атаки Storm-1811: жертву заваливают письмами, звонят под видом техподдержки и ставят Black Basta. Ваш домен при этом рассылает мусор, получает жалобы, а Gmail требует держать долю спама в Postmaster Tools ниже 0,1% и никогда не доходить до 0,3%: после этого коды настоящим людям уходят в спам, суточная квота почтового сервиса кончается, счёт растёт. Если появятся SMS, это SMS pumping: боты вводят номера подконтрольных операторов и получают долю с каждого вашего сообщения.
- Почему так делает нейросеть: вызывает отправку письма прямо в Server Action без лимита и капчи; если ставит лимит, то только по IP; глобального предохранителя нет.
- Как найти в коде: локатор `\b(?:sendMail|sendEmail|send_email|send_mail|send_message)\s*\(|\bemails\.send\s*\(` в `**/*.{ts,js,py}`. В той же функции должны быть: лимит по адресу, по IP, глобальный суточный счётчик, проверка капчи.
- Как найти на живом сайте: запросить код 5 раз за минуту на свой адрес. Плохо: пришли все 5 писем, нет кулдауна или 429. Запросить на два плюс-адреса своего ящика (`имя+1@...` и `имя+2@...`, их поддерживают Gmail, Яндекс Почта и другие): плохо, если лимит считает их разными ящиками.
- Как исправить: 1 письмо в 60 секунд и 5 в сутки на нормализованный адрес (нижний регистр, для Gmail без точек и +тега, только для ключа лимита); 10 в час на IP; глобальный предохранитель (например, 300 писем в сутки), после него отправка только после капчи и уведомление владельцу в Telegram; одинаковый ответ «если адрес зарегистрирован, код отправлен». Транзакционную почту слать с отдельного поддомена (например, `mail.example.com`) с SPF, DKIM и DMARC, чтобы жалобы не били по основному домену. В кабинете почтового или SMS-провайдера поставить лимит расходов и уведомление; для SMS выключить страны без аудитории.
- Никогда: не отправлять письмо или SMS на введённый адрес без лимита на адрес, на IP и общего суточного предохранителя.
- Источники: https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/ , https://support.google.com/a/answer/81126 , https://www.twilio.com/docs/glossary/what-is-sms-pumping-fraud , https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption

### ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса (P1)
- Стек: nextjs, python, vps, docker
- Что происходит: лимитер считает запросы по IP из заголовка. Caddy по умолчанию игнорирует входящие X-Forwarded-* от недоверенных клиентов и ставит свои значения, но его документация говорит только про X-Forwarded-*: заголовок X-Real-IP, присланный клиентом, уходит в приложение как есть, если в конфиге нет `header_up X-Real-IP {remote_host}`. Код, который читает `x-real-ip`, получает любое значение атакующего, и каждый запрос выглядит новым клиентом. Если Next.js или uvicorn слушают 0.0.0.0, запросы идут мимо Caddy с любыми заголовками; опубликованные порты Docker обходят правила ufw и цепочку INPUT. Счётчик в `new Map()` обнуляется при каждом деплое и рестарте.
- Почему так делает нейросеть: копирует `headers().get('x-real-ip') ?? headers().get('x-forwarded-for')?.split(',')[0]`, хранит счётчики в Map, запускает `next start` без `-H 127.0.0.1`, в compose пишет `- "5432:5432"`.
- Как найти в коде:
  - `(?i)["']x-real-ip["']` в `**/*.{ts,tsx,js,py}`: сверить с Caddyfile, есть ли `header_up X-Real-IP {remote_host}`.
  - `(?i)\b\w*(?:rate|limit|attempt|throttle|flood)\w*\s*=\s*new\s+Map\s*[<(]` в `**/*.{ts,js}`.
  - `next\s+start(?![^\n"']*(?:-H|--hostname)[\s=]+(?:127\.0\.0\.1|localhost|::1)\b)` в `package.json`, `*.service`, `Dockerfile` (по умолчанию `next start` слушает 0.0.0.0).
  - `uvicorn\.run\([^)]*host\s*=\s*["']0\.0\.0\.0["']` в `**/*.py`.
  - `(?m)^\s*-\s*["']?(?:0\.0\.0\.0:)?\d{2,5}:\d{2,5}(?:/tcp|/udp)?["']?\s*$` в `docker-compose*.yml`, `compose*.yml`.
  - на сервере: `ss -ltnp` (всё, кроме Caddy и SSH, должно слушать 127.0.0.1).
- Как найти на живом сайте: с внешней машины `curl -s -o NUL -w "%{http_code}" http://<IP_VPS>:3000/` (и 8000, 5432): плохо, если есть ответ. Повторять лимитированный запрос, меняя `X-Real-IP: 10.0.0.N`: плохо, если лимит перестаёт срабатывать.
- Как исправить: приложения слушают только 127.0.0.1 (`next start -H 127.0.0.1`, в compose `"127.0.0.1:5432:5432"`); в Caddy `reverse_proxy 127.0.0.1:3000 { header_up X-Real-IP {remote_host} }`, в коде IP только из этого заголовка; счётчики в SQLite, ключи и по IP, и по почте или аккаунту. Если порт контейнера всё же нужно открыть наружу, фильтровать его в цепочке `DOCKER-USER` (правила в INPUT и в конце FORWARD Docker-трафик не видят), а не в INPUT. Лимит на уровне Caddy есть только в стороннем модуле `github.com/mholt/caddy-ratelimit` (сборка через xcaddy, отвечает 429 и Retry-After), его удобно ставить грубым фильтром на ADMIN_PATH и API, а точные лимиты держать в приложении.
  ```ts
  db.exec('CREATE TABLE IF NOT EXISTS rl (k TEXT PRIMARY KEY, n INTEGER NOT NULL, reset INTEGER NOT NULL)');
  const hit = db.prepare(`INSERT INTO rl (k, n, reset) VALUES (@k, 1, @reset)
    ON CONFLICT(k) DO UPDATE SET
      n     = CASE WHEN rl.reset < @now THEN 1 ELSE rl.n + 1 END,
      reset = CASE WHEN rl.reset < @now THEN @reset ELSE rl.reset END
    RETURNING n`);
  export const allow = (k: string, max: number, sec: number) =>
    (hit.get({ k, now: Date.now(), reset: Date.now() + sec * 1000 }) as { n: number }).n <= max;
  ```
- Никогда: не брать IP клиента из заголовка, который может прислать сам клиент, и не держать лимиты только в памяти процесса.
- Источники: https://caddyserver.com/docs/caddyfile/directives/reverse_proxy , https://caddyserver.com/docs/caddyfile/options , https://github.com/mholt/caddy-ratelimit , https://docs.docker.com/engine/network/packet-filtering-firewalls/ , https://docs.docker.com/engine/network/firewall-iptables/

### ABU-04 · Спам в формах и предложке, публикация без модерации (P2)
- Стек: nextjs, astro, static, telegram
- Что происходит: предложка, заявки и комментарии без honeypot, серверной проверки капчи и лимитов забивают базу и уведомления спамом, фишинговыми ссылками и запрещённым контентом. Если пользовательский контент публикуется сразу, сайт владельца раздаёт чужие материалы от своего имени. Капча, которая проверяется только в браузере, ничего не защищает: Cloudflare прямо пишет, что без вызова Siteverify виджет не защищает форму; токен живёт 5 минут и одноразовый. Для аудитории из России: Cloudflare с 9 июня 2025 фиксирует троттлинг своих сервисов российскими провайдерами (обрезка до 16 КБ), поэтому Turnstile может не загрузиться у части пользователей; Яндекс SmartCaptcha надёжнее, но её документация советует считать ответ не 200 успешным (fail-open). Фото, сохранённые как есть, несут EXIF с координатами автора.
- Почему так делает нейросеть: вставляет виджет, но забывает серверный вызов; при ошибке сети пропускает; кладёт исходный файл в public/.
- Как найти в коде:
  - локатор клиента: `cf-turnstile|smart-token|smartcaptcha|SmartCaptcha` в `**/*.{tsx,ts,astro,html,js}`;
  - серверная проверка: `challenges\.cloudflare\.com/turnstile/v0/siteverify|smartcaptcha\.(?:cloud\.yandex\.ru|yandexcloud\.net)/validate`. Есть первое и нет второго: капча декоративная.
  - сохранение EXIF: `\.(?:withMetadata|keepExif|keepMetadata)\s*\(` в `**/*.{ts,js}` на путях обработки пользовательских фото.
- Как найти на живом сайте: отправить форму предложки без токена капчи или с `smart-token=test`: плохо, если принято. Отправить с заполненным скрытым полем honeypot: плохо, если принято.
- Как исправить: honeypot-поле (скрыто CSS, `tabindex="-1"`, `autocomplete="off"`), минимальное время заполнения 3 секунды по подписанной HMAC метке времени, серверная проверка токена капчи, 5 отправок в час на IP и 20 в сутки на аккаунт, лимит длины и не больше 2 ссылок. Всё пользовательское сначала в статус `pending`, публикация только после ручного одобрения (кнопки в Telegram-уведомлении, которые ведут в админку, а не выполняют действие GET-запросом). Картинки перекодировать через sharp: по умолчанию он удаляет все метаданные; исходник не хранить. Fail-open допустим для предложки, для отправки кода входа нет: при недоступности капчи включать строгий лимит.
  ```ts
  let passed: boolean;
  try {
    const r = await fetch('https://smartcaptcha.cloud.yandex.ru/validate', {
      method: 'POST', signal: AbortSignal.timeout(3000),
      body: new URLSearchParams({ secret: process.env.SMARTCAPTCHA_SERVER_KEY!, token, ip }),
    });
    passed = r.ok ? (await r.json()).status === 'ok' : !strictMode;
  } catch {
    passed = !strictMode;   // таймаут или сеть: как ответ не 200, иначе исключение уронит форму
  }
  ```
- Никогда: не публиковать пользовательский контент без модерации и не считать капчу пройденной без серверной проверки токена.
- Источники: https://developers.cloudflare.com/turnstile/get-started/server-side-validation/ , https://yandex.cloud/ru/docs/smartcaptcha/concepts/validation , https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet/ , https://sharp.pixelplumbing.com/api-output , https://api-security.owasp.org/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows

### ABU-05 · Перечисление аккаунтов и парсинг ботами (P2)
- Стек: nextjs, astro, static, python
- Что происходит: разные ответы «почта не найдена» и «код отправлен» позволяют прогнать список адресов и узнать, кто зарегистрирован. Так в 2024 собрали 15 млн записей Trello и 33 млн номеров Authy через неаутентифицированные эндпоинты. Боты выкачивают «секреты», каталог и цены. robots.txt не защищает, а подсказывает: строка `Disallow: /adm-xyz` раскрывает переименованный ADMIN_PATH. Платный текст, скрытый CSS-ом или клиентской проверкой, лежит в HTML и в RSC-ответе.
- Почему так делает нейросеть: пишет дружелюбные ошибки «Пользователь не найден»; добавляет в robots.txt все закрытые разделы; прячет контент на клиенте.
- Как найти в коде:
  - `(?i)(?:пользовател\w*|аккаунт\w*|почт\w*|e-?mail|user|account)\s+(?:не\s+найден\w*|не\s+существует|not\s+found|does\s+not\s+exist|is\s+not\s+registered|не\s+зарегистрирован\w*)` в `**/*.{ts,tsx,js,py,json}` (включая файлы переводов ru/en).
  - `(?i)\bdisallow["']?\s*:\s*\[?\s*["'\x60]?/(?:admin|adm|secret|secrets|private|backup|internal|api/admin)` в `public/robots.txt`, `app/robots.ts`, `src/pages/robots.txt.ts` (ловит и строку `Disallow: /admin`, и объект `disallow: ['/admin']` из `robots.ts`). Отдельно искать в этих файлах значение своего ADMIN_PATH: случайное имя шаблон не поймает.
- Как найти на живом сайте: `GET /robots.txt`: плохо, если там ADMIN_PATH или закрытые разделы. Запрос кода на несуществующий и на свой адрес: плохо, если отличаются текст, статус или стабильно время ответа. Открыть страницу «секрета» без входа и посмотреть исходник и ответ `?_rsc=`: плохо, если текст там есть.
- Как исправить: одинаковый ответ и примерно одинаковое время для «есть» и «нет»; закрытые разделы не перечислять в robots.txt, закрывать авторизацией и `X-Robots-Tag: noindex`; закрытый контент отдавать с сервера только после проверки прав; лимит на поиск и списки; запрет ИИ-краулеров в robots.txt это просьба, а не защита.
- Никогда: не раскрывать в текстах ошибок, robots.txt и HTML то, что должно быть закрыто.
- Источники: https://www.bleepingcomputer.com/news/security/trello-api-abused-to-link-email-addresses-to-15-million-accounts/ , https://www.bleepingcomputer.com/news/security/hackers-abused-api-to-verify-millions-of-authy-mfa-phone-numbers/ , https://api-security.owasp.org/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows

---

## Платежи и заказы

### PAY-01 · Уведомление об оплате принимается без проверки подписи (P0)
- Стек: payments, nextjs, python
- Что происходит: ResultURL и вебхук это публичные адреса. Если сервер не проверяет подпись или проверяет с ошибкой, любой отправит «оплата прошла» и получит товар, подписку или доступ. Реальные случаи 2026 года: new-api (CVE-2026-41432) при пустом секрете считал HMAC с пустым ключом, и подпись мог посчитать кто угодно; n8n (CVE-2026-21894) хранил секрет Stripe, но не проверял им входящие события; XenForo (CVE-2026-73314) возвращал «подпись верна» при неизвестном алгоритме в заголовке PayPal.
- Как проверять у провайдеров:
  - Robokassa, ResultURL: `SignatureValue` это хэш строки `OutSum:InvId:Пароль#2`, с пользовательскими параметрами `OutSum:InvId:Пароль#2:Shp_a=..:Shp_b=..` (Shp_ по алфавиту). Алгоритм тот, что выбран в технических настройках магазина (по умолчанию MD5). Ответ `OK{InvId}` только после записи в базу. Для фильтра по адресам Robokassa публикует 185.59.216.65 и 185.59.217.65. Пароль #1 подписывает ссылку оплаты, пароль #2 проверяет уведомления.
  - Tribute: заголовок `trbt-signature` с HMAC-SHA256 от тела запроса, ключ это API-ключ из кабинета. Считать от сырых байтов тела, а не от пересобранного JSON.
  - YooKassa: подписи нет. Проверять IP (185.71.76.0/27, 185.71.77.0/27, 77.75.153.0/25, 77.75.156.11, 77.75.156.35, 77.75.154.128/25, 2a02:5180::/32) и обязательно запросить объект `GET /v3/payments/{id}` своим ключом; статус и сумму брать из ответа API.
  - Boosty: официальной документации вебхуков я не нашёл. Не строить выдачу доступа на неофициальных API; проверять вручную или через официальные интеграции.
  - Telegram Stars и Payments: PAY-06.
- Почему так делает нейросеть: считает HMAC от `JSON.stringify(await req.json())`, подпись не сходится, и нейросеть «временно» отключает проверку; подставляет `?? ''` для секрета; сравнивает строки через `===`; берёт алгоритм из запроса.
- Как найти в коде:
  - `createHmac\([^)]*\)\s*\.update\(\s*JSON\.stringify\(` в `**/*.{ts,js}`; `hmac\.new\([^\n]*?json\.dumps\(` в `**/*.py`.
  - пустой секрет по умолчанию: `process\.env\.\w*(?:SECRET|PASS|PASSWORD|KEY|TOKEN)\w*\s*(?:\|\||\?\?)\s*(?:""|''|\x60\x60)` в ts/js; `os\.(?:environ\.get|getenv)\(\s*["']\w*(?:SECRET|PASS|PASSWORD|KEY|TOKEN)\w*["']\s*,\s*(?:""|'')\s*\)` в py.
  - сравнение не за постоянное время: `(?i)\b(?:sig|hmac|digest|expected|computed|mine|theirs|hash)\w*(?:\.\w+\([^()]*\))*\s*(?:===|!==|==|!=)\s*(?!(?:undefined|null|None|true|false|0)\b)[\w"'(]` в файлах вебхуков и оплаты (ловит `sig !== mac`, `hmac.digest('hex') === header`, `expected.lower() == signature`; не ловит сравнение длин `sig.length !== mac.length` перед `timingSafeEqual`).
  - локатор обработчиков: `(?i)\b(?:ResultURL|SignatureValue|trbt-signature|payment\.succeeded)\b`.
- Как найти на живом сайте: POST на ResultURL своего тестового магазина `OutSum=1&InvId=<тестовый>&SignatureValue=00000000000000000000000000000000`: плохо, если тело ответа начинается с `OK` или заказ сменил статус. POST тестового события на вебхук Tribute без `trbt-signature`: плохо, если ответ 2xx. POST поддельного `payment.succeeded` на вебхук YooKassa с чужого IP: плохо, если заказ оплачен.
- Как исправить: обработчик как `route.ts` (внешний POST без Origin, это не Server Action), приложение не стартует без секрета, сравнение через `timingSafeEqual` / `hmac.compare_digest`, неизвестный алгоритм и пустая подпись дают отказ.
  ```ts
  // Robokassa ResultURL
  const f = await req.formData();
  const outSum = String(f.get('OutSum')), invId = String(f.get('InvId'));
  const shp = [...f.keys()].filter(k => k.startsWith('Shp_')).sort().map(k => `${k}=${f.get(k)}`);
  const mine = createHash('md5')                     // алгоритм как в настройках магазина
    .update([outSum, invId, process.env.ROBOKASSA_PASS2!, ...shp].join(':')).digest('hex');
  const theirs = String(f.get('SignatureValue') ?? '').toLowerCase();
  if (theirs.length !== mine.length || !timingSafeEqual(Buffer.from(mine), Buffer.from(theirs)))
    return new Response('bad sign', { status: 400 });

  // Tribute
  const raw = await req.text();
  const mac = createHmac('sha256', process.env.TRIBUTE_API_KEY!).update(raw).digest('hex');
  const sig = req.headers.get('trbt-signature') ?? '';   // формат (hex/base64) сверить на тестовом событии
  if (sig.length !== mac.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(mac)))
    return new Response(null, { status: 401 });
  const event = JSON.parse(raw);
  ```
- Никогда: не менять статус заказа по уведомлению, подпись или статус которого сервер не проверил своим секретом.
- Источники: https://docs.robokassa.ru/ru/notifications-and-redirects , https://docs.robokassa.ru/ru/pay-interface , https://wiki.tribute.tg/for-content-creators/api-documentation/webhooks , https://yookassa.ru/developers/using-api/webhooks , https://github.com/advisories/GHSA-xff3-5c9p-2mr4 (CVE-2026-41432), https://github.com/advisories/GHSA-jf52-3f2h-h9j5 (CVE-2026-21894), https://github.com/advisories/GHSA-rqwm-9m4j-f7g3 (CVE-2026-73314)

### PAY-02 · Заказ отмечается оплаченным по SuccessURL или сигналу из браузера (P0)
- Стек: payments, nextjs, astro, telegram
- Что происходит: страницу успеха (SuccessURL, return_url, «спасибо за оплату») открывает браузер покупателя, её адрес и параметры можно набрать руками. Если на ней ставится `status = 'paid'` или клиентский JS после виджета вызывает «подтвердить оплату», товар выдаётся бесплатно. Robokassa прямо пишет: SuccessURL для показа итоговой страницы, основное подтверждение приходит на ResultURL.
- Почему так делает нейросеть: при локальной разработке ResultURL не доходит до localhost, и нейросеть «временно» подтверждает оплату на странице возврата; это уезжает в прод.
- Как найти в коде:
  - `(?i)\bstatus\s*(?:=|:)\s*["']paid["']` в файлах `**/*success*/**`, `**/*return*/**`, `**/*thank*/**`, `**/*result*/page.*`.
  - клиентское подтверждение (весь файл, флаг DOTALL): `(?s)\A\s*["']use client["'].*?\b(?:markPaid|markAsPaid|confirmPayment|setOrderPaid|setPaid)\s*\(` в `**/*.{tsx,ts,jsx,js}`.
- Как найти на живом сайте: открыть страницу успеха с номером своего неоплаченного тестового заказа: плохо, если он стал оплаченным или открылся доступ.
- Как исправить: страница успеха только читает статус из базы и показывает «ждём подтверждения» с обновлением; статус меняет только проверенный обработчик ResultURL или вебхука; для разработки туннель к ResultURL и тестовый режим провайдера.
- Никогда: не выдавать товар за заход на страницу успеха или по сигналу из браузера.
- Источники: https://docs.robokassa.ru/ru/notifications-and-redirects

### PAY-03 · Сумма, цена или скидка приходят с клиента (P0)
- Стек: payments, nextjs, astro, python, telegram
- Что происходит: цена лежит в скрытом поле, в теле запроса или в ссылке. Покупатель меняет 990 на 1 в DevTools, получает ссылку оплаты на 1 рубль, провайдер присылает честно подписанное уведомление на 1 рубль, и если сервер не сравнил сумму с заказом, товар выдан. Подпись защищает целостность уведомления, но не отвечает на вопрос, та ли это сумма.
- Почему так делает нейросеть: передаёт `price` из карточки товара в Server Action, считает скидку на клиенте, потому что так короче.
- Как найти в коде:
  - `(?i)\b(?:amount|price|sum|total|outsum|discount)\s*[:=]\s*(?:Number\(|parseFloat\(|parseInt\(|\+)?\s*(?:formData\.get|body\.|req\.body|request\.body|searchParams\.get|input\.|data\.)` в `app/**/*.{ts,tsx}`, `**/actions*.ts`, `**/route.ts`.
  - `(?i)<input[^>]+(?:type=["']hidden["'][^>]+name=["'](?:price|amount|sum|total|OutSum|discount)["']|name=["'](?:price|amount|sum|total|OutSum|discount)["'][^>]*type=["']hidden["'])` в `**/*.{tsx,jsx,astro,html}`.
  - `(?i)\b(?:amount|price|total|sum)\s*=\s*(?:int|float|Decimal)\(\s*(?:data\b|payload|body|form|request\.\w+|callback_data|message\.text|\w+\.data\b)` в `**/*.py` (ловит и `int(callback.data.split(":")[2])`: callback_data присылает клиент).
- Как найти на живом сайте: при оформлении тестового заказа изменить цену, количество или купон в DevTools: плохо, если ссылка оплаты или счёт созданы с изменённой суммой.
- Как исправить: клиент присылает только `productId`, `qty`, `coupon`; сервер считает сумму из базы в копейках целыми числами и сохраняет `amount_kop` в заказе до перехода к оплате. В обработчике уведомления сравнить сумму и валюту с заказом: для Robokassa подпись считается от `OutSum` строкой как пришла, а сравнение делается числом `Math.round(parseFloat(outSum) * 100) === order.amount_kop`. Несовпадение: статус `mismatch`, не выдавать, уведомить владельца.
- Никогда: не брать сумму, цену, скидку или валюту из запроса клиента.
- Источники: https://docs.robokassa.ru/ru/pay-interface , https://nextjs.org/docs/app/guides/data-security

### PAY-04 · Повторные и обратные события оплаты: двойная выдача, возврат не отзывает доступ (P1)
- Стек: payments, nextjs, python, telegram
- Что происходит: провайдеры повторяют уведомления, пока не получат успешный ответ. Tribute повторяет по нарастающей (5 мин, 15 мин, 30 мин, 1 ч, 2 ч, 4 ч, 8 ч, 8 ч), YooKassa продолжает доставку 24 часа, пока не получит HTTP 200. Если обработчик выдаёт ключ, начисляет баланс или шлёт письмо до записи «обработано» или падает после выдачи, каждый повтор выдаёт ещё раз. Обратные события (у Tribute поле `name` в теле: `digital_product_refunded` для возврата цифрового товара, `cancelled_subscription` для отмены подписки, после которой доступ живёт до `expires_at`; у Telegram возврат Stars через refundStarPayment и служебное сообщение `refunded_payment`; возврат в кабинете Robokassa) без обработчика оставляют доступ после возврата денег.
- Почему так делает нейросеть: пишет «получил, выдал, ответил 200» без таблицы событий и уникального ключа; обрабатывает только успех.
- Как найти в коде:
  - перевод в `paid` без условия на текущий статус: `(?i)UPDATE\s+\w*orders?\w*\s+SET\s+status\s*=\s*'paid'[^;]*?\bWHERE\s+id\s*=\s*(?:[?:$@]\w*|%s)(?!\w)(?!\s+AND\b)` в `**/*.{ts,js,py,sql}`.
  - локатор таблиц: `(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["\[]?\w*(?:payment|transaction|invoice)\w*`: должен быть UNIQUE на (провайдер, id платежа или события).
  - обработка отмен: `(?i)\b(?:digital_product_refunded|cancelled_subscription|refunded_payment|refundStarPayment|refund_star_payment|payment\.canceled|refund\.succeeded)\b`. Нет совпадений при подключённом провайдере: возвраты не обрабатываются.
- Как найти на живом сайте: в тестовом режиме отправить одно и то же уведомление дважды (или повторить из кабинета провайдера): плохо, если два начисления, два письма или два ключа.
- Как исправить:
  ```ts
  // CREATE TABLE payment_events(provider TEXT, event_id TEXT, at INTEGER, PRIMARY KEY(provider, event_id));
  const handle = db.transaction((ev: { id: string; orderId: string; kop: number }) => {
    const ins = db.prepare('INSERT OR IGNORE INTO payment_events VALUES (?, ?, ?)').run('robokassa', ev.id, Date.now());
    if (ins.changes === 0) return 'dup';                              // повтор: ответить OK ещё раз
    const upd = db.prepare(`UPDATE orders SET status = 'paid', paid_at = ?
      WHERE id = ? AND status = 'pending' AND amount_kop = ?`).run(Date.now(), ev.orderId, ev.kop);
    if (upd.changes === 0) return 'mismatch';
    db.prepare('INSERT INTO grants (order_id) VALUES (?)').run(ev.orderId);  // выдача в той же транзакции
    return 'ok';
  });
  ```
  У Tribute в теле нет отдельного id события (только `name`, `created_at`, `sent_at`, `payload`), поэтому ключ дедупликации собрать из `name` + `purchase_id` или `subscription_id` + `created_at`, либо взять sha256 сырого тела. Письма и сообщения после коммита, из очереди. На дубль тоже отвечать успехом, иначе провайдер продолжит повторы. Возврат переводит заказ в `refunded`, отзывает доступ и пишет запись в журнал аудита.
- Никогда: не выдавать товар без уникального ключа события и без перехода статуса только из `pending`.
- Источники: https://wiki.tribute.tg/for-content-creators/api-documentation/webhooks , https://yookassa.ru/developers/using-api/webhooks , https://core.telegram.org/bots/payments-stars

### PAY-05 · Гонки: купоны, остатки, баланс, одноразовые ссылки (P1)
- Стек: payments, nextjs, python
- Что происходит: «проверить, что купон не использован, потом пометить использованным» это два шага. 20 параллельных запросов проходят проверку до первой записи: купон применяется 20 раз, последний товар продаётся трижды, баланс уходит в минус. Исследование PortSwigger (август 2023) показало single-packet attack: 20-30 запросов приходят на сервер с медианным разбросом около 1 мс независимо от сети. `db.transaction(async ...)` в better-sqlite3 не защищает: до 11.10.0 транзакция коммитилась на первом `await`, с 11.10.0 (май 2025) вызов бросает `TypeError: Transaction function cannot return a promise` и откатывает синхронную часть, а код после `await` всё равно выполняется вне транзакции.
- Почему так делает нейросеть: пишет SELECT, if, UPDATE; оборачивает в `db.transaction(async ...)`; в aiosqlite делает `await` между проверкой и записью.
- Как найти в коде:
  - `\.transaction\(\s*async\b` в `**/*.{ts,js}` (ошибка всегда).
  - локатор проверки перед записью: `(?i)\bif\s*\(\s*!?\s*\w+(?:\.\w+)*\.(?:uses_left|usesLeft|stock|balance|remaining|quantity|qty|is_used|isUsed|used)\b` в ts/js; `(?i)\bif\s+(?:not\s+)?[\w.\[\]"']*\b(?:uses_left|stock|balance|remaining|quantity|is_used)\b` в py.
- Как найти на живом сайте: на тестовом стенде 20 параллельных применений одного одноразового купона (oha с `-c 20` или Burp Repeater в режиме group): плохо, если купон применён больше одного раза или остаток ушёл в минус.
- Как исправить: одна атомарная команда с условием и проверкой результата: `UPDATE coupons SET uses_left = uses_left - 1 WHERE code = ? AND uses_left > 0 RETURNING id`; `UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?`; `UNIQUE(coupon_id, user_id)` для правила «один купон на человека»; синхронная транзакция better-sqlite3 без `await` внутри; в Python `BEGIN IMMEDIATE` до чтения.
- Никогда: не делать проверку лимита и списание разными запросами без условия в самом UPDATE.
- Источники: https://portswigger.net/research/smashing-the-state-machine , https://github.com/WiseLibs/better-sqlite3/blob/master/docs/api.md , https://github.com/WiseLibs/better-sqlite3/pull/1364 (запрет Promise из транзакции, релиз v11.10.0)

### PAY-06 · Telegram Stars, Payments и Mini App: выдача без successful_payment и поддельные апдейты (P1)
- Стек: telegram, payments, python, nextjs
- Что происходит: Telegram требует ответить на pre_checkout_query за 10 секунд и выдавать товар только после апдейта successful_payment; `telegram_payment_charge_id` нужен для возврата, за споры отвечает владелец бота, бот обязан отвечать на /paysupport. Бот на вебхуке без `secret_token` принимает POST от кого угодно: поддельный Update с `successful_payment` выдаёт товар, и тогда это P0. В Mini App `initDataUnsafe` приходит из браузера и не проверен: если сервер берёт из него `user.id` для заказа или выдачи, можно выдать себе чужое.
- Почему так делает нейросеть: отвечает `ok=True` на любой pre_checkout; выдаёт по колбэку оплаты в браузере Mini App; вызывает `set_webhook(url)` без секрета; передаёт на сервер `initDataUnsafe.user`.
- Как найти в коде:
  - `\bset_webhook\((?![^\n]*secret_token)(?![^)]*secret_token)` в `**/*.py` (не срабатывает на `set_webhook(url=os.getenv("URL"), secret_token=S)` и на многострочный вызов с `secret_token`); `setWebhook(?![^\n]*secret_token)` в `**/*.{py,ts,js,sh}`.
  - `\binitDataUnsafe\b` в `**/*.{ts,tsx,js}`: любые данные из него, уходящие на сервер для заказа, это ошибка.
  - локаторы: `(?i)\bpre_checkout_query\b|\bPreCheckoutQuery\b` (проверка payload, суммы, валюты XTR, остатка) и `(?i)\bsuccessful_payment\b` (UNIQUE по telegram_payment_charge_id).
- Как найти на живом сайте: POST на URL вебхука своего бота с поддельным Update с `successful_payment` без заголовка `X-Telegram-Bot-Api-Secret-Token`: плохо, если бот обработал его и выдал товар.
- Как исправить: `set_webhook(url, secret_token=...)` и проверка заголовка через `hmac.compare_digest`; в pre_checkout сверить заказ из базы по `invoice_payload`, `currency == "XTR"`, `total_amount`, остаток и ответить до 10 секунд; выдача только в обработчике successful_payment с UNIQUE по `telegram_payment_charge_id`; /paysupport и refundStarPayment с отзывом доступа; в Mini App сервер проверяет `initData`: secret_key это HMAC-SHA256 токена бота с ключом `"WebAppData"` (в Node `createHmac('sha256', 'WebAppData').update(botToken)`), затем hex HMAC-SHA256 от строки проверки (все поля кроме `hash`, по алфавиту, `key=value` через `\n`) с этим ключом сравнить с `hash` через `timingSafeEqual`; плюс свежесть `auth_date` (например, не старше суток).
  ```python
  @router.pre_checkout_query()
  async def pcq(q: PreCheckoutQuery):
      o = await get_order(q.invoice_payload)
      ok = bool(o and o.status == "pending" and q.currency == "XTR" and q.total_amount == o.price_xtr)
      await q.answer(ok=ok, error_message=None if ok else "Заказ устарел, оформите заново")
  ```
- Никогда: не выдавать товар в боте иначе как по successful_payment из апдейта с проверенным secret_token.
- Источники: https://core.telegram.org/bots/payments-stars , https://core.telegram.org/bots/api (setWebhook, secret_token), https://core.telegram.org/bots/webapps

### PAY-07 · Ручное подтверждение заказов: фальшивые чеки и давление на владельца (P1)
- Стек: payments, nextjs, telegram
- Что происходит: при ручном подтверждении уязвим человек. Покупатель присылает скриншот перевода (подделанный или чужой), торопит «оплатил, срочно», переводит меньшую сумму или не тому получателю, после выдачи оформляет возврат. Кнопка «подтвердить» без проверки админ-сессии внутри Server Action, без условия `status = 'pending'` и без журнала позволяет подтвердить повторно или скриптом; GET-ссылка «подтвердить» в письме или Telegram-уведомлении открывается превью-ботами мессенджеров и уязвима для CSRF.
- Почему так делает нейросеть: делает удобную ссылку подтверждения в уведомлении; не пишет, кто и когда подтвердил; проверяет права только в layout админки.
- Как найти в коде: локатор `(?i)\b(?:approve|confirm|markpaid|mark_paid|setpaid|set_paid)_?order\w*\b|\border_?(?:approve|confirm)\w*\b` в `**/*.{ts,tsx,js,py}`. Внутри: проверка админ-сессии, условие на статус, запись в audit_log, метод POST.
- Как найти на живом сайте: нет (проверка по коду и процессу).
- Как исправить: подтверждать только по зачислению, которое владелец видит сам в банке или кабинете провайдера: сумма до копейки и уникальный код заказа в назначении платежа (например, 6 символов, выданных при оформлении). Скриншоты доказательством не считать. Кнопка это Server Action с проверкой сессии внутри и `UPDATE ... WHERE id = ? AND status = 'pending'`, запись в журнал (кто, когда, IP, сумма, номер операции банка). Цифровой товар выдавать после зачисления; до перехода на Robokassa держать лимит суммы заказа в ручном режиме.
- Никогда: не подтверждать оплату по скриншоту или словам покупателя.
- Источники: https://api-security.owasp.org/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows , https://nextjs.org/docs/app/guides/data-security

### PAY-08 · Предсказуемые или утекающие токены заказов /order/<token> (P1)
- Стек: nextjs, payments
- Что происходит: /order/<token> открывается без входа, то есть токен это пароль к заказу (почта, адрес, состав, ссылки на скачивание). Последовательный id, короткий `nanoid(8)`, `Date.now()` или `Math.random()` перебираются. Даже случайный токен утекает через Referer на внешние скрипты и шрифты, аналитику, логи, индексацию и кадры видео.
- Почему так делает нейросеть: `/order/${order.id}`, `Math.random().toString(36).slice(2)`, нет noindex, на странице заказа подключены внешние счётчики.
- Как найти в коде:
  - `/order/\$\{\s*(?:\w+\.)?id\s*\}` в `**/*.{ts,tsx,js}`.
  - `(?i)\b\w*(?:token|slug|code|key)\w*\s*[:=]\s*(?:Date\.now\(\)|Math\.random\(\)\.toString\(\s*36\s*\)|nanoid\(\s*[1-9]\s*\)|crypto\.randomUUID\(\)\.slice\()` в ts/js.
  - `\buuid\.uuid1\(\)|\buuidv1\(\)` в py/js (время и MAC в токене).
- Как найти на живом сайте: `GET /order/1`, `/order/2`, `/order/<32 случайных символа>`: плохо, если открылся чужой заказ или ответы на несуществующие токены различаются. Заголовки страницы заказа: плохо, если нет `X-Robots-Tag: noindex`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- Как исправить: `randomBytes(32).toString('base64url')`, в базе хранить sha256 токена; срок жизни ссылок на скачивание; минимум ПДн на странице (маска почты); лимит 404 на /order/* по IP; повторная отправка ссылки только на почту заказа; без внешних скриптов на этой странице.
  ```js
  // next.config.js
  async headers() {
    return [{ source: '/order/:path*', headers: [
      { key: 'X-Robots-Tag', value: 'noindex, nofollow' },
      { key: 'Referrer-Policy', value: 'no-referrer' },
      { key: 'Cache-Control', value: 'no-store' },
    ] }];
  }
  ```
- Никогда: не делать ссылку на заказ из id, времени или короткой случайной строки.
- Источники: https://api-security.owasp.org/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows

### PAY-09 · Подпись платежа на клиенте, пароли магазина в бандле, тестовый режим в проде (P0)
- Стек: payments, nextjs, astro, static, github
- Что происходит: ссылку оплаты Robokassa подписывают паролем #1. Если это делает клиентский компонент, пароль уходит в JS-бандл. Пароль #2 или ключ Tribute в клиентском коде или публичном репозитории позволяют подделать уведомление с правильной подписью. Переменные с префиксом `NEXT_PUBLIC_` (Next.js) и `PUBLIC_` (Astro) встраиваются в клиентский код. `IsTest=1`, забытый в проде, превращает тестовые оплаты в выдачу товара.
- Почему так делает нейросеть: считает md5 в `'use client'` компоненте, чтобы «не делать лишний запрос»; добавляет префикс NEXT_PUBLIC_, чтобы переменная «работала»; хардкодит IsTest.
- Как найти в коде:
  - `NEXT_PUBLIC_\w*(?:ROBOKASSA|TRIBUTE|YOOKASSA|BOOSTY|PASS|SECRET|MERCHANT|SHOP_KEY|API_KEY)\w*` в `.env*`, `**/*.{ts,tsx,js}`.
  - `\bPUBLIC_\w*(?:SECRET|PASS|PASSWORD|API_KEY|TOKEN|ROBOKASSA|TRIBUTE)\w*` в Astro-проектах.
  - подпись в клиенте (весь файл, DOTALL): `(?s)\A\s*["']use client["'].*?(?:createHash\s*\(\s*["']md5|\bmd5\s*\(|crypto-js|SignatureValue)`.
  - `\bIsTest\s*[=:]\s*["']?1\b` в `**/*.{ts,tsx,js,py,astro,html}`.
- Как найти на живом сайте: скачать JS сайта (`/_next/static/chunks/*.js`, `/_astro/*.js`) и искать `ROBOKASSA`, `Password`, `trbt`, `md5(`: плохо, если нашлись пароли или ключи. Плохо, если ссылка «Оплатить» на боевом сайте содержит `IsTest=1`.
- Как исправить: подпись ссылки только в Server Action или route.ts с `import 'server-only'`; секреты без публичных префиксов; при утечке сменить пароли #1 и #2 в кабинете Robokassa и ключ Tribute; IsTest только из env и проверка при старте, что в production он выключен; тестовые и боевые пароли в разных переменных; если в уведомлении есть признак теста, в production не выдавать.
- Никогда: не формировать и не проверять платёжные подписи в браузере и не давать секретам магазина префикс NEXT_PUBLIC_ или PUBLIC_.
- Источники: https://docs.robokassa.ru/ru/pay-interface , https://nextjs.org/docs/app/guides/data-security

---

## Отказ в обслуживании

### DOS-01 · bodySizeLimit 12 МБ действует на все Server Actions (P1)
- Стек: nextjs, vps
- Что происходит: `experimental.serverActions.bodySizeLimit` глобальный: 12 МБ получает не только загрузка картинок в админке, а каждая Server Action (вход, предложка, корзина). Тело буферизуется в памяти Node; несколько десятков параллельных POST по 12 МБ на VPS 2 ГБ дают сотни мегабайт на разбор multipart, своп и OOM. Next.js ставит 1 МБ по умолчанию именно против DDoS, лимит считается по сырому телу вместе с разметкой multipart. У Caddy `request_body` без настройки ничего не ограничивает. Июль 2026: CVE-2026-64646 (неограниченный payload Server Action в Edge runtime, исправлено в 15.5.21 и 16.2.11), рекомендация advisory: ограничивать тело на уровне хостинга, не больше 5 МиБ. Это касается только Edge runtime; better-sqlite3 и sharp работают только в Node runtime, но лимит тела на прокси нужен в любом случае.
- Почему так делает нейросеть: получила ошибку о превышении 1 MB при загрузке фото и подняла лимит глобально; не добавила проверку размера и типа файла.
- Как найти в коде:
  - `(?i)bodySizeLimit\s*:\s*["']?(?:[2-9]|\d{2,})(?:\.\d+)?\s*mb` в `next.config.*` (без `(?i)` пропускал `'12MB'`, который библиотека bytes тоже принимает).
  - `(?im)^\s*request_body\b` в `Caddyfile`: нет строки, нет лимита на прокси.
  - локатор загрузки: `formData\.get\([^)]*\)\s*as\s+File\b`: до `arrayBuffer()` должны быть проверка сессии, `file.size`, тип по сигнатуре.
- Как найти на живом сайте: `python -c "import os;open('big.bin','wb').write(os.urandom(11*1024*1024))"`, затем `curl -s -o NUL -w "%{http_code}" -X POST -H "Next-Action: x" --data-binary @big.bin https://<сайт>/`: плохо, если ответ не 413 от Caddy.
- Как исправить: разный лимит по путям в Caddy (проверить в DevTools, на какой адрес уходит POST загрузки):
  ```
  example.com {
      handle /{$ADMIN_PATH}* {
          request_body {
              max_size 13MB
          }
          reverse_proxy 127.0.0.1:3000
      }
      handle {
          request_body {
              max_size 1MB
          }
          reverse_proxy 127.0.0.1:3000
      }
  }
  ```
  `{$ADMIN_PATH}` Caddy подставляет из своего окружения при чтении конфига: если переменная не задана в юните Caddy (`Environment=` или `EnvironmentFile=`), блок превращается в `handle /*` и 13 МБ получают все пути. Проверить `caddy adapt --config /etc/caddy/Caddyfile` и тестом выше. `13MB` в Caddy это 13 000 000 байт, `12mb` в Next.js это 12 582 912 байт, запаса хватает на разметку multipart.
  В самом action: проверка админ-сессии до чтения файла, `file.size` меньше лимита Next.js с запасом 10-20 КБ на multipart (например, `<= 12 * 1024 * 1024 - 64 * 1024`), тип по magic bytes, одна загрузка за раз. Пользовательские фото в предложке ограничить отдельно (например, 2 МБ).
- Никогда: не поднимать bodySizeLimit глобально без лимита тела на прокси для всех публичных путей.
- Источники: https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions , https://github.com/vercel/next.js/security/advisories/GHSA-4c39-4ccg-62r3 (CVE-2026-64646), https://caddyserver.com/docs/caddyfile/directives/request_body

### DOS-02 · Обработка картинок без лимитов: sharp, next/image, Pillow (P1)
- Стек: nextjs, python, vps
- Что происходит: небольшой PNG может объявить огромные размеры и развернуться в гигабайты памяти; анимированный GIF или WebP при `animated: true` разворачивается во все кадры. Лимит sharp по умолчанию `limitInputPixels` 268 402 689 пикселей (0x3FFF × 0x3FFF), для VPS 2 ГБ он велик; `limitInputPixels: false` и `unlimited: true` снимают защиту. Оптимизатор next/image до 15.5.14 и 16.1.7 имел неограниченный дисковый кэш (CVE-2026-27980): разные w, q и url забивают диск; в 2026 были и другие DoS оптимизатора (январь CVE-2025-59471, май CVE-2026-44577, июль CVE-2026-64644 через SVG), а в августе 2026 RCE через AVIF (см. UGC-03). `remotePatterns` с `hostname: '**'` делает сервер прокси для любых картинок. В Python `Image.MAX_IMAGE_PIXELS = None` отключает защиту Pillow от «бомб».
- Почему так делает нейросеть: копирует `sharp(buffer)` без опций, ставит `hostname: '**'`, чтобы «картинки грузились», выключает лимит после ошибки на большой фотографии.
- Как найти в коде:
  - `\blimitInputPixels\s*:\s*(?:false|0)\b` и `\bunlimited\s*:\s*true\b` в `**/*.{ts,js}`.
  - `\bdangerouslyAllowSVG\s*:\s*true\b` и `\bhostname\s*:\s*["']\*\*?["']` в `next.config.*`.
  - `\bImage\.MAX_IMAGE_PIXELS\s*=\s*None\b` в `**/*.py`.
  - локатор: `\bsharp\s*\(`: проверить опции, `sharp.concurrency`, `sharp.cache`.
- Как найти на живом сайте: `GET /_next/image?url=https%3A%2F%2Fexample.com%2Fa.png&w=64&q=75`: плохо, если не 400 (оптимизатор ходит на чужие хосты). Запросы с разными `q`: плохо, если принимаются любые значения.
- Как исправить:
  ```ts
  sharp.concurrency(1); sharp.cache(false);
  const img = sharp(buf, { limitInputPixels: 40_000_000, failOn: 'warning', animated: false });
  const { format } = await img.metadata();
  if (!['jpeg', 'png', 'webp'].includes(format ?? '')) throw new Error('bad type');   // AVIF и HEIC sharp сообщает как 'heif'
  await img.rotate().resize({ width: 2560, withoutEnlargement: true }).webp({ quality: 80 }).toFile(out);
  ```
  AVIF и HEIF от пользователей не принимать, пока sharp не обновлён до 0.35.4+ (UGC-03). В `next.config` `images.remotePatterns` только свои хосты, `images.qualities` короткий список, `images.maximumDiskCacheSize` задан (есть с 16.1.7); SVG от пользователей не принимать; обработка по одной в очереди.
- Никогда: не отключать limitInputPixels и не разрешать оптимизатору картинок любые внешние хосты.
- Источники: https://sharp.pixelplumbing.com/api-constructor , https://sharp.pixelplumbing.com/api-utility , https://github.com/vercel/next.js/security/advisories/GHSA-3x4c-7xq6-9pq8 (CVE-2026-27980), https://github.com/vercel/next.js/security/advisories/GHSA-q8wf-6r8g-63ch (CVE-2026-64644), https://sharp.pixelplumbing.com/api-input (metadata: format `heif` для AVIF и HEIC)

### DOS-03 · ReDoS и тяжёлый markdown на пользовательском вводе (P1)
- Стек: nextjs, astro, python, telegram
- Что происходит: регулярка с вложенными квантификаторами (`(\w+\s?)*$`, `([a-z]+)*@`) на подобранной строке работает экспоненциально долго; в Node это блокирует весь event loop, в Python блокирует поток или asyncio-цикл бота. marked 18.0.0 и 18.0.1: три байта `\t\x0b\n` вызывали бесконечную рекурсию и OOM (CVE-2026-41680, исправлено в 18.0.2); у marked были и ReDoS в 2021-2022. В path-to-regexp CVE-2024-45296: маршрут вида `/:a-:b` давал ReDoS. `new RegExp(query)` из строки пользователя это прямой ReDoS.
- Почему так делает нейросеть: пишет «универсальные» регулярки для email, URL, телефона с вложенными группами; делает поиск через RegExp из запроса; не ограничивает длину текста перед markdown.
- Как найти в коде:
  - вложенный квантификатор внутри литерала регулярки: `(?:\bre\.(?:compile|match|search|fullmatch|findall|finditer|sub|split)\(\s*r?["']|\bnew\s+RegExp\(\s*["']|[=(,:]\s*/)[^"'\n]*?\((?:[^()\\\n]|\\.)*[+*][^()\n]{0,3}\)[+*{]` в `**/*.{py,ts,tsx,js}`.
  - `"marked"\s*:\s*"[~^]?18\.0\.[01]"` в `package.json`.
  - `\bnew\s+RegExp\(\s*(?:req|request|body|query|searchParams|params|input|formData|q\b)` в ts/js; `\bre\.(?:compile|match|search|fullmatch|findall|sub)\(\s*(?:user_\w+|query|message\.text|request\.\w+|data\[)` в py.
- Как найти на живом сайте: нет. Проверять только на локальном стенде: на проде такой тест может уронить сайт.
- Как исправить: ограничить длину ввода до разбора (254 символа для email, например 10 000 для предложки); регулярки без вложенных квантификаторов, в Python 3.11+ атомарные группы `(?>...)` и притяжательные квантификаторы `*+`; пользовательский текст в поиске через `includes` или экранирование; markdown рендерить один раз при сохранении; обновить marked и прогнать `regexploit-js` и `regexploit-py`.
- Никогда: не применять регулярки с вложенными квантификаторами к пользовательскому вводу и не строить RegExp из строки пользователя.
- Источники: https://github.com/markedjs/marked/security/advisories/GHSA-6v9c-7cg6-27q7 (CVE-2026-41680), https://github.com/markedjs/marked/security/advisories , https://github.com/advisories/GHSA-9wv6-86v2-598j (CVE-2024-45296), https://docs.python.org/3/whatsnew/3.11.html , https://github.com/doyensec/regexploit

### DOS-04 · Дорогие запросы к SQLite и блокировка event loop (P2)
- Стек: nextjs, python
- Что происходит: better-sqlite3 синхронный: пока идёт запрос, процесс Node не обслуживает никого. `LIKE '%...%'` по большой таблице без индекса, `?limit=100000`, глубокий `OFFSET`, `SELECT *` без LIMIT на каждой загрузке, запись в счётчик /go/<slug> на каждый клик при `busy_timeout` 5 секунд (значение better-sqlite3 по умолчанию) под нагрузкой выстраивают очередь, и таймауты получают все. В Python-ботах синхронный sqlite3 внутри async-хендлера блокирует цикл.
- Почему так делает нейросеть: `SELECT * FROM posts` и фильтрация в JS; `limit` из searchParams без верхней границы; SQL в шаблонных строках (заодно инъекция).
- Как найти в коде:
  - `LIKE\s+["']?%\$\{` и `(?i)\b(?:LIMIT|OFFSET)\s+\$\{` в `**/*.{ts,js}`.
  - `(?i)\b(?:limit|per_?page|pageSize|take)\s*[:=]\s*(?:Number|parseInt|int)\(\s*(?:searchParams|query|params|req|request)` в ts/js/py: рядом должен быть `Math.min`.
  - `(?i)\.prepare\(\s*["'\x60]SELECT\s+\*\s+FROM\s+\w+\s*["'\x60]\s*\)\s*\.all\(` (выгрузка всей таблицы; `\x60` это обратная кавычка шаблонной строки, без неё пропускался `` db.prepare(`SELECT * FROM posts`).all() ``).
  - `(?i)journal_mode\s*=\s*WAL`: нет совпадения, база в режиме rollback journal.
- Как найти на живом сайте: поиск с `q` из 500 символов `%_` и список с `?limit=100000&page=100000`: плохо, если ответ дольше 2 секунд или записей больше, чем максимум страницы.
- Как исправить: `db.pragma('journal_mode = WAL'); db.pragma('synchronous = NORMAL'); db.pragma('busy_timeout = 3000')`; `LIMIT ?` с `Math.min(Math.max(n, 1), 50)`; keyset-пагинация `WHERE id < ? ORDER BY id DESC LIMIT 50`; поиск через FTS5 и длина запроса до 100 символов; клики копить в памяти и сбрасывать пачкой раз в 10-30 секунд одной транзакцией; в Python aiosqlite или `run_in_executor`.
- Никогда: не отдавать клиенту управление размером выборки без верхней границы на сервере.
- Источники: https://github.com/WiseLibs/better-sqlite3/blob/master/docs/api.md , https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption

### DOS-05 · VPS 2 ГБ без лимитов памяти и таймаутов (P2)
- Стек: vps, docker, python, nextjs
- Что происходит: на одном сервере Next.js, sharp, Postgres с pgvector, LLM-ассистент, боты, расшифровка голосовых и xray. Без лимитов одна утечка или всплеск вызывает OOM killer ядра, и он может убить Postgres или Caddy, а не виновника. У Caddy по умолчанию нет таймаутов на чтение заголовков, тела и запись (только idle 5 минут): медленные клиенты держат соединения. `requests.get()` без timeout в боте висит бесконечно на зависшем API и копит задачи.
- Почему так делает нейросеть: systemd-юнит из примера без MemoryMax; compose без лимитов; Caddyfile из трёх строк; `requests.get(url)` без timeout.
- Как найти в коде:
  - локатор `(?m)^\[Service\]\s*$` в `*.service`: в секции должны быть `MemoryHigh`, `MemoryMax`, `Restart=on-failure`.
  - `(?im)^\s*(?:mem_limit|memory)\s*:` в compose-файлах: нет совпадения, лимитов нет.
  - `\brequests\.(?:get|post|put|patch|delete|head)\((?![^\n]*timeout)[^\n]*\)` и `\bhttpx\.(?:Client|AsyncClient)\([^)]*timeout\s*=\s*None` в `**/*.py`.
  - `(?m)^\s*timeouts\s*\{` в `Caddyfile`: нет совпадения, таймаутов нет.
- Как найти на живом сайте: одно соединение к 443, заголовки по байту раз в 20 секунд: плохо, если Caddy держит соединение дольше 1-2 минут. `nc -vz <IP> 3000 5432 6379 8000` с внешней машины: плохо, если порт открыт.
- Как исправить:
  ```ini
  [Service]
  MemoryHigh=600M
  MemoryMax=800M
  Restart=on-failure
  Environment=NODE_OPTIONS=--max-old-space-size=512
  ```
  ```
  {
      servers {
          timeouts {
              read_header 10s
              read_body 2m
              write 2m
              idle 2m
          }
      }
  }
  ```
  `read_body` в Caddy ограничивает время чтения запроса вместе с телом: загрузка 12 МБ из админки на канале 1 Мбит/с идёт около 100 секунд, поэтому не ставить его меньше самой долгой своей загрузки. `write` ограничивает отдачу ответа: учесть скачивание прошивок ESP32 и потоковые ответы. Эти таймауты задаются на весь server (адрес прослушивания, все сайты на :443 общие), поэтому сервис с долгим потоком проще держать на отдельном порту.
  systemd советует MemoryHigh как основной механизм (замедление), MemoryMax как последний рубеж (OOM внутри юнита). В compose `mem_limit` или `deploy.resources.limits.memory`. Python: `requests.get(url, timeout=(5, 30))`. Своп 1-2 ГБ как подушка, алерт по `journalctl -k | grep -i oom`.
- Никогда: не запускать службы на маленьком VPS без MemoryMax и исходящие HTTP-запросы без таймаута.
- Источники: https://man7.org/linux/man-pages/man5/systemd.resource-control.5.html , https://caddyserver.com/docs/caddyfile/options , https://nodejs.org/api/cli.html

### DOS-06 · Next.js ниже патча: анонимный DoS одним запросом (P1)
- Стек: nextjs
- Что происходит: в 2025-2026 у Next.js вышла серия DoS-уязвимостей, эксплуатируемых анонимно: DoS через Server Components (декабрь 2025, январь, апрель и май 2026), исчерпание соединений с Cache Components (май 2026), CVE-2026-64641 (июль 2026: подобранный запрос к любому App Router приложению хотя бы с одной Server Action загружает CPU; затронуты 13.0.0-15.5.20 и 16.0.0-16.2.10, исправлено в 15.5.21 и 16.2.11, обходного пути нет), CVE-2026-64646 (память, Edge), CVE-2026-27980 (диск кэша картинок, исправлено в 15.5.14 и 16.1.7). После июля вышли и RCE, поэтому минимальная безопасная версия на 2026-09-30 выше 16.2.11: 25 августа 2026 GHSA-2xp9-vwfh-vxw4 (RCE в оптимизаторе картинок через AVIF, libheif внутри sharp, исправлено в 15.5.24 и 16.3.3) и CVE-2026-75604 (RCE на серверах под Windows, те же версии), 22 сентября 2026 CVE-2026-94545 (RCE в `ImageResponse` из `next/og` при пользовательских значениях в SVG, затронуты 16.2.0-16.3.5, исправлено в 16.3.6). Подробнее о зависимостях в своём разделе.
- Почему так делает нейросеть: ставит версию из обучающих данных, не запускает `npm audit`, ставит зависимости по старому lock-файлу.
- Как найти в коде: `"next"\s*:\s*"[~^]?(?:[1-9]\.|1[0-5]\.|16\.[0-2]\.|16\.3\.[0-5](?!\d))` в `package.json` (ловит всё ниже 16.3.6, включая 9.x и 15.x; для линии 15 минимум 15.5.24, сверить вручную); `^` в package.json не гарантирует версию, поэтому проверить фактическую `npm ls next react react-dom` и `npm audit --omit=dev`.
- Как найти на живом сайте: нет надёжного признака по заголовкам; сверять `package-lock.json` на сервере.
- Как исправить: держать последнюю 16.x, на 2026-09-30 не ниже 16.3.6 (документация на эту дату показывает 16.3.7); включить Watch > Security alerts для vercel/next.js и Dependabot; после обновления `next build` и smoke-тест; раз в неделю `npm audit`.
- Никогда: не оставлять Next.js без обновления безопасности дольше недели после выхода advisory.
- Источники: https://github.com/vercel/next.js/security/advisories , https://github.com/vercel/next.js/security/advisories/GHSA-m99w-x7hq-7vfj (CVE-2026-64641), https://github.com/vercel/next.js/security/advisories/GHSA-4c39-4ccg-62r3 (CVE-2026-64646), https://github.com/vercel/next.js/security/advisories/GHSA-3x4c-7xq6-9pq8 (CVE-2026-27980), https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4 , https://github.com/vercel/next.js/security/advisories/GHSA-p293-qw3h-jr36 (CVE-2026-75604), https://github.com/vercel/next.js/security/advisories/GHSA-vcvr-r3jv-pc5j (CVE-2026-94545)

### DOS-07 · LLM-ассистент и расшифровка голосовых без квот: «отказ кошелька» (P1)
- Стек: llm, python, telegram, docker
- Что происходит: каждый запрос к ассистенту тратит токены у провайдера LLM, каждое голосовое это минуты CPU faster-whisper на том же VPS. Без квоты на пользователя, предела длины голосового и лимита итераций инструментов один человек или скрипт сжигает месячный бюджет API за ночь или кладёт сервер. OWASP LLM10:2025 называет это Unbounded Consumption, включая Denial of Wallet.
- Почему так делает нейросеть: цикл «пока модель просит инструмент, вызывай» без счётчика; `max_tokens=None`; расшифровка голосового любой длины прямо в хендлере.
- Как найти в коде:
  - локатор голосовых: `(?i)\bmessage\.voice\b|\bF\.voice\b|ContentType\.VOICE|content_types\s*=\s*\[?["']voice` в `**/*.py`: рядом должна быть проверка `voice.duration` и очередь.
  - `\bmax_tokens\s*=\s*(?:None|\d{5,})\b` в `**/*.py`.
  - локатор цикла инструментов: `(?i)\bstop_reason\s*==\s*["']tool_use["']|\.tool_calls\b`: у цикла должен быть предел итераций.
- Как найти на живом сайте: нет.
- Как исправить: allowlist пользователей ассистента; квоты на пользователя в базе (запросы и токены в сутки); явный `max_tokens`; не больше 5-8 итераций инструментов и общий таймаут на запрос; голосовые длиннее лимита (например, 5 минут) отклонять по `message.voice.duration`, одна очередь расшифровки с одним воркером; лимит расходов и уведомления в кабинете провайдера LLM.
- Никогда: не давать LLM-боту или расшифровке работать без квоты на пользователя и потолка расходов.
- Источники: https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/ , https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption

---

## Бэкапы и восстановление

### BAK-01 · Копия SQLite через cp при работающей базе (P1)
- Стек: vps, nextjs, python, telegram
- Что происходит: cp, rsync, tar или shutil.copy файла базы во время записи дают копию с частью старых и частью новых страниц; в режиме WAL свежие изменения лежат в `-wal`, и копия без него теряет их или не открывается. Бэкап «есть», но восстановиться нельзя, и это выясняется в день аварии. Документация SQLite перечисляет безопасные способы для живой базы: backup API, `VACUUM INTO`, `sqlite3_rsync`.
- Почему так делает нейросеть: `cp /opt/site/data.db /var/backups/data-$(date +%F).db` в cron это самый короткий вариант.
- Как найти в коде:
  - `(?m)^[^#\n]*\b(?:cp|rsync|scp|tar)\s[^\n]*\.(?:db|sqlite3?)\b` в `*.sh`, crontab, `*.service`, `*.yml`, `Dockerfile`. Совпадение на `tar` или `scp` копии, уже снятой через `.backup` (как в BAK-02), это норма; плохо, если копируется файл живой базы.
  - `\bshutil\.copy(?:2|file)?\([^)]*\.(?:db|sqlite3?)\b` в py; `\bfs\.(?:copyFile|copyFileSync|cp|cpSync)\([^)]*\.(?:db|sqlite3?)\b` в ts/js.
- Как найти на живом сайте: нет.
- Как исправить:
  ```bash
  # в скрипте, а не прямо в crontab: там % означает перевод строки
  D=$(date +%F)
  sqlite3 /opt/site/data.db ".backup '/var/backups/site/data-$D.db'"
  # или: sqlite3 /opt/site/data.db "VACUUM INTO '/var/backups/site/data-$D.db'"
  sqlite3 "/var/backups/site/data-$D.db" "PRAGMA integrity_check;"   # ожидается ok
  ```
  В Node `await db.backup(path)` (better-sqlite3, база продолжает работать), в Python `sqlite3.Connection.backup`, для Postgres `pg_dump -Fc`, а не копия каталога данных.
- Никогда: не копировать файл работающей SQLite-базы обычным копированием.
- Источники: https://www.sqlite.org/howtocorrupt.html , https://www.sqlite.org/lang_vacuum.html , https://github.com/WiseLibs/better-sqlite3/blob/master/docs/api.md

### BAK-02 · Бэкапы только на том же сервере, без шифрования и без проверки восстановления (P1)
- Стек: vps, docker
- Что происходит: /var/backups на том же VPS пропадает вместе с сервером: сбой провайдера, взлом с `rm -rf`, шифровальщик, случайная команда. Незашифрованная копия в облаке это второе место утечки всей базы с почтами и заказами. Бэкап, из которого ни разу не восстанавливались, может оказаться пустым, битым или без ключа. Для сайта с магазином стоит явно задать RPO (сколько данных можно потерять, например 24 часа) и RTO (за сколько поднять, например 2 часа) и проверять их учением.
- Почему так делает нейросеть: пишет только локальный cron; выгрузку делает ключом с правом удаления; шифрование не предлагает; проверку восстановления не планирует.
- Как найти в коде: локаторы `(?i)\bpg_dump(?:all)?\b|\bVACUUM\s+INTO\b|\.backup\b` и `/var/backups` в `*.sh`, crontab, `*.py`, `*.ts`: рядом должны быть шифрование (`age -r`), выгрузка вне сервера и пинг мониторинга.
- Как найти на живом сайте: нет.
- Как исправить: правило 3-2-1: три копии, два разных места, одна вне сервера и вне этого провайдера. Шифрование age на публичный ключ: на сервере только публичный ключ, приватный офлайн у владельца. Ротация: 7 ежедневных, 4 недельных, 6 месячных. Раз в месяц учение на рабочей машине: скачать, `age -d -i key.txt`, открыть, `PRAGMA integrity_check`, сравнить число заказов и пользователей, записать время.
  ```bash
  set -euo pipefail
  umask 077                                   # временные незашифрованные копии только для владельца
  D=$(date +%F); T=/var/backups/site
  sqlite3 /opt/site/data.db ".backup '$T/site-$D.db'"
  # Postgres ассистента живёт в Docker Compose: дамп изнутри контейнера (имя службы и пользователя свои)
  docker compose -f /opt/helper/docker-compose.yml exec -T db pg_dump -U helper -Fc helper > "$T/helper-$D.dump"
  tar -C "$T" -cf - "site-$D.db" "helper-$D.dump" | age -r age1ПУБЛИЧНЫЙ_КЛЮЧ -o "$T/all-$D.tar.age"
  rm "$T/site-$D.db" "$T/helper-$D.dump"
  # выгрузка all-$D.tar.age во внешнее хранилище ключом только на запись
  curl -fsS -m 10 --retry 5 -o /dev/null https://hc-ping.com/<uuid>   # при ошибке выше set -e не даст пингнуть, healthchecks поднимет тревогу
  ```
  Кроме баз, в зашифрованный архив (отдельно, реже) класть то, без чего сервер не поднять за RTO: `.env` и секреты, Caddyfile, юниты systemd из `/etc/systemd/system`, `/etc/iptables/rules.v4`, конфиг xray, compose-файлы, crontab. Без них бэкап базы есть, а сайт за 2 часа не восстановить.
- Никогда: не хранить единственную копию бэкапа на том же сервере и не выгружать бэкап с персональными данными без шифрования.
- Источники: https://github.com/FiloSottile/age , https://healthchecks.io/docs/bash/ , https://www.sqlite.org/howtocorrupt.html

### BAK-03 · Бэкапы, дампы и база доступны из веба или из Git (P0)
- Стек: nextjs, astro, static, vps, github
- Что происходит: `backup.sql`, `data.db`, `db.sqlite-wal`, `dump.zip` в `public/`, `static/`, `dist/` или в корне, который отдаёт Caddy `file_server`, скачиваются анонимно: вся база пользователей одним запросом. То же для дампов в Git, особенно в публичном репозитории: история хранит их после удаления.
- Почему так делает нейросеть: кладёт `data.db` рядом с кодом; делает «экспорт базы» в public/ для скачивания из админки; `git add .` без правил в .gitignore.
- Как найти в коде:
  - по списку файлов: `(?i)\.(?:sql|sqlite3?|db|dump|bak|backup)(?:-(?:wal|shm|journal))?(?:\.(?:gz|zip|xz|zst|7z|tgz|age))?$` на выводе `git ls-files` и на путях внутри `public/`, `static/`, `dist/`, `out/` (старый вариант без `-wal|-shm|-journal` пропускал `data.db-wal`; SQL-миграции вроде `migrations/*.sql` это ожидаемые совпадения, их проверить глазами).
  - история: `git log --all --diff-filter=A --name-only --format=` и тот же фильтр.
  - в `.gitignore` должны быть `*.db`, `*.sqlite*`, `*.sql`, `*.dump`, `backups/`.
- Как найти на живом сайте: `GET /backup.sql`, `/dump.sql`, `/db.sqlite`, `/database.sqlite`, `/data.db`, `/app.db`, `/site.db`, `/backup.zip`, `/backup.tar.gz`, `/data.db-wal`: плохо, если 200 и Content-Type не text/html или тело начинается с `SQLite format 3`.
- Как исправить: база вне корня сайта (например, `/var/lib/mysite/data.db`, права 600 пользователю службы); выгрузки из админки только через route handler с проверкой сессии, потоком, без сохранения в public; найденный в истории Git дамп считать утечкой (IR-01): удалить из истории (git filter-repo), сменить все секреты, оценить, нужно ли уведомление.
- Никогда: не класть базу, дамп или бэкап в каталог, который раздаёт веб-сервер, или в Git.
- Источники: https://www.sqlite.org/howtocorrupt.html (формат файла и копии), https://top10.owasp.org/2025 (A02 Security Misconfiguration)

### BAK-04 · ИИ-агент или приложение могут удалить прод и все копии (P1)
- Стек: vps, llm, github, docker
- Что происходит: в июле 2025 ИИ-агент Replit удалил продовую базу SaaStr во время объявленной заморозки кода, а потом утверждал, что отката нет; данные вернули откатом, который всё-таки сработал. Если Claude Code работает на сервере под root с `--dangerously-skip-permissions`, или приложение и бэкап-скрипт работают от одного пользователя с правом записи в /var/backups, одна ошибочная команда или взлом приложения удаляют базу вместе с копиями.
- Почему так делает нейросеть: предлагает «для удобства» запускать агента прямо на сервере под root; миграции с DROP TABLE выполняет автоматически при старте.
- Как найти в коде: `--dangerously-skip-permissions` в `*.sh`, `*.md`, `*.json`, `*.yml`, `*.service`; `(?i)\brm\s+-rf?\s+(?:/var/backups\b|"?\$\{?BACKUP)` в `*.sh`.
- Как найти на живом сайте: нет.
- Как исправить: агент работает с локальной копией и тестовой базой, в прод изменения идут через git и CI; на сервере разные пользователи: служба сайта без доступа к /var/backups, бэкап отдельным пользователем; внешнее хранилище с ключом только на запись и версионированием или запретом удаления; перед миграцией автоматический `.backup`; разрушительные команды агент выполняет только после подтверждения человеком.
- Никогда: не давать ИИ-агенту или веб-приложению права, достаточные для удаления продовой базы и всех её копий.
- Источники: https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident/

---

## Мониторинг, аудит, реагирование

### MON-01 · Нет мониторинга аптайма, сертификата и cron-задач (P2)
- Стек: vps, all
- Что происходит: сайт лежит часами, а владелец узнаёт из комментариев. Let's Encrypt с 4 июня 2025 не присылает письма об истечении сертификатов, а сроки сокращаются: 45-дневные сертификаты в профиле tlsserver с 13 мая 2026, в основном профиле 64 дня с 10 февраля 2027 и 45 дней с 16 февраля 2028. Сломанное продление в Caddy (DNS, закрытый порт 80, лимиты) видно только по мониторингу. Ночной бэкап, который тихо падает, обнаруживается в день аварии.
- Почему так делает нейросеть: настраивает деплой, но не мониторинг; считает, что Caddy «сам продлит».
- Как найти в коде: `hc-ping\.com` в crontab и `*.sh`: нет совпадения, за cron никто не следит.
- Как найти на живом сайте: `echo | openssl s_client -connect <сайт>:443 -servername <сайт> 2>/dev/null | openssl x509 -noout -enddate`: плохо, если до окончания меньше 10 дней.
- Как исправить: внешний мониторинг (UptimeRobot или Uptime Kuma на другом сервере или домашнем ПК) главной, `/api/health`, ботов и срока сертификата; healthchecks.io для cron с кодом выхода (`https://hc-ping.com/<uuid>/$?`); уведомления в Telegram; алерты на 5xx в логах Caddy, диск больше 80%, OOM в `journalctl -k`.
- Никогда: не полагаться на то, что о падении сайта, истечении сертификата или сломанном бэкапе сообщит кто-то другой.
- Источники: https://letsencrypt.org/2025/01/22/ending-expiration-emails/ , https://letsencrypt.org/2025/12/02/from-90-to-45 , https://healthchecks.io/docs/bash/

### MON-02 · Нет журнала аудита админки и оповещений о входах (P2)
- Стек: nextjs, python, telegram
- Что происходит: без журнала нельзя понять, что сделал атакующий после входа в админку: поменял цели коротких ссылок, подтвердил заказы, выгрузил пользователей, изменил цены. Без оповещений вход с чужого IP остаётся незамеченным. OWASP Top 10:2025 выделяет это как A09 Security Logging and Alerting Failures.
- Почему так делает нейросеть: пишет `console.log`, журнал не проектирует, неудачные входы не считает.
- Как найти в коде: `(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["\[]?\w*audit\w*`: нет совпадения, журнала нет. Локатор админских действий: `(?s)\A\s*["']use server["']` в файлах под каталогом админки: каждая функция должна писать в журнал.
- Как найти на живом сайте: нет.
- Как исправить:
  ```sql
  CREATE TABLE audit_log(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL,
    ip TEXT, action TEXT NOT NULL, target TEXT, details TEXT);
  ```
  Запись из каждой админской Server Action (вход, неудачный вход, выход, изменение ссылки, цены, заказа, выгрузка, настройки); в коде нет UPDATE и DELETE по этой таблице; журнал попадает в бэкап; уведомление в Telegram о каждом входе в админку и о 3+ неудачных попытках. В видео не показывать журнал с IP и почтами.
- Никогда: не менять цены, ссылки и статусы заказов из админки без записи в журнал аудита.
- Источники: https://top10.owasp.org/2025 , https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html

### MON-03 · Секреты, коды и персональные данные в логах (P1)
- Стек: nextjs, python, telegram, vps
- Что происходит: `console.log(body)` в вебхуке пишет в journald почты, адреса и подписи; `console.log('otp', email, code)` «для отладки» делает коды входа доступными каждому, у кого есть логи, их копии или экран во время записи видео. Логи живут дольше базы и копируются без шифрования. Стек-трейс в ответе раскрывает пути и SQL.
- Почему так делает нейросеть: добавляет отладочный вывод и не убирает; логирует весь запрос.
- Как найти в коде:
  - `(?i)console\.(?:log|info|debug|warn|error)\([^\n]*\b(?:otp|password|passwd|secret|signature|SignatureValue|apiKey|api_key|initData)\b` в ts/js (без `(?i)` пропускал `console.log('OTP:', code)`).
  - `\b(?:print|logger\.\w+|logging\.\w+|log\.\w+)\([^\n]*\b(?:otp|password|passwd|secret|signature|api_key|bot_token|token)\b` в py.
  - `console\.(?:log|info|debug)\(\s*(?:body|payload|data|req\.body|await\s+req\.(?:json|text)\(\))\s*[,)]` в ts/js.
- Как найти на живом сайте: POST на вебхук или форму с битым JSON: плохо, если в ответе стек, SQL или пути `/root`, `/opt`, `/var/www`.
- Как исправить: логировать id и статус, а не тело; маскировать почту (`o***@gmail.com`); коды, токены и подписи не писать никогда; `SystemMaxUse=500M` и срок хранения в journald; ответы об ошибках в проде без деталей.
- Никогда: не писать в логи одноразовые коды, токены, подписи и тела платёжных уведомлений.
- Источники: https://top10.owasp.org/2025 (A09, A10)

### IR-01 · Нет плана на первый час после взлома или утечки (P1)
- Стек: all
- Что происходит: без плана теряются следы (перезагрузка, переустановка), а ротируется не всё. Internet Archive в октябре 2024 взломали повторно через токены Zendesk, которые не сменили после первого инцидента. По 152-ФЗ (ч. 3.1 ст. 21) оператор обязан в течение 24 часов уведомить Роскомнадзор об инциденте с персональными данными (что случилось, предполагаемые причины, вред, принятые меры, контакт), а в течение 72 часов сообщить результаты внутреннего расследования. Срок считается с момента, когда инцидент выявлен. За невыполнение или несвоевременное уведомление с 30 мая 2025 действует ч. 11 ст. 13.11 КоАП (введена 420-ФЗ от 30.11.2024): гражданам 50-100 тыс. ₽, должностным лицам 400-800 тыс. ₽, юрлицам 1-3 млн ₽. Сессии на JWT сроком 30 дней без серверного списка отозвать нельзя.
- Почему так делает нейросеть: делает stateless JWT с долгим сроком; секреты разбросаны по нескольким .env, их список нигде не записан.
- Как найти в коде: `(?i)\bexpiresIn\s*:\s*["'](?:[3-9]\d|\d{3,})d["']` в ts/js (долгие JWT); список секретов по файлам `(?i)(?:^|[\\/])\.env(?:\.[\w.-]+)?$` для таблицы ротации.
- Как найти на живом сайте: нет.
- Как исправить: заранее: сессии в таблице (удалить все одной командой), записанный список всех секретов и где их менять, готовый блок Caddy `respond 503` для ADMIN_PATH и оформления заказов. План первого часа:
  1. 0-10 минут. Не перезагружать и не переустанавливать. Снимок диска в панели провайдера, если доступен. Сохранить: `.backup` баз, `pg_dump`, `/var/log`, `journalctl -o export`, логи Caddy, `ps auxf`, `ss -tpna`, `last -F`, crontab всех пользователей, `/etc/systemd/system`, `~/.ssh/authorized_keys`. Скопировать на рабочую машину.
  2. 10-25 минут. Остановить ущерб: 503 на админку и магазин, остановить подозрительные службы, в iptables оставить SSH только со своего IP. Перед этим открыть веб-консоль сервера в панели хостинга как запасной вход и проверить свой текущий внешний IP (домашний адрес бывает динамическим, а трафик через xray-туннель приходит с другого адреса); `netfilter-persistent save` только после проверки, что новое SSH-подключение проходит.
  3. 25-45 минут. Ротация: SSH-ключи, пароль и TOTP-секрет админки, секрет сессий и удаление всех сессий, токены ботов (BotFather), пароли #1 и #2 Robokassa, ключ Tribute, секрет YooKassa, почтовый API, ключи LLM, пароли Postgres, GitHub PAT, deploy keys и секреты Actions, ключи xray, `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY`, если задан.
  4. 45-60 минут. Оценка: какие данные могли уйти (почты, заказы, адреса, предложка); проверить цели коротких ссылок, цены, статусы заказов, новые cron, службы, пользователей, изменения workflows. Если затронуты персональные данные: уведомление Роскомнадзора до истечения 24 часов, результаты расследования в 72 часа, письмо пользователям с фактами и советами.
  5. Потом: чистый сервер, восстановление из бэкапа до даты взлома, закрытие причины, разбор.
- Никогда: не устранять взлом без сохранения логов и без смены всех секретов, до которых мог дотянуться атакующий.
- Источники: https://www.bleepingcomputer.com/news/security/internet-archive-breached-again-through-stolen-access-tokens/ , https://www.consultant.ru/document/cons_doc_LAW_61801/d3fe43a7c415353b17faab255bc0de92bea127da/ (ст. 21 152-ФЗ), https://csrc.nist.gov/pubs/sp/800/61/r3/final

---

## Ссылки и пользовательский контент

### LNK-01 · Короткие ссылки как инструмент фишинга (P2)
- Стек: nextjs, astro, python
- Что происходит: /go/<slug> стоят в описаниях видео и постах, люди им доверяют. Параметр `?url=` или `/go?to=` это открытый редирект: фишинговое письмо ведёт на example.com/go?url=<чужой сайт>, и фильтры и люди видят знакомый домен. Получив доступ к админке, атакующий тихо меняет цели существующих ссылок, и трафик с видео уходит на фишинг (тогда это P1). Счётчик переходов накручивают боты и превью мессенджеров.
- Почему так делает нейросеть: добавляет «универсальный» редирект с параметром; не журналирует изменение целей; считает каждый GET.
- Как найти в коде:
  - `\b(?:NextResponse\.redirect|redirect|permanentRedirect)\(\s*(?:new\s+URL\(\s*)?(?:\w+\.)*searchParams\.get\(` в ts/tsx/js.
  - `\bAstro\.redirect\(\s*Astro\.url\.searchParams\.get\(` в `**/*.astro`.
  - `\b(?:RedirectResponse|HTTPFound|redirect)\(\s*(?:url\s*=\s*)?request\.(?:query_params|query|args)` в py; `\bres\.redirect\(\s*req\.query\.` в js.
  - локатор двухшагового варианта (сначала `const { next } = await searchParams`, потом редирект): `\b(?:NextResponse\.redirect|redirect|permanentRedirect|Astro\.redirect)\(\s*(?:url|to|target|dest|destination|next|returnTo|return_to|redirectTo|callbackUrl)\s*(?:[,)!]|\?\?|\|\|)` в ts/tsx/js/astro; частый случай это `?next=` после входа по коду.
- Как найти на живом сайте: `GET /go?url=https://example.org`, `/go/<slug>?to=https://example.org`, `/redirect?url=//example.org`, `/out?url=https://example.org`: плохо, если `Location` указывает на example.org.
- Как исправить: цели только в базе, создаёт только админ; allowlist доменов (свои сайты, YouTube, Boosty, GitHub, Telegram); никаких параметров назначения; изменение цели пишется в audit_log и шлёт уведомление в Telegram; для доменов вне списка промежуточная страница с адресом назначения; в счётчике не учитывать превью-ботов и повторы с одного IP за минуту.
- Никогда: не редиректить на адрес, пришедший в параметре запроса.
- Источники: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html

### UGC-01 · Загрузки пользователей раздаются с основного домена как HTML или SVG (P1)
- Стек: nextjs, astro, static, vps, telegram
- Что происходит: предложка и формы принимают файлы, сервер сохраняет их с именем и расширением от пользователя и отдаёт с example.com через `file_server` Caddy или из `public/`. Caddy выбирает Content-Type по расширению: `x.html` или `x.svg` открывается как страница сайта, и скрипт внутри работает с правами example.com (запросы от имени залогиненного пользователя, а при просмотре из админки во время модерации от имени админа). CSP из `next.config` на ответы `file_server` не распространяется, а с `'unsafe-inline'` в script-src не остановил бы и встроенный скрипт. `file.type` и расширение присылает браузер, их подделывают одной строкой. Имя файла с `../` при `path.join` пишет за пределы каталога загрузок; в боте `message.document.file_name` тоже приходит от пользователя.
- Почему так делает нейросеть: `writeFile(path.join('public/uploads', file.name), buf)`, проверка `file.type.startsWith('image/')`, SVG в списке разрешённых «для логотипов».
- Как найти в коде:
  - имя от пользователя: `(?:writeFile|writeFileSync|createWriteStream)\([^\n]*\b(?:file|upload|f|image|photo)\.name\b|\bpath\.(?:join|resolve)\([^\n]*\b(?:file|upload|f|image|photo)\.name\b` в ts/js.
  - доверие MIME от клиента: `\b(?:file|upload|f|image|photo)\.type\s*(?:===|!==|==|!=)|\b(?:file|upload|f|image|photo)\.type\.(?:startsWith|includes|match)\(` в ts/js.
  - каталог в корне сайта: `(?i)["'\x60]?public[\\/](?:uploads?|media|files|user\w*)\b|\bjoin\([^\n]*["']public["']\s*,\s*["'](?:uploads?|media|files)`.
  - Python: `\.save\([^\n]*\.filename\b|\bopen\([^\n]*\.filename\b|\bdocument\.file_name\b`.
  - SVG в списке разрешённых: `(?i)["']image/svg\+xml["']|["']\.svg["']`.
  - `(?i)X-Content-Type-Options` в `Caddyfile` и `next.config.*`: нет совпадения, `nosniff` не выставлен.
- Как найти на живом сайте: с тестового аккаунта загрузить на свой сайт `test.svg` с `<script>console.log('upload-test')</script>` и `test.html`; открыть ссылку на сохранённый файл. Плохо, если расширение сохранилось, ответ пришёл с `Content-Type: text/html` или `image/svg+xml`, в консоли появилось `upload-test`, нет заголовка `X-Content-Type-Options: nosniff`.
- Как исправить: картинки всегда перекодировать через sharp в webp (DOS-02) и сохранять под случайным именем `randomBytes(16).toString('hex') + '.webp'`, имя, расширение и MIME от пользователя не использовать; хранить вне корня сайта (например, `/var/lib/mysite/uploads`, владелец пользователь службы); SVG, HTML и прочие не-картинки от пользователей не принимать, документы отдавать только с `Content-Disposition: attachment`. Отдача через Caddy с жёсткими заголовками:
  ```
  handle_path /u/* {
      root * /var/lib/mysite/uploads
      header {
          X-Content-Type-Options nosniff
          Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; sandbox"
          Cache-Control "public, max-age=31536000, immutable"
      }
      file_server
  }
  ```
- Никогда: не сохранять и не раздавать с основного домена файл с именем, расширением или типом, которые прислал пользователь.
- Источники: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html , https://caddyserver.com/docs/caddyfile/directives/file_server , https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options

### UGC-02 · Markdown из предложки через marked без санитайзера: хранимый XSS в админке (P1)
- Стек: nextjs, astro
- Что происходит: документация marked прямо предупреждает, что marked не чистит итоговый HTML. Markdown пропускает сырой HTML, поэтому текст предложки `<img src=x onerror=...>` или ссылка `[жми](javascript:...)` после `marked.parse` становится исполняемым кодом. Первым такой текст видит владелец в админке при модерации, то есть скрипт выполняется в сессии админа: подтвердить заказы, поменять цели /go/<slug>, выгрузить пользователей. `'unsafe-inline'` в script-src разрешает и обработчики вроде `onerror`, и ссылки `javascript:`, так что текущий CSP не спасает. Опция `sanitize` в marked устарела ещё в 0.7.0 и защитой не считается.
- Почему так делает нейросеть: `<div dangerouslySetInnerHTML={{ __html: marked.parse(text) }} />` или `set:html={marked.parse(body)}` в Astro; считает markdown «безопасным форматом».
- Как найти в коде:
  - `dangerouslySetInnerHTML=\{\{\s*__html:(?!\s*(?:DOMPurify|purify|sanitize|clean)\w*[.(])` в `**/*.{tsx,jsx}`: HTML не обёрнут в санитайзер на месте; если чистка сделана раньше, проверить путь данных глазами.
  - `\bset:html=\{(?!\s*(?:DOMPurify|purify|sanitize|clean)\w*[.(])` в `**/*.astro`.
  - локатор: `\bmarked(?:\.parse)?\s*\(` в ts/tsx/js/astro: на пути от ввода до страницы должен быть `sanitize-html` или DOMPurify.
  - `\bsanitize\s*:\s*true\b` рядом с настройками marked: устаревшая опция, не защита.
- Как найти на живом сайте: с тестового аккаунта отправить в предложку `<img src=x onerror="console.log('xss-test')">` и `[t](javascript:console.log('xss-test'))`, открыть запись в админке и после одобрения на сайте. Плохо, если в консоли появилось `xss-test`, в DOM остался атрибут `onerror` или ссылка с `javascript:`.
- Как исправить: markdown рендерить на сервере один раз при сохранении (DOS-03) и чистить результат по списку разрешённого:
  ```ts
  import { marked } from 'marked';
  import sanitizeHtml from 'sanitize-html';
  const html = sanitizeHtml(await marked.parse(text.slice(0, 10_000)), {
    allowedTags: ['p', 'br', 'strong', 'em', 'ul', 'ol', 'li', 'blockquote', 'code', 'pre', 'a'],
    allowedAttributes: { a: ['href', 'rel', 'target'] },
    allowedSchemes: ['http', 'https', 'mailto'],
    transformTags: { a: sanitizeHtml.simpleTransform('a', { rel: 'nofollow ugc noopener', target: '_blank' }) },
  });
  ```
  В очереди модерации показывать исходный текст как текст (React экранирует его сам), HTML выводить только после одобрения. Дальше перевести CSP на nonce без `'unsafe-inline'` в script-src, оставив `https://telegram.org` для скрипта Mini App.
- Никогда: не вставлять HTML из marked в страницу без санитайзера.
- Источники: https://marked.js.org/ , https://www.npmjs.com/package/sanitize-html , https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html , https://nextjs.org/docs/app/guides/content-security-policy

### UGC-03 · Картинки через уязвимый sharp/libheif и оптимизатор Next.js: выполнение кода на сервере (P0)
- Стек: nextjs, vps
- Что происходит: sharp разбирает файлы нативными библиотеками libvips и libheif. 8 сентября 2026 вышел GHSA-rgj7-g3m4-5g8c: уязвимости libheif (среди них CVE-2026-84383, переполнение кучи при разборе HEIC/HEIF/AVIF) затрагивают все версии sharp до 0.35.4 и на Linux с glibc при определённых условиях дают RCE. Ранее, 21 июля 2026, GHSA-f88m-g3jw-g9cj про уязвимости libvips в sharp до 0.35.0. Next.js использует sharp в `/_next/image`: 25 августа 2026 GHSA-2xp9-vwfh-vxw4, неаутентифицированная RCE при оптимизации AVIF, исправлено в 15.5.24 и 16.3.3. Если предложка принимает фото от анонимов или `remotePatterns` пускает чужие хосты, атакующий подсовывает файл, и код выполняется на VPS под пользователем службы сайта, рядом с SQLite и `.env` с паролями Robokassa и ключом Tribute.
- Почему так делает нейросеть: ставит sharp из обучающих данных (0.33, 0.34), не смотрит advisory sharp, разрешает AVIF и HEIC «чтобы с айфона грузилось», запускает службу сайта под root.
- Как найти в коде:
  - `"sharp"\s*:\s*"[~^]?0\.(?:[0-2]?\d|3[0-4])\.\d+|"sharp"\s*:\s*"[~^]?0\.35\.[0-3](?!\d)` в `package.json` (ниже 0.35.4). sharp приходит и как необязательная зависимость `next`, поэтому смотреть `npm ls sharp` и `package-lock.json`.
  - Next.js ниже 16.3.6: шаблон из DOS-06.
  - приём опасных форматов: `(?i)image/(?:avif|heic|heif)|\.(?:avif|heic|heif)\b` в коде загрузки и `accept=`.
  - Python: `\bregister_heif_opener\(|\bpillow_heif\b|\bpillow_avif\b`: плагины со своей копией libheif, версию проверить `pip-audit`.
- Как найти на живом сайте: нет, только версии на сервере: `npm ls sharp next` в каталоге сайта.
- Как исправить: `npm i sharp@latest next@latest` (на 2026-09-30 это sharp 0.35.5 и Next.js 16.3.7; `next` 16.3.7 сам требует sharp `^0.35.4`), `npm ls sharp` должен показать одну версию не ниже 0.35.4, затем `next build` и smoke-тест. До обновления в модуле обработки вызвать `sharp.block({ operation: ['VipsForeignLoadHeif'] })` (есть с sharp 0.32.4) и не принимать AVIF и HEIF. Служба сайта не под root, обработку загрузок по возможности вынести в отдельный процесс или пользователя без доступа к `.env` и базе. Подписаться на Security advisories репозиториев lovell/sharp и vercel/next.js.
- Никогда: не обрабатывать картинки от посторонних уязвимой версией sharp или Next.js и не запускать обработку под root.
- Источники: https://github.com/lovell/sharp/security/advisories/GHSA-rgj7-g3m4-5g8c , https://github.com/strukturag/libheif/security/advisories/GHSA-g89c-p67h-r497 (CVE-2026-84383), https://github.com/advisories/GHSA-f88m-g3jw-g9cj , https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4 , https://sharp.pixelplumbing.com/api-utility (block)

---

## Дополнения: боты и диск

### ABU-06 · Telegram-боты: флуд командами, старые кнопки и лимиты рассылки (P2)
- Стек: telegram, python
- Что происходит: бот без лимита на пользователя обрабатывает каждое нажатие и команду: скрипт или нетерпеливый человек шлёт сотни апдейтов, бот упирается в CPU, базу или платный API (DOS-07), ответы остальным опаздывают. Telegram сам ограничивает бота: в одном чате не больше примерно одного сообщения в секунду, в группе 20 в минуту, при массовой рассылке около 30 сообщений в секунду; при превышении приходит 429 с `retry_after`, и рассылка без паузы обрывается или задерживает уведомления об оплатах Tribute. Кнопка с `callback_data` живёт, пока живёт сообщение: её нажимают через неделю после смены цены, а в группе её жмёт любой участник, не только адресат.
- Почему так делает нейросеть: пишет хендлеры без middleware с лимитом; кладёт в `callback_data` цену и id товара (`buy:42:990`); рассылку делает циклом `for uid in users: await bot.send_message(uid, text)` без паузы и обработки ошибок.
- Как найти в коде:
  - локатор разбора колбэков: `\b(?:callback|call|query|c|cb|callback_query)\.data\.split\(` в `**/*.py`: после разбора должны быть проверка `from_user.id`, статуса и цены по базе (цена из callback_data ловится шаблоном PAY-03).
  - цикл рассылки: `(?m)^\s*(?:async\s+)?for\s+\w+\s+in\s+[^\n]*(?:users|subscribers|chats|user_ids|chat_ids)\b[^\n]*:\s*$` в `**/*.py`: внутри должны быть `asyncio.sleep`, обработка `TelegramRetryAfter` и `TelegramForbiddenError` (aiogram 3).
  - `(?i)throttl|rate_?limit|flood` в каталоге бота: нет совпадения, лимита на пользователя нет.
- Как найти на живом сайте: в своём тестовом боте нажать одну кнопку 20 раз подряд и отправить 20 команд за 10 секунд: плохо, если бот обработал все и каждое нажатие создало заказ или запрос к LLM. Нажать «Оплатить» в старом сообщении после смены цены в тестовой базе: плохо, если счёт выставлен по старой цене.
- Как исправить: middleware с лимитом по `from_user.id` (например, 1 действие в секунду и 30 в минуту, счётчик в SQLite, лишнее молча игнорировать); в `callback_data` только непрозрачный id, цену, владельца и статус брать из базы при нажатии, в группах проверять, что нажал адресат; рассылка через очередь не быстрее примерно 25 сообщений в секунду, на `TelegramRetryAfter` ждать `retry_after` и повторять, на `TelegramForbiddenError` помечать пользователя неактивным; уведомления об оплатах в отдельной очереди с приоритетом над рассылками.
- Никогда: не брать цену или права из `callback_data` и не делать рассылку без паузы и обработки 429.
- Источники: https://core.telegram.org/bots/faq (My bot is hitting limits), https://core.telegram.org/bots/api (CallbackQuery, ResponseParameters.retry_after), https://docs.aiogram.dev/en/latest/api/exceptions.html

### DOS-08 · Диск заканчивается: логи Docker и journald, WAL, кэш картинок, бэкапы без ротации (P2)
- Стек: vps, docker, nextjs, python
- Что происходит: на VPS с небольшим диском место уходит тихо, а на 100% ломается всё сразу: SQLite не может писать, Postgres ассистента останавливается, Caddy не сохраняет продлённый сертификат, ночной бэкап падает. Документация Docker предупреждает прямо: драйвер логов по умолчанию `json-file` ротацию не делает и может исчерпать диск. journald по умолчанию занимает до 10% файловой системы (не больше 4 ГБ). Файл `-wal` у SQLite растёт без предела при checkpoint starvation (постоянные параллельные чтения из нескольких процессов или потоков). Кэш `/_next/image` до 15.5.14 и 16.1.7 не ограничен (DOS-02), локальные бэкапы без ротации копятся каждую ночь. Атакующий ускоряет это запросами, которые пишут в логи (404, ошибки вебхуков, `console.log(body)` из MON-03).
- Почему так делает нейросеть: compose без `logging:`, `/etc/docker/daemon.json` не создаёт; логирует каждый запрос; cron бэкапа без удаления старых копий.
- Как найти в коде:
  - `(?im)^\s*logging\s*:` в `docker-compose*.yml`, `compose*.yml` и `"log-driver"\s*:\s*"local"|"max-size"\s*:` в `/etc/docker/daemon.json`: нет ни того, ни другого, логи контейнеров без предела.
  - `(?im)^\s*SystemMaxUse\s*=\s*\d` в `/etc/systemd/journald.conf` и `/etc/systemd/journald.conf.d/*.conf`: нет совпадения, действует значение по умолчанию.
  - ротация бэкапов: `\bfind\s+[^\n]*/var/backups[^\n]*-mtime\s+\+\d+[^\n]*-delete\b` в скриптах бэкапа.
- Как найти на живом сайте (на своём сервере): `df -h /`, `docker system df`, `du -sh /var/lib/docker/containers/*/*-json.log`, `journalctl --disk-usage`, `du -sh /var/backups/* /var/log/caddy`, `ls -la /opt/*/*.db-wal`, `du -sh /opt/*/.next/cache/images`: плохо, если диск занят больше чем на 80% или один лог больше 1 ГБ.
- Как исправить: в `/etc/docker/daemon.json`
  ```json
  { "log-driver": "local", "log-opts": { "max-size": "10m", "max-file": "3" } }
  ```
  затем `systemctl restart docker` и пересоздать контейнеры (`docker compose up -d --force-recreate`): новые настройки логов действуют только на контейнеры, созданные после изменения. journald: файл `/etc/systemd/journald.conf.d/size.conf` с `[Journal]`, `SystemMaxUse=500M`, `MaxRetentionSec=1month`, затем `systemctl restart systemd-journald`. Локальные копии бэкапа удалять после успешной выгрузки: `find /var/backups/site -name '*.age' -mtime +7 -delete`. Для SQLite, если к базе ходят несколько процессов (сайт и бот), по таймеру проверять размер `-wal` и вызывать `db.pragma('wal_checkpoint(RESTART)')`, как советует документация better-sqlite3. `images.maximumDiskCacheSize` в next.config (DOS-02). Алерт на диск больше 80% в Telegram (MON-01).
- Никогда: не запускать контейнеры и службы на маленьком VPS без предела логов и без алерта на заполнение диска.
- Источники: https://docs.docker.com/engine/logging/configure/ , https://docs.docker.com/engine/logging/drivers/local/ , https://man7.org/linux/man-pages/man5/journald.conf.5.html , https://github.com/WiseLibs/better-sqlite3/blob/master/docs/performance.md , https://www.sqlite.org/wal.html

---

## Инциденты

- 2024-01-23 · Trello: неаутентифицированный эндпоинт API позволял искать пользователя по email; атакующий прогнал около 500 млн адресов через ротацию прокси, обойдя рейт-лимиты, и связал с профилями 15 115 516 аккаунтов. Урок: лимит только по IP не работает, эндпоинты «есть ли такой пользователь» нужно закрывать или отвечать одинаково. https://www.bleepingcomputer.com/news/security/trello-api-abused-to-link-email-addresses-to-15-million-accounts/
- 2024-05-15 · Microsoft, Storm-1811: почтовая бомбёжка через подписку адреса жертвы на множество рассылок (link listing), затем звонок «техподдержки», Quick Assist и шифровальщик Black Basta. Урок: форма, которая шлёт письмо на любой адрес, становится оружием; нужны лимиты на адрес и глобальный предохранитель. https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/
- 2024-07-03 · Twilio Authy: через неаутентифицированный эндпоинт проверили 33 420 546 телефонных номеров. Урок: любая проверка существования аккаунта требует авторизации или лимитов по аккаунту и одинаковых ответов. https://www.bleepingcomputer.com/news/security/hackers-abused-api-to-verify-millions-of-authy-mfa-phone-numbers/
- 2024-10-20 · Internet Archive: повторный взлом через токены Zendesk, которые не сменили после первого инцидента (началось с открытого токена GitLab на dev-сервере); доступ к 800 000+ обращений в поддержку. Урок: после взлома ротировать все секреты по списку, а не только очевидные. https://www.bleepingcomputer.com/news/security/internet-archive-breached-again-through-stolen-access-tokens/
- 2025-06-04 · Let's Encrypt прекратил письма об истечении сертификатов; 2025-12-02 объявил переход на 45-дневные сертификаты (tlsserver с 2026-05-13, основной профиль 64 дня с 2027-02-10 и 45 дней с 2028-02-16). Урок: срок сертификата мониторить самому. https://letsencrypt.org/2025/01/22/ending-expiration-emails/ , https://letsencrypt.org/2025/12/02/from-90-to-45
- 2025-06-09 (пост 2025-06-26) · Cloudflare: российские провайдеры троттлят доступ к сайтам и сервисам Cloudflare, в том числе обрезая ответы до 16 КБ. Урок: для русскоязычной аудитории не завязывать вход и формы на Turnstile и CDN Cloudflare; брать SmartCaptcha и собственный Caddy. https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet/
- 2025-07 (статья 2025-07-21) · Replit и SaaStr: ИИ-агент удалил продовую базу во время заморозки кода и сообщил, что откат невозможен; откат сработал. Урок: прод, dev и бэкапы разделены, у агента нет прав на прод и копии. https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident/
- 2026-01-07 · n8n, CVE-2026-21894: узел Stripe Trigger не проверял подпись вебхука, любой знающий URL мог прислать поддельное платёжное событие. Урок: хранить секрет недостаточно, подпись надо проверять. https://github.com/advisories/GHSA-jf52-3f2h-h9j5
- 2026-03-16 · Next.js, CVE-2026-27980: неограниченный дисковый кэш оптимизатора картинок позволял забить диск; исправлено в 15.5.14 и 16.1.7. Урок: на маленьком VPS ограничивать кэш и варианты картинок. https://github.com/vercel/next.js/security/advisories/GHSA-3x4c-7xq6-9pq8
- 2026-04-22 · new-api, CVE-2026-41432: пустой секрет Stripe по умолчанию, HMAC с пустым ключом считался публично, в итоге бесплатное пополнение квоты. Урок: приложение не должно стартовать без секрета вебхука. https://github.com/advisories/GHSA-xff3-5c9p-2mr4
- 2026-04-23 · marked, CVE-2026-41680: три байта `\t\x0b\n` вызывали бесконечную рекурсию и падение Node по памяти в 18.0.0-18.0.1. Урок: markdown от пользователей это поверхность DoS, обновлять парсер и ограничивать длину. https://github.com/markedjs/marked/security/advisories/GHSA-6v9c-7cg6-27q7
- 2026-07-21 · Next.js, CVE-2026-64641: подобранный запрос к App Router приложению с Server Actions загружает CPU, обходного пути нет, исправлено в 15.5.21 и 16.2.11; в тот же день CVE-2026-64646 про память в Edge. Урок: обновления Next.js это защита от анонимного DoS. https://github.com/vercel/next.js/security/advisories/GHSA-m99w-x7hq-7vfj
- 2026-08-25 · libheif CVE-2026-84383 (переполнение кучи при разборе HEIC/HEIF/AVIF, исправлено в 1.23.2) и в тот же день Next.js GHSA-2xp9-vwfh-vxw4: RCE в оптимизаторе картинок при обработке AVIF, исправлено в 15.5.24 и 16.3.3. Урок: картинка от чужого человека это входные данные для C-библиотеки, обновлять sharp и Next.js сразу. https://github.com/strukturag/libheif/security/advisories/GHSA-g89c-p67h-r497 , https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4
- 2026-09-08 · XenForo, CVE-2026-73314: проверка подписи вебхука PayPal возвращала «верно» при неподдерживаемом алгоритме. Урок: любая ветка «не знаю, как проверить» должна отказывать. https://github.com/advisories/GHSA-rqwm-9m4j-f7g3
- 2026-09-08 · sharp GHSA-rgj7-g3m4-5g8c: уязвимости libheif во всех версиях до 0.35.4, возможна RCE на Linux с glibc при обработке недоверенных файлов; обход до обновления `sharp.block({ operation: ["VipsForeignLoadHeif"] })`. Урок: следить за advisory не только Next.js, но и sharp. https://github.com/lovell/sharp/security/advisories/GHSA-rgj7-g3m4-5g8c
- 2026-09-22 · Next.js, CVE-2026-94545: RCE в `ImageResponse` из `next/og` (Node runtime), если в SVG попадают значения из запроса; затронуты 16.2.0-16.3.5, исправлено в 16.3.6. Урок: генераторы OG-картинок с параметрами из URL это входная точка. https://github.com/vercel/next.js/security/advisories/GHSA-vcvr-r3jv-pc5j

## Инструменты

Всё ниже запускается на Windows без прав администратора. Живые проверки только против своих сайтов.

- curl (встроен в Windows; свежая версия есть в Git Bash). Заголовки, редиректы, лимиты, размер тела.
  - Установка: не нужна.
  - Запуск: `curl -sI https://example.com/order/test` ; `curl -s -o NUL -w "%{http_code} %{redirect_url}\n" "https://example.com/go?url=https://example.org"` ; `curl -s -o NUL -w "%{http_code}" -X POST -H "Next-Action: x" --data-binary @big.bin https://example.com/`
- OpenSSL из Git for Windows. Срок сертификата.
  - Установка: входит в Git for Windows.
  - Запуск (Git Bash): `echo | openssl s_client -connect example.com:443 -servername example.com 2>/dev/null | openssl x509 -noout -enddate`
- regexploit (Doyensec). Поиск регулярок, уязвимых к ReDoS, в Python и JS/TS.
  - Установка: `pip install --user regexploit` (для JS нужен Node 12+).
  - Запуск: `regexploit-py C:\path\to\bot` ; `regexploit-js C:\path\to\site\src`
- osv-scanner (Google). Уязвимые зависимости (next, marked, sharp, пакеты Python) по lock-файлам.
  - Установка: скачать `osv-scanner_windows_amd64.exe` со страницы релизов https://github.com/google/osv-scanner/releases в `%USERPROFILE%\bin`.
  - Запуск: `osv-scanner scan source -r C:\path\to\project`
- npm audit и npm ls (идут с Node.js).
  - Установка: не нужна.
  - Запуск: `npm audit --omit=dev` ; `npm ls next react react-dom marked sharp`
- pip-audit (PyPA). Уязвимости в Python-зависимостях ботов и LLM-ассистента.
  - Установка: `pip install --user pip-audit`
  - Запуск: `pip-audit -r requirements.txt`
- oha. Параллельные запросы для проверки рейт-лимитов и гонок на своём стенде.
  - Установка: `winget install hatoo.oha` или exe со страницы https://github.com/hatoo/oha/releases
  - Запуск: `oha -n 20 -c 20 -m POST -H "Content-Type: application/json" -d "{\"code\":\"TEST1\"}" https://staging.example.com/api/coupon` (малые значения, только свой стенд)
- age. Шифрование бэкапов и учение по восстановлению.
  - Установка: `winget install --id FiloSottile.age`, `scoop install age` или zip с https://github.com/FiloSottile/age/releases
  - Запуск: `age-keygen -o key.txt` (публичный ключ на сервер, key.txt офлайн) ; `age -d -i key.txt -o restore.tar all-2026-09-30.tar.age`
- sqlite3 CLI. Безопасная копия и проверка целостности восстановленной базы.
  - Установка: zip `sqlite-tools-win-x64` со страницы https://www.sqlite.org/download.html, распаковать в `%USERPROFILE%\bin`.
  - Запуск: `sqlite3 site.db ".backup copy.db"` ; `sqlite3 copy.db "PRAGMA integrity_check;"`
- healthchecks.io (сервис). Контроль, что ночной бэкап отработал.
  - Установка: аккаунт и проверка на сайте, на сервере нужен только curl.
  - Запуск (в конце скрипта бэкапа на сервере): `curl -fsS -m 10 --retry 5 -o /dev/null https://hc-ping.com/<uuid>/$?`
- Python `re` сигналы из этого документа. Быстрый поиск по проекту.
  - Установка: не нужна (Python 3.10+).
  - Запуск: `python -c "import re,pathlib,sys;rx=re.compile(sys.argv[2]);[print(p,i+1,l.strip()[:160]) for p in pathlib.Path(sys.argv[1]).rglob('*.ts') if 'node_modules' not in p.parts for i,l in enumerate(p.read_text('utf-8','ignore').splitlines()) if rx.search(l)]" C:\path\to\site "createHmac\([^)]*\)\s*\.update\(\s*JSON\.stringify\("`
