# 04. Браузер, заголовки, куки, клиентская сторона. Часть A: CSP и XSS

Самопроверка своих ресурсов: сайты на Next.js, Astro и статичный HTML/JS, веб-прошивальщики, обратный прокси на своём VPS. Все проверки на живом сайте выполняются только против своих доменов.

Общее для проверок заголовков: смотри ответ на обычный GET, а не только HEAD (Next.js и Caddy могут отвечать по-разному). Команда для Windows: `curl.exe -sS -D - -o NUL https://example.com/`. Проверяй несколько адресов: `/`, `/en`, страницу 404 (`/nonexistent-xyz`), `/go/<любой slug>`, `/order/<тестовый токен>`, адрес админки (ADMIN_PATH), страницу Mini App, статичные сайты.

Регэкспы ниже написаны для Python `re` и проверены `re.compile` плюс тестовыми строками.

### BR-01 · 'unsafe-inline' в script-src без nonce или хэша (P1)
- Стек: example.com (Next.js 16), сайты на Astro и чистом HTML, Caddy.
- Что происходит: с `'unsafe-inline'` браузер исполняет любой встроенный `<script>` и обработчики вида `onclick="..."`. Значит код, внедрённый через XSS (например через предложку или Markdown), выполнится, и CSP его не остановит. Защиту от XSS дают только nonce или хэши: по MDN, если в директиве есть nonce или hash, браузер игнорирует `'unsafe-inline'`. С `'strict-dynamic'` игнорируются ещё и списки хостов, схемы вроде `https:`, `'self'` и `'unsafe-inline'`: доверие получает только скрипт с верным nonce или хэшем и то, что он сам подгрузил.
- Почему так делает нейросеть: в официальном руководстве Next.js есть раздел «Without Nonces» с `script-src 'self' 'unsafe-inline'`, и это самый короткий путь, при котором сайт не ломается. Nonce требует динамического рендера, поэтому нейросеть выбирает `'unsafe-inline'`, чтобы не трогать статическую генерацию. Сниппет Яндекс Метрики и виджеты тоже вставляются встроенным скриптом.
- Как найти в коде: файлы `next.config.*`, `proxy.ts`, `middleware.ts`, `Caddyfile`, `astro.config.*`, `*.html`. Команда: `git grep -nE "script-src|default-src" -- ":!node_modules"`. Плохо, если совпал `r"script-src[^;\n]*'unsafe-inline'"` и в той же строке не совпал `r"script-src[^;\n]*'(nonce-|sha(256|384|512)-)"`.
- Как найти на живом сайте: `curl.exe -sS -D - -o NUL https://example.com/`. Правило сканера: ПЛОХО, если нет заголовка `Content-Security-Policy` (политика только в `<meta>` тоже считается слабой, см. BR-03); ПЛОХО, если в `script-src` (а при его отсутствии в `default-src`) есть `'unsafe-inline'` и нет ни одного `'nonce-...'` или `'sha256-...'`/`'sha384-...'`/`'sha512-...'`; ПЛОХО, если в продакшене есть `'unsafe-eval'`. НЕ считать ошибкой `'unsafe-inline'` рядом с nonce и `'strict-dynamic'`: это запасной вариант для старых браузеров, современные его игнорируют.
- Как исправить: для Next.js перейти на nonce и `'strict-dynamic'` (BR-02), для статичных сайтов на хэши (BR-03). Встроенные обработчики `onclick=` и ссылки `javascript:` переписать на `addEventListener`. Целевая политика для скриптов:
  ```
  script-src 'nonce-{СЛУЧАЙНОЕ}' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none';
  ```
  Проверить политику в CSP Evaluator и сначала выкатить как `Content-Security-Policy-Report-Only` (BR-06).
- Никогда: не считать CSP с `'unsafe-inline'` без nonce или хэша защитой от XSS.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src ; https://nextjs.org/docs/app/guides/content-security-policy ; https://web.dev/articles/strict-csp ; https://csp-evaluator.withgoogle.com/

### BR-02 · Nonce в Next.js 16 через proxy.ts: статика, кэш и дыры в покрытии (P2)
- Стек: example.com, Next.js 16 App Router, Caddy.
- Что происходит: в Next.js 16 файл `middleware.ts` переименован в `proxy.ts` (функция `proxy`, по умолчанию Node.js runtime). Nonce нужно генерировать на каждый запрос. Next.js берёт nonce из заголовка `Content-Security-Policy` ЗАПРОСА и сам ставит его на свои скрипты, поэтому proxy должен записать CSP и в заголовки запроса, и в ответ. Страницы с nonce обязаны рендериться динамически: статические и ISR-страницы собираются без запроса, nonce в них не попадёт, скрипты заблокируются. Если же HTML с nonce закэширован (ISR, `force-static`, кэш прокси), nonce повторяется у всех посетителей и перестаёт быть секретом. По документации Next.js Partial Prerendering с nonce несовместим (в Next.js 16 PPR входит в режим `cacheComponents`, флаг `experimental.ppr` убран), поэтому `cacheComponents: true` и nonce-CSP на одних страницах не совмещать. Страницы, которые исключены из `matcher`, остаются вовсе без CSP, а Server Actions на исключённом пути тоже идут мимо proxy.
- Почему так делает нейросеть: генерирует nonce через `Math.random()` или кладёт константу; ставит CSP только в ответ и забывает `request.headers`; оставляет `export const dynamic = 'force-static'` или `revalidate` на страницах; задаёт CSP одновременно в `next.config.js` и в `proxy.ts` (два заголовка, браузер применяет оба, отладка превращается в угадайку); оставляет `'unsafe-eval'` без проверки `isDev`.
- Как найти в коде: в `proxy.ts`/`middleware.ts` плохие признаки `r"Math\.random\(\)"` и `r"nonce\s*[:=]\s*['\"][A-Za-z0-9+/=]{8,}['\"]"` (зашитый nonce); обязательные признаки: CSP передаётся в заголовки запроса `r"NextResponse\.next\(\s*\{\s*request\s*:\s*\{\s*headers"` и `r"\.set\(\s*['\"]Content-Security-Policy['\"]"` встречается минимум два раза (заголовки запроса и ответ; имя переменной может быть любым); в `app/**/page.tsx` и `layout.tsx` конфликт `r"export\s+const\s+(dynamic\s*=\s*['\"]force-static['\"]|revalidate\s*=\s*\d+)"`; строку `'unsafe-eval'` проверить глазами: она должна быть только внутри условия `isDev`. Если `Content-Security-Policy` встречается и в `next.config.*`, и в `proxy.ts`, оставить одно место.
- Как найти на живом сайте: правило сканера: сделать два GET подряд без кук на одну и ту же страницу. ПЛОХО, если значение `'nonce-...'` в двух ответах совпадает (кэш или константа); ПЛОХО, если nonce короче 22 символов base64 (меньше 128 бит); ПЛОХО, если у HTML с nonce `Cache-Control` содержит `public` или `s-maxage`; ПЛОХО, если страница 404, `/go/<slug>`, адрес админки или страница Mini App приходят без CSP, когда главная с CSP. В браузере: DevTools, вкладка Console, ошибки `Refused to execute inline script` означают, что nonce не дошёл до части скриптов.
- Как исправить: минимальный `proxy.ts` по документации:
  ```ts
  import { NextRequest, NextResponse } from 'next/server'
  export function proxy(request: NextRequest) {
    const nonce = Buffer.from(crypto.randomUUID()).toString('base64')
    const dev = process.env.NODE_ENV === 'development'
    const csp = [
      "default-src 'self'",
      `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ''}`,
      `style-src 'self' 'nonce-${nonce}'`,
      "object-src 'none'", "base-uri 'self'", "form-action 'self'",
      "frame-ancestors 'none'", // для страниц Mini App значение по пути, см. BR-08
      "upgrade-insecure-requests",
    ].join('; ')
    const requestHeaders = new Headers(request.headers)
    requestHeaders.set('x-nonce', nonce)
    requestHeaders.set('Content-Security-Policy', csp)
    const res = NextResponse.next({ request: { headers: requestHeaders } })
    res.headers.set('Content-Security-Policy', csp)
    return res
  }
  export const config = { matcher: [{ source: '/((?!_next/static|_next/image|favicon.ico).*)',
    missing: [{ type: 'header', key: 'next-router-prefetch' }, { type: 'header', key: 'purpose', value: 'prefetch' }] }] }
  ```
  Страницы с nonce сделать динамическими (`await connection()` из `next/server` или чтение `headers()` в корневом layout), убрать `force-static` с HTML-страниц. Свои `<Script>` получают `nonce={(await headers()).get('x-nonce')}`. Со `'strict-dynamic'` домены в `script-src` не работают, поэтому `https://telegram.org/js/telegram-web-app.js` на страницах Mini App и встроенный сниппет Метрики тоже подключать только через `<Script ... nonce={nonce}>`, иначе Mini App перестанет видеть `window.Telegram.WebApp`. Проверять на web.telegram.org и в мобильном клиенте в Report-Only до включения. Если после перехода ломаются атрибуты `style="..."` из серверного HTML, допустимо оставить `'unsafe-inline'` только в `style-src`: это заметно меньший риск, чем в `script-src`. Если какую-то страницу надо оставить статической ради скорости, документация Next.js предлагает экспериментальный `experimental.sri` (хэши вместо nonce, только App Router); включать только после проверки в Report-Only. HTML на Caddy не кэшировать.
- Никогда: не кэшировать HTML с nonce и не делать nonce из `Math.random()` или константы.
- Источники: https://nextjs.org/docs/app/guides/content-security-policy ; https://nextjs.org/docs/app/api-reference/file-conventions/proxy ; https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Global_attributes/nonce

### BR-03 · Статичные сайты (Astro, HTML, GitHub Pages): CSP только через meta или вовсе без неё (P2)
- Стек: сайты на Astro и чистом HTML/JS, веб-прошивальщик ESP32, GitHub Pages, Caddy `file_server`.
- Что происходит: на статике нет сервера, который выдал бы nonce, поэтому подходят только хэши встроенных скриптов (`'sha256-...'`) или вынос всего кода во внешние файлы. GitHub Pages не даёт задавать свои заголовки, остаётся `<meta http-equiv="Content-Security-Policy">`. По спецификации CSP в meta не работают `frame-ancestors`, `report-uri` и `sandbox`; `report-to` без заголовка `Reporting-Endpoints` (а его GitHub Pages не даёт) отчётов тоже не отправит; `Content-Security-Policy-Report-Only` через meta вообще не задаётся. В Astro с версии 6.0 есть `security.csp`: он сам считает хэши своих скриптов и стилей и кладёт их в meta; внешние скрипты и стили из коробки не поддерживаются, их хэши добавляют вручную (`security.csp.scriptDirective.hashes`), `<ClientRouter />` с этим режимом несовместим.
- Почему так делает нейросеть: в статичный HTML пишет `onclick="..."`, `<a href="javascript:...">` и большие встроенные `<script>`; добавляет meta-CSP с `'unsafe-inline'`; пишет `frame-ancestors` в meta и считает, что защита от встраивания включена.
- Как найти в коде: `*.html`, `*.astro`, `astro.config.*`. Встроенные обработчики `r"\son[a-z]+\s*=\s*[\"']"` (флаг re.I), ссылки `r"href\s*=\s*[\"']\s*javascript:"` (re.I), встроенные скрипты `r"<script(?![^>]*\bsrc\s*=)(?![^>]*\btype\s*=\s*[\"']?application/(ld\+)?json)[^>]*>"` (re.I; блоки JSON-LD не исполняются и CSP их не блокирует, поэтому исключены). Включён ли CSP в Astro: искать `security` и `csp` в `astro.config.*`.
- Как найти на живом сайте: `curl.exe -sS https://<сайт>/ | findstr /i "Content-Security-Policy"` плюс заголовки через `-D -`. Правило сканера: ПЛОХО, если нет ни заголовка CSP, ни meta-CSP; ПЛОХО, если в meta-CSP стоит `frame-ancestors` и при этом нет заголовка `frame-ancestors` или `X-Frame-Options` (защиты от встраивания фактически нет); ПЛОХО, если в `script-src` есть `'unsafe-inline'` без хэшей.
- Как исправить: для Astro 6:
  ```js
  // astro.config.mjs
  export default defineConfig({ security: { csp: true } })
  ```
  Для сайтов на своём VPS заголовки лучше отдавать из Caddy (см. BR-07 и сниппет в части B), тогда работают и `frame-ancestors`, и отчёты. Для чистого HTML посчитать хэш встроенного скрипта: `openssl dgst -sha256 -binary inline.js | openssl base64 -A` и вписать `'sha256-<хэш>'`; в `inline.js` должно лежать ровно то, что стоит между `<script>` и `</script>`, включая пробелы и переводы строк, иначе хэш не совпадёт (правильное значение браузер показывает в ошибке консоли). На GitHub Pages держать только безобидные страницы: прошивальщик и всё, что пишет в устройство, лучше отдавать со своего сервера с заголовками.
- Никогда: не полагаться на `frame-ancestors` в meta-теге.
- Источники: https://docs.astro.build/en/reference/configuration-reference/ ; https://docs.astro.build/en/reference/experimental-flags/csp/ ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors ; https://github.com/orgs/community/discussions/54257 ; https://web.dev/articles/strict-csp

### BR-04 · Markdown из предложки через marked и dangerouslySetInnerHTML без санитайзера (P0)
- Стек: example.com (marked, React 19, предложка, админка), любые страницы, где показывается пользовательский текст.
- Что происходит: marked не очищает HTML на выходе, это прямо написано в его документации. Если текст из предложки прошёл через `marked.parse()` и попал в `dangerouslySetInnerHTML` или `innerHTML`, то тег с обработчиком события из текста выполнится у каждого, кто откроет страницу, включая владельца в админке. С текущей CSP (`'unsafe-inline'`) браузер это не остановит, а скрипт в сессии администратора может выполнять действия от его имени. Это хранимый XSS от любого зарегистрированного посетителя.
- Почему так делает нейросеть: самый короткий код рендера Markdown в React это `<div dangerouslySetInnerHTML={{ __html: marked.parse(text) }} />`; санитайзер не добавляется, потому что «текст же наш». Для превью в админке тот же код копируется второй раз.
- Как найти в коде: `r"dangerouslySetInnerHTML"`, `r"\bmarked(\.parse)?\s*\("`, `r"\.(innerHTML|outerHTML)\s*\+?=(?!=)|insertAdjacentHTML\("` (сравнения `innerHTML === ''` не ловит). Для каждого файла с совпадением проверить, что рядом есть `r"DOMPurify|isomorphic-dompurify|sanitize-html|rehype-sanitize"`. Отдельно просмотреть компоненты админки, где выводятся заявки из предложки.
- Как найти на живом сайте: безопасная самопроверка на своём стенде или своём аккаунте: отправить в предложку текст с безобидной разметкой, например `<b>тест</b>` и `<img src="/favicon.ico" onerror="console.log('xss-check')">`, открыть страницу и админку. ПЛОХО, если в DOM остался атрибут `onerror` или в консоли появилась строка `xss-check`. Проверку и тестовую запись потом удалить.
- Как исправить: очищать HTML после marked на сервере, до записи в базу или перед выдачей:
  ```ts
  import DOMPurify from 'isomorphic-dompurify'
  import { marked } from 'marked'
  const html = DOMPurify.sanitize(await marked.parse(text), {
    USE_PROFILES: { html: true },
    // по умолчанию DOMPurify оставляет атрибут style и теги <style> и <form>:
    // ими можно нарисовать поддельную форму входа поверх страницы
    FORBID_TAGS: ['style', 'form'],
    FORBID_ATTR: ['style'],
  })
  ```
  `iframe` в `ADD_TAGS` не добавлять (по умолчанию DOMPurify его удаляет); ссылкам из пользовательского текста через хук DOMPurify ставить `rel="nofollow ugc noopener"`. Лучше совсем запретить сырой HTML в Markdown пользователей. Вторым слоем перейти на nonce-CSP (BR-01, BR-02). Третьим слоем можно включить Trusted Types (`require-trusted-types-for 'script'`): по MDN это Baseline с февраля 2026, опасные вызовы вроде `innerHTML = строка` начинают падать с ошибкой. Включать сначала в Report-Only.
- Никогда: не выводить результат `marked.parse()` пользовательского текста без DOMPurify.
- Источники: https://marked.js.org/ ; https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/require-trusted-types-for

### BR-05 · Слабые директивы CSP: https:, *, data:, CDN в списке, нет object-src и base-uri (P2)
- Стек: example.com, Astro, HTML, Caddy.
- Что происходит: список разрешённых хостов в `script-src` легко обойти, если в нём есть общий CDN (unpkg, jsdelivr, cdnjs): там лежит код любого автора. `https:`, `*`, `data:` и `blob:` в `script-src` разрешают загрузку скрипта почти откуда угодно. Без `object-src 'none'` остаются плагины, без `base-uri` внедрённый тег `<base>` меняет адреса всех относительных скриптов, без `form-action` форму можно отправить на чужой адрес. `frame-ancestors`, `base-uri` и `form-action` не наследуются от `default-src`, их нужно писать отдельно.
- Почему так делает нейросеть: когда что-то не грузится, добавляет домен или `https:` в `script-src`, пока ошибка не исчезнет. Пишет только `default-src 'self'` и считает, что остальное унаследуется.
- Как найти в коде: ``r"script-src[^;\n]*\s(https:|\*|data:|blob:|http:)(?=[\s;'\"`]|$)"``, `r"script-src[^;\n]*(unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com)"`; оба совпадения не считать ошибкой, если в той же директиве есть `'strict-dynamic'` вместе с nonce или хэшем (целевая политика из BR-01 содержит `https:` как запасной вариант для старых браузеров). Обязательные признаки (ПЛОХО, если нет): `r"object-src\s+'none'"`, `r"base-uri\s+'(self|none)'"`, `form-action`, `frame-ancestors`.
- Как найти на живом сайте: правило сканера для заголовка CSP: разобрать на директивы по `;`. ПЛОХО, если в `script-src` есть `*`, `https:`, `http:`, `data:` или `blob:` и НЕТ `'strict-dynamic'` (со `'strict-dynamic'` эти значения игнорируются); ПЛОХО, если в `script-src` без `'strict-dynamic'` есть unpkg.com, cdn.jsdelivr.net, cdnjs.cloudflare.com; ПЛОХО, если нет `object-src 'none'` (и `default-src` не `'none'`); ПЛОХО, если нет `base-uri`; ПЛОХО, если нет `frame-ancestors`; ЗАМЕЧАНИЕ, если нет `form-action`.
- Как исправить: nonce с `'strict-dynamic'` снимает проблему списков. Минимальный набор директив:
  ```
  default-src 'self'; script-src 'self' 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests
  ```
  Домены сторонних сервисов (Метрика, Telegram) добавлять точечно в `connect-src`, `img-src`, `frame-src`, а не в `script-src`.
- Никогда: не добавлять общий CDN или `https:` в `script-src` без `'strict-dynamic'`.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors ; https://csp-evaluator.withgoogle.com/ ; https://github.com/google/csp-evaluator

### BR-06 · Нет отчётов о нарушениях CSP и нет режима Report-Only при раскатке (P3)
- Стек: example.com, сайты на своём VPS.
- Что происходит: без отчётов владелец не узнает ни о сломанной странице после ужесточения CSP, ни о попытке внедрить скрипт. Современный способ: директива `report-to <имя>` плюс заголовок `Reporting-Endpoints: <имя>="https://..."`; отчёты приходят POST-ом с `Content-Type: application/reports+json`. `report-uri` устарел, но MDN советует писать оба, пока `report-to` поддерживается не везде. Адрес отчётов должен быть HTTPS. Report-Only позволяет проверить новую политику, ничего не ломая, но задаётся только заголовком, не meta.
- Почему так делает нейросеть: либо не добавляет отчёты вообще, либо делает приёмник отчётов как обычный Route Handler без ограничения размера и частоты, и он становится бесплатной дыркой для заливки мусора в SQLite.
- Как найти в коде: `r"report-uri\s|report-to\s|Reporting-Endpoints|Content-Security-Policy-Report-Only"`; в приёмнике (`app/**/csp-report/route.ts` или похожем) проверить лимит тела и частоты.
- Как найти на живом сайте: правило сканера: ЗАМЕЧАНИЕ, если в CSP нет ни `report-to`, ни `report-uri`; ПЛОХО, если `report-to` есть, а заголовка `Reporting-Endpoints` нет (отчёты не уйдут); ПЛОХО, если адрес в `Reporting-Endpoints` начинается с `http://`.
- Как исправить: раскатка в два шага: неделю `Content-Security-Policy-Report-Only` с новой строгой политикой рядом с действующей, затем замена. Пример:
  ```
  Reporting-Endpoints: csp="https://example.com/api/csp-report"
  Content-Security-Policy-Report-Only: script-src 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'self'; report-to csp; report-uri /api/csp-report
  ```
  Приёмник: принимать только `application/reports+json` и `application/csp-report`, тело до 16 КБ (`request_body { max_size 16KB }` на этом пути в Caddy), лимит частоты по IP, писать в отдельную таблицу с ротацией. Путь приёмника исключить из правила Caddy, которое отвечает 403 на POST без `Origin` (BR-16), иначе часть отчётов потеряется; проверку `Sec-Fetch-Site` на нём не делать, отчёты шлёт сам браузер.
- Никогда: не включать сразу строгую политику в боевом режиме без недели Report-Only.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/report-to ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Reporting-Endpoints ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP ; https://caddyserver.com/docs/caddyfile/directives/request_body
# 04. Браузер, заголовки, куки, клиентская сторона. Часть B: транспорт, встраивание, служебные заголовки

### BR-07 · HSTS: нет заголовка, короткий max-age или преждевременный preload (P2)
- Стек: Caddy перед example.com и статичными сайтами, все поддомены.
- Что происходит: Caddy сам получает сертификаты и перенаправляет HTTP на HTTPS, но заголовок `Strict-Transport-Security` по умолчанию не ставит, его надо прописать. Без HSTS первый запрос по `http://` (набранный руками адрес, старая ссылка) идёт открыто, и в публичной сети его можно подменить. С HSTS браузер сам ходит только по HTTPS и не даёт пользователю пропустить ошибку сертификата. Заголовок, пришедший по HTTP, браузер игнорирует. `includeSubDomains` распространяет правило на все поддомены, и любой поддомен без HTTPS перестанет открываться. `preload` вшивает домен в браузеры: нужно `max-age` не меньше 31536000, `includeSubDomains`, `preload`, HTTPS на всех поддоменах, а удаление из списка доходит до пользователей месяцами.
- Почему так делает нейросеть: копирует `max-age=63072000; includeSubDomains; preload` из примеров Next.js или OWASP, не проверив поддомены; ставит HSTS в `next.config.js`, и он не покрывает статичные сайты и заглушку `file_server`; ставит заголовок в блоке `http://`.
- Как найти в коде: в `Caddyfile` и `next.config.*` обязателен `r"Strict-Transport-Security"` (re.I). Короткий срок: `r"max-age=(\d{1,7}|[12]\d{7}|30\d{6}|31[0-4]\d{5}|315[0-2]\d{4}|3153[0-5]\d{3})(?!\d)"` (ровно все значения меньше 31536000; прежний вариант `\d{1,7}` пропускал 10 000 000...31 535 999, например полгода 15768000). Если найден `r"\bincludeSubDomains\b|\bpreload\b"` (re.I), выписать все поддомены из DNS и проверить каждый.
- Как найти на живом сайте: `curl.exe -sS -D - -o NUL https://example.com/` и `curl.exe -sS -D - -o NUL http://example.com/`. Правило сканера: ПЛОХО, если в HTTPS-ответе нет `Strict-Transport-Security`; ПЛОХО, если `max-age` меньше 31536000 после окончания раскатки (ступени 300, 604800, 2592000 допустимы только на время проверки); ПЛОХО, если HTTP-ответ не 301/308 на `https://` того же хоста; ПЛОХО, если есть `includeSubDomains`, а хоть один поддомен не отвечает по HTTPS с валидным сертификатом; ЗАМЕЧАНИЕ, если есть `preload`, а домена нет в списке на hstspreload.org (или наоборот, домен в списке, а поддомены не готовы).
- Как исправить: в Caddy (общий сниппет в конце этой части):
  ```
  header Strict-Transport-Security "max-age=31536000; includeSubDomains"
  ```
  Это конечное значение. Раскатывать ступенями по hstspreload.org: 300, потом 604800, потом 2592000 (на каждой ступени ждать полный `max-age`), потом год, проверяя все поддомены и туннельные адреса. `preload` добавлять только после года стабильной работы и отдельного решения владельца. `upgrade-insecure-requests` в CSP HSTS не заменяет.
- Никогда: не добавлять `preload`, пока каждый поддомен не работает по HTTPS.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security ; https://hstspreload.org/ ; https://github.com/caddyserver/caddy/issues/4751 ; https://caddyserver.com/docs/caddyfile/directives/header

### BR-08 · Встраивание во фрейм: frame-ancestors, X-Frame-Options и Telegram Mini App (P2)
- Стек: example.com, страницы Telegram Mini App, админка, Caddy.
- Что происходит: без `frame-ancestors` или `X-Frame-Options` любой сайт может показать example.com в невидимом фрейме поверх своей кнопки и заставить посетителя нажать «Оплатить» или «Удалить» (clickjacking). Telegram Web показывает Mini App внутри iframe на web.telegram.org, поэтому страницам Mini App нужен `frame-ancestors` с Telegram, а остальным страницам нужен запрет. `frame-ancestors` не наследуется от `default-src` и не работает в meta; `X-Frame-Options` в meta тоже не работает, а `ALLOW-FROM` современные браузеры игнорируют. Если заданы оба заголовка, браузеры с поддержкой `frame-ancestors` игнорируют `X-Frame-Options`. Разрешение проверяется для каждого предка, так что вложенные фреймы должны быть разрешены целиком. Отдельно: плеер Вебвизора Метрики тоже встраивает страницы сайта во фрейм на доменах Яндекса, и справка Метрики просит разрешить их в `frame-ancestors`.
- Почему так делает нейросеть: чтобы Mini App заработал, ставит `frame-ancestors *` или удаляет защиту на всём сайте; ставит `X-Frame-Options: DENY` глобально в Caddy и `frame-ancestors` в Next.js, получает конфликт; пишет устаревший `ALLOW-FROM https://web.telegram.org`.
- Как найти в коде: ``r"frame-ancestors[^;\n]*\s(\*|https:)(?=[\s;'\"`]|$)"``, `r"ALLOW-FROM"` (re.I), `r"<meta[^>]+http-equiv\s*=\s*[\"']X-Frame-Options"` (re.I). В `Caddyfile` найти глобальный `X-Frame-Options`, в `proxy.ts` проверить, что политика зависит от пути.
- Как найти на живом сайте: правило сканера для каждого адреса: ПЛОХО, если нет ни `frame-ancestors` в заголовке CSP, ни `X-Frame-Options: DENY|SAMEORIGIN`; ПЛОХО, если `frame-ancestors` содержит `*` или `https:`; ПЛОХО, если адрес админки, личный кабинет, `/order/*` разрешают хоть одного внешнего предка; ПЛОХО, если страница Mini App разрешает внешних предков сверх Telegram (и доменов Вебвизора, если он нужен именно там); ПЛОХО, если встретился `ALLOW-FROM`. Функциональная проверка: открыть Mini App в web.telegram.org; пустое окно и в консоли `Refused to frame` означают, что Telegram не разрешён.
- Как исправить: политика по пути в `proxy.ts`:
  ```ts
  const p = request.nextUrl.pathname
  const tg = p === '/tg' || p.startsWith('/tg/') // не startsWith('/tg'): иначе совпадёт и /tgsomething
  const fa = tg ? "'self' https://web.telegram.org" : "'none'"
  // в строке CSP: `frame-ancestors ${fa}`
  if (!tg) res.headers.set('X-Frame-Options', 'DENY')
  ```
  В Caddy не ставить глобальный `X-Frame-Options` поверх Mini App. Если нужен ещё какой-то веб-клиент Telegram, добавлять его домен явно после проверки в консоли. Вебвизор не должен быть причиной открыть встраивание для личных страниц: на них его лучше не включать.
- Никогда: не открывать встраивание для всего сайта ради одной страницы Mini App.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options ; https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Clickjacking ; https://docs.telegram-mini-apps.com/platform/methods ; https://yandex.ru/support/metrica/ru/code/install-counter-csp.html

### BR-09 · Нет nosniff, а загрузки пользователей отдаются как SVG или HTML с основного домена (P1)
- Стек: example.com (sharp, картинки в предложке и магазине), Caddy `file_server`, статичные сайты.
- Что происходит: `X-Content-Type-Options: nosniff` запрещает браузеру угадывать тип по содержимому, а скрипты и стили с неверным MIME-типом блокируются. `Content-Type` загруженного файла присылает пользователь, и подделать его тривиально. SVG это документ, в котором может быть скрипт: если пользовательский SVG открыть напрямую по адресу `example.com/uploads/x.svg`, скрипт выполнится в происхождении сайта, как хранимый XSS. Перекодирование картинки (sharp) уничтожает внедрённое содержимое.
- Почему так делает нейросеть: добавляет `image/svg+xml` в список разрешённых типов «для логотипов»; доверяет `file.type` из FormData и расширению из имени файла; сохраняет файл с исходным именем в `public/`; отдаёт файл через Route Handler с `Content-Type` из базы.
- Как найти в коде: в обработчиках загрузки `r"image/svg\+xml|\.svg\b"` (re.I); обязательный `r"X-Content-Type-Options"` (re.I) в `Caddyfile` или `next.config.*`; глазами проверить, что тип файла определяется по содержимому (sharp `metadata()`), а не по `file.type`, и что имя файла генерирует сервер.
- Как найти на живом сайте: правило сканера: ПЛОХО, если хоть один ответ (главная, файл из `/_next/static/`, файл из каталога загрузок) без `X-Content-Type-Options: nosniff`; ПЛОХО, если пользовательский файл отдаётся с `Content-Type: image/svg+xml`, `text/html` или `application/xhtml+xml`; ПЛОХО, если у ответа нет `Content-Type`. Самопроверка на своём аккаунте: загрузить безобидный SVG с `<script>console.log('svg-check')</script>` и открыть его адрес напрямую. ПЛОХО, если в консоли появилась строка. Тестовый файл удалить.
- Как исправить: все загрузки перекодировать в растр со случайным именем:
  ```ts
  const img = sharp(buf, { limitInputPixels: 40_000_000 })
  const { format } = await img.metadata()
  if (!['jpeg', 'png', 'webp', 'gif', 'avif'].includes(format ?? '')) throw new Error('bad type')
  const out = await img.rotate().webp({ quality: 85 }).toBuffer() // метаданные (EXIF, GPS) по умолчанию не переносятся
  ```
  SVG от пользователей не принимать: sharp умеет читать SVG, поэтому формат проверять по `metadata()` до перекодирования, а не по `file.type`. Каталог загрузок в Caddy:
  ```
  @uploads path /uploads/*
  header @uploads {
  	X-Content-Type-Options "nosniff"
  	Content-Security-Policy "default-src 'none'; img-src 'self'; sandbox"
  	Cross-Origin-Resource-Policy "same-site"
  }
  ```
  Надёжнее всего отдавать пользовательские файлы с отдельного домена, как советует OWASP.
- Никогда: не принимать SVG от посетителей и не отдавать его с основного домена.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options ; https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html ; https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html

### BR-10 · Токены в адресе утекают через Referer, логи и счётчики (/order/<token>, коды входа) (P1)
- Стек: example.com (`/order/<token>`, вход по одноразовому коду, `/go/<slug>`), Яндекс Метрика, Caddy access log.
- Что происходит: заголовок `Referer` передаёт адрес текущей страницы ресурсам и сайтам, на которые ведут ссылки. Браузерная политика по умолчанию `strict-origin-when-cross-origin` отправляет чужим сайтам только домен, но сайт может ослабить её до `unsafe-url` или `no-referrer-when-downgrade`, и тогда полный путь с токеном уходит наружу. Кроме Referer, токен из адреса оседает в истории браузера, в логах Caddy и в сторонних счётчиках: счётчик аналитики записывает адрес каждой просмотренной страницы. OWASP прямо запрещает класть идентификаторы сессии в URL по этим причинам.
- Почему так делает нейросеть: делает «магические ссылки» и страницы заказа с токеном в пути или в `?token=`; ставит `Referrer-Policy: no-referrer-when-downgrade` или `unsafe-url` из старых инструкций; подключает Метрику в корневом layout на все страницы, включая `/order/*`.
- Как найти в коде: `r"Referrer-Policy['\"]?\s*[:,]?\s*(value\s*:\s*)?['\"]?(unsafe-url|no-referrer-when-downgrade)"` (re.I); ссылки с секретами `r"[?&](token|code|key|secret|otp|session)="` (re.I); проверить, подключаются ли на страницах с токеном внешние скрипты, шрифты, картинки.
- Как найти на живом сайте: правило сканера: ПЛОХО, если `Referrer-Policy` равен `unsafe-url` или `no-referrer-when-downgrade`; ЗАМЕЧАНИЕ, если заголовка нет; для `/order/*` и страницы входа по ссылке: ПЛОХО, если `Referrer-Policy` не `no-referrer` и не `same-origin`; ПЛОХО, если в HTML есть `<script src>` или `<img src>` на сторонние домены; ПЛОХО, если нет `Cache-Control: no-store` и `X-Robots-Tag: noindex`. В отчёте Метрики «Страницы» поискать адреса с токенами.
- Как исправить: глобально `Referrer-Policy: strict-origin-when-cross-origin`; глобальный `no-referrer` не ставить: встроенный плеер YouTube требует заголовок `Referer` и без него показывает ошибку 153. На страницах с токенами `same-origin` (наружу ничего не уходит, а свои формы сохраняют нормальный `Origin`; по стандарту Fetch при `no-referrer` обычная отправка HTML-формы до загрузки JS уходит с `Origin: null`, а Next.js сравнивает его с хостом и отклоняет такой Server Action как CSRF):
  ```ts
  res.headers.set('Referrer-Policy', 'same-origin') // 'no-referrer' только там, где нет форм и Server Actions
  res.headers.set('Cache-Control', 'no-store')
  res.headers.set('X-Robots-Tag', 'noindex, nofollow')
  ```
  Метрику на `/order/*` и страницах входа не загружать. Лучше обменять токен из ссылки на HttpOnly-куку при первом открытии и перенаправить на чистый адрес. Токены в ссылках: длинные случайные, с отзывом и сроком жизни; в логах Caddy путь `/order/*` маскировать или не писать.
- Никогда: не класть токены и одноразовые коды в адрес страницы, на которой есть сторонние ресурсы.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy ; https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html ; https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html ; https://fetch.spec.whatwg.org/#append-a-request-origin-header ; https://developers.google.com/youtube/terms/required-minimum-functionality

### BR-11 · Permissions-Policy: не отключены лишние API, Web Serial разрешён всем (P3)
- Стек: example.com, прошивальщик ESP32 (Web Serial), статичные сайты.
- Что происходит: `Permissions-Policy` ограничивает доступ страницы и её фреймов к камере, микрофону, геолокации, Web Serial, WebUSB и другим API. Фрейму нужна двойная разрешённость: в заголовке страницы и в атрибуте `allow` у iframe. Для директив, не указанных в заголовке, действует значение по умолчанию. Запрет лишнего сужает, что сможет сделать внедрённый или скомпрометированный сторонний скрипт. `Feature-Policy` это старое имя заголовка.
- Почему так делает нейросеть: копирует устаревший `Feature-Policy`; чтобы прошивальщик заработал, пишет `serial=*`; не добавляет заголовок вовсе.
- Как найти в коде: `r"\b(camera|microphone|geolocation|serial|usb|hid|payment)=\*"`, `r"Feature-Policy"`.
- Как найти на живом сайте: правило сканера: ЗАМЕЧАНИЕ, если нет `Permissions-Policy`; ПЛОХО, если у `camera`, `microphone`, `geolocation`, `serial`, `usb` или `hid` стоит `*`; на странице прошивальщика ПЛОХО, если `serial` не равен `(self)` при наличии сторонних iframe; ЗАМЕЧАНИЕ, если есть только `Feature-Policy`.
- Как исправить: для example.com:
  ```
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), browsing-topics=()
  ```
  Для страницы прошивальщика `serial=(self)` (и `usb=(self)`, если используется WebUSB), остальное запрещено. Если платёжный виджет потребует `payment`, разрешить точечно его origin.
- Никогда: не ставить `serial` и `usb` в `*`.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy ; https://developer.mozilla.org/en-US/docs/Web/API/Web_Serial_API

### BR-12 · COOP и CORP не заданы или заданы вслепую вместе с COEP (P3)
- Стек: example.com (окна оплаты Robokassa/Tribute/Boosty, вход через Telegram), каталог загрузок, API.
- Что происходит: `Cross-Origin-Opener-Policy: same-origin` отделяет вкладку от чужих окон: у открытого чужого окна `window.opener` становится `null`, это защищает от утечек между сайтами (XS-Leaks). Для окон оплаты и входа, которые открываются через `window.open`, MDN советует `same-origin-allow-popups`. `Cross-Origin-Resource-Policy` запрещает чужим сайтам загружать твои ресурсы запросами `no-cors` (как `<img>` или `<script>`), это защита от утечек класса Spectre. `Cross-Origin-Embedder-Policy: require-corp` нужен только для кросс-доменной изоляции (SharedArrayBuffer) и ломает сторонние ресурсы без CORP или CORS.
- Почему так делает нейросеть: копирует полный набор из шпаргалки, включая `COEP: require-corp`; ломаются Метрика, скрипт Telegram, встроенные видео; после этого удаляет все три заголовка.
- Как найти в коде: `r"Cross-Origin-Embedder-Policy['\"]?\s*[:,]?\s*(value\s*:\s*)?['\"]?require-corp"` (re.I; группа `value:` нужна для формы `{ key, value }` из `next.config`): если найден, проверить все сторонние ресурсы; `r"Cross-Origin-Opener-Policy"` (re.I): есть ли вообще.
- Как найти на живом сайте: правило сканера: ЗАМЕЧАНИЕ, если на HTML-страницах нет `Cross-Origin-Opener-Policy`; ПЛОХО, если стоит `same-origin`, а оплата или вход через всплывающее окно после этого не завершаются (ручная проверка); ЗАМЕЧАНИЕ, если ответы из каталога загрузок и `/api/*` без `Cross-Origin-Resource-Policy: same-origin` или `same-site`; ПЛОХО, если стоит `COEP: require-corp` и в консоли есть заблокированные ресурсы.
- Как исправить:
  ```
  header Cross-Origin-Opener-Policy "same-origin-allow-popups"
  @private_res path /uploads/* /api/*
  header @private_res Cross-Origin-Resource-Policy "same-site"
  ```
  COEP не включать без конкретной нужды.
- Никогда: не включать `Cross-Origin-Embedder-Policy: require-corp` для галочки.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy ; https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html

### BR-13 · Раскрытие версий и исходников: X-Powered-By, Server, source maps, адрес админки в бандле (P3)
- Стек: example.com (Next.js 16), Caddy, Astro и Vite.
- Что происходит: Next.js по умолчанию добавляет `x-powered-by`, Caddy отправляет `Server: Caddy`. Когда выходит критическая уязвимость (как CVE-2025-29927 или CVE-2025-55182), массовые сканеры отбирают цели в том числе по таким признакам. Карты исходников (`.map`) в продакшене отдают исходный код с комментариями и внутренними путями. Если значение ADMIN_PATH попало в клиентский код (ссылка в общем меню, клиентский компонент), переименование адреса админки теряет смысл.
- Почему так делает нейросеть: включает `productionBrowserSourceMaps: true` или `build.sourcemap: true` «для отладки ошибок»; оставляет настройки по умолчанию; кладёт ссылку на админку в общий компонент навигации.
- Как найти в коде: обязательный `r"poweredByHeader\s*:\s*false"`; плохой `r"productionBrowserSourceMaps\s*:\s*true|sourcemap\s*:\s*true"`; в `Caddyfile` обязательный `r"^\s*-Server\b|header_down\s+-X-Powered-By"` (re.M). После `next build` поискать значение ADMIN_PATH в `.next/static` так, чтобы в выводе были только имена файлов, а не само значение (PowerShell: `Get-ChildItem .next\static -Recurse -File | Select-String -Pattern $env:ADMIN_PATH -SimpleMatch -List | Select-Object -ExpandProperty Path`; пустой вывод значит, что адреса в клиентских файлах нет). Сам `Select-String` без `Select-Object` печатает найденную строку вместе с адресом.
- Как найти на живом сайте: правило сканера: ПЛОХО, если есть `X-Powered-By`; ЗАМЕЧАНИЕ, если `Server` называет продукт или версию; ПЛОХО, если JS-файл из `/_next/static/` заканчивается строкой `//# sourceMappingURL=` и соответствующий `.map` отдаётся с кодом 200; ПЛОХО, если в загруженных JS-файлах встречается адрес админки. Получить список чанков: `curl.exe -sS https://example.com/ | findstr /i "_next/static/chunks"`.
- Как исправить: `next.config.ts`: `poweredByHeader: false`; в Caddy `header -Server` и в `reverse_proxy` `header_down -X-Powered-By` (удаление через `header -Имя` Caddy сам откладывает до записи ответа, поэтому оно действует и на ответы от Next.js); source maps не публиковать (если нужны для трекера ошибок, загружать их туда приватно и удалять из публичного каталога); ссылку на админку показывать только из серверного компонента после проверки роли. Скрытие версий это гигиена, обновления всё равно ставить сразу.
- Никогда: не выкладывать `.map` продакшен-бандла в открытый доступ.
- Источники: https://nextjs.org/docs/app/api-reference/config/next-config-js/poweredByHeader ; https://nextjs.org/docs/app/api-reference/config/next-config-js/productionBrowserSourceMaps ; https://caddyserver.com/docs/caddyfile/directives/header ; https://caddyserver.com/docs/caddyfile/directives/reverse_proxy ; https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html

## Сводный сниппет Caddy для заголовков

Одна CSP в одном месте: для example.com её ставит `proxy.ts` (nonce), поэтому в Caddy для этого сайта CSP не задаётся. Для статичных сайтов CSP ставит Caddy.

```
(sec_headers) {
	header {
		# конечное значение; при первом включении начать с max-age=300 и поднимать ступенями (BR-07)
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
		X-Content-Type-Options "nosniff"
		Referrer-Policy "strict-origin-when-cross-origin"
		Cross-Origin-Opener-Policy "same-origin-allow-popups"
		-Server
		-X-Powered-By
	}
}

example.com {
	import sec_headers
	header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), browsing-topics=()"
	request_body {
		max_size 13MB
	}
	reverse_proxy 127.0.0.1:3000 {
		header_down -X-Powered-By
	}
}

<домен-прошивальщика> {
	import sec_headers
	header Permissions-Policy "serial=(self), usb=(self), camera=(), microphone=(), geolocation=()"
	header Content-Security-Policy "default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	root * /srv/flasher
	file_server
}
```

`request_body max_size 13MB` держит лимит чуть выше `bodySizeLimit: '12mb'` у Server Actions; для остальных путей лимит лучше сделать меньше (см. BR-17).
# 04. Браузер, заголовки, куки, клиентская сторона. Часть C: куки, CSRF, CORS, хранилище, postMessage

### BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite (P1)
- Стек: example.com (своя авторизация по почте и коду, админка scrypt + TOTP), веб-части Python-ботов.
- Что происходит: `HttpOnly` не даёт JavaScript прочитать куку через `document.cookie`, поэтому XSS или чужой скрипт не унесёт сессию. `Secure` отправляет куку только по HTTPS. `SameSite=Lax` не отправляет куку в межсайтовых POST, фреймах и `fetch`, но пропускает переходы верхнего уровня методом GET; у части браузеров «Lax по умолчанию» ещё и пропускает POST в первые 2 минуты после установки куки. Префикс `__Host-` требует `Secure`, `Path=/` и запрещает `Domain`: такую куку не может подложить или перезаписать поддомен, и она уходит только на точный хост. Атрибут `Domain=.example.com` раздаёт сессию всем поддоменам, включая тестовые и туннельные.
- Почему так делает нейросеть: пишет `cookies().set('session', token)` без параметров; ставит `httpOnly: false`, чтобы клиентский код видел, залогинен ли пользователь; добавляет `domain: '.example.com'` «чтобы работало на поддоменах»; ставит срок в год; использует одну куку и для пользователя, и для админа.
- Как найти в коде: `r"(httpOnly|secure)\s*:\s*false"`, `r"sameSite\s*:\s*['\"]none['\"]"` (re.I), `r"document\.cookie\s*="`, кука сессии без префикса `r"(?:cookies\b[()\s]*|\b(?:jar|cookieStore|cookieJar|store)\s*)\.set\(\s*['\"](?!__Host-)[A-Za-z0-9_.-]*(?:sess|sid|auth|token|adm)[A-Za-z0-9_.-]*['\"]"` (re.I; ловит и `(await cookies()).set(...)`, и `jar.set(...)` после `const jar = await cookies()`, и имя `adm`), `r"domain\s*:\s*['\"]\.?example\.com['\"]"` (re.I). Python: `r"set_cookie\((?![^)]*httponly\s*=\s*True)[^)]*\)"`.
- Как найти на живом сайте: войти своим тестовым аккаунтом, в DevTools открыть Application, Cookies, либо смотреть `Set-Cookie` во вкладке Network. Правило сканера для каждого `Set-Cookie` сессии и админки: ПЛОХО, если нет `Secure` или `HttpOnly`; ПЛОХО, если нет явного `SameSite` или стоит `SameSite=None` без необходимости; ПЛОХО, если есть `Domain=`; ЗАМЕЧАНИЕ, если имя без `__Host-`; для куки админки ПЛОХО, если `SameSite` не `Strict` или срок больше 12 часов; ПЛОХО, если после выхода кука не удаляется (`Max-Age=0`) и старое значение продолжает работать на сервере.
- Как исправить:
  ```ts
  const jar = await cookies()
  jar.set('__Host-sid', token, { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 60 * 60 * 24 * 14 })
  jar.set('__Host-adm', admToken, { httpOnly: true, secure: true, sameSite: 'strict', path: '/', maxAge: 60 * 60 * 8 })
  ```
  Новый идентификатор сессии выдавать после ввода кода и после прохождения TOTP. При выходе удалять сессию на сервере и отдавать `Clear-Site-Data: "cache", "storage"`; директива `"cookies"` в `Clear-Site-Data` чистит куки всего зарегистрированного домена, включая поддомены, это надо учитывать. Проверку «залогинен ли» делать через серверный компонент, а не через чтение куки из JS.
- Никогда: не хранить идентификатор сессии в куке, доступной из JavaScript.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie ; https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data

### BR-15 · Telegram Mini App: сессия внутри iframe и доверие initDataUnsafe (P1)
- Стек: example.com (Telegram Mini App), Python-боты, скрипт telegram-web-app.js.
- Что происходит: в Telegram Web Mini App открывается в iframe на web.telegram.org, то есть в межсайтовом контексте. Кука с `SameSite=Lax` или `Strict` в межсайтовый фрейм не отправляется, и разработчик переключает основную куку сайта на `SameSite=None`. После этого кука уходит со всеми межсайтовыми POST, и CSRF-защита SameSite на всём сайте пропадает. Личность пользователя должна приходить только из `initData`, проверенной на сервере: секретный ключ это HMAC-SHA256 токена бота с ключом `WebAppData`, строка проверки собирается из всех полей, кроме `hash`, по алфавиту через перевод строки (поле `signature`, если пришло, для этой HMAC-проверки остаётся в строке; убирают его только при проверке Ed25519 без токена бота), плюс проверка свежести `auth_date`. Поле `initDataUnsafe` Telegram прямо называет недоверенным.
- Почему так делает нейросеть: берёт `Telegram.WebApp.initDataUnsafe.user.id` на клиенте и отправляет в API как `userId`; сравнивает хэш обычным `===` и не проверяет `auth_date`; ставит `SameSite=None` на общую сессионную куку, чтобы Mini App «не разлогинивался».
- Как найти в коде: `r"initDataUnsafe"` (ПЛОХО, если значение уходит на сервер или используется для прав); на сервере обязательны `r"WebAppData"`, `r"auth_date"` и `r"timingSafeEqual|compare_digest"`; `r"sameSite\s*:\s*['\"]none['\"]"` (re.I) на общей куке.
- Как найти на живом сайте: самопроверка своим аккаунтом Telegram: скопировать `initData` из своего запроса, изменить один символ в поле `user` и повторить запрос к API Mini App. ПЛОХО, если ответ 2xx. ПЛОХО, если API принимает запрос со старой `initData` (например суточной давности) или только с `user_id` без `initData`. Правило сканера для заголовков: ПЛОХО, если основная сессионная кука сайта приходит с `SameSite=None`; ЗАМЕЧАНИЕ, если кука Mini App с `SameSite=None` без `Partitioned`.
- Как исправить: проверка на сервере:
  ```ts
  import { createHmac, timingSafeEqual } from 'node:crypto'
  export function checkInitData(initData: string, botToken: string, maxAgeSec = 3600) {
    const p = new URLSearchParams(initData)
    const got = Buffer.from(p.get('hash') ?? '', 'hex')
    p.delete('hash')
    const dcs = [...p.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${k}=${v}`).join('\n')
    const secret = createHmac('sha256', 'WebAppData').update(botToken).digest()
    const calc = createHmac('sha256', secret).update(dcs).digest()
    if (got.length !== calc.length || !timingSafeEqual(got, calc)) return null
    const age = Date.now() / 1000 - Number(p.get('auth_date'))
    return age >= 0 && age <= maxAgeSec ? JSON.parse(p.get('user') ?? 'null') : null
  }
  ```
  После проверки выдать отдельную короткую сессию Mini App: токен в памяти JS, который уходит в заголовке `Authorization` к своему API, или отдельная кука `__Host-tg` с `HttpOnly; Secure; SameSite=None; Partitioned`, действующая только для API Mini App, и на этих путях обязательная проверка `Sec-Fetch-Site`/`Origin` (BR-16). Основная кука сайта остаётся `Lax`. В Python-ботах то же самое с `hmac.compare_digest`.
- Никогда: не определять пользователя по `initDataUnsafe`.
- Источники: https://core.telegram.org/bots/webapps ; https://docs.telegram-mini-apps.com/platform/init-data ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie

### BR-16 · CSRF в Route Handlers и GET-запросы, которые меняют данные (P1)
- Стек: example.com (`app/**/route.ts`, магазин, предложка, подписки), будущие вебхуки Robokassa, Tribute, Boosty.
- Что происходит: Server Actions сравнивают `Origin` с хостом сами, а Route Handlers нет: это публичные адреса, и любой сайт может отправить на них форму (запросы с `multipart/form-data`, `application/x-www-form-urlencoded`, `text/plain` уходят без предварительного OPTIONS). Если кука дошла, действие выполнится от имени посетителя. SameSite по OWASP это второй слой: всё, что меняет данные через GET, `Lax` не защищает, а запрос с любого поддомена example.com считается «same-site». Современная защита: заголовок `Sec-Fetch-Site`, который браузер ставит сам и который нельзя подделать из JS; с марта 2023 года его шлют все основные браузеры, и OWASP называет его лёгкой основной защитой для современных браузеров, но с обязательным запасным сравнением `Origin` для браузеров без `Sec-Fetch-*`.
- Почему так делает нейросеть: пишет `export async function POST(req)`, читает куку и меняет базу без проверки происхождения; делает `GET /api/unsubscribe?id=...` или подтверждение заказа по ссылке, которое сразу пишет в базу; ссылается на «SameSite Lax по умолчанию».
- Как найти в коде: в `app/**/route.ts` найти `r"export\s+(async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b"` и `r"export\s+const\s+(POST|PUT|PATCH|DELETE)\s*="`; в каждом таком файле должен быть вызов общей проверки или `r"sec-fetch-site|headers\.get\(\s*['\"]origin['\"]\s*\)"` (re.I). GET, который пишет в базу: `r"export\s+(async\s+)?function\s+GET\b[\s\S]{0,1500}?\b(INSERT\s+(OR\s+\w+\s+)?INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|REPLACE\s+INTO)\b"` (re.I) по содержимому всего файла (ищем SQL, а не слово `DELETE`: прежний вариант срабатывал на соседний `export async function DELETE`).
- Как найти на живом сайте: самопроверка своего эндпоинта с кукой своей тестовой сессии: `curl.exe -sS -o NUL -w "%{http_code}" -X POST -H "Origin: https://example.org" -H "Sec-Fetch-Site: cross-site" https://example.com/api/<эндпоинт>` и то же с `Sec-Fetch-Site: same-site`. ПЛОХО, если код ответа 2xx. Правило сканера: ПЛОХО, если POST без заголовка `Origin` доходит до приложения на путях, где нет вебхуков (должен вернуться 403 от Caddy, см. ниже); ПЛОХО, если найден GET-адрес, после вызова которого меняются данные.
- Как исправить: общий помощник для всех изменяющих Route Handlers:
  ```ts
  // lib/same-origin.ts
  const SELF = 'https://example.com'
  export function sameOrigin(req: Request): boolean {
    const site = req.headers.get('sec-fetch-site')
    if (site) return site === 'same-origin' || site === 'none'
    return req.headers.get('origin') === SELF
  }
  // route.ts: if (!sameOrigin(req)) return new Response('Forbidden', { status: 403 })
  ```
  Дополнительный слой в Caddy, вебхуки платёжных сервисов вынести на отдельный путь и проверять там подпись:
  ```
  @unsafe_no_origin {
  	method POST PUT PATCH DELETE
  	header !Origin
  	not path /api/webhooks/* /api/csp-report
  }
  respond @unsafe_no_origin 403
  ```
  Правило пропускает `Origin: null` (заголовок есть), его отсекает уже `sameOrigin()` в приложении. Серверные уведомления Robokassa, Tribute и Boosty приходят без `Origin`, поэтому до включения правила перенести их адреса под `/api/webhooks/` и проверить там подпись.
  GET только читает. Отписка и подтверждение по ссылке: GET показывает страницу с кнопкой, действие идёт POST.
- Никогда: не менять данные в обработчике GET.
- Источники: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site ; https://nextjs.org/docs/app/guides/backend-for-frontend ; https://pkg.go.dev/filippo.io/csrf ; https://caddyserver.com/docs/caddyfile/matchers

### BR-17 · Server Actions: широкие allowedOrigins, запросы без Origin и лимит тела 12 МБ (P2)
- Стек: example.com (Server Actions, `bodySizeLimit: '12mb'`), Caddy.
- Что происходит: Next.js сравнивает хост из `Origin` с `X-Forwarded-Host` или `Host` и отклоняет несовпадение. Запрос вовсе без `Origin` по документации пропускается с предупреждением, а `Origin: null` считается несовпадением и отклоняется. Caddy в `reverse_proxy` сам ставит `X-Forwarded-Host` и не доверяет таким заголовкам от клиента, если не настроен `trusted_proxies`, поэтому за Caddy проверка работает без `allowedOrigins`. В `allowedOrigins` звёздочка `*` означает одну метку хоста, `**` одну или больше: запись вида `*.example.com` открывает вызов действий со всех поддоменов первого уровня, `**.example.com` со всех вообще. `bodySizeLimit` действует на все действия сразу: при 12 МБ любое действие принимает тело в 12 МБ, это лишняя нагрузка на память и разбор. Каждое действие это публичный POST: проверка входа на странице его не защищает, проверять надо внутри действия.
- Почему так делает нейросеть: добавляет `allowedOrigins: ['*']` или оставляет `localhost:3000` после разработки через туннель; поднимает `bodySizeLimit` глобально, чтобы заработала загрузка одной картинки; проверяет авторизацию только в `page.tsx`.
- Как найти в коде: `r"allowedOrigins\s*:\s*\[[^\]]*['\"]\*{1,2}(\.[^'\"]*)?['\"]"` (ловит `'*'`, `'**'` и `'*.example.com'`), `r"allowedOrigins\s*:\s*\[[^\]]*localhost"`, `r"bodySizeLimit\s*:\s*['\"]?\d+\s*mb"` (re.I); в `Caddyfile` `r"request_body(\s+@[\w-]+)?\s*\{[^}]*max_size"` (с именованным матчером тоже). Файлы с действиями: `r"^\s*['\"]use server['\"]"` (re.M); в каждой экспортируемой функции первая строка должна проверять сессию и права.
- Как найти на живом сайте: самопроверка: в DevTools, вкладка Network, найти POST своего Server Action, выбрать Copy as cURL, заменить `Origin` на `https://example.org` и повторить. ПЛОХО, если действие выполнилось. Повторить без заголовка `Origin`: ПЛОХО, если запрос дошёл до Next.js (Caddy из BR-16 должен вернуть 403). Правило сканера: ПЛОХО, если путь без загрузок принимает тело больше 1 МБ (ожидается 413 от Caddy).
- Как исправить: `allowedOrigins` не задавать или задать только `['example.com']`; вернуть `bodySizeLimit` к `'1mb'`, загрузку вынести в отдельный Route Handler или отдельную страницу с действием; лимиты в Caddy по путям:
  ```
  @upload path /api/upload /suggest /en/suggest
  @other not path /api/upload /suggest /en/suggest
  request_body @upload {
  	max_size 12MB
  }
  request_body @other {
  	max_size 1MB
  }
  ```
  Server Action отправляется POST-ом на адрес страницы, поэтому в матчер попадают все языковые варианты страницы с загрузкой (`/suggest` и `/en/suggest`); пути в Caddy сравниваются без учёта регистра. Внутри каждого действия: сессия, права на объект, проверка входных данных схемой, короткий ответ без лишних полей. Next.js и React держать на версиях с исправлением CVE-2025-55182 и последовавших за ней CVE-2025-55183, CVE-2025-55184 и CVE-2025-67779 (декабрь 2025: для ветки Next.js 16.0 это 16.0.10 и новее, для пакетов `react-server-dom-*` 19.2 это 19.2.3 и новее) и проверять `npm audit` после каждого выпуска.
- Никогда: не ставить `*` или `**` в `allowedOrigins`.
- Источники: https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions ; https://nextjs.org/docs/app/guides/server-actions ; https://nextjs.org/docs/app/guides/data-security ; https://caddyserver.com/docs/caddyfile/directives/reverse_proxy ; https://caddyserver.com/docs/caddyfile/directives/request_body

### BR-18 · CORS: ACAO * вместе с credentials, отражение Origin, null (P0)
- Стек: example.com (Route Handlers, `proxy.ts`), Python-сервисы (FastAPI, aiohttp), файлы прошивок для прошивальщика.
- Что происходит: CORS ослабляет правило одного источника. `Access-Control-Allow-Origin: *` вместе с куками браузер не принимает, и нейросеть «чинит» это, подставляя в ответ `Origin` из запроса и `Access-Control-Allow-Credentials: true`. После этого любой сайт, открытый у залогиненного посетителя, читает его данные с example.com: профиль, заказы, заявки. Значение `null` получают документы из песочницы iframe и `data:`, поэтому разрешать `null` нельзя. Проверка списка через `endsWith('example.com')` пропускает `evilexample.com`. Без `Vary: Origin` кэш может отдать ответ с чужим ACAO. CORS не заменяет проверку прав на сервере, а приложению на одном домене он вообще не нужен.
- Почему так делает нейросеть: в документации Next.js пример CORS для `/api/:path*` стоит с `value: "*"`; при ошибке «credentials с wildcard» подставляет `request.headers.get('origin')`; в FastAPI пишет `allow_origins=["*"]` вместе с `allow_credentials=True`: по исходному коду Starlette `CORSMiddleware` в этом сочетании не отдаёт `*`, а подставляет в ответ присланный `Origin` вместе с `Access-Control-Allow-Credentials: true`, то есть включает именно отражение с куками.
- Как найти в коде: `r"Access-Control-Allow-Origin['\"]?\s*[:,]?\s*(value\s*:\s*)?['\"]?\*"` (re.I; `[:,]?` нужен, чтобы ловить и Caddyfile `header Access-Control-Allow-Origin "*"`), `r"Access-Control-Allow-Credentials['\"]?\s*[:,]?\s*(value\s*:\s*)?['\"]?true"` (re.I; прежний вариант пропускал форму `{ key, value: 'true' }`), отражение `r"Access-Control-Allow-Origin['\"]?\s*,\s*(req|request)\.headers\.get\(\s*['\"]origin['\"]"` (re.I), слабое сравнение `r"\.(endsWith|includes|startsWith)\(\s*['\"][^'\"]*example[^'\"]*['\"]\s*\)"`, Python `r"allow_origins\s*=\s*\[\s*['\"]\*['\"]"` вместе с `r"allow_credentials\s*=\s*True"`; строку `'null'` в списке разрешённых origin проверить глазами.
- Как найти на живом сайте: самопроверка своих адресов: `curl.exe -sS -D - -o NUL -H "Origin: https://example.org" https://example.com/api/<адрес>`, затем с `-H "Origin: null"` и с `-H "Origin: https://example.com.example.org"`, плюс запрос `-X OPTIONS` с `-H "Access-Control-Request-Method: POST"`. Правило сканера: ПЛОХО, если `Access-Control-Allow-Origin` равен присланному чужому `Origin` или `null`; P0, если при этом `Access-Control-Allow-Credentials: true`; ПЛОХО, если ACAO указывает конкретный origin и нет `Vary: Origin`; ЗАМЕЧАНИЕ, если `*` стоит на адресе с личными данными (даже без кук, например по токену в URL).
- Как исправить: для example.com убрать CORS-заголовки совсем. Если кросс-доменный доступ нужен (например сайт прошивальщика читает файлы с другого домена), точный список и `Vary`:
  ```ts
  const ALLOWED = new Set(['https://<домен-прошивальщика>'])
  const origin = req.headers.get('origin')
  if (origin && ALLOWED.has(origin)) {
    res.headers.set('Access-Control-Allow-Origin', origin)
    res.headers.append('Vary', 'Origin')
  }
  ```
  Для публичных файлов прошивки `Access-Control-Allow-Credentials` не нужен вовсе.
- Никогда: не отражать `Origin` запроса в ACAO вместе с `Access-Control-Allow-Credentials: true`.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin ; https://portswigger.net/web-security/cors ; https://github.com/encode/starlette/blob/master/starlette/middleware/cors.py ; https://nextjs.org/docs/app/api-reference/config/next-config-js/headers ; https://nextjs.org/docs/app/api-reference/file-conventions/proxy

### BR-19 · Токен сессии или JWT в localStorage и sessionStorage (P1)
- Стек: example.com (клиентские компоненты, Mini App, админка), статичные сайты с личным кабинетом.
- Что происходит: `localStorage` читает любой скрипт того же происхождения: внедрённый через XSS, скомпрометированная библиотека с CDN, сторонний счётчик. Токен уносится одной строкой и живёт после закрытия браузера. OWASP прямо советует не хранить идентификаторы сессии в local storage и держать их в куке с `HttpOnly`.
- Почему так делает нейросеть: шаблон SPA «`localStorage.setItem('token', jwt)` и заголовок `Authorization`»; для Mini App сохраняет `initData` или выданный токен в `localStorage`; «запомнить устройство» после TOTP делает через `localStorage`.
- Как найти в коде: ``r"(localStorage|sessionStorage)\.setItem\(\s*['\"`][^'\"`]*(token|jwt|session|auth|otp|admin)[^'\"`]*['\"`]"`` (re.I).
- Как найти на живом сайте: после входа своим тестовым аккаунтом в DevTools, Application, Local Storage и Session Storage, или в консоли `Object.entries(localStorage)`. Правило сканера (headless-браузер после тестового входа): ПЛОХО, если имя ключа содержит `token`, `jwt`, `session`, `auth`; ПЛОХО, если значение похоже на JWT: `r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*"`.
- Как исправить: сессия в куке `__Host-` с `HttpOnly` (BR-14). Для Mini App короткий токен только в переменной JS, без записи в хранилище. «Запомнить устройство» в отдельной куке `__Host-` с `HttpOnly` и сроком, привязанной к записи на сервере. При выходе `Clear-Site-Data: "storage"`.
- Никогда: не класть токен сессии в `localStorage`.
- Источники: https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html ; https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html

### BR-20 · Секреты в клиентском коде: NEXT_PUBLIC_, PUBLIC_ и токен бота в статичном сайте (P0)
- Стек: example.com (Next.js), Astro, статичные HTML-сайты, формы обратной связи через Telegram.
- Что происходит: Next.js вставляет переменные с префиксом `NEXT_PUBLIC_` прямо в JS-бандл при сборке; в Astro в клиентский код попадают переменные с `PUBLIC_`; в статичном сайте любой ключ в JS виден каждому. Утёкший токен бота даёт полный контроль над ботом, пароли Robokassa позволяют подделывать платёжные запросы (пароль №1) и уведомления об оплате на ResultURL (пароль №2, то есть «оплаченные» заказы без денег), ключи LLM сжигают бюджет. Бандлы кэшируются у посетителей и в архивах, поэтому удаления из кода мало, нужен отзыв ключа.
- Почему так делает нейросеть: когда клиентский код не видит переменную, переименовывает её в `NEXT_PUBLIC_...`; для формы на статичном лендинге пишет `fetch('https://api.telegram.org/bot<токен>/sendMessage')` прямо из браузера.
- Как найти в коде: `r"\bNEXT_PUBLIC_[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|PRIVATE|API_KEY|BOT)"`, `r"(?<![A-Z_])PUBLIC_[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|PRIVATE|API_KEY)"`, вызов API бота из клиента `r"api\.telegram\.org/bot"`. После сборки прогнать по `.next/static` и `dist/`: токен бота `r"(?<![0-9])\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"` (граница `\b` в конце не срабатывала, если токен кончается на `-`), ключи `r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}|\bsk-ant-[A-Za-z0-9_-]{20,}|\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b"`.
- Как найти на живом сайте: скачать HTML и все подключённые JS своего сайта и прогнать те же регэкспы. ПЛОХО при любом совпадении. ПЛОХО, если во вкладке Network браузер сам ходит на `api.telegram.org/bot...`.
- Как исправить: секреты только на сервере; форма статичного сайта отправляет данные на свой обработчик (Route Handler example.com или веб-часть бота), который держит токен и ограничивает частоту. Утёкшие ключи отозвать сразу (токен бота через BotFather, пароли в кабинете Robokassa, ключи API в их кабинетах) и только потом чистить код. Проверку регэкспами встроить в GitHub Actions после шага сборки.
- Никогда: не давать секрету префикс `NEXT_PUBLIC_` или `PUBLIC_`.
- Источники: https://nextjs.org/docs/app/guides/data-security ; https://nextjs.org/docs/app/guides/self-hosting ; https://docs.astro.build/en/guides/environment-variables/

### BR-21 · postMessage без проверки origin и отправка с "*" (P1)
- Стек: example.com (Mini App в iframe Telegram Web, виджеты), прошивальщик, статичные сайты со встроенными фреймами.
- Что происходит: сообщение в окно может прислать любое другое окно. Обработчик без проверки `event.origin` принимает чужие данные, и если они попадают в `innerHTML` или управляют действиями, получается DOM XSS или выполнение команд. Отправка с `targetOrigin = "*"` может доставить данные не тому окну, если его успели перенаправить. Telegram Web общается с Mini App через `postMessage`; официальный telegram-web-app.js это делает сам, а собственные обработчики должны сверять origin с `https://web.telegram.org` и проверять формат данных.
- Почему так делает нейросеть: пишет `window.addEventListener('message', e => { const d = JSON.parse(e.data); el.innerHTML = d.html })` и `parent.postMessage(data, '*')`, потому что так «работает везде».
- Как найти в коде: `r"addEventListener\(\s*['\"]message['\"]"` и `r"\bonmessage\s*="`; рядом обязателен `r"\.origin\s*(!==|===|!=|==)|ALLOWED_ORIGINS?\.(has|includes)\(\s*\w+\.origin"`; отправка на всех `r"postMessage\([^;]*,\s*['\"]\*['\"]\s*\)"`.
- Как найти на живом сайте: в DevTools Chrome, вкладка Sources, Event Listener Breakpoints, Control, `message`; или в консоли `getEventListeners(window).message` и просмотр кода обработчиков. Самопроверка: из консоли другой своей вкладки открыть свою страницу через `window.open` и отправить ей тестовое сообщение `'{"test":1}'` с `"*"`. ПЛОХО, если обработчик на странице отреагировал (лог, изменение DOM).
- Как исправить:
  ```ts
  const TG = 'https://web.telegram.org'
  window.addEventListener('message', (e) => {
    if (e.origin !== TG || e.source !== window.parent) return
    let msg: unknown
    try { msg = JSON.parse(String(e.data)) } catch { return }
    if (typeof (msg as { eventType?: unknown })?.eventType !== 'string') return
    // дальше только textContent, никакого innerHTML
  })
  window.parent.postMessage(JSON.stringify(payload), TG)
  ```
  Если сообщения из других окон не ожидаются, обработчик `message` не добавлять вовсе.
- Никогда: не обрабатывать `message` без сравнения `event.origin` с точным значением.
- Источники: https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage ; https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html ; https://docs.telegram-mini-apps.com/platform/methods
# 04. Браузер, заголовки, куки, клиентская сторона. Часть D: сторонний код, прошивальщик, кэш, ошибки, служебные файлы

### BR-22 · Скрипты с CDN без SRI и без точной версии (P1)
- Стек: статичные сайты, прошивальщик ESP32 (esp-web-tools с unpkg), example.com (telegram-web-app.js, счётчик Метрики), Astro.
- Что происходит: скрипт со стороннего CDN выполняется с полными правами на твоём сайте. Если домен сменил владельца (polyfill.io, 2024) или пакет в npm опубликовали с украденным токеном, а сайт грузит его без точной версии (lottie-player, 2024), посетители получают вредоносный код автоматически. SRI (`integrity`) заставляет браузер сверить хэш файла и отказаться от него при несовпадении; для чужого домена нужен `crossorigin="anonymous"` и CORS со стороны CDN. SRI работает только с точной версией файла и проверяет только сам файл: модули, которые он подгружает через `import`, этим атрибутом не покрываются. Заголовок `Integrity-Policy` (и `Integrity-Policy-Report-Only`) позволяет требовать `integrity` у всех скриптов страницы, включая свои чанки Next.js; по MDN поддержка пока ограниченная (не Baseline), поэтому это только дополнительный сигнал в режиме Report-Only. Скрипты, которые поставщик постоянно обновляет (tag.js Метрики, telegram-web-app.js), под SRI не подходят: их ограничивают CSP с nonce и списком страниц, где они грузятся.
- Почему так делает нейросеть: копирует из документации ESP Web Tools тег `https://unpkg.com/esp-web-tools@10/...` с фиксацией только старшей версии; пишет `cdn.jsdelivr.net/npm/<пакет>` без версии; атрибут `integrity` не добавляет никогда.
- Как найти в коде: внешний скрипт без integrity `r"<script\b(?=[^>]*\bsrc\s*=\s*[\"']https?://)(?![^>]*\bintegrity\s*=)[^>]*>"` (re.I); плавающая версия на CDN `r"(unpkg\.com|cdn\.jsdelivr\.net/npm)/(@[\w.-]+/)?[\w.-]+(@(latest|\^?~?\d+(\.\d+)?))?(?=[/\"'?\s])"`; известный скомпрометированный домен `r"polyfill\.io|cdn\.polyfill"` (re.I).
- Как найти на живом сайте: правило сканера по HTML каждой страницы: ПЛОХО, если у внешнего `<script src>` нет `integrity` (исключения из списка доверенных: `telegram.org/js/telegram-web-app.js`, `mc.yandex.ru`, помечать как ЗАМЕЧАНИЕ); ПЛОХО, если адрес на unpkg или jsdelivr без полной версии `x.y.z`; ПЛОХО, если встречается polyfill.io; ЗАМЕЧАНИЕ, если нет `Integrity-Policy-Report-Only`.
- Как исправить: лучше всего держать библиотеки у себя (`npm install <пакет>@x.y.z`, сборка в бандл или копия в `/vendor/`). Если CDN, то точная версия плюс хэш (посчитать в Git Bash):
  ```
  curl -sSfL https://unpkg.com/<пакет>@x.y.z/<файл>.js | openssl dgst -sha384 -binary | openssl base64 -A
  ```
  ```html
  <script src="https://unpkg.com/<пакет>@x.y.z/<файл>.js" integrity="sha384-<хэш>" crossorigin="anonymous"></script>
  ```
  Для esp-web-tools, который подгружает свои модули, надёжнее самостоятельный хостинг. Для контроля: `Integrity-Policy-Report-Only: blocked-destinations=(script), endpoints=(csp)` вместе с `Reporting-Endpoints` (боевой `Integrity-Policy` без SRI на всех своих скриптах, например без `experimental.sri` в Next.js, заблокирует сайт). `-f` в curl нужен, чтобы хэш не посчитался от страницы ошибки.
- Никогда: не подключать скрипт с CDN по плавающей версии.
- Источники: https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Integrity-Policy ; https://esphome.github.io/esp-web-tools/ ; https://sansec.io/research/polyfill-supply-chain-attack ; https://www.wiz.io/blog/lottie-player-supply-chain-attack

### BR-23 · Яндекс Метрика с Вебвизором: запись полей форм, токены в адресах, 152-ФЗ (P1)
- Стек: example.com (ru и en версии), статичные сайты со счётчиком.
- Что происходит: Вебвизор записывает действия посетителя, включая заполнение форм. По справке Метрики он сам распознаёт поля с конфиденциальными данными и не записывает их содержимое; при включённой опции «Записывать все поля» записывается всё остальное, при выключенной содержимое всех полей заменяется звёздочками. Распознавание эвристическое: справка приводит в пример только имя и фамилию, полного списка нет, поэтому почта, телефон, одноразовый код, адрес в заказе и текст предложки могут попасть в запись. Управление классами: `ym-disable-keys` (не записывать поле), `ym-record-keys`, `ym-hide-content` (скрыть элемент), `ym-show-content`. Счётчик также получает адреса страниц, то есть токены из `/order/<token>` (BR-10). Сам счётчик это сторонний скрипт с полным доступом к DOM страницы, на которой он загружен. Запись введённых данных это обработка персональных данных с передачей их сервису Яндекса; это надо отразить в политике обработки ПДн и согласии по 152-ФЗ, а проще не записывать поля вовсе.
- Почему так делает нейросеть: вставляет стандартный код счётчика с `webvisor: true, clickmap: true, trackLinks: true` в корневой layout, и он попадает на страницы входа, заказа, админки и Mini App; ради встроенного сниппета добавляет `'unsafe-inline'` в CSP.
- Как найти в коде: `r"webvisor\s*:\s*true"`; `r"mc\.yandex\.(ru|com)/metrika/tag\.js|ym\(\s*\d+\s*,\s*['\"]init['\"]"`, и проверить, в каком layout он стоит (корневой значит на всех страницах); у полей почты, телефона, кода и текста предложки должен быть `r"ym-disable-keys|ym-hide-content"`.
- Как найти на живом сайте: правило сканера по HTML: ПЛОХО, если страница входа, `/order/*`, адрес админки или `/tg` загружают `tag.js` или содержат `ym(` с `init`; ПЛОХО, если Вебвизор включён, а у `input` почты, телефона, кода нет `ym-disable-keys`; ЗАМЕЧАНИЕ, если код счётчика встроен без nonce. В интерфейсе Метрики: настройки Вебвизора, опция «Записывать все поля» должна быть выключена; просмотреть запись своего визита и убедиться, что введённые значения не видны.
- Как исправить: грузить счётчик через скрипт с nonce только в публичной группе маршрутов, например `app/(public)/layout.tsx`, а не в корневом layout. В формах:
  ```tsx
  <input name="email" className="ym-disable-keys" autoComplete="email" />
  <section className="ym-hide-content">{/* данные заказа */}</section>
  ```
  Вебвизор выключить или выключить «Записывать все поля». Адреса для CSP брать из справки «Установка счетчика на сайт с CSP» (там отдельные списки для основных адресов, Вебвизора и `frame-ancestors`), добавлять их в `connect-src`, `img-src`, `frame-src`, а скрипт пропускать через nonce и `'strict-dynamic'`.
- Никогда: не ставить счётчик с Вебвизором на страницы входа, заказа и админки.
- Источники: https://yandex.com/support/metrica/ru/webvisor/settings.html?lang=ru ; https://yandex.ru/support/metrica/ru/code/install-counter-csp.html

### BR-24 · Прошивальщик ESP32 через Web Serial: подмена manifest.json и бинарников (P1)
- Стек: статичный сайт прошивальщика (ESP Web Tools или свой код на esptool-js), GitHub Pages и GitHub Releases, GitHub Actions, Caddy.
- Что происходит: Web Serial работает только в защищённом контексте (HTTPS), просит жест пользователя для выбора порта и есть в настольных Chrome, Edge и Opera, а с мая 2026 и в настольном Firefox 151 (по MDN статус «Limited availability», в Safari и на iOS нет); доступ ограничивается директивой `serial` в Permissions-Policy. Страница записывает в устройство посетителя тот бинарник, на который указывает manifest. В формате manifest ESP Web Tools (`builds`, `chipFamily`, `parts` с `path` и `offset`) нет поля для хэша или подписи, инструмент доверяет тому, что лежит по адресу. Поэтому целостность страницы, скрипта esp-web-tools, manifest и файлов `.bin` равна целостности устройства пользователя. Пути подмены: взломанный аккаунт GitHub или workflow Actions, пишущий в ветку Pages или в релизы; CDN, с которого грузится сам инструмент; manifest, который ссылается на чужой домен или на `releases/latest/download` (содержимое меняется без изменения страницы). Для прошивок с другого домена документация требует CORS-заголовок для домена прошивальщика.
- Почему так делает нейросеть: кладёт manifest на raw.githubusercontent.com или ссылается на `releases/latest/download`; грузит `esp-web-tools@10` с unpkg; не показывает хэш прошивки; в workflow деплоя Pages пишет `permissions: write-all`.
- Как найти в коде: `r"esp-web-tools@\d+(?![\d.])"` (фиксирована только старшая версия); внешний manifest `r"manifest\s*=\s*[\"']https?://"`; внешний бинарник в manifest.json `r"\"path\"\s*:\s*\"https?://"`; плавающий релиз `r"releases/latest/download"`; свой код прошивки `r"navigator\.(serial|usb)\.request(Port|Device)\("`.
- Как найти на живом сайте: правило сканера: ПЛОХО, если manifest или любой `parts[].path` ведут на другой origin, чем страница; ПЛОХО, если esp-web-tools грузится с CDN без полной версии и `integrity`; ПЛОХО, если у страницы нет CSP с `connect-src 'self'` (скачивание прошивки идёт через `connect-src`); ПЛОХО, если хэш отданного файла не совпадает с опубликованным: `curl.exe -sS -o fw.bin https://<домен-прошивальщика>/fw/fw-1.4.2.bin` и `certutil -hashfile fw.bin SHA256`.
- Как исправить: manifest и бинарники на том же origin, что и страница, с версией в имени файла (`fw-1.4.2.bin`) без перезаписи; esp-web-tools с точной версией из npm у себя; CSP `script-src 'self'; connect-src 'self'`. Прошивку собирать в GitHub Actions с аттестацией и проверять перед публикацией:
  ```yaml
  permissions: { contents: read, id-token: write, attestations: write }
  steps:
    - uses: actions/attest@v4
      with: { subject-path: 'build/fw-1.4.2.bin' }
  ```
  ```
  gh attestation verify fw-1.4.2.bin -R <владелец>/<репозиторий>
  ```
  Аттестации на тарифах Free, Pro и Team работают только в публичных репозиториях; для приватного репозитория нужен GitHub Enterprise Cloud. Если исходники прошивки приватные, собирать релиз в отдельном публичном репозитории или обойтись опубликованным SHA-256 и подписью релиза своим ключом. На странице показывать SHA-256 файла; в своём прошивальщике на esptool-js сверять `crypto.subtle.digest('SHA-256', buf)` с хэшем, зашитым в код страницы, до записи в устройство. Для своих устройств есть Secure Boot v2 ESP32 (проверка подписи загрузчика и приложения), но eFuse необратимы, а потеря ключа означает невозможность обновлять устройство: включать только осознанно. Ветку Pages защитить правилами, у workflow минимальные права.
- Никогда: не указывать в manifest адрес прошивки, который может измениться без нового деплоя страницы.
- Источники: https://esphome.github.io/esp-web-tools/ ; https://developer.mozilla.org/en-US/docs/Web/API/Web_Serial_API ; https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds ; https://docs.github.com/en/actions/concepts/security/artifact-attestations ; https://hacks.mozilla.org/2026/05/web-serial-support-in-firefox/ ; https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/secure-boot-v2.html

### BR-25 · Service worker: кэш личных страниц, широкий scope, воркер, который переживает исправление XSS (P2)
- Стек: example.com (если включали PWA), статичные сайты.
- Что происходит: service worker работает только по HTTPS, его скрипт должен быть с того же origin, а scope по умолчанию равен каталогу скрипта (шире только с заголовком `Service-Worker-Allowed`). Воркер перехватывает все запросы в своём scope. Если он кэширует HTML и API-ответы залогиненного пользователя, личные данные остаются на устройстве после выхода и видны следующему человеку за тем же компьютером. Если злоумышленник однажды сумел зарегистрировать свой воркер (нужны XSS на странице и JS-файл с того же origin, отданный с JavaScript MIME-типом: браузер не регистрирует воркер из ответа с `text/plain` или `image/*`, так что опасен, например, загруженный `.js`, который `file_server` отдаёт как `text/javascript`; scope такого воркера по умолчанию ограничен его каталогом), воркер остаётся после исправления исходной дыры. `Clear-Site-Data: "storage"` удаляет регистрации воркеров.
- Почему так делает нейросеть: подключает PWA-плагин с правилом кэширования для всех адресов подряд, включая `/api` и `/order`; регистрирует воркер в корне с `Service-Worker-Allowed: /`.
- Как найти в коде: `r"serviceWorker\.register\("`; в файлах воркера `r"caches\.open\(|cache\.(put|add|addAll)\("` и `r"(respondWith|caches\.match)\("`, у каждого правила проверить, что `/api`, `/order`, `/account`, адрес админки исключены; `r"Service-Worker-Allowed"`.
- Как найти на живом сайте: DevTools, Application, Service Workers и Cache Storage после входа и выхода тестовым аккаунтом. Правило: ПЛОХО, если после выхода в Cache Storage лежат личные страницы или JSON; ПЛОХО, если на сайте зарегистрирован воркер, которого ты не ставил (разбирать как инцидент); ПЛОХО, если `Service-Worker-Allowed` отдаётся из каталога загрузок.
- Как исправить: если PWA не нужен, воркер не ставить, старый снять (отдать `sw.js`, который вызывает `self.registration.unregister()`, и `Clear-Site-Data: "storage"` при выходе). Если нужен, кэшировать только статические файлы сборки:
  ```js
  self.addEventListener('fetch', (e) => {
    const u = new URL(e.request.url)
    if (e.request.method !== 'GET' || u.origin !== location.origin || !u.pathname.startsWith('/_next/static/')) return
    e.respondWith(caches.open('static-v1').then(async (c) =>
      (await c.match(e.request)) ?? fetch(e.request).then((r) => { if (r.ok) c.put(e.request, r.clone()); return r })))
  })
  ```
- Никогда: не кэшировать в service worker HTML и API-ответы залогиненного пользователя.
- Источники: https://developer.mozilla.org/en-US/docs/Web/API/Service_Worker_API/Using_Service_Workers ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data

### BR-26 · Cache-Control на личных страницах: общий кэш отдаёт чужие данные (P1)
- Стек: example.com (`/order/<token>`, кабинет, админка, Route Handlers), Caddy, любой будущий CDN.
- Что происходит: ответ без явного `Cache-Control` кэш может сохранить по эвристике; личный ответ без `private` в общем кэше отдаётся другим людям. Next.js ставит динамическим страницам `private, no-cache, no-store, max-age=0, must-revalidate`, полностью статическим `public`, ISR `s-maxage=..., stale-while-revalidate`. Опасные случаи: личная страница случайно стала статической или ISR (например `/order/[token]` с `revalidate`), Route Handler с личными данными отдаёт `public`, CDN кэширует «по расширению» и сохраняет `/account/x.css` как статику (исследование web cache deception, Black Hat 2024). Сейчас Caddy сам не кэширует, но при подключении CDN эти ошибки срабатывают сразу. У самого Next.js были ошибки отравления кэша (CVE-2024-46982, CVE-2025-49826), поэтому важно и обновляться.
- Почему так делает нейросеть: ставит `Cache-Control: public, max-age=600` на API «для скорости»; добавляет `export const revalidate = 3600` на страницу заказа; включает в CDN правило «кэшировать всё».
- Как найти в коде: в Route Handlers под `api`, `account`, `order`, админкой `r"Cache-Control['\"]?\s*[:,]?\s*(value\s*:\s*)?['\"]?public"` (re.I; ловит `headers.set(...)`, `{ key, value }` из `next.config` и Caddyfile) и `r"s-maxage=\d+"`; в `app/(account|order|admin|tg)/**` `r"export\s+const\s+(revalidate\s*=\s*\d+|dynamic\s*=\s*['\"](force-static|error)['\"])"`; `r"['\"]use cache['\"]"` в файлах, которые читают сессию, просмотреть глазами.
- Как найти на живом сайте: правило сканера для личных адресов (`/account`, `/order/<тестовый токен>`, админка, `/api/me`, ответы Server Actions): ПЛОХО, если нет `Cache-Control`; ПЛОХО, если есть `public` или `s-maxage`; ПЛОХО, если нет ни `no-store`, ни `private`; ПЛОХО, если есть заголовок `Age` или признак попадания в кэш CDN (`X-Cache: HIT`, `CF-Cache-Status: HIT`). Проверка своей конфигурации кэша: запросить `/account/nonexistent.css` со своей тестовой сессией, затем без кук; ПЛОХО, если второй ответ содержит личные данные или помечен как HIT.
- Как исправить: в `proxy.ts` для личных префиксов и в Route Handlers `Cache-Control: no-store`:
  ```ts
  return Response.json(data, { headers: { 'Cache-Control': 'no-store' } })
  ```
  В Caddy отложенная установка поверх ответа приложения:
  ```
  @private path /account* /order/* /en/account* /en/order/* /api/* /<ADMIN_PATH>*
  header @private >Cache-Control "no-store"
  ```
  Префикс `>` в Caddy означает отложенную установку: значение ставится после ответа приложения и перекрывает его. Языковые варианты путей (`/en/...`) перечислять явно.
  При подключении CDN: не кэшировать запросы с сессионной кукой и не кэшировать по расширению на динамических путях.
- Никогда: не отдавать ответ с личными данными без `Cache-Control: no-store` или `private`.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control ; https://nextjs.org/docs/app/guides/self-hosting ; https://portswigger.net/research/gotta-cache-em-all ; https://portswigger.net/web-security/web-cache-deception ; https://github.com/advisories/GHSA-67rr-84xm-4c7r ; https://caddyserver.com/docs/caddyfile/directives/header

### BR-27 · Смешанный контент: http:// ресурсы на HTTPS-страницах (P3)
- Стек: все сайты, пользовательский контент (картинки и ссылки в Markdown), manifest прошивальщика.
- Что происходит: блокируемый контент по HTTP (скрипты, стили, iframe, `fetch`, шрифты, `<img>` со `srcset`) браузер не загружает; повышаемый (`<img src>`, `<audio>`, `<video>`) автоматически переводит на HTTPS; адреса с IP вместо домена блокируются, а не повышаются. `upgrade-insecure-requests` в CSP переводит на HTTPS все запросы страницы.
- Почему так делает нейросеть: оставляет `http://` из старых примеров, пишет `NEXT_PUBLIC_SITE_URL=http://...` в продакшен-конфиг, пропускает пользовательские ссылки с любой схемой.
- Как найти в коде: `r"(src|href|action|srcset)\s*=\s*[\"']http://(?!localhost|127\.0\.0\.1)"` (re.I), ``r"fetch\(\s*['\"`]http://(?!localhost|127\.0\.0\.1)"``; в `.env.production` искать `=http://`.
- Как найти на живом сайте: правило сканера по HTML: ПЛОХО, если `src` или `href` у `script`, `link rel=stylesheet`, `iframe`, `img` начинается с `http://`; ПЛОХО, если `form action` на `http://`; ЗАМЕЧАНИЕ, если в CSP нет `upgrade-insecure-requests`. В консоли браузера смотреть предупреждения `Mixed Content`.
- Как исправить: только `https://` в конфиге; `upgrade-insecure-requests` в CSP; в санитайзере пользовательского Markdown разрешать только схемы `https:` и `mailto:`; HSTS (BR-07).
- Никогда: не прописывать `http://` адреса ресурсов в продакшен-конфиге.
- Источники: https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Mixed_content ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP

### BR-28 · Стектрейсы на страницах ошибок, dev-режим на сервере, текст исключения в ответе (P2)
- Стек: example.com (Next.js в systemd в `/opt`), Python-боты и LLM-ассистент, Caddy.
- Что происходит: в продакшене Next.js заменяет сообщение ошибки из Server Component общим текстом и `digest`, а в режиме разработки отдаёт исходное сообщение и стек. Запуск `next dev` на сервере или `NODE_ENV=development` раскрывает внутренности, требует `'unsafe-eval'` и отключает оптимизации. Route Handler, который возвращает `reason.message` (так сделано в примере документации Next.js), отдаёт наружу текст ошибок SQLite, пути к файлам и имена таблиц; документация же прямо просит не раскрывать чувствительные данные в сообщениях об ошибках. В Python то же дают `debug=True` и `traceback.format_exc()` в ответе или сообщении бота.
- Почему так делает нейросеть: копирует пример `return new Response(message, { status: 500 })`; пишет в unit-файл `ExecStart=npm run dev`; оставляет `debug=True`.
- Как найти в коде: в unit-файлах systemd, Dockerfile, `package.json` `r"\bnext\s+dev\b|NODE_ENV\s*=\s*['\"]?development"`; в обработчиках `r"(Response|NextResponse)\.json\([^)]*\b(stack|reason\.message|err\.message|error\.message|e\.message)\b|\.stack\b[^;\n]*(Response|json|send)\(|new\s+Response\(\s*(message|msg|String\(\s*\w+\s*\)|\w+\.message)\s*,"` (последняя ветка ловит пример из документации `new Response(message, { status: 500 })`, который прежний вариант пропускал); в Python `r"\bdebug\s*=\s*True\b|traceback\.format_exc\(\)"`.
- Как найти на живом сайте: запросить `/nonexistent-xyz`, отправить в свой API некорректный JSON, открыть страницу со сломанным параметром. Правило сканера: ПЛОХО, если тело ответа совпадает с `r"\bat\s+[\w.$<>]+\s+\((/|[A-Za-z]:\\)[^)]+:\d+:\d+\)|Traceback \(most recent call last\)|SQLITE_[A-Z]+|node_modules/"`; ПЛОХО, если в теле есть пути `/opt/` или `.next/server`; ПЛОХО, если расширение React Developer Tools показывает development build на продакшене.
- Как исправить: в unit-файле `Environment=NODE_ENV=production` и `ExecStart=/usr/bin/node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3000`; в обработчиках писать подробности в лог, клиенту отдавать `{ error: 'internal', id }`; свои `app/not-found.tsx` и `app/global-error.tsx`; в Caddy `handle_errors` с простой страницей для 502. В Python `debug=False`, общий обработчик исключений с логированием, пользователю короткое сообщение.
- Никогда: не запускать `next dev` на сервере и не возвращать клиенту текст исключения.
- Источники: https://nextjs.org/docs/app/api-reference/file-conventions/error ; https://nextjs.org/docs/app/getting-started/error-handling ; https://nextjs.org/docs/app/guides/backend-for-frontend

### BR-29 · Открытый редирект через /go/<slug>, ?next= и ?redirect= (P2)
- Стек: example.com (короткие ссылки `/go/<slug>`, вход по коду с возвратом на страницу), статичные сайты.
- Что происходит: если цель перенаправления берётся из параметра запроса или короткую ссылку может создать кто-то кроме владельца, получается адрес `example.com/go/...`, ведущий на фишинговую страницу. Ссылка выглядит доверенной (ваш домен, описание видео или пост). Схемы `javascript:` и `data:` в сохранённых целях опасны отдельно. Документация Next.js в примере callback-обработчика показывает проверку того, что цель на том же origin.
- Почему так делает нейросеть: пишет `redirect(searchParams.get('next') ?? '/')`; в `/go/[slug]` отдаёт редирект на любой сохранённый адрес без проверки схемы; ставит 301, который браузер кэширует надолго.
- Как найти в коде: `r"redirect\(\s*(request\.nextUrl\.)?searchParams\.get\(|redirect\(\s*(next|to|returnTo|redirectTo|url)\s*\)"`, `r"NextResponse\.redirect\(\s*(new URL\(\s*)?\w+(\.\w+)*\s*[,)]"`, на клиенте `r"(location\.(href|assign|replace)\s*(=|\()\s*)(new URLSearchParams|params\.get|searchParams\.get)"`.
- Как найти на живом сайте: `curl.exe -sS -D - -o NUL "https://example.com/<страница входа>?next=https://example.org"`, затем с `next=//example.org`, `next=/%5Cexample.org` и `next=/..//example.org`. Правило сканера: ПЛОХО, если `Location` ведёт на чужой хост; ПЛОХО, если `Location` начинается с `javascript:`, `data:` или `//`. По базе коротких ссылок: ПЛОХО, если есть цель не на `https:` или слаг создан не администратором.
- Как исправить:
  ```ts
  function safeNext(v: string | null, base: string): string {
    if (!v || !v.startsWith('/') || v.startsWith('//') || v.startsWith('/\\')) return '/'
    const u = new URL(v, base)
    const out = u.pathname + u.search
    // '/..//evil.com' после разбора даёт путь '//evil.com', а это уже адрес чужого хоста
    return u.origin === new URL(base).origin && !out.startsWith('//') ? out : '/'
  }
  ```
  Короткие ссылки создаёт только админ; цель проверяется `new URL(t).protocol === 'https:'`; редирект 302 или 307, чтобы исправленную ссылку не держал кэш браузера.
- Никогда: не перенаправлять на адрес из параметра запроса без проверки, что он внутри своего сайта.
- Источники: https://nextjs.org/docs/app/guides/backend-for-frontend ; https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html

### BR-30 · Нет security.txt, а robots.txt перечисляет скрытые адреса (P3)
- Стек: example.com (переименованная админка через ADMIN_PATH, `app/robots.ts`, `app/sitemap.ts`), статичные сайты.
- Что происходит: robots.txt публичен, и по словам Google это не способ убрать страницу из поиска. Строка `Disallow: /<ADMIN_PATH>/` публикует переименованный адрес админки для всех, и переименование теряет смысл. Для скрытия от поиска служат `noindex` и авторизация. security.txt (RFC 9116) лежит в `/.well-known/security.txt`, отдаётся по HTTPS как `text/plain`, обязательны поля `Contact` и `Expires`, срок рекомендуется меньше года; файл с просроченным `Expires` считается устаревшим.
- Почему так делает нейросеть: в `app/robots.ts` добавляет в `disallow` все «закрытые» маршруты, включая адрес админки из переменной окружения; генерирует security.txt без `Expires` или с датой в прошлом.
- Как найти в коде: в `public/robots.txt` `r"(?im)^\s*Disallow:\s*/\S*(admin|panel|private|secret|backup|dashboard|internal)"`; в `app/robots.ts` и `app/sitemap.ts` `r"ADMIN_PATH"`; наличие `public/.well-known/security.txt`.
- Как найти на живом сайте: `curl.exe -sS https://example.com/robots.txt` и `curl.exe -sS -D - https://example.com/.well-known/security.txt`. Правило сканера: ПЛОХО, если в `Disallow` есть адрес админки, `/order`, имена бэкапов или случайный сегмент от 12 символов; ПЛОХО, если в `sitemap.xml` есть адрес админки или `/order/`; ЗАМЕЧАНИЕ, если security.txt отдаёт 404; ПЛОХО, если в нём нет `Contact` или `Expires`, `Expires` в прошлом или дальше чем через год, `Content-Type` не `text/plain`.
- Как исправить: в robots.txt только публичные разделы; админка закрыта авторизацией и `X-Robots-Tag: noindex, nofollow`. security.txt:
  ```
  Contact: mailto:<адрес для сообщений об уязвимостях>
  Expires: 2027-06-30T00:00:00.000Z
  Preferred-Languages: ru, en
  Canonical: https://example.com/.well-known/security.txt
  ```
  Напоминание обновить `Expires` поставить в календарь.
- Никогда: не перечислять адрес админки в robots.txt и sitemap.
- Источники: https://developers.google.com/search/docs/crawling-indexing/robots/intro ; https://www.rfc-editor.org/rfc/rfc9116

### BR-31 · Dev-серверы и локальные панели на рабочей машине доступны из любой открытой вкладки (P2)
- Стек: рабочая машина разработчика (`next dev`, `astro dev` и Vite, Python-сервисы на FastAPI или aiohttp), LLM-ассистент, проброшенный на свой компьютер через `ssh -L` на 127.0.0.1.
- Что происходит: адрес 127.0.0.1 защищает от сети, но не от браузера: любая открытая страница может слать запросы на localhost (простые POST без предварительного OPTIONS, WebSocket, для которого браузер не применяет CORS) и через DNS rebinding читать ответы, если сервер не проверяет заголовок `Host`. Реальные случаи: CVE-2025-24010 в Vite (из-за CORS по умолчанию и отсутствия проверки `Origin` у WebSocket любой сайт мог слать запросы dev-серверу и читать ответы, даже если он слушал только localhost; исправлено в 6.0.9, 5.4.12, 4.5.6) и CVE-2025-48068 в Next.js (ограниченное раскрытие исходников, если во время `npm run dev` открыть вредоносную страницу; исправлено в 15.2.2 и 14.2.30, защита включается через `allowedDevOrigins`). Обход `server.fs.deny` в Vite (CVE-2025-30208, исправлено в 6.2.3, 6.1.2, 6.0.12, 5.4.15, 4.5.10) отдавал произвольные файлы, в том числе `.env`, если dev-сервер открыт в сеть через `--host`. Порт ассистента, проброшенный `ssh -L 8000:127.0.0.1:8000`, на рабочей машине становится таким же локальным сервисом, и всё сказанное относится и к нему. Chrome с версии 142 (октябрь 2025) спрашивает разрешение, прежде чем публичный сайт обратится к loopback или локальной сети, но другие браузеры и уже выданные разрешения это не закрывает.
- Почему так делает нейросеть: чтобы открыть сайт с телефона, пишет в `package.json` `next dev -H 0.0.0.0` или `vite --host`; при ошибке «Blocked request. This host is not allowed» ставит `server.allowedHosts: true` или `server.cors: true`; в FastAPI для локальной панели ставит `allow_origins=["*"]` и `host="0.0.0.0"`; не проверяет `Origin` в обработчике WebSocket.
- Как найти в коде: в `package.json` и скриптах запуска `r"\b(?:next\s+dev|vite|astro\s+dev)\b[^\n\"]*?\s(?:-H|--hostname|--host)(?:[\s=]+(?:0\.0\.0\.0|::)\b|(?=\s*(?:\"|$|&&|\s-)))"` (голый `--host` и `0.0.0.0`; `--host 127.0.0.1` не ловит); в `vite.config.*` и `astro.config.*` `r"allowedHosts\s*:\s*true|\bcors\s*:\s*true"`; в `next.config.*` `r"allowedDevOrigins\s*:\s*\[[^\]]*['\"]\*\*?['\"]"`; в Python `r"(?:uvicorn\.run|web\.run_app|app\.run)\([^)]*host\s*=\s*['\"]0\.0\.0\.0['\"]|--host\s+0\.0\.0\.0"`; обработчики WebSocket (`websocket`, `WebSocketResponse`, `@app.websocket`) проверить глазами на сверку `Origin`.
- Как найти на живом сайте: на своей рабочей машине `netstat -ano | findstr LISTENING` и найти dev-порты (3000, 4321, 5173, 8000) на `0.0.0.0` вместо `127.0.0.1`: ПЛОХО без явной причины. Проверка `Host`: `curl.exe -sS -o NUL -w "%{http_code}" -H "Host: rebind.example" http://127.0.0.1:5173/`: ПЛОХО, если 200 (Vite с защитой отвечает 403); то же для своей локальной панели и проброшенного порта LLM-ассистента. Версии: `npm ls vite next astro`: ПЛОХО, если ниже исправленных.
- Как исправить: dev-серверы запускать только на 127.0.0.1, для проверки с телефона включать `--host` на время и только в своей сети; держать Vite, Next.js и Astro обновлёнными; `allowedHosts` и `allowedDevOrigins` задавать конкретными именами (например адресом своего туннеля), не `true` и не `**`. Локальные панели на Python: `TrustedHostMiddleware(allowed_hosts=["127.0.0.1", "localhost"])` из Starlette, вход по токену или паролю даже на localhost, CORS без `*`, в WebSocket сверка `Origin` с точным значением. Туннель к ассистенту открывать только на время работы и закрывать после.
- Никогда: не считать сервис на 127.0.0.1 недоступным для браузера и не ставить `allowedHosts: true`.
- Источники: https://github.com/advisories/GHSA-vg6x-rcgg-rjx6 ; https://github.com/advisories/GHSA-3h52-269p-cp9r ; https://github.com/advisories/GHSA-x574-m823-4x7w ; https://vite.dev/config/server-options ; https://nextjs.org/docs/app/api-reference/config/next-config-js/allowedDevOrigins ; https://developer.chrome.com/blog/local-network-access

### BR-32 · Telegram Mini App: start_param, параметры адреса и openLink как недоверенный ввод (P2)
- Стек: example.com (страницы Mini App, магазин, реферальные ссылки), Python-боты, скрипт telegram-web-app.js.
- Что происходит: `start_param` (значение `startapp` или `startattach` из ссылки) приходит внутри initData, и подпись Telegram подтверждает только то, что данные передал Telegram. Само значение выбирает любой, кто создал ссылку `t.me/<бот>/<приложение>?startapp=...`. Telegram ограничивает его символами base64url, поэтому разметку через него не передать, но логику обмануть можно: подставить чужой номер заказа, чужой реферальный код, «промокод» или путь для перехода. Тот же параметр страница получает в адресе как `tgWebAppStartParam`, а если открыть адрес Mini App напрямую в браузере, все параметры адреса и хэша полностью задаёт посетитель, и initData при этом нет. `Telegram.WebApp.openLink()` открывает ссылку во внешнем браузере: если адрес берётся из данных пользователя, получается фишинговый переход из доверенного окна бота.
- Почему так делает нейросеть: берёт `initDataUnsafe.start_param` на клиенте и сразу делает `location.href = '/order/' + start_param` или начисляет бонус пригласившему; читает параметры из `location.hash` без проверки; передаёт в `openLink` адрес из предложки или из ответа API.
- Как найти в коде: `r"start_param|tgWebAppStartParam"` (каждое место просмотреть: значение должно браться из проверенной на сервере initData и дальше проходить проверку прав); вызовы с непостоянным адресом `r"\bopen(?:Telegram)?Link\(\s*(?![\"'`]https://)"`.
- Как найти на живом сайте: самопроверка своим тестовым аккаунтом: открыть свою Mini App по ссылке `?startapp=` с номером заказа другого своего тестового аккаунта. ПЛОХО, если показался чужой заказ или начислился бонус. Открыть адрес страницы Mini App прямо в браузере без Telegram: ПЛОХО, если API отвечает данными без initData (BR-15).
- Как исправить: `start_param` читать только на сервере из проверенной initData; считать его подсказкой, а не правом: заказ показывать, только если он принадлежит пользователю из initData; реферальный бонус начислять один раз на пару «пригласивший и новый пользователь» и не самому себе; переходы строить по белому списку (`const routes = { shop: '/tg/shop', faq: '/tg/faq' }`). В `openLink` передавать только адреса своего домена или из списка, проверенные `new URL(u).protocol === 'https:'`.
- Никогда: не давать доступ к данным или бонусы по значению `start_param`, даже если initData проверена.
- Источники: https://core.telegram.org/bots/webapps ; https://core.telegram.org/api/links ; https://docs.telegram-mini-apps.com/platform/init-data

### BR-33 · Предпросмотр ссылок и почтовые сканеры: одноразовые ссылки гасятся GET-запросом, данные заказа видны в карточке ссылки (P2)
- Стек: example.com (`/order/<token>`, письма с кодом или ссылкой входа, короткие ссылки `/go/<slug>`), Telegram-боты, которые присылают ссылки на заказ.
- Что происходит: когда ссылку отправляют в Telegram или в письме, её до человека открывают роботы: сервер Telegram запрашивает страницу для карточки предпросмотра, а почтовые фильтры (Microsoft 365 Safe Links, Mimecast, Proofpoint и похожие) переходят по каждой ссылке в письме. Если GET по ссылке сразу расходует одноразовый токен, входит в аккаунт или подтверждает заказ, это делает робот, а у человека ссылка уже «истекла» (или сессию получил сканер). Карточка предпросмотра строится из `<title>`, `og:title` и `og:description`: если страница заказа по токену кладёт туда имя, почту, адрес доставки или состав заказа, эти данные видит каждый участник чата, где переслали ссылку.
- Почему так делает нейросеть: пишет `GET /auth/verify?token=...`, который сразу создаёт сессию и удаляет токен; генерирует `generateMetadata` для `/order/[token]` с именем покупателя и товарами «для красоты превью»; делает кнопку «подтвердить» ссылкой.
- Как найти в коде: GET, который гасит токен: `r"export\s+(?:async\s+)?function\s+GET\b[\s\S]{0,1500}?\b(?:used_at|consumed_at|redeemed|markUsed|consumeToken|deleteToken)\b"` (re.I) и SQL-запись из BR-16; в `app/**/order/**` и страницах входа найти `generateMetadata` и `openGraph` и просмотреть, нет ли в них полей заказа и личных данных.
- Как найти на живом сайте: самопроверка на своём тестовом заказе: `curl.exe -sS -A "TelegramBot (like TwitterBot)" https://example.com/order/<тестовый токен> | findstr /i "og:title og:description <title>"`. ПЛОХО, если в выводе имя, почта, телефон, адрес или состав заказа. Затем открыть ту же ссылку в браузере: ПЛОХО, если токен уже израсходован или статус заказа изменился после запроса curl. То же для своей тестовой ссылки входа.
- Как исправить: GET по ссылке только показывает страницу с кнопкой («Войти», «Подтвердить»), токен расходуется в POST по нажатию, как в BR-16. На страницах по токену общий `<title>` и `og:*` без личных данных («Заказ на example.com»), `X-Robots-Tag: noindex, nofollow`, личные поля показывать только после входа или после нажатия кнопки. Короткий срок жизни и одноразовость токена оставить.
- Никогда: не расходовать одноразовый токен и не менять данные в ответ на GET по ссылке из письма или сообщения.
- Источники: https://obie.medium.com/prefetching-breaks-magic-link-password-less-login-systems-unless-you-take-precautions-a4c011a3e165 ; https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html ; https://ogp.me/

### BR-34 · Встроенные сторонние фреймы: YouTube, виджеты доната и оплаты с лишними правами (P3)
- Стек: example.com и статичные сайты (видео через iframe YouTube, виджеты Boosty и Tribute, в будущем платёжные формы), пользовательский контент.
- Что происходит: сторонний iframe работает в своём origin и не читает страницу, но атрибут `allow` может передать ему камеру, микрофон, геолокацию, `payment` или `serial` (двойная разрешённость из BR-11 требует и заголовок, и атрибут), а без `sandbox` фрейм может открывать окна и переводить вкладку верхнего уровня на другой адрес (для этого нужен жест пользователя или `allow-top-navigation`). Широкий `frame-src` (`*`, `https:`) даёт внедрённому HTML встроить любой фишинговый фрейм. Плеер YouTube требует заголовок `Referer` (по правилам YouTube API), и при `Referrer-Policy: no-referrer` или `referrerpolicy="no-referrer"` показывает ошибку 153. Встроенный плеер при загрузке страницы уже обращается к серверам Google, то есть передаёт им IP-адрес и данные браузера посетителя до того, как он нажал «смотреть»; режим `youtube-nocookie.com` по справке YouTube только не даёт встроенным просмотрам влиять на рекомендации и рекламу на YouTube, от самой передачи он не избавляет. Для аудитории из России это стоит учесть в политике обработки ПДн (152-ФЗ) или грузить плеер только по клику.
- Почему так делает нейросеть: копирует код встраивания YouTube с полным `allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share"` и добавляет туда лишнее; ради виджета ставит `frame-src *`; ставит глобальный `no-referrer`, после чего видео ломаются; разрешает `iframe` в санитайзере предложки, «чтобы можно было вставлять видео».
- Как найти в коде: `r"<iframe\b(?![^>]*\bsandbox\b)[^>]*>"` (re.I; каждый найденный фрейм сторонних виджетов просмотреть), ``r"frame-src[^;\n]*\s(\*|https:)(?=[\s;'\"`]|$)"``, `r"\ballow\s*=\s*[\"'][^\"']*\b(camera|microphone|geolocation|usb|serial|hid|payment)\b"` (re.I), `r"youtube\.com/embed/"` (сигнал, что плеер можно перевести на `youtube-nocookie.com` и загрузку по клику), `ADD_TAGS` с `iframe` в настройках DOMPurify.
- Как найти на живом сайте: правило сканера по HTML: ПЛОХО, если у iframe в `allow` есть `camera`, `microphone`, `geolocation`, `serial`, `usb` или `payment` без необходимости; ПЛОХО, если в CSP `frame-src` содержит `*` или `https:`; ЗАМЕЧАНИЕ, если YouTube встроен через `youtube.com`, а не `youtube-nocookie.com`, или плеер грузится до клика; ПЛОХО, если на странице с видео `Referrer-Policy` равен `no-referrer` (видео покажет ошибку 153). Проверить, что iframe не появляется из текста предложки.
- Как исправить:
  ```html
  <iframe src="https://www.youtube-nocookie.com/embed/<id>" title="Видео"
    loading="lazy" referrerpolicy="strict-origin-when-cross-origin"
    allow="encrypted-media; picture-in-picture; fullscreen"></iframe>
  ```
  В CSP `frame-src 'self' https://www.youtube-nocookie.com` и точные домены виджетов; для виджетов, которым не нужны куки и окна, `sandbox="allow-scripts allow-forms"` с добавлением `allow-popups` или `allow-same-origin` только после проверки, что без них виджет не работает. Плеер лучше показывать заглушкой-картинкой и подгружать iframe по нажатию. Платёжные формы по возможности открывать редиректом на сайт платёжного сервиса, а не во фрейме.
- Никогда: не передавать стороннему фрейму камеру, микрофон, геолокацию, `serial` или `payment` без конкретной нужды и не разрешать `iframe` в пользовательском контенте.
- Источники: https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/iframe ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy ; https://developers.google.com/youtube/terms/required-minimum-functionality ; https://simonwillison.net/2025/Dec/1/youtube-embed-153-error/ ; https://support.google.com/youtube/answer/171780

## Сводка правил сканера заголовков

| Заголовок | ПЛОХО, если | Пункт |
|---|---|---|
| Content-Security-Policy | нет заголовка; в `script-src` есть `'unsafe-inline'` без nonce или хэша; есть `'unsafe-eval'`; `*`, `https:`, `data:`, `blob:` без `'strict-dynamic'`; нет `object-src` или `base-uri`; nonce короче 22 символов или повторяется в двух ответах; политика только в meta; `frame-src` с `*` или `https:` | BR-01, BR-02, BR-03, BR-05, BR-34 |
| frame-ancestors, X-Frame-Options | нет ни того, ни другого; `*` или `https:`; `ALLOW-FROM`; внешние предки на админке, кабинете, заказе; на Mini App предки сверх Telegram | BR-08 |
| Reporting-Endpoints | `report-to` есть, а этого заголовка нет; адрес `http://` | BR-06 |
| Strict-Transport-Security | нет на HTTPS; `max-age` меньше 31536000 после раскатки; `includeSubDomains` при поддомене без HTTPS; HTTP не отвечает 301 или 308 на HTTPS | BR-07 |
| X-Content-Type-Options | значение не `nosniff` или заголовка нет | BR-09 |
| Referrer-Policy | `unsafe-url` или `no-referrer-when-downgrade`; на страницах с токенами не `no-referrer` и не `same-origin` | BR-10 |
| Permissions-Policy | `camera`, `microphone`, `geolocation`, `serial`, `usb`, `hid` равны `*`; заголовка нет (замечание) | BR-11 |
| COOP, CORP, COEP | COEP `require-corp` с заблокированными ресурсами; нет COOP (замечание); загрузки и API без CORP (замечание) | BR-12 |
| X-Powered-By, Server | есть `X-Powered-By`; `Server` с продуктом или версией (замечание) | BR-13 |
| Set-Cookie | сессия без `Secure`, `HttpOnly`, явного `SameSite`; есть `Domain`; нет `__Host-` (замечание); кука админки не `Strict`; основная кука `SameSite=None` | BR-14, BR-15 |
| Access-Control-Allow-Origin | равен присланному чужому Origin или `null`; вместе с `Access-Control-Allow-Credentials: true` это P0; конкретный origin без `Vary: Origin` | BR-18 |
| Cache-Control | на личных адресах нет `no-store` или `private`; есть `public` или `s-maxage`; есть `Age` или признак HIT | BR-26 |
| Service-Worker-Allowed | отдаётся там, где воркер не нужен, особенно из каталога загрузок | BR-25 |
| X-Robots-Tag | нет `noindex` на страницах с токенами и в админке | BR-10, BR-30 |

## Мини-сканер заголовков своего сайта (Python, только стандартная библиотека)

Проверен на Python 3.10 и 3.13: синтаксис, синтетические наборы плохих и хороших заголовков (в том числе ответ совсем без CSP). Запускать только против своих доменов. Отправляет три GET на каждый адрес (второй для сравнения nonce, третий с `Origin: https://example.org` для проверки CORS). `urllib` сам идёт по редиректам, поэтому для `/go/<slug>` и HTTP-адресов скрипт проверяет конечную страницу; редиректы смотреть через `curl.exe -D -` (BR-07, BR-29).

```python
# br_headers_scan.py: самопроверка заголовков СВОЕГО сайта, только stdlib.
# Запуск: py br_headers_scan.py https://example.com / /en /nonexistent-xyz --private /account /order/TEST
import re, sys, urllib.request, urllib.error

UA = {"User-Agent": "site-selfcheck/1"}

def get(url, extra=None):
    req = urllib.request.Request(url, headers={**UA, **(extra or {})})
    try:
        r = urllib.request.urlopen(req, timeout=15)
    except urllib.error.HTTPError as e:
        r = e
    return r.headers

def directives(csp):
    d = {}
    for part in csp.split(";"):
        bits = part.strip().split(None, 1)
        if bits and bits[0].lower() not in d:
            d[bits[0].lower()] = bits[1] if len(bits) > 1 else ""
    return d

def check(url, private=False):
    out = []
    bad = lambda rule, msg: out.append(f"ПЛОХО  {rule}: {msg}")
    warn = lambda rule, msg: out.append(f"ЗАМЕЧ  {rule}: {msg}")
    h = get(url)
    csps = h.get_all("Content-Security-Policy") or []
    if not csps:
        bad("BR-01", "нет заголовка Content-Security-Policy")
    else:
        d = directives(csps[0])
        s = d.get("script-src", d.get("default-src", ""))
        strong = re.search(r"'(nonce-|sha(256|384|512)-)", s)
        if "'unsafe-inline'" in s and not strong:
            bad("BR-01", "'unsafe-inline' в script-src без nonce или хэша")
        if "'unsafe-eval'" in s:
            bad("BR-01", "'unsafe-eval' в продакшене")
        if "'strict-dynamic'" not in s and re.search(r"(^|\s)(\*|https:|http:|data:|blob:)(?=\s|$)", s):
            bad("BR-05", "широкий источник в script-src без 'strict-dynamic'")
        if "object-src" not in d and d.get("default-src", "").strip() != "'none'":
            bad("BR-05", "нет object-src")
        if "base-uri" not in d:
            bad("BR-05", "нет base-uri")
        for n in re.findall(r"'nonce-([^']+)'", csps[0]):
            if len(n.rstrip("=")) < 22:
                bad("BR-02", "nonce короче 128 бит")
        if len(csps) > 1:
            warn("BR-02", "несколько заголовков CSP, применяются все сразу")
        if ("report-to" in d) and not h.get("Reporting-Endpoints"):
            bad("BR-06", "report-to без Reporting-Endpoints")
    # защиту от встраивания проверяем и тогда, когда CSP нет вовсе
    fa = directives(csps[0]).get("frame-ancestors") if csps else None
    xfo = (h.get("X-Frame-Options") or "").strip().upper()
    if fa is None and xfo not in ("DENY", "SAMEORIGIN"):
        bad("BR-08", "нет frame-ancestors и X-Frame-Options")
    if fa is not None and re.search(r"(^|\s)(\*|https:)(?=\s|$)", fa):
        bad("BR-08", "frame-ancestors разрешает всех")
    hsts = h.get("Strict-Transport-Security")
    if url.startswith("https://"):
        if not hsts:
            bad("BR-07", "нет HSTS")
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < 31536000:
                warn("BR-07", "max-age меньше года")
    if (h.get("X-Content-Type-Options") or "").lower() != "nosniff":
        bad("BR-09", "нет X-Content-Type-Options: nosniff")
    rp = (h.get("Referrer-Policy") or "").lower()
    if rp in ("unsafe-url", "no-referrer-when-downgrade"):
        bad("BR-10", f"Referrer-Policy {rp}")
    elif not rp:
        warn("BR-10", "нет Referrer-Policy")
    pp = h.get("Permissions-Policy")
    if not pp:
        warn("BR-11", "нет Permissions-Policy")
    elif re.search(r"\b(camera|microphone|geolocation|serial|usb|hid)=\*", pp):
        bad("BR-11", "опасное API разрешено всем")
    if h.get("X-Powered-By"):
        bad("BR-13", "есть X-Powered-By")
    if h.get("Server"):
        warn("BR-13", f"Server: {h.get('Server')}")
    for c in h.get_all("Set-Cookie") or []:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        if re.search(r"sess|sid|auth|token|adm", name, re.I):
            for flag in ("secure", "httponly", "samesite"):
                if flag not in low:
                    bad("BR-14", f"кука {name} без {flag}")
            if "domain=" in low:
                bad("BR-14", f"кука {name} с Domain")
            if not name.startswith("__Host-"):
                warn("BR-14", f"кука {name} без префикса __Host-")
    cc = (h.get("Cache-Control") or "").lower()
    if private and ("public" in cc or "s-maxage" in cc):
        bad("BR-26", f"личная страница помечена для общего кэша: '{cc}'")
    elif private and not ("no-store" in cc or "private" in cc):
        bad("BR-26", f"личная страница с Cache-Control '{cc}'")
    h2 = get(url)
    n1 = re.findall(r"'nonce-([^']+)'", " ".join(csps))
    n2 = re.findall(r"'nonce-([^']+)'", " ".join(h2.get_all("Content-Security-Policy") or []))
    if n1 and n1 == n2:
        bad("BR-02", "nonce повторяется между запросами")
    probe = "https://example.org"
    h3 = get(url, {"Origin": probe})
    acao = h3.get("Access-Control-Allow-Origin")
    if acao in (probe, "null"):
        sev = "P0" if (h3.get("Access-Control-Allow-Credentials") or "").lower() == "true" else "P2"
        bad("BR-18", f"ACAO отражает чужой Origin ({sev})")
    return out

def main(argv):
    base = argv[1].rstrip("/")
    paths, private, is_priv = [], set(), False
    for a in argv[2:]:
        if a == "--private":
            is_priv = True
            continue
        paths.append(a)
        if is_priv:
            private.add(a)
    for p in paths or ["/"]:
        url = base + p
        res = check(url, p in private)
        print(f"== {url}")
        print("\n".join(res) if res else "OK")

if __name__ == "__main__":
    main(sys.argv)
```

В PowerShell перед запуском выставить `$env:PYTHONIOENCODING = "utf-8"`, чтобы русский вывод не ломался. В Git Bash пути вида `/` превращаются в путь Windows, там запускать с `MSYS_NO_PATHCONV=1`.

## Инциденты

- **Polyfill.io, подмена CDN-скрипта (2024-06-25).** Домен polyfill.io и связанный аккаунт GitHub в феврале 2024 купила компания Funnull; 25 июня Sansec сообщил, что скрипт с cdn.polyfill.io внедряет вредоносный код, выбирая жертв по заголовкам запроса (в том числе только мобильные устройства). Затронуто больше 100 000 сайтов; 27 июня Namecheap заблокировал домен, Cloudflare включил автоматическую замену ссылок на свою копию. Урок: не грузить скрипты с доменов, которые ты не контролируешь; держать библиотеки у себя или фиксировать версию с SRI (BR-22). Источники: https://sansec.io/research/polyfill-supply-chain-attack ; https://censys.com/blog/july-2-polyfill-io-supply-chain-attack-digging-into-the-web-of-compromised-domains/
- **Lottie Player, взломанный пакет и CDN без версии (2024-10-30).** По украденному токену сопровождающего в npm опубликовали версии 2.0.5, 2.0.6 и 2.0.7 с кодом, который показывал запрос на подключение криптокошелька. Сайты, которые грузили библиотеку со сторонних CDN без фиксированной версии, получили вредоносную сборку автоматически; исправление вышло в 2.0.8. Урок: точная версия и `integrity` или самостоятельный хостинг (BR-22). Источники: https://www.wiz.io/blog/lottie-player-supply-chain-attack ; https://www.helpnetsecurity.com/2024/10/31/lottie-player-compromise/
- **npm debug и chalk, код для браузера в популярных пакетах (2025-09-08).** Сопровождающий попался на фишинговое письмо с домена npmjs.help, после чего в 18 пакетов добавили код, работающий только в браузере: он перехватывал `fetch`, `XMLHttpRequest` и `window.ethereum` и подменял адреса кошельков. Урок: клиентский бандл собирается из зависимостей, поэтому lockfile, `npm ci`, отсутствие автообновлений перед деплоем и строгий `connect-src` в CSP ограничивают ущерб. Источники: https://www.wiz.io/blog/widespread-npm-supply-chain-attack-breaking-down-impact-scope-across-debug-chalk ; https://www.aikido.dev/blog/npm-debug-and-chalk-packages-compromised
- **CVE-2025-29927, обход middleware в Next.js (март 2025).** Заголовок `x-middleware-subrequest` из запроса позволял пропустить middleware целиком, вместе с проверками авторизации; CVSS 9.1; исправлено в 12.3.5, 13.5.9, 14.2.25, 15.2.3. Урок: всё, что живёт только в `proxy.ts` (проверка входа, заголовки CSP), надо дублировать внутри страниц и действий и проверять на живом сайте; внутренние заголовки фреймворка можно срезать на Caddy (`request_header -X-Middleware-Subrequest`). Источники: https://github.com/advisories/GHSA-f82v-jwr5-mffw ; https://securitylabs.datadoghq.com/articles/nextjs-middleware-auth-bypass/
- **CVE-2025-55182 (React2Shell), RCE через React Server Components (2025-12-03).** Небезопасная десериализация в протоколе Flight давала выполнение кода на сервере одним запросом без авторизации; CVSS 10.0; для Next.js сначала выдали отдельный CVE-2025-66478, но его отклонили как дубликат CVE-2025-55182 (в базе GitHub это GHSA-9qr9-h5gf-34mp), исправления Next.js в 15.0.5+, 15.1.9+, 15.2.6+, 15.3.6+, 15.4.8+, 15.5.7+, 16.0.7+, пакетов `react-server-dom-*` в 19.0.1, 19.1.2, 19.2.1; 5 декабря 2025 CISA внесла её в каталог эксплуатируемых уязвимостей. 11 и 12 декабря вышли связанные исправления: CVE-2025-55183 (раскрытие исходного кода Server Actions) и CVE-2025-55184 с неполным исправлением CVE-2025-67779 (отказ в обслуживании), для ветки 16.0 это 16.0.9 и 16.0.10. Урок: адреса Server Actions и RSC это публичные POST, скрытие `X-Powered-By` не защищает, обновления Next.js и React ставить в день выхода. Источники: https://securitylabs.datadoghq.com/articles/cve-2025-55182-react2shell-remote-code-execution-react-server-components/ ; https://unit42.paloaltonetworks.com/cve-2025-55182-react-and-cve-2025-66478-next/ ; https://github.com/advisories/GHSA-fv66-9v8q-g76r ; https://github.com/advisories/GHSA-9qr9-h5gf-34mp ; https://www.cisa.gov/news-events/alerts/2025/12/05/cisa-adds-one-known-exploited-vulnerability-catalog ; https://github.com/advisories/GHSA-w37m-7fhw-fmv9 ; https://github.com/advisories/GHSA-5j59-xgg2-r9c4
- **CVE-2025-49826, отравление кэша Next.js ответом 204 (2025-07-03).** В версиях с 15.0.4-canary.51 по 15.1.7 при определённых условиях кэшировался ответ 204 для статической страницы, и всем следующим посетителям отдавалась пустая страница; CVSS 7.5; исправлено в 15.1.8. Урок: кэш на уровне фреймворка и CDN тоже ошибается; личные и динамические ответы явно помечать `no-store`, обновляться (BR-26). Источник: https://github.com/advisories/GHSA-67rr-84xm-4c7r
- **Исследование «Gotta cache 'em all» о web cache deception (Black Hat USA, август 2024).** PortSwigger показал, как расхождения в разборе URL между кэшем и сервером приложения заставляют CDN сохранять личные страницы как статические файлы. Урок: личные ответы с `Cache-Control: no-store`, никакого кэширования «по расширению» на динамических путях (BR-26). Источники: https://portswigger.net/research/gotta-cache-em-all ; https://portswigger.net/web-security/web-cache-deception

## Инструменты

- **curl.exe** (встроен в Windows). Назначение: заголовки ответа, проверка CORS, редиректов, HTTP на HTTPS. Команда: `curl.exe -sS -D - -o NUL https://example.com/`; с чужим Origin: `curl.exe -sS -D - -o NUL -H "Origin: https://example.org" https://example.com/api/<адрес>`.
- **br_headers_scan.py** (скрипт выше, Python 3.10+ без зависимостей). Назначение: автоматическая проверка правил BR-01...BR-26 по заголовкам. Команда: `py br_headers_scan.py https://example.com / /en /nonexistent-xyz --private /account /order/TEST`.
- **MDN HTTP Observatory CLI.** Назначение: оценка заголовков безопасности по методике Mozilla. Установка: `npm install --global @mdn/mdn-http-observatory` (Node 24 уже есть). Команда: `mdn-http-observatory-scan example.com`.
- **CSP Evaluator** (веб, Google). Назначение: разбор политики, поиск обходов по спискам хостов, проверка `'strict-dynamic'`. Установка не нужна: https://csp-evaluator.withgoogle.com/ , вставить значение заголовка.
- **ZAP Baseline Scan** (Docker). Назначение: пассивный скан своего сайта без атак, находит отсутствующие заголовки, куки без флагов, раскрытие версий. Установка: `winget install Docker.DockerDesktop`. Команда в PowerShell: `docker run --rm -v "${PWD}:/zap/wrk/:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://example.com -r zap-report.html`.
- **testssl.sh** (Git Bash). Назначение: TLS и заголовки (HSTS, баннеры, куки). Установка: `git clone --depth 1 https://github.com/testssl/testssl.sh.git`. Команда: `bash testssl.sh/testssl.sh --headers https://example.com`.
- **Semgrep CE.** Назначение: поиск опасных шаблонов в коде (dangerouslySetInnerHTML, innerHTML, открытые редиректы). Установка: `py -m pip install --user pipx`, затем `py -m pipx install semgrep` (с 2025 года работает на Windows без WSL). Команда: `semgrep scan --config auto .`
- **git grep с регэкспами из пунктов.** Назначение: быстрые сигналы в коде без установки. Команда: `git grep -nE "dangerouslySetInnerHTML|NEXT_PUBLIC_[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|KEY)" -- ":!node_modules"`.
- **npm audit.** Назначение: известные уязвимости в зависимостях клиентского бандла, включая Next.js и React. Команда: `npm audit --omit=dev`.
- **gh attestation verify** (gh CLI уже установлен). Назначение: проверка, что бинарник прошивки собран твоим workflow. Команда: `gh attestation verify fw-1.4.2.bin -R <владелец>/<репозиторий>`.
- **certutil** (встроен в Windows). Назначение: SHA-256 скачанной с сайта прошивки для сверки с опубликованным. Команда: `certutil -hashfile fw.bin SHA256`.
- **hstspreload.org** (веб). Назначение: проверка готовности и статуса домена в списке preload. Команда: открыть https://hstspreload.org/ и ввести домен.
- **Chrome DevTools.** Назначение: Console (ошибки CSP, Mixed Content), Application (куки, localStorage, Service Workers, Cache Storage), Network (Set-Cookie, Server Actions, Copy as cURL). Установка не нужна. Команда: F12 на своей странице.
