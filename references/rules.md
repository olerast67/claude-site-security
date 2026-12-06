# Каталог правил сканеров

Все правила сканеров навыка (426 правил): что ловит, как исправить и где в `threats/` читать подробно. Ссылка `doc` у находки ведёт сюда: `rules.md#<id правила>`.

Файл собирает `scripts/gen_rules_md.py` из `--list-rules --json` сканеров и заголовков `threats/*.md`. Руками не править: после изменения правил или справочника пересобрать и проверить.

```bash
python scripts/gen_rules_md.py
python scripts/gen_rules_md.py --check
```

`--check` ничего не пишет и выходит с кодом 1, если файл устарел или у правила битая ссылка (id в `refs`, которого нет в `threats/`).

## Как читать

- Заголовок раздела: id правила, как в поле `rule` находки. В сводке `audit.py` за id в скобках стоит сканер: `csp-unsafe-inline (scan_live)`.
- Строка «Сканер, уровень»: кто выдаёт находку и её обычный уровень. У части правил уровень зависит от места и обстоятельств (база под git опаснее в публичной папке; уязвимость прод-зависимости с CRITICAL выше обычной): в отчёте стоит итоговый уровень находки.
- «Что ловит» и «Как исправить»: тексты самих сканеров, те же, что в отчёте.
- «Подробно»: пункты справочника `threats/` с причинами, способами поиска и примерами. Файлы большие: пункт искать по id (`SEC-04`), целиком не читать.
- Правило с одним id бывает у двух сканеров (CSP в коде и в ответе сайта): раздел один, в нём тексты обоих.

## Уровни

| Уровень | Что значит | Что делать |
|---|---|---|
| P0 | утечка или захват без условий: секрет в браузере или git, открытая база, чужие данные по id, вход без лимита, оплата без подписи | выкладывать нельзя; чинить первым; секрет ротировать |
| P1 | серьёзно при условии: XSS в админке, CSP с `unsafe-inline`, нет HSTS, порт dev-сервера наружу, секрет в unit-файле | исправить до следующего релиза или записать причину |
| P2 | ослабление защиты и гигиена | исправить, когда трогаешь это место; перечислить в отчёте |
| INFO | справка и «не проверено» | прочитать; «не проверено» объяснить автору |

## Подавление

Ложное срабатывание подавляется только с причиной.

- `scan_code` и `scan_deps`: комментарий `security-ok: <rule-id>: <причина>` на строке находки или строкой выше (`//`, `#`, `<!-- -->`). Без причины находка остаётся и добавляется INFO [suppress-no-reason](#suppress-no-reason). В JSON (package.json, lock-файлы) комментариев нет, такие находки `scan_deps` не подавляются.
- `scan_live` и `server_audit` подавления не знают: ложное срабатывание записывается в отчёт с причиной.

## Где лежат правила

| Сканер | Правила | Что проверяет |
|---|---|---|
| `scan_code` (`scripts/scan_code.py`) | `BUILTIN_RULES` в `scripts/scan_code.py`, правила кода в `data/code_rules.json` | исходники проекта: секреты в файлах и истории git, опасные файлы под git и в публичных папках, `.gitignore`, серверные секреты в клиентской сборке, правила кода (XSS, SQL, команды, TLS, CORS, JWT, редиректы, пути, next.config, Docker, compose, Actions, systemd, Caddy) |
| `scan_deps` (`scripts/scan_deps.py`) | `RULES` в `scripts/scan_deps.py` | зависимости: уязвимые и вредоносные версии, выдуманные и похожие на опечатку пакеты, скрипты установки, lock-файлы, Actions без SHA, образы без тега |
| `scan_live` (`scripts/scan_live.py`) | `RULES` и `file_refs` в `scripts/scan_live.py`, служебные файлы и порты в `data/live_probes.json` | живой сайт: TLS и срок сертификата, редирект на https, заголовки и CSP, куки, CORS, открытые служебные файлы, секреты и source maps в отдаваемом JS, смешанный контент, SRI, формы, раскрытие ошибок, открытый редирект, порты, SPF, DMARC, CAA, захват поддомена |
| `server_audit` (`scripts/server_audit_parse.py`) | `RULES_META` и `FIXES` в `scripts/server_audit_parse.py`, находки выдаёт `scripts/server_audit.sh` | сервер: вывод `server_audit.sh` (ОС и обновления, пользователи и ключи, sshd, fail2ban, порты, фаервол и Docker, службы, права на `.env` и базы, веб-корни, Caddy, сертификаты, бэкапы, cron), разобранный `server_audit_parse.py` |

Новое правило: добавить туда, указать `refs` (id пунктов `threats/`), пересобрать этот файл, прогнать `python tests/run_tests.py`.

## Оглавление

**[scan_code](#scan_code)**, 253 правила.

- P0 (26): [db-in-public-dir](#db-in-public-dir), [dump-in-public-dir](#dump-in-public-dir), [env-file-tracked](#env-file-tracked), [env-in-public-dir](#env-in-public-dir), [firebase-open-write](#firebase-open-write), [gha-prt-checkout-head](#gha-prt-checkout-head), [jwt-alg-none](#jwt-alg-none), [jwt-service-role](#jwt-service-role), [llm-dangerously-allow-browser](#llm-dangerously-allow-browser), [payment-signature-in-client](#payment-signature-in-client), [polyfill-io-script](#polyfill-io-script), [private-key-file-tracked](#private-key-file-tracked), [private-key-in-public-dir](#private-key-in-public-dir), [python-eval-input](#python-eval-input), [rc-token-tracked](#rc-token-tracked), [secret-file-not-ignored](#secret-file-not-ignored), [secret-in-client-bundle](#secret-in-client-bundle), [secret-in-code](#secret-in-code), [secret-in-git-history](#secret-in-git-history), [secret-in-public-env](#secret-in-public-env), [secret-in-public-file](#secret-in-public-file), [server-secret-in-client-bundle](#server-secret-in-client-bundle), [service-role-in-client](#service-role-in-client), [ssti-template-from-input](#ssti-template-from-input), [telegram-bot-api-in-client](#telegram-bot-api-in-client), [vcs-dir-in-public-dir](#vcs-dir-in-public-dir)
- P1 (123): [agent-skip-permissions-script](#agent-skip-permissions-script), [aiohttp-static-follow-symlinks](#aiohttp-static-follow-symlinks), [archive-extractall-no-filter](#archive-extractall-no-filter), [backup-file-tracked](#backup-file-tracked), [backup-in-public-dir](#backup-in-public-dir), [bot-admin-command-no-check](#bot-admin-command-no-check), [build-source-maps-enabled](#build-source-maps-enabled), [caddy-admin-exposed](#caddy-admin-exposed), [caddy-browse](#caddy-browse), [card-data-form](#card-data-form), [card-data-stored](#card-data-stored), [claude-config-tracked](#claude-config-tracked), [claude-dir-in-public-dir](#claude-dir-in-public-dir), [cmd-node-exec-template](#cmd-node-exec-template), [cmd-node-spawn-shell](#cmd-node-spawn-shell), [cmd-python-os-system](#cmd-python-os-system), [cmd-python-shell-true](#cmd-python-shell-true), [compose-db-port-public](#compose-db-port-public), [compose-host-access](#compose-host-access), [compose-privileged](#compose-privileged), [cors-fastapi-wildcard-credentials](#cors-fastapi-wildcard-credentials), [cors-flask-credentials-any-origin](#cors-flask-credentials-any-origin), [cors-reflect-origin-credentials](#cors-reflect-origin-credentials), [cors-wildcard-credentials](#cors-wildcard-credentials), [csp-unsafe-inline](#csp-unsafe-inline), [db-auth-disabled](#db-auth-disabled), [db-dump-tracked](#db-dump-tracked), [db-file-tracked](#db-file-tracked), [debug-django-true](#debug-django-true), [debug-flask-run](#debug-flask-run), [deserialize-pickle](#deserialize-pickle), [deserialize-yaml-load](#deserialize-yaml-load), [dev-server-in-prod](#dev-server-in-prod), [django-insecure-key](#django-insecure-key), [docker-run-dangerous](#docker-run-dangerous), [docker-socket-mount](#docker-socket-mount), [dockerfile-secret-env](#dockerfile-secret-env), [env-example-real-value](#env-example-real-value), [eval-js](#eval-js), [eval-new-function](#eval-new-function), [eval-settimeout-string](#eval-settimeout-string), [firewall-disabled](#firewall-disabled), [flasher-manifest-remote-path](#flasher-manifest-remote-path), [flasher-remote-manifest](#flasher-remote-manifest), [gha-artifact-sensitive](#gha-artifact-sensitive), [gha-echo-secret](#gha-echo-secret), [gha-permissions-write-all](#gha-permissions-write-all), [gha-pull-request-target](#gha-pull-request-target), [gha-script-injection](#gha-script-injection), [gha-ssh-deploy-root](#gha-ssh-deploy-root), [gitignore-missing](#gitignore-missing), [hidden-unicode-in-agent-rules](#hidden-unicode-in-agent-rules), [htpasswd-in-public-dir](#htpasswd-in-public-dir), [htpasswd-tracked](#htpasswd-tracked), [internal-doc-in-public-dir](#internal-doc-in-public-dir), [jwt-decode-without-verify](#jwt-decode-without-verify), [jwt-hardcoded-secret](#jwt-hardcoded-secret), [jwt-verify-signature-false](#jwt-verify-signature-false), [llm-output-exec](#llm-output-exec), [log-env-dump](#log-env-dump), [log-in-public-dir](#log-in-public-dir), [log-secret](#log-secret), [mcp-npx-unpinned](#mcp-npx-unpinned), [next-image-local-ip](#next-image-local-ip), [next-remote-patterns-wildcard](#next-remote-patterns-wildcard), [next-rewrite-dynamic-host](#next-rewrite-dynamic-host), [nginx-autoindex](#nginx-autoindex), [node-inspect-exposed](#node-inspect-exposed), [open-redirect](#open-redirect), [password-fast-hash](#password-fast-hash), [path-traversal-js](#path-traversal-js), [path-traversal-py](#path-traversal-py), [payment-confirm-from-client](#payment-confirm-from-client), [payment-status-on-return-page](#payment-status-on-return-page), [public-env-secret-name](#public-env-secret-name), [rc-file-in-public-dir](#rc-file-in-public-dir), [referrer-policy-unsafe](#referrer-policy-unsafe), [secret-env-fallback](#secret-env-fallback), [secret-generic-assignment](#secret-generic-assignment), [seed-default-credentials](#seed-default-credentials), [sentry-keeps-source-maps](#sentry-keeps-source-maps), [sharp-no-pixel-limit](#sharp-no-pixel-limit), [sql-grant-anon](#sql-grant-anon), [sql-in-public-dir](#sql-in-public-dir), [sql-knex-raw-template](#sql-knex-raw-template), [sql-python-format-concat](#sql-python-format-concat), [sql-python-fstring](#sql-python-fstring), [sql-python-percent](#sql-python-percent), [sql-sqlalchemy-text-fstring](#sql-sqlalchemy-text-fstring), [sql-string-concat](#sql-string-concat), [sql-template-injection](#sql-template-injection), [sqlite-async-transaction](#sqlite-async-transaction), [sshd-weak-config](#sshd-weak-config), [sshpass-password](#sshpass-password), [supabase-policy-true](#supabase-policy-true), [supabase-rls-disabled](#supabase-rls-disabled), [telegram-init-data-unsafe](#telegram-init-data-unsafe), [telegram-webhook-no-secret](#telegram-webhook-no-secret), [tfstate-tracked](#tfstate-tracked), [tls-node-env-reject](#tls-node-env-reject), [tls-python-unverified](#tls-python-unverified), [tls-reject-unauthorized](#tls-reject-unauthorized), [tls-verify-false](#tls-verify-false), [todo-security](#todo-security), [vm-run-code](#vm-run-code), [weak-hash-secret](#weak-hash-secret), [weak-random-js](#weak-random-js), [weak-random-py](#weak-random-py), [weak-secret-literal](#weak-secret-literal), [webroot-dangerous-file](#webroot-dangerous-file), [xss-astro-set-html](#xss-astro-set-html), [xss-dangerously-set-inner-html](#xss-dangerously-set-inner-html), [xss-document-write](#xss-document-write), [xss-inner-html](#xss-inner-html), [xss-insert-adjacent-html](#xss-insert-adjacent-html), [xss-jinja-safe](#xss-jinja-safe), [xss-markdown-it-html](#xss-markdown-it-html), [xss-marked-no-sanitize](#xss-marked-no-sanitize), [xss-markup-unsafe](#xss-markup-unsafe), [xss-outer-html](#xss-outer-html), [xss-svelte-html](#xss-svelte-html), [xss-template-autoescape-off](#xss-template-autoescape-off), [xss-vue-v-html](#xss-vue-v-html)
- P2 (96): [agent-autorun-config](#agent-autorun-config), [auth-bypass-flag](#auth-bypass-flag), [auth-user-enumeration](#auth-user-enumeration), [backup-unencrypted](#backup-unencrypted), [caddy-on-demand-no-ask](#caddy-on-demand-no-ask), [caddy-root-in-project-dir](#caddy-root-in-project-dir), [cdn-script-no-sri](#cdn-script-no-sri), [cdn-unpinned-version](#cdn-unpinned-version), [chmod-777](#chmod-777), [chmod-sensitive-world-readable](#chmod-sensitive-world-readable), [clickjacking-weak-config](#clickjacking-weak-config), [compose-network-host](#compose-network-host), [compose-port-all-interfaces](#compose-port-all-interfaces), [compose-port-long-syntax-public](#compose-port-long-syntax-public), [cookie-domain-all-subdomains](#cookie-domain-all-subdomains), [cookie-httponly-false](#cookie-httponly-false), [cookie-secure-false](#cookie-secure-false), [cookie-set-from-js](#cookie-set-from-js), [csp-nonce-hardcoded](#csp-nonce-hardcoded), [csp-script-src-broad](#csp-script-src-broad), [csp-unsafe-eval](#csp-unsafe-eval), [curl-pipe-shell](#curl-pipe-shell), [debug-code-in-response](#debug-code-in-response), [debug-fastapi](#debug-fastapi), [default-password-config](#default-password-config), [deserialize-marshal](#deserialize-marshal), [dev-server-exposed](#dev-server-exposed), [docker-run-port-all-interfaces](#docker-run-port-all-interfaces), [dockerfile-add-url](#dockerfile-add-url), [dockerfile-from-latest](#dockerfile-from-latest), [dockerfile-no-user](#dockerfile-no-user), [dockerfile-user-root](#dockerfile-user-root), [ds-store-in-public-dir](#ds-store-in-public-dir), [get-handler-changes-state](#get-handler-changes-state), [gha-unpinned-action](#gha-unpinned-action), [hmac-over-reparsed-json](#hmac-over-reparsed-json), [hsts-short-max-age](#hsts-short-max-age), [http-no-timeout](#http-no-timeout), [image-keeps-exif](#image-keeps-exif), [json-ld-unescaped](#json-ld-unescaped), [jwt-long-expiry](#jwt-long-expiry), [llm-dangerous-tool](#llm-dangerous-tool), [localstorage-token](#localstorage-token), [log-request-body](#log-request-body), [mass-assignment](#mass-assignment), [message-listener-no-origin](#message-listener-no-origin), [mixed-content-src](#mixed-content-src), [ml-pickle-model-load](#ml-pickle-model-load), [ml-trust-remote-code](#ml-trust-remote-code), [next-config-env-secret](#next-config-env-secret), [next-image-svg-allowed](#next-image-svg-allowed), [next-powered-by-header](#next-powered-by-header), [npm-install-in-ci](#npm-install-in-ci), [origin-weak-check](#origin-weak-check), [path-prefix-check](#path-prefix-check), [payment-update-not-idempotent](#payment-update-not-idempotent), [pillow-no-pixel-limit](#pillow-no-pixel-limit), [pip-dep-from-url](#pip-dep-from-url), [postmessage-wildcard](#postmessage-wildcard), [price-from-client](#price-from-client), [private-page-cached](#private-page-cached), [prototype-pollution-merge](#prototype-pollution-merge), [public-env-admin-path](#public-env-admin-path), [python-bind-all-interfaces](#python-bind-all-interfaces), [python-debug-logging](#python-debug-logging), [python-eval](#python-eval), [python-httpx-log-token](#python-httpx-log-token), [ratelimit-spoofable-ip](#ratelimit-spoofable-ip), [regexp-from-input](#regexp-from-input), [robokassa-test-mode-hardcoded](#robokassa-test-mode-hardcoded), [role-from-client](#role-from-client), [route-handler-no-auth](#route-handler-no-auth), [rsync-whole-project](#rsync-whole-project), [secret-env-empty-fallback](#secret-env-empty-fallback), [server-action-no-auth](#server-action-no-auth), [server-action-no-validation](#server-action-no-validation), [server-actions-allowed-origins-broad](#server-actions-allowed-origins-broad), [service-listens-all-interfaces](#service-listens-all-interfaces), [shell-echo-secret](#shell-echo-secret), [source-map-in-public-dir](#source-map-in-public-dir), [sqlite-copy-live](#sqlite-copy-live), [ssh-strict-host-key-off](#ssh-strict-host-key-off), [ssti-template-variable](#ssti-template-variable), [stack-trace-in-response](#stack-trace-in-response), [supabase-table-no-rls](#supabase-table-no-rls), [systemd-env-secret](#systemd-env-secret), [systemd-runs-as-root](#systemd-runs-as-root), [timing-unsafe-compare](#timing-unsafe-compare), [tls-skip-verify-config](#tls-skip-verify-config), [tls-warnings-disabled](#tls-warnings-disabled), [totp-wide-window](#totp-wide-window), [trusted-proxy-all](#trusted-proxy-all), [unbounded-page-size](#unbounded-page-size), [upload-into-public-dir](#upload-into-public-dir), [vector-search-no-owner-filter](#vector-search-no-owner-filter), [weak-token-source](#weak-token-source)
- INFO (8): [caddy-file-server-no-hide](#caddy-file-server-no-hide), [csv-export-formula](#csv-export-formula), [gha-self-hosted-runner](#gha-self-hosted-runner), [git-dir-in-webroot](#git-dir-in-webroot), [jwt-anon-key](#jwt-anon-key), [next-server-actions-body-limit](#next-server-actions-body-limit), [ratelimit-in-memory](#ratelimit-in-memory), [suppress-no-reason](#suppress-no-reason)

**[scan_deps](#scan_deps)**, 22 правила.

- P0 (1): [malicious-package](#malicious-package)
- P1 (6): [insecure-registry-url](#insecure-registry-url), [no-lockfile](#no-lockfile), [package-not-found](#package-not-found), [package-too-new](#package-too-new), [possible-typosquat](#possible-typosquat), [vulnerable-dependency](#vulnerable-dependency)
- P2 (14): [action-docker-unpinned](#action-docker-unpinned), [action-not-pinned](#action-not-pinned), [base-image-unpinned](#base-image-unpinned), [framework-outdated](#framework-outdated), [fresh-version](#fresh-version), [install-script](#install-script), [lockfile-out-of-sync](#lockfile-out-of-sync), [lockfile-untracked](#lockfile-untracked), [node-engine-outdated](#node-engine-outdated), [package-low-downloads](#package-low-downloads), [pip-extra-index-url](#pip-extra-index-url), [runtime-outdated](#runtime-outdated), [unpinned-deps](#unpinned-deps), [vulnerable-range](#vulnerable-range)
- INFO (1): [install-script-allowed](#install-script-allowed)

**[scan_live](#scan_live)**, 93 правила.

- P0 (16): [cert-expired](#cert-expired), [cert-hostname-mismatch](#cert-hostname-mismatch), [cors-reflect-credentials](#cors-reflect-credentials), [exposed-backup](#exposed-backup), [exposed-database](#exposed-database), [exposed-db-port](#exposed-db-port), [exposed-env-file](#exposed-env-file), [exposed-git-dir](#exposed-git-dir), [exposed-htpasswd](#exposed-htpasswd), [exposed-private-key](#exposed-private-key), [exposed-sql-dump](#exposed-sql-dump), [middleware-subrequest-bypass](#middleware-subrequest-bypass), [password-on-http](#password-on-http), [secret-in-served-js](#secret-in-served-js), [spf-plusall](#spf-plusall), [subdomain-takeover](#subdomain-takeover)
- P1 (39): [analytics-on-private-page](#analytics-on-private-page), [api-personal-data](#api-personal-data), [cert-expiring](#cert-expiring), [cert-untrusted](#cert-untrusted), [cookie-no-httponly](#cookie-no-httponly), [cookie-no-secure](#cookie-no-secure), [cookie-samesite-none-insecure](#cookie-samesite-none-insecure), [cors-null-origin](#cors-null-origin), [cors-wildcard-credentials](#cors-wildcard-credentials), [csp-unsafe-inline](#csp-unsafe-inline), [csp-wildcard-script](#csp-wildcard-script), [dir-listing](#dir-listing), [error-disclosure](#error-disclosure), [exposed-claude-config](#exposed-claude-config), [exposed-deploy-config](#exposed-deploy-config), [exposed-dev-port](#exposed-dev-port), [exposed-dsstore](#exposed-dsstore), [exposed-ftp-port](#exposed-ftp-port), [exposed-internal-doc](#exposed-internal-doc), [exposed-server-info](#exposed-server-info), [exposed-sftp-config](#exposed-sftp-config), [exposed-telnet-port](#exposed-telnet-port), [exposed-wpconfig](#exposed-wpconfig), [form-insecure-action](#form-insecure-action), [form-third-party](#form-third-party), [missing-sri](#missing-sri), [mixed-content](#mixed-content), [no-clickjacking-protection](#no-clickjacking-protection), [no-csp](#no-csp), [no-dmarc](#no-dmarc), [no-hsts](#no-hsts), [no-https](#no-https), [no-https-redirect](#no-https-redirect), [no-spf](#no-spf), [old-tls](#old-tls), [open-redirect](#open-redirect), [private-page-referrer](#private-page-referrer), [reflected-input](#reflected-input), [weak-tls-version](#weak-tls-version)
- P2 (26): [cookie-broad-domain](#cookie-broad-domain), [cookie-no-samesite](#cookie-no-samesite), [csp-no-base-uri](#csp-no-base-uri), [csp-no-object-src](#csp-no-object-src), [csp-report-only](#csp-report-only), [csp-unsafe-eval](#csp-unsafe-eval), [dmarc-none](#dmarc-none), [exposed-composer-json](#exposed-composer-json), [exposed-db-admin](#exposed-db-admin), [exposed-env-example](#exposed-env-example), [exposed-htaccess](#exposed-htaccess), [exposed-idea-config](#exposed-idea-config), [exposed-npmrc](#exposed-npmrc), [exposed-vcs-dir](#exposed-vcs-dir), [no-caa](#no-caa), [no-nosniff](#no-nosniff), [no-referrer-policy](#no-referrer-policy), [private-cacheable](#private-cacheable), [robots-admin-path](#robots-admin-path), [sitemap-private-page](#sitemap-private-page), [source-map-exposed](#source-map-exposed), [spf-softall](#spf-softall), [tma-frame-ancestors](#tma-frame-ancestors), [trace-enabled](#trace-enabled), [version-disclosure](#version-disclosure), [weak-hsts](#weak-hsts)
- INFO (12): [alt-https-port-open](#alt-https-port-open), [dnssec](#dnssec), [exposed-package-json](#exposed-package-json), [http-versions](#http-versions), [mail-info](#mail-info), [no-permissions-policy](#no-permissions-policy), [no-security-txt](#no-security-txt), [robots-disallow](#robots-disallow), [smtp-port-open](#smtp-port-open), [ssh-port-open](#ssh-port-open), [third-party-scripts](#third-party-scripts), [yandex-webvisor](#yandex-webvisor)

**[server_audit](#server_audit)**, 65 правил.

- P0 (9): [caddy-admin-public](#caddy-admin-public), [db-listens-public](#db-listens-public), [docker-api-public](#docker-api-public), [docker-db-port-public](#docker-db-port-public), [extra-uid0](#extra-uid0), [sensitive-in-webroot](#sensitive-in-webroot), [ssh-empty-passwords](#ssh-empty-passwords), [ssh-password-auth](#ssh-password-auth), [world-readable-secret](#world-readable-secret)
- P1 (21): [backup-stale](#backup-stale), [backup-world-readable](#backup-world-readable), [caddy-browse](#caddy-browse), [cron-pipe-to-shell](#cron-pipe-to-shell), [docker-bypasses-firewall](#docker-bypasses-firewall), [docker-privileged](#docker-privileged), [docker-sock-mounted](#docker-sock-mounted), [env-file-owner](#env-file-owner), [env-file-perms](#env-file-perms), [firewall-open](#firewall-open), [firewall-open-ipv6](#firewall-open-ipv6), [nginx-autoindex](#nginx-autoindex), [no-auto-updates](#no-auto-updates), [no-backups](#no-backups), [pending-security-updates](#pending-security-updates), [secret-in-unit](#secret-in-unit), [service-listens-public](#service-listens-public), [ssh-dss-key](#ssh-dss-key), [ssh-kbd-interactive](#ssh-kbd-interactive), [ssh-root-login](#ssh-root-login), [tls-cert-expiring](#tls-cert-expiring)
- P2 (14): [backup-unencrypted](#backup-unencrypted), [crowdsec-no-bouncer](#crowdsec-no-bouncer), [docker-port-public](#docker-port-public), [docker-root-user](#docker-root-user), [f2b-no-sshd-jail](#f2b-no-sshd-jail), [firewall-not-persistent](#firewall-not-persistent), [no-bruteforce-protection](#no-bruteforce-protection), [ntp-not-synced](#ntp-not-synced), [reboot-required](#reboot-required), [secret-in-cron](#secret-in-cron), [ssh-maxauthtries](#ssh-maxauthtries), [ssh-rsa-weak](#ssh-rsa-weak), [ssh-x11-forwarding](#ssh-x11-forwarding), [world-readable-xray-config](#world-readable-xray-config)
- INFO (21): [apparmor-disabled](#apparmor-disabled), [apt-lists-stale](#apt-lists-stale), [backup-local-only](#backup-local-only), [caddy-basicauth](#caddy-basicauth), [caddy-missing-headers](#caddy-missing-headers), [caddy-no-access-log](#caddy-no-access-log), [caddy-no-body-limit](#caddy-no-body-limit), [docker-host-network](#docker-host-network), [docker-image-latest](#docker-image-latest), [ip-forward-open](#ip-forward-open), [journald-volatile](#journald-volatile), [nginx-server-tokens](#nginx-server-tokens), [public-service-expected](#public-service-expected), [service-runs-as-root](#service-runs-as-root), [ssh-allowlist](#ssh-allowlist), [ssh-failed-logins](#ssh-failed-logins), [ssh-match-blocks](#ssh-match-blocks), [ssh-pubkey-disabled](#ssh-pubkey-disabled), [ssh-root-key-only](#ssh-root-key-only), [sudo-nopasswd](#sudo-nopasswd), [unprivileged-bpf](#unprivileged-bpf)

## scan_code

`scripts/scan_code.py`, 253 правила. Проверяет исходники проекта: секреты в файлах и истории git, опасные файлы под git и в публичных папках, `.gitignore`, серверные секреты в клиентской сборке, правила кода (XSS, SQL, команды, TLS, CORS, JWT, редиректы, пути, next.config, Docker, compose, Actions, systemd, Caddy).

### db-in-public-dir

Сканер `scan_code`, уровень P0.

**Что ловит:** база в отдаваемой папке.

**Как исправить:** Перенеси базу вне папки сайта: её можно скачать целиком.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### dump-in-public-dir

Сканер `scan_code`, уровень P0.

**Что ловит:** дамп базы в отдаваемой папке.

**Как исправить:** Убери дамп из папки сайта и храни бэкапы вне веб-корня.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### env-file-tracked

Сканер `scan_code`, уровень P0 (бывает P2).

**Что ловит:** .env под git (P2, если в нём только публичные значения).

**Как исправить:** git rm --cached <файл>, строка в .gitignore и смена всех ключей из файла (они уже в истории).

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-03 · .env закоммичен в git или лежит в истории)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)

### env-in-public-dir

Сканер `scan_code`, уровень P0 (бывает P1).

**Что ловит:** .env в папке, которую отдаёт сервер (P1 для .env.example).

**Как исправить:** Убери .env из папки сайта и смени ключи: файл скачивается по прямой ссылке.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### firebase-open-write

Сканер `scan_code`, уровень P0.

**Что ловит:** правила Firebase разрешают запись всем.

**Как исправить:** Разреши запись только владельцу: allow write: if request.auth != null && request.auth.uid == userId;.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа)

### gha-prt-checkout-head

Сканер `scan_code`, уровень P0.

**Что ловит:** pull_request_target выкачивает код из PR.

**Как исправить:** Не запускай код из чужого PR в pull_request_target: переключись на pull_request.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-14 · Опасные триггеры, подстановка данных в run и широкие права токена)
- [threats/05-infra.md](threats/05-infra.md) (INF-29 · GitHub Actions: pull_request_target, лишние права GITHUB_TOKEN, action по тегу)

### jwt-alg-none

Сканер `scan_code`, уровень P0.

**Что ловит:** JWT с алгоритмом none.

**Как исправить:** Разрешай только конкретный алгоритм (HS256, RS256), none позволяет подделать любой токен.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-17 · JWT: alg none, слабый секрет, хранение в localStorage)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)

### jwt-service-role

Сканер `scan_code`, уровень P0.

**Что ловит:** JWT с role или aud = service_role/admin в коде.

**Как исправить:** Ключ service_role обходит RLS: отзови его в Supabase (Settings, API) и держи только на сервере.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-17 · Публичная Supabase/БД без RLS, ключ в клиенте)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа)

### llm-dangerously-allow-browser

Сканер `scan_code`, уровень P0.

**Что ловит:** SDK LLM в браузере (dangerouslyAllowBrowser, anthropic-dangerous-direct-browser-access).

**Как исправить:** Ключ LLM уходит в браузер: убери dangerouslyAllowBrowser, вызывай API из серверного кода (route handler, server action, свой бэкенд), а ключ отзови и выпусти новый.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-02 · Ключ LLM-провайдера вызывается прямо из браузера)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-25 · Ключ LLM API на фронте и «публичные» ключи, которые стали секретными)

### payment-signature-in-client

Сканер `scan_code`, уровень P0.

**Что ловит:** подпись Robokassa (md5) считается в браузере.

**Как исправить:** Пароль магазина лежит в JS, и покупатель подпишет любую сумму: считай SignatureValue на сервере, а пароли держи только в серверном окружении.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-09 · Подпись платежа на клиенте, пароли магазина в бандле, тестовый режим в проде)

### polyfill-io-script

Сканер `scan_code`, уровень P0.

**Что ловит:** скрипт с polyfill.io или связанных CDN (вредоносные в 2024).

**Как исправить:** Эти домены раздавали вредоносный код: убери скрипт (современным браузерам полифилы не нужны) или возьми копию с cdnjs.cloudflare.com.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-11 · Скрипты с чужого CDN без SRI и с плавающей версией)
- [threats/04-browser.md](threats/04-browser.md) (BR-22 · Скрипты с CDN без SRI и без точной версии)

### private-key-file-tracked

Сканер `scan_code`, уровень P0.

**Что ловит:** приватный ключ под git (\*.pem с PRIVATE KEY, \*.key, id_rsa, \*.p12, \*.pfx).

**Как исправить:** Убери ключ из git (git rm --cached), добавь в .gitignore и выпусти новый.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-04 · Захардкоженный ключ известного сервиса в исходнике)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)

### private-key-in-public-dir

Сканер `scan_code`, уровень P0.

**Что ловит:** приватный ключ в отдаваемой папке.

**Как исправить:** Убери ключ из папки сайта и выпусти новый.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### python-eval-input

Сканер `scan_code`, уровень P0.

**Что ловит:** eval/exec над вводом пользователя в Python.

**Как исправить:** Никогда не выполняй ввод как код: используй ast.literal_eval или json.loads.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-23 · eval, new Function, vm с пользовательским вводом)

### rc-token-tracked

Сканер `scan_code`, уровень P0.

**Что ловит:** .npmrc, .pypirc, .netrc с токеном под git.

**Как исправить:** Убери файл из git, отзови токен реестра и передавай его через переменную окружения (${NPM_TOKEN}).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-16 · Токены реестров и GitHub в репозитории)

### secret-file-not-ignored

Сканер `scan_code`, уровень P0 (бывает P2).

**Что ловит:** .env, база, ключ или дамп на диске не в .gitignore (git add . отправит его в репозиторий).

**Как исправить:** Добавь файл в .gitignore до ближайшего коммита.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-03 · .env закоммичен в git или лежит в истории)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)

### secret-in-client-bundle

Сканер `scan_code`, уровень P0 (бывает P1 или P2).

**Что ловит:** ключ в клиентской сборке (.next/static, dist, out, build).

**Как исправить:** Отзови ключ и перенеси вызов API на сервер (route handler, server action).

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-01 · Секрет в клиентском бандле через публичный префикс)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-02 · Ключ LLM-провайдера вызывается прямо из браузера)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-05 · Токен Telegram-бота во фронтенде или в Mini App)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-25 · Ключ LLM API на фронте и «публичные» ключи, которые стали секретными)

### secret-in-code

Сканер `scan_code`, уровень P0 (бывает P1 или P2).

**Что ловит:** ключ или пароль в исходнике под git (или в файле, который уйдёт в коммит).

**Как исправить:** Удали ключ из кода, отзови его в кабинете сервиса и выпусти новый; храни в .env (в .gitignore) или в секретах хостинга.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-04 · Захардкоженный ключ известного сервиса в исходнике)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-05 · Токен Telegram-бота во фронтенде или в Mini App)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-12 · Секрет в CSR-компоненте, серверные данные утекают на клиент)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-20 · Секрет в README, DEPLOY.md, SERVER.md, скриншотах репозитория)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)
- [threats/06-supply.md](threats/06-supply.md) (SUP-16 · Токены реестров и GitHub в репозитории)

### secret-in-git-history

Сканер `scan_code`, уровень P0 (бывает P1).

**Что ловит:** ключ в истории git (удалён из файлов, но остался в коммитах).

**Как исправить:** Отзови ключ и выпусти новый: удаление файла не помогает, историю чистят git filter-repo, но отзыв обязателен.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-03 · .env закоммичен в git или лежит в истории)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-04 · Захардкоженный ключ известного сервиса в исходнике)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)

### secret-in-public-env

Сканер `scan_code`, уровень P0 (бывает P1 или INFO).

**Что ловит:** NEXT_PUBLIC\_, VITE\_, PUBLIC\_ переменная со значением-секретом (по формату ключа).

**Как исправить:** Убери публичный префикс, перенеси вызов на сервер и смени ключ.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-01 · Секрет в клиентском бандле через публичный префикс)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-25 · Ключ LLM API на фронте и «публичные» ключи, которые стали секретными)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-09 · Подпись платежа на клиенте, пароли магазина в бандле, тестовый режим в проде)

### secret-in-public-file

Сканер `scan_code`, уровень P0 (бывает P1 или P2).

**Что ловит:** ключ в папке, которую отдаёт сервер (public, static).

**Как исправить:** Убери ключ из папки, которую отдаёт сервер, отзови его и выпусти новый.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-04 · Захардкоженный ключ известного сервиса в исходнике)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### server-secret-in-client-bundle

Сканер `scan_code`, уровень P0.

**Что ловит:** значение серверной переменной из .env найдено в клиентской сборке.

**Как исправить:** Отзови секрет, убери его из клиентского кода и next.config env, вызывай API только на сервере.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-01 · Секрет в клиентском бандле через публичный префикс)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-18 · Секрет через next.config env, снапшот сборки)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)

### service-role-in-client

Сканер `scan_code`, уровень P0.

**Что ловит:** ключ service_role в клиентском компоненте.

**Как исправить:** Ключ service_role используй только в серверном коде (route handler, server action, import 'server-only').

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-17 · Публичная Supabase/БД без RLS, ключ в клиенте)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа)

### ssti-template-from-input

Сканер `scan_code`, уровень P0.

**Что ловит:** render_template_string, from_string или Template из f-строки, склейки или запроса.

**Как исправить:** Строка из запроса или f-строка как шаблон Jinja2 даёт выполнение кода на сервере: рендери постоянный шаблон и передавай данные переменными (render_template("x.html", name=name)).

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-24 · SSTI: render_template_string и Template из ввода)

### telegram-bot-api-in-client

Сканер `scan_code`, уровень P0.

**Что ловит:** запрос к api.telegram.org/bot из кода в браузере (токен бота уходит клиенту).

**Как исправить:** Запрос к Bot API из браузера раскрывает токен бота: перенеси отправку на сервер (route handler, функция), а токен отзови через @BotFather (/revoke).

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-05 · Токен Telegram-бота во фронтенде или в Mini App)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-06 · Заявки с ПДн пересылаются в Telegram-чат)
- [threats/04-browser.md](threats/04-browser.md) (BR-20 · Секреты в клиентском коде: NEXT_PUBLIC_, PUBLIC_ и токен бота в статичном сайте)

### vcs-dir-in-public-dir

Сканер `scan_code`, уровень P0 (бывает P1).

**Что ловит:** .git в отдаваемой папке (P1 в dist, out, build).

**Как исправить:** Убери папку репозитория из веб-корня или закрой её на сервере (nginx: location ~ /\\.git { deny all; }).

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### agent-skip-permissions-script

Сканер `scan_code`, уровень P1.

**Что ловит:** агент запускается без подтверждений (--dangerously-skip-permissions).

**Как исправить:** Одна prompt-injection в файле или ответе сайта даёт агенту удалить прод и бэкапы: не запускай так на сервере и с доступом к боевым ключам.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-19 · Агент с доступом к продовому серверу и базе, автономный режим)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-04 · ИИ-агент или приложение могут удалить прод и все копии)

### aiohttp-static-follow-symlinks

Сканер `scan_code`, уровень P1.

**Что ловит:** aiohttp static с follow_symlinks=True.

**Как исправить:** Статика с follow_symlinks отдаёт файлы вне папки (CVE-2024-23334 в старых aiohttp): убери флаг или раздавай статику через Caddy.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-15 · Path traversal при раздаче и сохранении файлов)

### archive-extractall-no-filter

Сканер `scan_code`, уровень P1.

**Что ловит:** tarfile.extractall без filter (zip slip, запись вне папки).

**Как исправить:** tarfile.extractall без filter пропускает ../ и симлинки из архива: передай filter="data" (Python 3.12+) или проверяй путь каждого члена архива.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-16 · Zip slip и распаковка архивов)

### backup-file-tracked

Сканер `scan_code`, уровень P1.

**Что ловит:** бэкап под git (\*.bak, \*.backup, \*.old).

**Как исправить:** Убери бэкап из git и добавь \*.bak, \*.backup, \*.old в .gitignore.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)

### backup-in-public-dir

Сканер `scan_code`, уровень P1.

**Что ловит:** бэкап или архив исходников в отдаваемой папке.

**Как исправить:** Убери бэкапы и архивы исходников из папки сайта.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### bot-admin-command-no-check

Сканер `scan_code`, уровень P1.

**Что ловит:** админская команда бота без фильтра по id админа.

**Как исправить:** Админская команда доступна всем, кто её напишет: добавь фильтр по id админа (F.from_user.id.in\_(ADMIN_IDS), filters.User(...)) на команду или на весь роутер, и на callback_query тоже.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-04 · Заглушки авторизации, TODO и «временные» обходы)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-22 · aiogram/FastAPI: проверка админа не на том фильтре или только на UI)

### build-source-maps-enabled

Сканер `scan_code`, уровень P1.

**Что ловит:** source maps включены в продакшен-сборке.

**Как исправить:** Выключи source maps в продакшен-сборке (productionBrowserSourceMaps: false, build.sourcemap: false) или загружай их в Sentry и удаляй из папки сборки: иначе исходники и комментарии читаются в браузере.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-06 · Source maps в проде выкладывают исходники и секреты)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/04-browser.md](threats/04-browser.md) (BR-13 · Раскрытие версий и исходников: X-Powered-By, Server, source maps, адрес админки в бандле)

### caddy-admin-exposed

Сканер `scan_code`, уровень P1.

**Что ловит:** Admin API Caddy на внешнем адресе.

**Как исправить:** Через Admin API переписывают конфиг сервера (свой прокси, чтение файлов): держи admin localhost:2019 или admin off, порт 2019 не публикуй.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-16 · Admin API Caddy доступен локальным процессам, контейнерам или всему интернету)

### caddy-browse

Сканеры: `scan_code` (P1), `server_audit` (P1).

**Что ловит:**

- `scan_code`: Caddy показывает список файлов (browse).
- `server_audit`: В Caddy включён листинг каталогов (browse).

**Как исправить:**

- `scan_code`: Убери browse из file_server, иначе любой видит все файлы папки.
- `server_audit`: Убери browse у file_server, если листинг каталогов не нужен намеренно.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-17 · file_server с browse и корнем шире нужного)

### card-data-form

Сканер `scan_code`, уровень P1.

**Что ловит:** поля номера карты или CVC на своём сайте.

**Как исправить:** Любая XSS или подменённый скрипт уносит номера карт, а сайт попадает под PCI DSS: принимай оплату на странице платёжки (Robokassa, ЮKassa) или в её iframe.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-20 · Данные карт на своём сайте и сырые платёжные вебхуки)

### card-data-stored

Сканер `scan_code`, уровень P1.

**Что ловит:** колонка для номера карты или CVC в базе.

**Как исправить:** Хранить CVC запрещено PCI DSS, а номер карты делает базу мишенью: храни только токен платёжки и последние 4 цифры.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-20 · Данные карт на своём сайте и сырые платёжные вебхуки)

### claude-config-tracked

Сканер `scan_code`, уровень P1 (бывает P2).

**Что ловит:** .claude/settings.local.json или .mcp.json с токенами под git (P2: .mcp.json без токенов).

**Как исправить:** Держи локальные настройки агента вне git, токены MCP передавай через ${VAR}; если токен уже в файле, смени его.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-15 · Секрет в .claude, .mcp.json и settings.local.json)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-22 · MCP-серверы, навыки и расширения: широкие токены, чужой код, скрытые инструкции)

### claude-dir-in-public-dir

Сканер `scan_code`, уровень P1.

**Что ловит:** .claude в отдаваемой папке.

**Как исправить:** Убери .claude из папки сайта: там настройки и разрешения агента.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-15 · Секрет в .claude, .mcp.json и settings.local.json)

### cmd-node-exec-template

Сканер `scan_code`, уровень P1.

**Что ловит:** child_process.exec со склейкой строки.

**Как исправить:** Используй execFile/spawn с массивом аргументов без shell.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-11 · Командные инъекции: child_process exec и shell=True)
- [threats/03-injection.md](threats/03-injection.md) (INJ-12 · ffmpeg и медиаинструменты: имена файлов, HLS SSRF/LFI)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)

### cmd-node-spawn-shell

Сканер `scan_code`, уровень P1.

**Что ловит:** spawn/execFile с shell: true.

**Как исправить:** Убери shell: true и передавай аргументы массивом.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-11 · Командные инъекции: child_process exec и shell=True)

### cmd-python-os-system

Сканер `scan_code`, уровень P1.

**Что ловит:** os.system/os.popen с переменной.

**Как исправить:** Замени на subprocess.run(\[...]) со списком аргументов без оболочки.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-11 · Командные инъекции: child_process exec и shell=True)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)

### cmd-python-shell-true

Сканер `scan_code`, уровень P1.

**Что ловит:** subprocess с shell=True.

**Как исправить:** Передавай команду списком без shell=True: subprocess.run(\["prog", arg]).

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-11 · Командные инъекции: child_process exec и shell=True)
- [threats/03-injection.md](threats/03-injection.md) (INJ-12 · ffmpeg и медиаинструменты: имена файлов, HLS SSRF/LFI)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)

### compose-db-port-public

Сканер `scan_code`, уровень P1.

**Что ловит:** порт базы, Ollama или Docker API опубликован на все интерфейсы.

**Как исправить:** Публикуй порт базы только на localhost: "127.0.0.1:5432:5432" или убери ports совсем.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/05-infra.md](threats/05-infra.md) (INF-08 · Опубликованный порт Docker обходит фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-16 · Admin API Caddy доступен локальным процессам, контейнерам или всему интернету)

### compose-host-access

Сканер `scan_code`, уровень P1.

**Что ловит:** контейнер с pid/ipc хоста или смонтированным корнем, /etc, /root.

**Как исправить:** Контейнер видит процессы хоста или его диск, это почти root на сервере: убери pid/ipc: host и монтируй только нужные папки, лучше только для чтения (:ro).

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста)

### compose-privileged

Сканер `scan_code`, уровень P1.

**Что ловит:** privileged: true в docker-compose.

**Как исправить:** Убери privileged: true, дай только нужные cap_add.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста)

### cors-fastapi-wildcard-credentials

Сканер `scan_code`, уровень P1.

**Что ловит:** allow_origins=\["\*"] вместе с allow_credentials=True.

**Как исправить:** Перечисли домены в allow_origins, если allow_credentials=True.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-11 · CORS для всех и отражение Origin)
- [threats/04-browser.md](threats/04-browser.md) (BR-18 · CORS: ACAO * вместе с credentials, отражение Origin, null)

### cors-flask-credentials-any-origin

Сканер `scan_code`, уровень P1.

**Что ловит:** Flask-CORS: supports_credentials без списка доменов.

**Как исправить:** Передай origins=\["https://site.ru"] вместе с supports_credentials=True.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-11 · CORS для всех и отражение Origin)
- [threats/04-browser.md](threats/04-browser.md) (BR-18 · CORS: ACAO * вместе с credentials, отражение Origin, null)

### cors-reflect-origin-credentials

Сканер `scan_code`, уровень P1.

**Что ловит:** CORS отражает любой Origin с credentials.

**Как исправить:** Задай список разрешённых доменов: cors({ origin: \['https://site.ru'], credentials: true }).

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-11 · CORS для всех и отражение Origin)
- [threats/04-browser.md](threats/04-browser.md) (BR-18 · CORS: ACAO * вместе с credentials, отражение Origin, null)

### cors-wildcard-credentials

Сканеры: `scan_code` (P1), `scan_live` (P1).

**Что ловит:**

- `scan_code`: Access-Control-Allow-Origin \* вместе с credentials.
- `scan_live`: CORS: ACAO=\* при credentials=true.

**Как исправить:**

- `scan_code`: Укажи конкретные домены в Allow-Origin, если нужны куки или авторизация.
- `scan_live`: не сочетай Access-Control-Allow-Origin: \* с credentials.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-11 · CORS для всех и отражение Origin)
- [threats/04-browser.md](threats/04-browser.md) (BR-18 · CORS: ACAO * вместе с credentials, отражение Origin, null)

### csp-unsafe-inline

Сканеры: `scan_code` (P1), `scan_live` (P1).

**Что ловит:**

- `scan_code`: script-src с 'unsafe-inline' без nonce.
- `scan_live`: CSP: script-src с 'unsafe-inline' без nonce/hash.

**Как исправить:**

- `scan_code`: Замени 'unsafe-inline' на nonce или хэши скриптов, иначе CSP не защищает от XSS.
- `scan_live`: используй nonce вместо 'unsafe-inline' в script-src.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/04-browser.md](threats/04-browser.md) (BR-01 · 'unsafe-inline' в script-src без nonce или хэша)
- [threats/03-injection.md](threats/03-injection.md) (INJ-02 · dangerouslySetInnerHTML / innerHTML с недоверенными данными)
- [threats/03-injection.md](threats/03-injection.md) (INJ-33 · CSP с 'unsafe-inline' в script-src не защищает от XSS)

### db-auth-disabled

Сканер `scan_code`, уровень P1.

**Что ловит:** Postgres с trust, Redis с protected-mode no, пустой пароль базы.

**Как исправить:** Любой контейнер или процесс, а при открытом порте и интернет, читает и меняет данные: задай пароль (POSTGRES_PASSWORD, requirepass) и убери trust и protected-mode no.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-09 · Postgres с trust и Redis без пароля)

### db-dump-tracked

Сканер `scan_code`, уровень P1 (бывает P0).

**Что ловит:** дамп базы под git (\*.sql с данными, \*.dump); P0 в публичной папке.

**Как исправить:** Убери дамп из git и храни бэкапы вне репозитория, зашифрованными.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)

### db-file-tracked

Сканер `scan_code`, уровень P1 (бывает P0).

**Что ловит:** файл базы под git (\*.sqlite, \*.db, \*.db-wal); P0 в публичной папке.

**Как исправить:** Убери базу из git (git rm --cached), добавь \*.db и \*.sqlite в .gitignore; данные людей в ней считай утёкшими.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)

### debug-django-true

Сканер `scan_code`, уровень P1.

**Что ловит:** DEBUG = True в настройках.

**Как исправить:** Бери DEBUG из окружения: DEBUG = os.environ.get("DEBUG") == "1", на сервере 0.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)
- [threats/04-browser.md](threats/04-browser.md) (BR-28 · Стектрейсы на страницах ошибок, dev-режим на сервере, текст исключения в ответе)

### debug-flask-run

Сканер `scan_code`, уровень P1.

**Что ловит:** app.run(debug=True).

**Как исправить:** Убери debug=True: отладчик Werkzeug даёт выполнить код на сервере.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)
- [threats/04-browser.md](threats/04-browser.md) (BR-28 · Стектрейсы на страницах ошибок, dev-режим на сервере, текст исключения в ответе)

### deserialize-pickle

Сканер `scan_code`, уровень P1.

**Что ловит:** pickle/dill/cloudpickle.load(s), jsonpickle.decode.

**Как исправить:** Не распаковывай pickle из чужих данных: это выполнение кода, используй json.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-22 · Небезопасная десериализация: pickle, yaml.load)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-29 · Цепочка поставок моделей: pickle, trust_remote_code, непроверенные веса)

### deserialize-yaml-load

Сканер `scan_code`, уровень P1.

**Что ловит:** yaml.load без SafeLoader.

**Как исправить:** Используй yaml.safe_load() или Loader=yaml.SafeLoader.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-22 · Небезопасная десериализация: pickle, yaml.load)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-29 · Цепочка поставок моделей: pickle, trust_remote_code, непроверенные веса)

### dev-server-in-prod

Сканер `scan_code`, уровень P1.

**Что ловит:** на сервере запускается dev-сервер (next dev, vite, NODE_ENV=development).

**Как исправить:** Dev-сервер отдаёт исходники, оверлей со стеком ошибок и работает в разы медленнее: собирай проект (next build) и запускай next start или node server.js.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-28 · Стектрейсы на страницах ошибок, dev-режим на сервере, текст исключения в ответе)

### django-insecure-key

Сканер `scan_code`, уровень P1.

**Что ловит:** SECRET_KEY django-insecure в коде.

**Как исправить:** Сгенерируй новый SECRET_KEY и бери его из переменной окружения.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-21 · Дефолтный или предсказуемый секрет подписи и сессий)

### docker-run-dangerous

Сканер `scan_code`, уровень P1.

**Что ловит:** docker run с --privileged или сокетом Docker.

**Как исправить:** Контейнер получает root на хосте: убери флаг, выдавай только нужные --cap-add и тома.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)
- [threats/05-infra.md](threats/05-infra.md) (INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста)

### docker-socket-mount

Сканер `scan_code`, уровень P1.

**Что ловит:** в контейнер проброшен docker.sock.

**Как исправить:** Не пробрасывай docker.sock: это root на хосте для любого, кто взломал контейнер.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста)

### dockerfile-secret-env

Сканер `scan_code`, уровень P1.

**Что ловит:** ENV/ARG с секретом в Dockerfile.

**Как исправить:** Секреты в ENV/ARG остаются в слоях образа: передавай их при запуске (env_file) или через RUN --mount=type=secret.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-08 · Секреты в Docker-образе и его слоях)

### env-example-real-value

Сканер `scan_code`, уровень P1 (бывает P0).

**Что ловит:** настоящее значение в .env.example (P0, если это ключ известного формата).

**Как исправить:** Замени значение в примере на заглушку (your-key-here); если ключ настоящий, отзови его.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-07 · .env.example с настоящими значениями)

### eval-js

Сканер `scan_code`, уровень P1.

**Что ловит:** eval() в JS.

**Как исправить:** Убери eval: разбирай данные через JSON.parse, логику пиши обычным кодом.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-23 · eval, new Function, vm с пользовательским вводом)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-24 · Вывод модели идёт в HTML, markdown, SQL или shell без обработки)

### eval-new-function

Сканер `scan_code`, уровень P1.

**Что ловит:** new Function() в JS.

**Как исправить:** Убери new Function: это тот же eval, пиши функцию обычным кодом.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-23 · eval, new Function, vm с пользовательским вводом)

### eval-settimeout-string

Сканер `scan_code`, уровень P1.

**Что ловит:** setTimeout/setInterval со строкой.

**Как исправить:** Передавай функцию, а не строку: setTimeout(() => work(), 100).

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-23 · eval, new Function, vm с пользовательским вводом)

### firewall-disabled

Сканер `scan_code`, уровень P1.

**Что ловит:** скрипт выключает фаервол, fail2ban или SELinux.

**Как исправить:** Все порты сервера открываются наружу: открывай нужный порт правилом (ufw allow 443/tcp), а не выключай защиту.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-04 · Фаервол закрыт для IPv4, а IPv6 открыт)

### flasher-manifest-remote-path

Сканер `scan_code`, уровень P1.

**Что ловит:** часть прошивки веб-прошивальщика грузится с чужого хоста.

**Как исправить:** Кто контролирует этот адрес, прошьёт свой код в устройства пользователей: клади .bin рядом с сайтом и отдавай со своего домена.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-12 · Веб-прошивальщик: прошивка и manifest.json с чужих хостов)
- [threats/04-browser.md](threats/04-browser.md) (BR-24 · Прошивальщик ESP32 через Web Serial: подмена manifest.json и бинарников)

### flasher-remote-manifest

Сканер `scan_code`, уровень P1.

**Что ловит:** прошивальщик берёт manifest с чужого адреса или прошивку из releases/latest.

**Как исправить:** Подменённый manifest или «последний» релиз прошьётся в устройства пользователей: держи manifest и .bin на своём домене с точной версией в имени.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-24 · Прошивальщик ESP32 через Web Serial: подмена manifest.json и бинарников)
- [threats/06-supply.md](threats/06-supply.md) (SUP-12 · Веб-прошивальщик: прошивка и manifest.json с чужих хостов)

### gha-artifact-sensitive

Сканер `scan_code`, уровень P1.

**Что ловит:** артефакт workflow с базой, логами или .env.

**Как исправить:** Артефакт скачивает любой, кто видит репозиторий: не выгружай базы, логи и .env или шифруй их.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)

### gha-echo-secret

Сканер `scan_code`, уровень P1.

**Что ловит:** секрет печатается в лог Actions.

**Как исправить:** Не печатай секреты: передавай их через env: и используй в команде без echo.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-13 · Секреты печатаются в логах GitHub Actions)

### gha-permissions-write-all

Сканер `scan_code`, уровень P1.

**Что ловит:** permissions: write-all.

**Как исправить:** Выдай минимальные права: permissions: contents: read.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-14 · Опасные триггеры, подстановка данных в run и широкие права токена)
- [threats/05-infra.md](threats/05-infra.md) (INF-29 · GitHub Actions: pull_request_target, лишние права GITHUB_TOKEN, action по тегу)

### gha-pull-request-target

Сканер `scan_code`, уровень P1.

**Что ловит:** workflow на pull_request_target.

**Как исправить:** Используй pull_request; pull_request_target даёт чужому PR секреты и права на запись.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-14 · Опасные триггеры, подстановка данных в run и широкие права токена)
- [threats/05-infra.md](threats/05-infra.md) (INF-29 · GitHub Actions: pull_request_target, лишние права GITHUB_TOKEN, action по тегу)

### gha-script-injection

Сканер `scan_code`, уровень P1.

**Что ловит:** данные из PR или issue подставляются в run.

**Как исправить:** Передай значение через env: TITLE: ${{ ... }} и используй "$TITLE" в команде.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-14 · Опасные триггеры, подстановка данных в run и широкие права токена)
- [threats/05-infra.md](threats/05-infra.md) (INF-29 · GitHub Actions: pull_request_target, лишние права GITHUB_TOKEN, action по тегу)

### gha-ssh-deploy-root

Сканер `scan_code`, уровень P1.

**Что ловит:** деплой из GitHub Actions под root.

**Как исправить:** Утечка ключа из CI даёт полный доступ к серверу: заведи пользователя deploy с правами только на папку сайта и перезапуск сервиса.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-15 · Деплой на VPS из Actions под root)
- [threats/05-infra.md](threats/05-infra.md) (INF-28 · Деплой с GitHub на сервер: ключ root в секретах, deploy key с записью, нет защиты ветки)

### gitignore-missing

Сканер `scan_code`, уровень P1.

**Что ловит:** в git-репозитории нет .gitignore.

**Как исправить:** Создай .gitignore: .env\*, !.env.example, \*.db, \*.sqlite, \*.pem, \*.key, node_modules, .next, dist.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-03 · .env закоммичен в git или лежит в истории)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)

### hidden-unicode-in-agent-rules

Сканер `scan_code`, уровень P1.

**Что ловит:** невидимые символы Unicode в инструкциях для агента (CLAUDE.md, AGENTS.md, .cursorrules).

**Как исправить:** Невидимыми символами прячут команды для нейросети: открой файл в редакторе с показом скрытых символов и удали их.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-23 · Скрытые инструкции в CLAUDE.md, .cursorrules, SKILL.md)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-22 · MCP-серверы, навыки и расширения: широкие токены, чужой код, скрытые инструкции)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-21 · Prompt injection в агента разработки через чужой контент и конфиги репозитория)

### htpasswd-in-public-dir

Сканер `scan_code`, уровень P1.

**Что ловит:** .htpasswd в отдаваемой папке.

**Как исправить:** Держи .htpasswd вне веб-корня.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)

### htpasswd-tracked

Сканер `scan_code`, уровень P1.

**Что ловит:** .htpasswd под git (хэши паролей).

**Как исправить:** Убери .htpasswd из git и смени пароли: хэши подбираются офлайн.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-03 · .env закоммичен в git или лежит в истории)
- [threats/05-infra.md](threats/05-infra.md) (INF-30 · Публичные репозитории: секреты в истории, выключенный secret scanning, self-hosted runner)

### internal-doc-in-public-dir

Сканер `scan_code`, уровень P1.

**Что ловит:** служебные заметки (CLAUDE.md, SERVER.md, DEPLOY.md) в отдаваемой папке.

**Как исправить:** Убери служебные заметки из папки сайта: там адреса, пути и порядок деплоя.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-20 · Секрет в README, DEPLOY.md, SERVER.md, скриншотах репозитория)

### jwt-decode-without-verify

Сканер `scan_code`, уровень P1.

**Что ловит:** jwt.decode без jwt.verify в файле.

**Как исправить:** Для проверки прав используй jwt.verify(token, key, { algorithms: \['HS256'] }), decode не проверяет подпись.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-17 · JWT: alg none, слабый секрет, хранение в localStorage)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)

### jwt-hardcoded-secret

Сканер `scan_code`, уровень P1.

**Что ловит:** секрет JWT строкой в коде.

**Как исправить:** Бери секрет JWT из переменной окружения и смени текущий: он уже в коде.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-17 · JWT: alg none, слабый секрет, хранение в localStorage)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-21 · Дефолтный или предсказуемый секрет подписи и сессий)

### jwt-verify-signature-false

Сканер `scan_code`, уровень P1.

**Что ловит:** verify_signature: False.

**Как исправить:** Не выключай проверку подписи JWT: передай ключ и algorithms.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-17 · JWT: alg none, слабый секрет, хранение в localStorage)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)

### llm-output-exec

Сканер `scan_code`, уровень P1.

**Что ловит:** ответ модели исполняется как код, SQL или команда.

**Как исправить:** Prompt injection в любом тексте даёт выполнение на сервере: разбирай ответ в структуру, сверяй со списком разрешённых действий и параметризуй SQL.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-30 · LLM-вывод как команда: SQL/exec/инструменты в ассистенте)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-24 · Вывод модели идёт в HTML, markdown, SQL или shell без обработки)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-23 · Prompt injection и чрезмерные полномочия инструментов)

### log-env-dump

Сканер `scan_code`, уровень P1.

**Что ловит:** в лог печатается всё окружение или секретная переменная.

**Как исправить:** Печать окружения или ключа в лог раскрывает секреты в journald, docker logs и на записи экрана: логируй только наличие переменной (Boolean(process.env.X)).

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-09 · Секрет в логах приложения и токен бота в URL httpx)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)

### log-in-public-dir

Сканер `scan_code`, уровень P1.

**Что ловит:** лог в отдаваемой папке.

**Как исправить:** Убери логи из папки сайта: в них адреса, токены и данные пользователей.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-01 · Коды входа, токены и ссылки входа в журналах сервера)

### log-secret

Сканер `scan_code`, уровень P1.

**Что ловит:** в лог пишется пароль, код или токен.

**Как исправить:** Не пиши в лог пароли, коды и токены: логируй факт события или mask().

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-01 · Коды входа, токены и ссылки входа в журналах сервера)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-03 · Секреты, коды и персональные данные в логах)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-09 · Секрет в логах приложения и токен бота в URL httpx)

### mcp-npx-unpinned

Сканер `scan_code`, уровень P1.

**Что ловит:** MCP-сервер через npx -y или uvx без точной версии.

**Как исправить:** Без версии скачивается свежая сборка при каждом запуске, и захват пакета даёт код на твоём компьютере с твоими токенами: закрепи точную версию (pkg@1.2.3, pkg==1.2.3).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-24 · MCP-серверы без закреплённой версии и от неизвестных авторов)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-22 · MCP-серверы, навыки и расширения: широкие токены, чужой код, скрытые инструкции)

### next-image-local-ip

Сканер `scan_code`, уровень P1.

**Что ловит:** оптимизатор картинок Next.js ходит на локальные адреса (dangerouslyAllowLocalIP).

**Как исправить:** Оптимизатор картинок идёт на 127.0.0.1 и внутренние адреса (SSRF): убери dangerouslyAllowLocalIP.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-14 · next/image remotePatterns со звёздочкой (SSRF/утечка))
- [threats/03-injection.md](threats/03-injection.md) (INJ-06 · SVG со скриптом при загрузке и раздаче)

### next-remote-patterns-wildcard

Сканер `scan_code`, уровень P1.

**Что ловит:** images.remotePatterns с hostname "\*\*".

**Как исправить:** Перечисли конкретные домены картинок: иначе твой сервер оптимизирует картинки с любого сайта.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-14 · next/image remotePatterns со звёздочкой (SSRF/утечка))
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-02 · Обработка картинок без лимитов: sharp, next/image, Pillow)

### next-rewrite-dynamic-host

Сканер `scan_code`, уровень P1.

**Что ловит:** хост в destination рерайта берётся из параметра пути.

**Как исправить:** Через такой рерайт сервер ходит на любой сайт (SSRF, открытый прокси): пиши хост константой.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-19 · Открытые редиректы: ?next= и /go/\<slug>)

### nginx-autoindex

Сканеры: `scan_code` (P1), `server_audit` (P1).

**Что ловит:**

- `scan_code`: nginx autoindex on.
- `server_audit`: В nginx включён autoindex (листинг каталогов).

**Как исправить:**

- `scan_code`: Выключи autoindex: autoindex off;.
- `server_audit`: Поставь autoindex off, если листинг каталогов не нужен намеренно.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### node-inspect-exposed

Сканер `scan_code`, уровень P1.

**Что ловит:** отладчик Node (--inspect) на всех интерфейсах.

**Как исправить:** Кто достучится до порта отладчика, выполнит любой код на сервере: убери --inspect на проде или слушай 127.0.0.1 и ходи через ssh-туннель.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-05 · Приложение слушает 0.0.0.0 и доступно в обход Caddy)

### open-redirect

Сканеры: `scan_code` (P1), `scan_live` (P1).

**Что ловит:**

- `scan_code`: редирект на адрес из запроса.
- `scan_live`: Открытый редирект на чужой домен через параметр.

**Как исправить:**

- `scan_code`: Разрешай только свои адреса: u = new URL(next, свой origin), если u.origin чужой, веди на /, иначе редиректь на u.pathname + u.search (или сверяй со списком); одной проверки startsWith("/") мало: путь с обратной косой чертой после / браузер читает как //чужой-домен.
- `scan_live`: разрешай редирект только на свой домен (белый список).

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-19 · Открытые редиректы: ?next= и /go/\<slug>)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (LNK-01 · Короткие ссылки как инструмент фишинга)
- [threats/04-browser.md](threats/04-browser.md) (BR-29 · Открытый редирект через /go/\<slug>, ?next= и ?redirect=)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-28 · Открытый редирект после входа (next/returnTo) и в коротких ссылках /go/\<slug>)

### password-fast-hash

Сканер `scan_code`, уровень P1.

**Что ловит:** пароль хэшируется быстрым SHA-2 (sha256, sha512).

**Как исправить:** Быстрый SHA-2 перебирается миллиардами паролей в секунду: используй argon2id, scrypt или bcrypt с солью.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-11 · Пароль админа: слабые параметры scrypt/argon2/bcrypt)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)

### path-traversal-js

Сканер `scan_code`, уровень P1.

**Что ловит:** путь к файлу из запроса.

**Как исправить:** Бери только path.basename() от ввода или сверяй имя со списком, иначе ../ откроет чужие файлы.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-15 · Path traversal при раздаче и сохранении файлов)

### path-traversal-py

Сканер `scan_code`, уровень P1.

**Что ловит:** путь к файлу из request в Python.

**Как исправить:** Используй werkzeug.utils.secure_filename или safe_join и проверяй, что путь внутри папки.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-15 · Path traversal при раздаче и сохранении файлов)

### payment-confirm-from-client

Сканер `scan_code`, уровень P1.

**Что ловит:** оплата подтверждается из кода в браузере.

**Как исправить:** Вызвать это может любой без оплаты: подтверждай оплату только в серверном обработчике уведомления платёжки.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-02 · Заказ отмечается оплаченным по SuccessURL или сигналу из браузера)

### payment-status-on-return-page

Сканер `scan_code`, уровень P1.

**Что ловит:** заказ помечается оплаченным на странице возврата покупателя.

**Как исправить:** Страницу возврата откроет кто угодно без оплаты: статус ставь только в обработчике уведомления платёжки (ResultURL, вебхук) после проверки подписи и суммы.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-02 · Заказ отмечается оплаченным по SuccessURL или сигналу из браузера)

### public-env-secret-name

Сканер `scan_code`, уровень P1.

**Что ловит:** публичная переменная с секретным именем (NEXT_PUBLIC\_\*SECRET\*, VITE\_\*TOKEN\*, PUBLIC\_\*OPENAI\*KEY).

**Как исправить:** Убери префикс NEXT_PUBLIC\_/VITE\_/PUBLIC\_ и читай значение только на сервере.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-01 · Секрет в клиентском бандле через публичный префикс)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-25 · Ключ LLM API на фронте и «публичные» ключи, которые стали секретными)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-09 · Подпись платежа на клиенте, пароли магазина в бандле, тестовый режим в проде)

### rc-file-in-public-dir

Сканер `scan_code`, уровень P1.

**Что ловит:** .npmrc или .netrc в отдаваемой папке.

**Как исправить:** Убери .npmrc и .netrc из папки сайта: там бывают токены.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/06-supply.md](threats/06-supply.md) (SUP-16 · Токены реестров и GitHub в репозитории)

### referrer-policy-unsafe

Сканер `scan_code`, уровень P1.

**Что ловит:** Referrer-Policy unsafe-url или no-referrer-when-downgrade.

**Как исправить:** Полный адрес страницы с /order/<токен> и кодами в query уходит сторонним сайтам и счётчикам: ставь strict-origin-when-cross-origin или no-referrer.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-10 · Токены в адресе утекают через Referer, логи и счётчики (/order/\<token>, коды входа))

### secret-env-fallback

Сканер `scan_code`, уровень P1.

**Что ловит:** секрет по умолчанию: process.env.X || "...", os.getenv("X", "...").

**Как исправить:** Запасное значение секрета работает, когда переменная не задана, и лежит в репозитории: убери его и падай с ошибкой при старте, если секрета нет.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-23 · Fallback-секрет в коде, os.getenv(...) со вторым аргументом)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-21 · Дефолтный или предсказуемый секрет подписи и сессий)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)

### secret-generic-assignment

Сканер `scan_code`, уровень P1.

**Что ловит:** пароль или ключ строкой в коде (высокая энтропия, не заглушка).

**Как исправить:** Вынеси значение в переменную окружения, а если оно настоящее, смени его.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-04 · Захардкоженный ключ известного сервиса в исходнике)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-12 · Секрет в CSR-компоненте, серверные данные утекают на клиент)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)

### seed-default-credentials

Сканер `scan_code`, уровень P1.

**Что ловит:** учётка по умолчанию (admin/admin, password123).

**Как исправить:** Бери пароль администратора из переменной окружения при сидировании и смени его на сервере.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-13 · Тестовые админы и пароли по умолчанию в сидах и compose)

### sentry-keeps-source-maps

Сканер `scan_code`, уровень P1.

**Что ловит:** Sentry оставляет .map в сборке (deleteSourcemapsAfterUpload: false).

**Как исправить:** Файлы .map остаются в папке сборки и уходят на сервер: включи deleteSourcemapsAfterUpload: true или удаляй \*.map перед выкладкой.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-06 · Source maps в проде выкладывают исходники и секреты)

### sharp-no-pixel-limit

Сканер `scan_code`, уровень P1.

**Что ловит:** sharp без лимита пикселей (limitInputPixels: false, unlimited: true).

**Как исправить:** Картинка-бомба (маленький файл, огромное разрешение) съест память VPS: оставь limitInputPixels по умолчанию и проверяй размер и формат до обработки.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-18 · sharp: декомпрессионные бомбы и опасные декодеры)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-02 · Обработка картинок без лимитов: sharp, next/image, Pillow)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)

### sql-grant-anon

Сканер `scan_code`, уровень P1.

**Что ловит:** запись в таблицу разрешена anon/public.

**Как исправить:** Не выдавай anon права на запись; используй RLS-политики с проверкой auth.uid().

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-17 · Публичная Supabase/БД без RLS, ключ в клиенте)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа)

### sql-in-public-dir

Сканер `scan_code`, уровень P1.

**Что ловит:** SQL-файл (схема базы) в отдаваемой папке.

**Как исправить:** Убери SQL-файлы из папки сайта: схема подсказывает атакующему.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### sql-knex-raw-template

Сканер `scan_code`, уровень P1.

**Что ловит:** whereRaw/orderByRaw со склейкой строки.

**Как исправить:** Передавай значения вторым аргументом: whereRaw('name = ?', \[name]).

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-08 · SQL-инъекция в better-sqlite3 через шаблонные строки)
- [threats/03-injection.md](threats/03-injection.md) (INJ-10 · ORDER BY, LIMIT и имена столбцов из параметра)

### sql-python-format-concat

Сканер `scan_code`, уровень P1.

**Что ловит:** execute("...".format() или + ...) в Python.

**Как исправить:** Передавай значения параметрами запроса, а не через .format() или +.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-09 · SQL-инъекция в Python: f-строки и SQLAlchemy text())
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)

### sql-python-fstring

Сканер `scan_code`, уровень P1.

**Что ловит:** execute(f"...") в Python.

**Как исправить:** Передавай значения вторым аргументом: execute("... WHERE id = %s", (value,)).

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-09 · SQL-инъекция в Python: f-строки и SQLAlchemy text())
- [threats/03-injection.md](threats/03-injection.md) (INJ-10 · ORDER BY, LIMIT и имена столбцов из параметра)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)

### sql-python-percent

Сканер `scan_code`, уровень P1.

**Что ловит:** execute("..." % ...) в Python.

**Как исправить:** Замени % на запятую: execute("... %s", (value,)), драйвер сам экранирует.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-09 · SQL-инъекция в Python: f-строки и SQLAlchemy text())
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)

### sql-sqlalchemy-text-fstring

Сканер `scan_code`, уровень P1.

**Что ловит:** text(f"...") в SQLAlchemy.

**Как исправить:** Используй именованные параметры: text("... WHERE email = :email") и передавай словарь.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-09 · SQL-инъекция в Python: f-строки и SQLAlchemy text())

### sql-string-concat

Сканер `scan_code`, уровень P1.

**Что ловит:** SQL склеивается через +.

**Как исправить:** Используй параметры запроса (? или $1) вместо склейки строки со значением.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-08 · SQL-инъекция в better-sqlite3 через шаблонные строки)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)

### sql-template-injection

Сканер `scan_code`, уровень P1.

**Что ловит:** SQL в шаблонной строке с ${...}.

**Как исправить:** Передавай значения параметрами (? или $1) либо тегом sql\`...\`, а не через ${} в строке.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-08 · SQL-инъекция в better-sqlite3 через шаблонные строки)
- [threats/03-injection.md](threats/03-injection.md) (INJ-10 · ORDER BY, LIMIT и имена столбцов из параметра)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-04 · Дорогие запросы к SQLite и блокировка event loop)

### sqlite-async-transaction

Сканер `scan_code`, уровень P1.

**Что ловит:** async-функция в транзакции better-sqlite3.

**Как исправить:** Транзакция better-sqlite3 синхронная: async-функция коммитится на первом await, и проверка остатка или купона перестаёт быть атомарной. Делай тело транзакции синхронным.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-05 · Гонки: купоны, остатки, баланс, одноразовые ссылки)

### sshd-weak-config

Сканер `scan_code`, уровень P1.

**Что ловит:** sshd: вход по паролю, keyboard-interactive или root.

**Как исправить:** Поставь PasswordAuthentication no и PermitRootLogin no (или prohibit-password), входи по ключу.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### sshpass-password

Сканер `scan_code`, уровень P1.

**Что ловит:** пароль SSH в командной строке (sshpass -p).

**Как исправить:** Перейди на вход по SSH-ключу; пароль в команде виден в истории и списке процессов.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-04 · Захардкоженный ключ известного сервиса в исходнике)

### supabase-policy-true

Сканер `scan_code`, уровень P1.

**Что ловит:** политика RLS на запись с using (true) или with check (true).

**Как исправить:** Такая политика разрешает менять таблицу всем: условие должно сверять auth.uid() с владельцем строки.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-17 · Публичная Supabase/БД без RLS, ключ в клиенте)

### supabase-rls-disabled

Сканер `scan_code`, уровень P1.

**Что ловит:** выключен RLS у таблицы.

**Как исправить:** Включи RLS (enable row level security) и опиши политики, иначе anon-ключ читает всю таблицу.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-17 · Публичная Supabase/БД без RLS, ключ в клиенте)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа)

### telegram-init-data-unsafe

Сканер `scan_code`, уровень P1.

**Что ловит:** initDataUnsafe используется для проверки прав.

**Как исправить:** Права проверяй на сервере по initData с проверкой подписи (HMAC от токена бота), initDataUnsafe подделывается.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-18 · Telegram Mini App: доверие initDataUnsafe без проверки HMAC на сервере)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-05 · Доверие клиенту: цена, роль, Telegram initDataUnsafe, проверка только в браузере)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-06 · Telegram Stars, Payments и Mini App: выдача без successful_payment и поддельные апдейты)
- [threats/04-browser.md](threats/04-browser.md) (BR-15 · Telegram Mini App: сессия внутри iframe и доверие initDataUnsafe)

### telegram-webhook-no-secret

Сканер `scan_code`, уровень P1.

**Что ловит:** setWebhook без secret_token.

**Как исправить:** Вебхук без secret_token принимает поддельные апдейты от любого, кто узнал адрес: передай secret_token в setWebhook и сверяй заголовок X-Telegram-Bot-Api-Secret-Token в обработчике.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-21 · Вебхук Telegram-бота без secret_token)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-06 · Вебхуки оплат и ботов без проверки подписи)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-06 · Telegram Stars, Payments и Mini App: выдача без successful_payment и поддельные апдейты)

### tfstate-tracked

Сканер `scan_code`, уровень P1.

**Что ловит:** состояние Terraform под git (там бывают пароли).

**Как исправить:** Храни tfstate в удалённом бэкенде с шифрованием, убери из git.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-03 · .env закоммичен в git или лежит в истории)
- [threats/05-infra.md](threats/05-infra.md) (INF-07 · Панель хостинга: 2FA, резервные коды и бессрочные API-ключи)
- [threats/05-infra.md](threats/05-infra.md) (INF-30 · Публичные репозитории: секреты в истории, выключенный secret scanning, self-hosted runner)

### tls-node-env-reject

Сканер `scan_code`, уровень P1.

**Что ловит:** NODE_TLS_REJECT_UNAUTHORIZED=0.

**Как исправить:** Убери NODE_TLS_REJECT_UNAUTHORIZED=0: он выключает проверку TLS для всего процесса.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-10 · Отключённая проверка TLS)

### tls-python-unverified

Сканер `scan_code`, уровень P1.

**Что ловит:** ssl без проверки сертификата.

**Как исправить:** Используй ssl.create_default_context() без отключения проверок.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-10 · Отключённая проверка TLS)

### tls-reject-unauthorized

Сканер `scan_code`, уровень P1.

**Что ловит:** rejectUnauthorized: false.

**Как исправить:** Убери rejectUnauthorized: false; для своего сертификата передай ca.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-10 · Отключённая проверка TLS)

### tls-verify-false

Сканер `scan_code`, уровень P1.

**Что ловит:** verify=False: проверка сертификата выключена.

**Как исправить:** Убери verify=False; для своего сертификата укажи путь к CA: verify="ca.pem".

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-10 · Отключённая проверка TLS)

### todo-security

Сканер `scan_code`, уровень P1.

**Что ловит:** TODO/FIXME про авторизацию или безопасность.

**Как исправить:** Закрой TODO до выкладки: недоделанная проверка прав или защиты обычно и есть дыра.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-04 · Заглушки авторизации, TODO и «временные» обходы)

### vm-run-code

Сканер `scan_code`, уровень P1.

**Что ловит:** исполнение строки через vm или vm2.

**Как исправить:** Модуль vm не песочница, а vm2 заброшен с RCE-уязвимостями: не исполняй код пользователя или вынеси его в отдельный процесс или контейнер без доступа к секретам.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-23 · eval, new Function, vm с пользовательским вводом)

### weak-hash-secret

Сканер `scan_code`, уровень P1.

**Что ловит:** md5/sha1 для паролей или токенов.

**Как исправить:** Для паролей используй bcrypt/argon2/scrypt, для токенов HMAC-SHA256 или crypto.randomBytes.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-11 · Пароль админа: слабые параметры scrypt/argon2/bcrypt)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)

### weak-random-js

Сканер `scan_code`, уровень P1.

**Что ловит:** Math.random() для кода, токена или секрета.

**Как исправить:** Используй crypto.randomInt() или crypto.getRandomValues()/randomBytes для кодов и токенов.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-08 · Перебор одноразового кода входа по почте)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-15 · Слабая энтропия и фиксация сессии, нет ротации при входе)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-23 · Токен в ссылке /order/\<token>: слабая энтропия и утечка через Referer)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-08 · Предсказуемые или утекающие токены заказов /order/\<token>)
- [threats/04-browser.md](threats/04-browser.md) (BR-02 · Nonce в Next.js 16 через proxy.ts: статика, кэш и дыры в покрытии)

### weak-random-py

Сканер `scan_code`, уровень P1.

**Что ловит:** random.\* для кода, токена или секрета.

**Как исправить:** Используй модуль secrets: secrets.randbelow(), secrets.token_urlsafe().

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-08 · Перебор одноразового кода входа по почте)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-23 · Токен в ссылке /order/\<token>: слабая энтропия и утечка через Referer)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)

### weak-secret-literal

Сканер `scan_code`, уровень P1.

**Что ловит:** слабый секрет строкой (secret, keyboard cat).

**Как исправить:** Сгенерируй длинный случайный секрет (openssl rand -base64 32) и храни в переменной окружения.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-21 · Дефолтный или предсказуемый секрет подписи и сессий)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-07 · Предсказуемые токены, слабые хеши и самодельный JWT)

### webroot-dangerous-file

Сканер `scan_code`, уровень P1.

**Что ловит:** опасный файл в корне, который похож на папку сайта (index.html без сборщика).

**Как исправить:** Вынеси служебные файлы из папки, которую отдаёт сервер, или закрой их правилами сервера.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### xss-astro-set-html

Сканер `scan_code`, уровень P1.

**Что ловит:** set:html в Astro с переменной без санитайзера.

**Как исправить:** Санитайзь HTML (sanitize-html, DOMPurify) перед set:html или выводи текст через {value}.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-03 · Astro set:html без экранирования)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-24 · Вывод модели идёт в HTML, markdown, SQL или shell без обработки)

### xss-dangerously-set-inner-html

Сканер `scan_code`, уровень P1.

**Что ловит:** dangerouslySetInnerHTML с переменной без санитайзера.

**Как исправить:** Пропусти HTML через DOMPurify.sanitize() или рендери текст обычным {value}.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-02 · dangerouslySetInnerHTML / innerHTML с недоверенными данными)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-24 · Вывод модели идёт в HTML, markdown, SQL или shell без обработки)
- [threats/04-browser.md](threats/04-browser.md) (BR-04 · Markdown из предложки через marked и dangerouslySetInnerHTML без санитайзера)

### xss-document-write

Сканер `scan_code`, уровень P1.

**Что ловит:** document.write с переменной.

**Как исправить:** Убери document.write: создавай элементы через DOM API и textContent.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-02 · dangerouslySetInnerHTML / innerHTML с недоверенными данными)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)

### xss-inner-html

Сканер `scan_code`, уровень P1.

**Что ловит:** innerHTML = не литерал.

**Как исправить:** Используй textContent для текста или DOMPurify.sanitize() для HTML.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-02 · dangerouslySetInnerHTML / innerHTML с недоверенными данными)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-24 · Вывод модели идёт в HTML, markdown, SQL или shell без обработки)
- [threats/04-browser.md](threats/04-browser.md) (BR-04 · Markdown из предложки через marked и dangerouslySetInnerHTML без санитайзера)

### xss-insert-adjacent-html

Сканер `scan_code`, уровень P1.

**Что ловит:** insertAdjacentHTML с переменной.

**Как исправить:** Вставляй текст через insertAdjacentText или санитайзь HTML через DOMPurify.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-02 · dangerouslySetInnerHTML / innerHTML с недоверенными данными)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/04-browser.md](threats/04-browser.md) (BR-04 · Markdown из предложки через marked и dangerouslySetInnerHTML без санитайзера)

### xss-jinja-safe

Сканер `scan_code`, уровень P1.

**Что ловит:** фильтр |safe в шаблоне.

**Как исправить:** Убери |safe для пользовательских данных или очисти HTML через bleach перед выводом.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-04 · Jinja2: |safe, autoescape=False, Markup())
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)

### xss-markdown-it-html

Сканер `scan_code`, уровень P1.

**Что ловит:** markdown-it с html: true без санитайзера.

**Как исправить:** Выключи html: true или санитайзь результат через DOMPurify.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-01 · XSS через marked без санитайзера)

### xss-marked-no-sanitize

Сканер `scan_code`, уровень P1.

**Что ловит:** marked() без санитайзера в файле.

**Как исправить:** Пропусти результат marked через DOMPurify.sanitize() перед вставкой в страницу.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-01 · XSS через marked без санитайзера)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-24 · Вывод модели идёт в HTML, markdown, SQL или shell без обработки)
- [threats/04-browser.md](threats/04-browser.md) (BR-04 · Markdown из предложки через marked и dangerouslySetInnerHTML без санитайзера)

### xss-markup-unsafe

Сканер `scan_code`, уровень P1.

**Что ловит:** Markup()/mark_safe() с переменной.

**Как исправить:** Не оборачивай ввод пользователя в Markup/mark_safe: используй format_html или экранирование.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-04 · Jinja2: |safe, autoescape=False, Markup())
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)

### xss-outer-html

Сканер `scan_code`, уровень P1.

**Что ловит:** outerHTML = не литерал.

**Как исправить:** Собирай элемент через createElement и textContent или санитайзь HTML через DOMPurify.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-02 · dangerouslySetInnerHTML / innerHTML с недоверенными данными)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/04-browser.md](threats/04-browser.md) (BR-04 · Markdown из предложки через marked и dangerouslySetInnerHTML без санитайзера)

### xss-svelte-html

Сканер `scan_code`, уровень P1.

**Что ловит:** {@html} без санитайзера.

**Как исправить:** Выводи текст через {value} или санитайзь HTML через DOMPurify перед {@html}.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-24 · Вывод модели идёт в HTML, markdown, SQL или shell без обработки)

### xss-template-autoescape-off

Сканер `scan_code`, уровень P1.

**Что ловит:** автоэкранирование шаблонов выключено.

**Как исправить:** Включи автоэкранирование (autoescape=True или select_autoescape()).

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-04 · Jinja2: |safe, autoescape=False, Markup())

### xss-vue-v-html

Сканер `scan_code`, уровень P1.

**Что ловит:** v-html без санитайзера.

**Как исправить:** Выводи текст через {{ }} или санитайзь HTML через DOMPurify перед v-html.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)

### agent-autorun-config

Сканер `scan_code`, уровень P2.

**Что ловит:** конфиг агента или редактора в репозитории сам запускает команды или MCP-серверы.

**Как исправить:** Хуки, автозапуск MCP, подмена адреса API или режим без подтверждений выполняются при открытии папки: проверь, что это ставил ты, и не открывай чужие репозитории с такими файлами без проверки.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-22 · Исполняемые конфиги ИИ-агента в репозитории)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-21 · Prompt injection в агента разработки через чужой контент и конфиги репозитория)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-19 · Агент с доступом к продовому серверу и базе, автономный режим)

### auth-bypass-flag

Сканер `scan_code`, уровень P2.

**Что ловит:** флаг обхода авторизации, CSRF, капчи или подписи.

**Как исправить:** Если флаг включится на проде (переменная окружения, забытая правка), защита пропадает: убери его, а для тестов используй тестовые учётки.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-04 · Заглушки авторизации, TODO и «временные» обходы)

### auth-user-enumeration

Сканер `scan_code`, уровень P2.

**Что ловит:** на входе разный ответ для несуществующего пользователя.

**Как исправить:** Разный ответ для существующей и несуществующей почты позволяет проверить, кто зарегистрирован: на входе и восстановлении отвечай одинаково («если адрес зарегистрирован, мы отправили код»).

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-10 · Перечисление пользователей на входе и в предложке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-05 · Перечисление аккаунтов и парсинг ботами)

### backup-unencrypted

Сканеры: `scan_code` (P2), `server_audit` (P2).

**Что ловит:**

- `scan_code`: бэкап базы без шифрования.
- `server_audit`: Бэкапы без шифрования.

**Как исправить:**

- `scan_code`: Кто получит файл (второй сервер, облако, утечка), читает все данные пользователей: шифруй копии (age -r <ключ>, restic, borg) и храни ключ отдельно.
- `server_audit`: Шифруй бэкапы перед хранением (age, gpg или restic с паролем).

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-16 · Бэкапы: без шифрования, читаемы всеми, бессрочные или за рубежом)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-02 · Бэкапы только на том же сервере, без шифрования и без проверки восстановления)
- [threats/05-infra.md](threats/05-infra.md) (INF-14 · Бэкапы без шифрования, на том же сервере и без проверки восстановления)

### caddy-on-demand-no-ask

Сканер `scan_code`, уровень P2.

**Что ловит:** on-demand TLS в Caddy без ask.

**Как исправить:** Сертификат выпускается на любой домен, который направят на сервер: лимиты Let's Encrypt кончаются, чужие сайты живут на твоём IP. Добавь ask с проверкой домена по своему списку.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)

### caddy-root-in-project-dir

Сканер `scan_code`, уровень P2.

**Что ловит:** root Caddy указывает на папку проекта в /opt, /home или /root.

**Как исправить:** .git, .env, база и бэкапы рядом отдаются по прямой ссылке: направь root на папку сборки (dist, out) или на отдельный каталог только с файлами сайта.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-17 · file_server с browse и корнем шире нужного)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### cdn-script-no-sri

Сканер `scan_code`, уровень P2.

**Что ловит:** скрипт с публичного CDN без integrity.

**Как исправить:** Если CDN или пакет подменят, код выполнится на твоём сайте: добавь integrity="sha384-..." и crossorigin="anonymous" или положи файл к себе.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-11 · Скрипты с чужого CDN без SRI и с плавающей версией)
- [threats/04-browser.md](threats/04-browser.md) (BR-22 · Скрипты с CDN без SRI и без точной версии)

### cdn-unpinned-version

Сканер `scan_code`, уровень P2.

**Что ловит:** пакет с unpkg или jsDelivr без точной версии.

**Как исправить:** Без точной версии x.y.z браузер получит новый код при каждом выпуске пакета, включая вредоносный: укажи точную версию и integrity.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-11 · Скрипты с чужого CDN без SRI и с плавающей версией)
- [threats/04-browser.md](threats/04-browser.md) (BR-22 · Скрипты с CDN без SRI и без точной версии)
- [threats/04-browser.md](threats/04-browser.md) (BR-24 · Прошивальщик ESP32 через Web Serial: подмена manifest.json и бинарников)

### chmod-777

Сканер `scan_code`, уровень P2.

**Что ловит:** chmod 777, 666, o+w: запись для всех пользователей сервера.

**Как исправить:** Дай минимальные права: 750 для папок, 640 для файлов, владелец: пользователь сайта.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-26 · Нет базовых мер по ст. 18.1, 19 и ПП № 1119)
- [threats/05-infra.md](threats/05-infra.md) (INF-11 · .env, база SQLite и бэкапы читаются любым пользователем сервера)

### chmod-sensitive-world-readable

Сканер `scan_code`, уровень P2.

**Что ловит:** файл с секретами или базой читается всеми пользователями сервера.

**Как исправить:** Ставь chmod 600 (или 640 с группой сервиса) и владельца сервиса.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-26 · Нет базовых мер по ст. 18.1, 19 и ПП № 1119)
- [threats/05-infra.md](threats/05-infra.md) (INF-11 · .env, база SQLite и бэкапы читаются любым пользователем сервера)

### clickjacking-weak-config

Сканер `scan_code`, уровень P2.

**Что ловит:** frame-ancestors \* или https:, ALLOW-FROM, X-Frame-Options в meta.

**Как исправить:** Сайт можно встроить в чужой фрейм (кликджекинг), а ALLOW-FROM и X-Frame-Options в meta браузеры игнорируют: задай frame-ancestors 'self' заголовком, для Mini App перечисли домены Telegram.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-08 · Встраивание во фрейм: frame-ancestors, X-Frame-Options и Telegram Mini App)

### compose-network-host

Сканер `scan_code`, уровень P2.

**Что ловит:** network_mode: host.

**Как исправить:** Используй сеть по умолчанию и публикуй нужные порты на 127.0.0.1.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста)

### compose-port-all-interfaces

Сканер `scan_code`, уровень P2.

**Что ловит:** порт сервиса опубликован на всех интерфейсах (Docker обходит ufw).

**Как исправить:** Сервис доступен из интернета в обход Caddy и фаервола: пиши 127.0.0.1:3000:3000, если снаружи он не нужен.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-08 · Опубликованный порт Docker обходит фаервол)

### compose-port-long-syntax-public

Сканер `scan_code`, уровень P2.

**Что ловит:** порт в длинном синтаксисе compose (published:) без host_ip: 127.0.0.1.

**Как исправить:** Порт опубликован на всех интерфейсах, а Docker обходит ufw: добавь host_ip: 127.0.0.1, если снаружи он не нужен.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-08 · Опубликованный порт Docker обходит фаервол)

### cookie-domain-all-subdomains

Сканер `scan_code`, уровень P2.

**Что ловит:** кука с domain=.site.com (уходит на все поддомены).

**Как исправить:** Захват любого поддомена (висячий CNAME) даёт чужую сессию: не задавай domain, пусть кука будет только для своего хоста (лучше с префиксом \_\_Host-).

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)
- [threats/05-infra.md](threats/05-infra.md) (INF-24 · Висячий CNAME: поддомен указывает на удалённый сервис)

### cookie-httponly-false

Сканер `scan_code`, уровень P2.

**Что ловит:** кука с httpOnly: false.

**Как исправить:** Сессионные куки ставь с httpOnly: true, secure: true, sameSite: 'lax'.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-14 · Слабые атрибуты cookie сессии (httpOnly/secure/sameSite/path))
- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)

### cookie-secure-false

Сканер `scan_code`, уровень P2.

**Что ловит:** cookie сессии с secure: false.

**Как исправить:** Cookie без secure уходит и по http, где её перехватывают: ставь secure: true (браузеры разрешают secure-cookie и на http://localhost).

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-14 · Слабые атрибуты cookie сессии (httpOnly/secure/sameSite/path))
- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)

### cookie-set-from-js

Сканер `scan_code`, уровень P2.

**Что ловит:** кука сессии или токен ставится из JavaScript (document.cookie).

**Как исправить:** Кука из document.cookie всегда читается скриптами, и XSS её уносит: ставь сессию на сервере с HttpOnly, Secure и SameSite.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)

### csp-nonce-hardcoded

Сканер `scan_code`, уровень P2.

**Что ловит:** постоянный nonce в CSP (зашит в код).

**Как исправить:** Постоянный nonce знает каждый, кто открыл страницу, и CSP с ним не защищает: генерируй nonce на каждый запрос (crypto.randomUUID() в proxy.ts) и не кэшируй HTML с ним.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-02 · Nonce в Next.js 16 через proxy.ts: статика, кэш и дыры в покрытии)

### csp-script-src-broad

Сканер `scan_code`, уровень P2.

**Что ловит:** script-src с https:, \*, data: или публичным CDN.

**Как исправить:** Такой script-src разрешает скрипты почти откуда угодно, и внедрённый код обходит CSP: оставь 'self' и nonce или хэши ('strict-dynamic').

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-05 · Слабые директивы CSP: https:, *, data:, CDN в списке, нет object-src и base-uri)

### csp-unsafe-eval

Сканеры: `scan_code` (P2), `scan_live` (P2).

**Что ловит:**

- `scan_code`: script-src с 'unsafe-eval'.
- `scan_live`: CSP: script-src с 'unsafe-eval'.

**Как исправить:**

- `scan_code`: unsafe-eval разрешает eval и new Function в браузере и ослабляет защиту от XSS: убери его из продакшен-CSP.
- `scan_live`: убери 'unsafe-eval' из script-src.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/04-browser.md](threats/04-browser.md) (BR-01 · 'unsafe-inline' в script-src без nonce или хэша)
- [threats/04-browser.md](threats/04-browser.md) (BR-05 · Слабые директивы CSP: https:, *, data:, CDN в списке, нет object-src и base-uri)

### curl-pipe-shell

Сканер `scan_code`, уровень P2.

**Что ловит:** curl | bash, iwr | iex: выполнение скрипта из сети без проверки.

**Как исправить:** Скачай скрипт в файл, проверь контрольную сумму и только потом запускай.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-25 · Установка по команде «скачай и выполни»)

### debug-code-in-response

Сканер `scan_code`, уровень P2.

**Что ловит:** код входа возвращается для отладки (devCode, debugCode).

**Как исправить:** Если флаг дойдёт до прода, вход по почте обходится: убери поле или жёстко отключи его вне NODE_ENV=development.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-01 · Коды входа, токены и ссылки входа в журналах сервера)

### debug-fastapi

Сканер `scan_code`, уровень P2.

**Что ловит:** FastAPI(debug=True) или uvicorn.run(reload=True).

**Как исправить:** Выключи debug и reload в проде: подробные ошибки раскрывают код, а reload следит за файлами и перезапускает сервер.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)

### default-password-config

Сканер `scan_code`, уровень P2.

**Что ловит:** пароль из словаря стандартных в compose или .env.

**Как исправить:** Стандартный пароль подбирают первым: сгенерируй длинный (openssl rand -base64 32) и держи его в .env вне git.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-13 · Тестовые админы и пароли по умолчанию в сидах и compose)
- [threats/05-infra.md](threats/05-infra.md) (INF-09 · Postgres с trust и Redis без пароля)

### deserialize-marshal

Сканер `scan_code`, уровень P2.

**Что ловит:** marshal.loads.

**Как исправить:** Не читай marshal из недоверенных источников, используй json.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-22 · Небезопасная десериализация: pickle, yaml.load)

### dev-server-exposed

Сканер `scan_code`, уровень P2.

**Что ловит:** dev-сервер на всех интерфейсах или с allowedHosts: true.

**Как исправить:** Dev-сервер виден в локальной сети и из вкладок с чужих сайтов (DNS rebinding): слушай localhost, наружу открывай только на время проверки.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-31 · Dev-серверы и локальные панели на рабочей машине доступны из любой открытой вкладки)

### docker-run-port-all-interfaces

Сканер `scan_code`, уровень P2.

**Что ловит:** docker run -p публикует порт на всех интерфейсах.

**Как исправить:** Docker обходит ufw, и порт открыт в интернет в обход Caddy: пиши -p 127.0.0.1:3000:3000, если снаружи он не нужен.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-08 · Опубликованный порт Docker обходит фаервол)

### dockerfile-add-url

Сканер `scan_code`, уровень P2.

**Что ловит:** ADD с http(s)-адресом.

**Как исправить:** Скачивай через RUN curl с проверкой контрольной суммы или ADD --checksum.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-25 · Установка по команде «скачай и выполни»)

### dockerfile-from-latest

Сканер `scan_code`, уровень P2.

**Что ловит:** FROM без тега или с :latest.

**Как исправить:** Закрепи версию образа: FROM node:22-alpine (лучше с @sha256).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-17 · Docker-образы по latest, без digest, от случайных издателей)
- [threats/05-infra.md](threats/05-infra.md) (INF-03 · Автообновления безопасности выключены или не доходят до перезагрузки)

### dockerfile-no-user

Сканер `scan_code`, уровень P2.

**Что ловит:** в Dockerfile нет USER: процесс работает от root.

**Как исправить:** Добавь пользователя без прав: USER node (или RUN adduser ... && USER app) перед CMD.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)

### dockerfile-user-root

Сканер `scan_code`, уровень P2.

**Что ловит:** последний USER в Dockerfile: root.

**Как исправить:** Переключись на пользователя без прав перед CMD: USER node.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)

### ds-store-in-public-dir

Сканер `scan_code`, уровень P2.

**Что ловит:** .DS_Store в отдаваемой папке (раскрывает имена файлов).

**Как исправить:** Удали .DS_Store из папки сайта и добавь в .gitignore.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)

### get-handler-changes-state

Сканер `scan_code`, уровень P2.

**Что ловит:** GET-обработчик пишет в базу или гасит одноразовую ссылку.

**Как исправить:** GET срабатывает от предпросмотра ссылок в мессенджерах, почтовых сканеров и prefetch: меняй состояние только в POST с проверкой Origin, а по GET показывай страницу с кнопкой.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-16 · CSRF в Route Handlers и GET-запросы, которые меняют данные)
- [threats/04-browser.md](threats/04-browser.md) (BR-33 · Предпросмотр ссылок и почтовые сканеры: одноразовые ссылки гасятся GET-запросом, данные заказа видны в карточке ссылки)

### gha-unpinned-action

Сканер `scan_code`, уровень P2.

**Что ловит:** сторонний action без закрепления по SHA.

**Как исправить:** Закрепи сторонний action по полному SHA коммита: uses: owner/action@<40 символов> # v2.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-13 · GitHub Actions подключены по тегу, а не по SHA)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-13 · Секреты печатаются в логах GitHub Actions)
- [threats/05-infra.md](threats/05-infra.md) (INF-29 · GitHub Actions: pull_request_target, лишние права GITHUB_TOKEN, action по тегу)

### hmac-over-reparsed-json

Сканер `scan_code`, уровень P2.

**Что ловит:** HMAC вебхука считается от заново собранного JSON.

**Как исправить:** Подписано сырое тело, а JSON.stringify и json.dumps меняют порядок и пробелы: подпись то сходится, то нет, и проверку потом выключают. Считай HMAC от сырого тела (await req.text(), await request.body()).

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-01 · Уведомление об оплате принимается без проверки подписи)

### hsts-short-max-age

Сканер `scan_code`, уровень P2.

**Что ловит:** HSTS с max-age меньше года.

**Как исправить:** Короткий HSTS браузер быстро забывает, и первый заход снова идёт по http: ставь max-age=31536000 или больше (includeSubDomains только если все поддомены на https).

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-07 · HSTS: нет заголовка, короткий max-age или преждевременный preload)

### http-no-timeout

Сканер `scan_code`, уровень P2.

**Что ловит:** HTTP-запрос из Python без таймаута.

**Как исправить:** Запрос без таймаута висит бесконечно, если сервер не отвечает, и бот замирает: передавай timeout=10 (requests) и не ставь timeout=None в httpx.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-05 · VPS 2 ГБ без лимитов памяти и таймаутов)

### image-keeps-exif

Сканер `scan_code`, уровень P2.

**Что ловит:** картинка сохраняется с EXIF (GPS, модель телефона).

**Как исправить:** В фото пользователей остаются GPS-координаты: не вызывай withMetadata и keepExif для загрузок (sharp по умолчанию удаляет метаданные), в Pillow не передавай exif=.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-12 · EXIF, GPS и оригиналы загруженных картинок)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-04 · Спам в формах и предложке, публикация без модерации)

### json-ld-unescaped

Сканер `scan_code`, уровень P2.

**Что ловит:** JSON в \<script> без экранирования <.

**Как исправить:** Экранируй < при вставке JSON в script: JSON.stringify(data).replace(/\</g, '\\u003c').

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-07 · JSON-LD и inline-скрипты без экранирования)
- [threats/03-injection.md](threats/03-injection.md) (INJ-03 · Astro set:html без экранирования)

### jwt-long-expiry

Сканер `scan_code`, уровень P2.

**Что ловит:** JWT живёт месяц и дольше.

**Как исправить:** Украденный токен работает до конца срока, выйти со всех устройств нельзя: короткий access-токен (15 минут) и отзываемая серверная сессия.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (IR-01 · Нет плана на первый час после взлома или утечки)

### llm-dangerous-tool

Сканер `scan_code`, уровень P2.

**Что ловит:** модели дан инструмент с опасным действием (shell, SQL, удаление, запись файлов, платежи).

**Как исправить:** Одна prompt-injection запускает этот инструмент: сузь параметры, добавь подтверждение человеком и отдельного пользователя БД или ОС только с нужными правами.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-23 · Prompt injection и чрезмерные полномочия инструментов)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-25 · LLM-агент с инструментами: авторизация решается моделью, а не кодом)

### localstorage-token

Сканер `scan_code`, уровень P2.

**Что ловит:** токен, сессия или код в localStorage или sessionStorage.

**Как исправить:** Храни сессию в httpOnly-куке: localStorage читает любой XSS.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-17 · JWT: alg none, слабый секрет, хранение в localStorage)
- [threats/04-browser.md](threats/04-browser.md) (BR-19 · Токен сессии или JWT в localStorage и sessionStorage)

### log-request-body

Сканер `scan_code`, уровень P2.

**Что ловит:** в лог пишется всё тело запроса.

**Как исправить:** Почта, телефон, сумма и подписи оседают в journald: логируй только id заказа и тип события.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-20 · Данные карт на своём сайте и сырые платёжные вебхуки)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-03 · Секреты, коды и персональные данные в логах)

### mass-assignment

Сканер `scan_code`, уровень P2.

**Что ловит:** весь объект из запроса уходит в базу (mass assignment).

**Как исправить:** Пользователь допишет в запрос role, isAdmin или price: разбери тело схемой (zod, pydantic) и передавай в базу только разрешённые поля.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-07 · Mass assignment: принять весь объект из формы)

### message-listener-no-origin

Сканер `scan_code`, уровень P2.

**Что ловит:** обработчик message без проверки origin.

**Как исправить:** Проверяй event.origin в обработчике message до работы с event.data.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-21 · postMessage без проверки origin и отправка с "*")

### mixed-content-src

Сканер `scan_code`, уровень P2.

**Что ловит:** скрипт, картинка или форма по http:// на странице.

**Как исправить:** На https-странице браузер блокирует такой ресурс или отдаёт его без защиты, а форма по http передаёт данные открытым текстом: пиши https:// или относительный адрес.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-27 · Смешанный контент: http:// ресурсы на HTTPS-страницах)

### ml-pickle-model-load

Сканер `scan_code`, уровень P2.

**Что ловит:** torch.load без weights_only=True, joblib.load, np.load(allow_pickle=True).

**Как исправить:** Эти загрузчики распаковывают pickle, а он выполняет код из файла: грузи веса только из своих файлов, в torch ставь weights_only=True (по умолчанию с версии 2.6), для обмена используй safetensors.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-29 · Цепочка поставок моделей: pickle, trust_remote_code, непроверенные веса)
- [threats/03-injection.md](threats/03-injection.md) (INJ-22 · Небезопасная десериализация: pickle, yaml.load)

### ml-trust-remote-code

Сканер `scan_code`, уровень P2.

**Что ловит:** trust_remote_code=True (код из репозитория модели).

**Как исправить:** trust_remote_code=True запускает Python-код из репозитория модели: включай только для проверенных моделей с закреплённой ревизией (revision="\<sha>").

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-29 · Цепочка поставок моделей: pickle, trust_remote_code, непроверенные веса)

### next-config-env-secret

Сканер `scan_code`, уровень P2.

**Что ловит:** секрет в env next.config (вшивается в клиентский JS при сборке).

**Как исправить:** Всё из env в next.config попадает в клиентский JS при сборке, независимо от префикса: убери секрет из env и читай его через process.env только в серверном коде.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-18 · Секрет через next.config env, снапшот сборки)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-01 · Секрет в клиентском бандле через публичный префикс)

### next-image-svg-allowed

Сканер `scan_code`, уровень P2.

**Что ловит:** dangerouslyAllowSVG без CSP и attachment.

**Как исправить:** SVG со скриптом с разрешённого хоста выполнится на твоём домене: убери dangerouslyAllowSVG или добавь contentDispositionType: "attachment" и contentSecurityPolicy "default-src 'self'; script-src 'none'; sandbox;".

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-06 · SVG со скриптом при загрузке и раздаче)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-02 · Обработка картинок без лимитов: sharp, next/image, Pillow)

### next-powered-by-header

Сканер `scan_code`, уровень P2.

**Что ловит:** не выключен заголовок X-Powered-By.

**Как исправить:** Добавь poweredByHeader: false в next.config, чтобы не сообщать версию движка.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-13 · Раскрытие версий и исходников: X-Powered-By, Server, source maps, адрес админки в бандле)
- [threats/05-infra.md](threats/05-infra.md) (INF-20 · Заголовки безопасности есть только у одного сайта, HSTS не задан)

### npm-install-in-ci

Сканер `scan_code`, уровень P2.

**Что ловит:** npm install вместо npm ci в Dockerfile или CI.

**Как исправить:** npm install может обновить зависимости мимо lock-файла: в сборке и CI ставь через npm ci.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-09 · Lock-файл не закоммичен или игнорируется при сборке)

### origin-weak-check

Сканер `scan_code`, уровень P2.

**Что ловит:** проверка origin через includes, endsWith без точки или startsWith без /.

**Как исправить:** includes("site.com") пропускает site.com.evil.ru, endsWith("site.com") пропускает evilsite.com: сравнивай hostname целиком со списком (new URL(origin).hostname === "site.com" или endsWith(".site.com")).

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-18 · CORS: ACAO * вместе с credentials, отражение Origin, null)

### path-prefix-check

Сканер `scan_code`, уровень P2.

**Что ловит:** проверка пути через startsWith без разделителя.

**Как исправить:** /srv/uploads-evil проходит проверку startsWith("/srv/uploads"): сравнивай с base + path.sep (os.sep) или используй path.relative и Path.is_relative_to.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-08 · SQL и shell из строк, проверка пути через startsWith)
- [threats/03-injection.md](threats/03-injection.md) (INJ-15 · Path traversal при раздаче и сохранении файлов)

### payment-update-not-idempotent

Сканер `scan_code`, уровень P2.

**Что ловит:** перевод заказа в paid без условия status = 'pending'.

**Как исправить:** Повторное уведомление платёжки выдаст товар ещё раз: пиши UPDATE ... WHERE id = ? AND status = 'pending' и выдавай товар, только если изменилась одна строка.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-04 · Повторные и обратные события оплаты: двойная выдача, возврат не отзывает доступ)

### pillow-no-pixel-limit

Сканер `scan_code`, уровень P2.

**Что ловит:** Pillow без лимита пикселей (MAX_IMAGE_PIXELS = None).

**Как исправить:** Без лимита Pillow открывает картинки-бомбы: верни MAX_IMAGE_PIXELS (по умолчанию около 89 млн пикселей) для файлов от пользователей.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-02 · Обработка картинок без лимитов: sharp, next/image, Pillow)

### pip-dep-from-url

Сканер `scan_code`, уровень P2.

**Что ловит:** Python-пакет ставится из git или по ссылке.

**Как исправить:** Пакет из git или по ссылке не проходит через PyPI и может смениться под тем же адресом: ставь из PyPI с точной версией или закрепи коммит (@<40 символов SHA>) и хэш.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-10 · Зависимости из git, по URL и из дополнительных индексов)

### postmessage-wildcard

Сканер `scan_code`, уровень P2.

**Что ловит:** postMessage на любой origin ("\*").

**Как исправить:** Укажи точный origin получателя вторым аргументом postMessage.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-21 · postMessage без проверки origin и отправка с "*")

### price-from-client

Сканер `scan_code`, уровень P2.

**Что ловит:** сумма или цена берётся из запроса.

**Как исправить:** Покупатель поставит 1 рубль: бери цену из своей базы по id товара на сервере (для доната с суммой на выбор проверь минимум).

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-05 · Доверие клиенту: цена, роль, Telegram initDataUnsafe, проверка только в браузере)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-03 · Сумма, цена или скидка приходят с клиента)

### private-page-cached

Сканер `scan_code`, уровень P2.

**Что ловит:** личная страница с публичным кэшем (Cache-Control: public, s-maxage, revalidate, force-static).

**Как исправить:** Страница с личными данными попадает в общий кэш (Caddy, CDN, ISR) и уходит другим посетителям: ставь Cache-Control: private, no-store и делай такие страницы динамическими.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-26 · Cache-Control на личных страницах: общий кэш отдаёт чужие данные)

### prototype-pollution-merge

Сканер `scan_code`, уровень P2.

**Что ловит:** глубокое слияние объекта из запроса (prototype pollution).

**Как исправить:** Ключи \_\_proto\_\_ и constructor из запроса меняют все объекты процесса: проверь данные схемой (zod) и сливай только разрешённые поля.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-20 · Prototype pollution)

### public-env-admin-path

Сканер `scan_code`, уровень P2.

**Что ловит:** адрес админки или список админов в публичной переменной.

**Как исправить:** Адрес админки или id админов с публичным префиксом попадают в JS браузера: убери префикс и проверяй доступ на сервере по сессии, а не по секретному адресу.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-13 · Секретный адрес админки (ADMIN_PATH) как мера защиты, а не сокрытия)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-03 · Проверка прав только на клиенте (скрытая кнопка))
- [threats/04-browser.md](threats/04-browser.md) (BR-13 · Раскрытие версий и исходников: X-Powered-By, Server, source maps, адрес админки в бандле)

### python-bind-all-interfaces

Сканер `scan_code`, уровень P2.

**Что ловит:** Python-сервер слушает все интерфейсы (host="0.0.0.0").

**Как исправить:** За Caddy на том же сервере к нему приходят напрямую в обход прокси и лимитов: ставь host="127.0.0.1" (в Docker 0.0.0.0 нормально, но порт публикуй на 127.0.0.1).

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/04-browser.md](threats/04-browser.md) (BR-31 · Dev-серверы и локальные панели на рабочей машине доступны из любой открытой вкладки)
- [threats/05-infra.md](threats/05-infra.md) (INF-05 · Приложение слушает 0.0.0.0 и доступно в обход Caddy)

### python-debug-logging

Сканер `scan_code`, уровень P2.

**Что ловит:** logging.DEBUG в рабочем коде бота или сервиса: библиотеки пишут в журнал адреса и тела запросов.

**Как исправить:** Ставь уровень INFO или WARNING, а DEBUG включай переменной окружения на время отладки: на DEBUG urllib3 и requests пишут в журнал путь запроса (в адресе Bot API зашит токен бота), драйверы баз пишут запросы с данными.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-09 · Секрет в логах приложения и токен бота в URL httpx)

### python-eval

Сканер `scan_code`, уровень P2.

**Что ловит:** eval/exec в Python.

**Как исправить:** Убери eval/exec или замени на ast.literal_eval/json.loads, если разбираешь данные.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-23 · eval, new Function, vm с пользовательским вводом)

### python-httpx-log-token

Сканер `scan_code`, уровень P2.

**Что ловит:** logging INFO/DEBUG в боте без приглушения httpx (токен бота в URL логов).

**Как исправить:** На уровне INFO httpx пишет в лог адрес запроса с токеном бота (urllib3 делает так на DEBUG): добавь logging.getLogger("httpx").setLevel(logging.WARNING) или подними общий уровень до WARNING.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-09 · Секрет в логах приложения и токен бота в URL httpx)

### ratelimit-spoofable-ip

Сканер `scan_code`, уровень P2.

**Что ловит:** лимит по X-Forwarded-For или X-Real-IP из запроса.

**Как исправить:** X-Forwarded-For и X-Real-IP присылает клиент: ключ лимита меняется сменой заголовка. За Caddy бери адрес, который выставил прокси (последний элемент X-Forwarded-For или header_up X-Real-IP {remote_host}).

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-27 · Рейт-лимит входа обходится через X-Forwarded-For)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/05-infra.md](threats/05-infra.md) (INF-21 · IP клиента берут из заголовка, который прокси не перезаписывает)

### regexp-from-input

Сканер `scan_code`, уровень P2.

**Что ловит:** регулярное выражение из пользовательской строки (ReDoS).

**Как исправить:** Одна строка вешает процесс (ReDoS) и позволяет искать по любому шаблону: экранируй ввод (re.escape, escape-string-regexp) или ищи обычным includes / in.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-21 · ReDoS: катастрофический бэктрекинг)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-03 · ReDoS и тяжёлый markdown на пользовательском вводе)

### robokassa-test-mode-hardcoded

Сканер `scan_code`, уровень P2.

**Что ловит:** тестовый режим Robokassa зашит в код (IsTest=1).

**Как исправить:** На проде заказы «оплачиваются» без денег: бери IsTest из окружения и выключай его на проде.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-09 · Подпись платежа на клиенте, пароли магазина в бандле, тестовый режим в проде)

### role-from-client

Сканер `scan_code`, уровень P2.

**Что ловит:** роль или права берутся из запроса.

**Как исправить:** Любой назначит себе admin: роль ставит только сервер по данным своей базы, при регистрации всегда минимальная.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-05 · Доверие клиенту: цена, роль, Telegram initDataUnsafe, проверка только в браузере)

### route-handler-no-auth

Сканер `scan_code`, уровень P2.

**Что ловит:** route handler меняет данные или отдаёт объект по id без проверки сессии (эвристика).

**Как исправить:** Проверь сессию и роль в начале обработчика (const s = await getSession(); if (!s) вернуть 401), а для объекта по id ещё и владельца (WHERE id = ? AND user_id = ?); вебхук проверяет подпись; публичный маршрут пометь security-ok с причиной.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-06 · Route Handler без проверки прав)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-02 · IDOR/BOLA: доступ к чужому объекту по id)

### rsync-whole-project

Сканер `scan_code`, уровень P2.

**Что ловит:** деплой rsync всей папки проекта без исключений.

**Как исправить:** На сервер уезжают .git, .env, базы и заметки: выкладывай только папку сборки или перечисли исключения (--exclude .git --exclude .env).

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### secret-env-empty-fallback

Сканер `scan_code`, уровень P2.

**Что ловит:** пустой секрет подписи по умолчанию (?? "", getenv("X", "")).

**Как исправить:** Без переменной HMAC и подпись считаются от пустого ключа, и подделать их может любой: проверяй при старте, что секрет задан и не пустой.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-01 · Уведомление об оплате принимается без проверки подписи)

### server-action-no-auth

Сканер `scan_code`, уровень P2.

**Что ловит:** Server Action без проверки сессии (эвристика).

**Как исправить:** Проверь сессию в начале каждой экспортируемой функции "use server" (await auth()), её можно вызвать напрямую POST-запросом; публичное действие пометь security-ok с причиной.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-01 · Server Action без проверки сессии внутри самой функции)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-03 · Server Actions и route handlers без проверки прав внутри функции)
- [threats/06-supply.md](threats/06-supply.md) (SUP-02 · Проверка доступа только в middleware/proxy)

### server-action-no-validation

Сканер `scan_code`, уровень P2.

**Что ловит:** Server Action берёт поля формы через as string без схемы.

**Как исправить:** as string ничего не проверяет: длина, формат и тип не ограничены. Разбери FormData схемой zod или valibot и проверь права внутри действия.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-27 · Нет валидации на границе Server Actions (zod))

### server-actions-allowed-origins-broad

Сканер `scan_code`, уровень P2.

**Что ловит:** serverActions.allowedOrigins со звёздочкой или localhost.

**Как исправить:** Server Actions принимают запросы с любых поддоменов или с localhost (CSRF): перечисли только свои домены без звёздочек.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-17 · Server Actions: широкие allowedOrigins, запросы без Origin и лимит тела 12 МБ)

### service-listens-all-interfaces

Сканер `scan_code`, уровень P2.

**Что ловит:** служба слушает все интерфейсы (next start без -H 127.0.0.1, --host 0.0.0.0).

**Как исправить:** Сайт или API открывается по IP:порт в обход Caddy: слушай 127.0.0.1 (next start -H 127.0.0.1, --host 127.0.0.1) или закрой порт фаерволом.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/05-infra.md](threats/05-infra.md) (INF-05 · Приложение слушает 0.0.0.0 и доступно в обход Caddy)

### shell-echo-secret

Сканер `scan_code`, уровень P2.

**Что ловит:** скрипт печатает секрет в терминал.

**Как исправить:** Секрет остаётся в логах CI, истории терминала и на записи экрана: печатай только факт наличия (\[ -n "$TOKEN" ] && echo ok) или первые 4 символа.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-14 · Секрет засветился на экране в видео YouTube)

### source-map-in-public-dir

Сканер `scan_code`, уровень P2.

**Что ловит:** файлы .map в отдаваемой папке (исходники читаются в браузере).

**Как исправить:** Выключи source maps в продакшен-сборке (productionBrowserSourceMaps: false, build.sourcemap: false) или не выкладывай .map.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-06 · Source maps в проде выкладывают исходники и секреты)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### sqlite-copy-live

Сканер `scan_code`, уровень P2.

**Что ловит:** копия работающей SQLite через cp, rsync, scp или copyFile.

**Как исправить:** Копия файла работающей базы бывает битой и теряет данные из -wal: делай sqlite3 app.db ".backup /backups/app.db", VACUUM INTO или db.backup() в коде.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-01 · Копия SQLite через cp при работающей базе)
- [threats/05-infra.md](threats/05-infra.md) (INF-14 · Бэкапы без шифрования, на том же сервере и без проверки восстановления)

### ssh-strict-host-key-off

Сканер `scan_code`, уровень P2.

**Что ловит:** StrictHostKeyChecking=no.

**Как исправить:** Добавь ключ сервера в known_hosts (ssh-keyscan один раз) или используй accept-new.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-35 · Деплой из CI без проверки ключа хоста: StrictHostKeyChecking=no и пустой fingerprint)
- [threats/06-supply.md](threats/06-supply.md) (SUP-15 · Деплой на VPS из Actions под root)

### ssti-template-variable

Сканер `scan_code`, уровень P2.

**Что ловит:** шаблон Jinja2 берётся из переменной (проверь, не из базы ли или запроса).

**Как исправить:** Если текст шаблона может прийти от пользователя или из базы, это SSTI: держи шаблоны в файлах, а пользовательский текст передавай как данные.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-24 · SSTI: render_template_string и Template из ввода)

### stack-trace-in-response

Сканер `scan_code`, уровень P2.

**Что ловит:** стек или трейсбек уходит в ответ пользователю.

**Как исправить:** Пользователь видит пути, версии и куски кода: пиши подробности в лог, а в ответ отдавай общий текст и id ошибки.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)
- [threats/04-browser.md](threats/04-browser.md) (BR-28 · Стектрейсы на страницах ошибок, dev-режим на сервере, текст исключения в ответе)

### supabase-table-no-rls

Сканер `scan_code`, уровень P2.

**Что ловит:** таблица в миграции Supabase без RLS.

**Как исправить:** С anon-ключом из браузера таблицу читает и меняет кто угодно: добавь alter table ... enable row level security и политики доступа в ту же миграцию.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-17 · Публичная Supabase/БД без RLS, ключ в клиенте)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа)

### systemd-env-secret

Сканер `scan_code`, уровень P2.

**Что ловит:** секрет в Environment= systemd-юнита.

**Как исправить:** Секрет в Environment= виден через systemctl show и наследуется дочерними процессами: вынеси его в EnvironmentFile= с правами 600 или в LoadCredential=.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-10 · Секрет в systemd unit через Environment=)
- [threats/05-infra.md](threats/05-infra.md) (INF-12 · Токены в Environment= unit-файла видны любому пользователю)

### systemd-runs-as-root

Сканер `scan_code`, уровень P2.

**Что ловит:** служба приложения без User= (работает от root).

**Как исправить:** Уязвимость в боте или сайте сразу даёт root на сервере: заведи пользователя службы (User=site) и добавь NoNewPrivileges=yes, ProtectSystem=strict.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-13 · Службы в /opt работают от root без песочницы systemd)

### timing-unsafe-compare

Сканер `scan_code`, уровень P2.

**Что ловит:** подпись, HMAC или код сравнивается через == вместо сравнения за постоянное время.

**Как исправить:** Подпись, HMAC или код сравнивается обычным ==: время ответа выдаёт совпавшие символы. Сравнивай через crypto.timingSafeEqual (Node) или hmac.compare_digest (Python), для кода входа ещё нужен лимит попыток.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-08 · Перебор одноразового кода входа по почте)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-09 · Одноразовый код: непостоянное время сравнения и привязка к почте)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-01 · Уведомление об оплате принимается без проверки подписи)

### tls-skip-verify-config

Сканер `scan_code`, уровень P2.

**Что ловит:** проверка сертификата выключена в скрипте или Caddy (curl -k, tls_insecure_skip_verify).

**Как исправить:** Подмена сервера посередине пройдёт незамеченной: добавь CA в доверенные или проверяй отпечаток, а не отключай проверку.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-10 · Отключённая проверка TLS)

### tls-warnings-disabled

Сканер `scan_code`, уровень P2.

**Что ловит:** предупреждения о небезопасном TLS заглушены.

**Как исправить:** Не глуши InsecureRequestWarning: исправь проверку сертификата.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-10 · Отключённая проверка TLS)

### totp-wide-window

Сканер `scan_code`, уровень P2.

**Что ловит:** окно TOTP шире одного шага.

**Как исправить:** Широкое окно принимает больше кодов и упрощает подбор: оставь valid_window=1 (window: 1), запоминай последний принятый шаг и ограничь число попыток.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-12 · TOTP админки: окно, повтор кода, отсутствие блокировки)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)

### trusted-proxy-all

Сканер `scan_code`, уровень P2.

**Что ловит:** доверие X-Forwarded-\* от любого адреса (forwarded_allow_ips=\*, trusted_proxies 0.0.0.0/0).

**Как исправить:** Любой подделает IP клиента и обойдёт лимиты: доверяй только адресу своего прокси (127.0.0.1 или сеть Docker).

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-21 · IP клиента берут из заголовка, который прокси не перезаписывает)

### unbounded-page-size

Сканер `scan_code`, уровень P2.

**Что ловит:** размер выборки задаёт клиент без верхней границы.

**Как исправить:** ?limit=1000000 выгрузит всю таблицу и положит сервер: ограничь сверху, например Math.min(Number(limit) || 20, 100).

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-04 · Дорогие запросы к SQLite и блокировка event loop)

### upload-into-public-dir

Сканер `scan_code`, уровень P2.

**Что ловит:** загруженный файл пишется в папку, которую отдаёт сервер (public/).

**Как исправить:** Загрузка в public/ отдаётся с твоего домена: .html или .svg с кодом станет XSS. Храни загрузки вне веб-корня и отдавай через обработчик с Content-Disposition: attachment.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-17 · Загрузка файлов: тип по содержимому, размер, хранение)
- [threats/04-browser.md](threats/04-browser.md) (BR-09 · Нет nosniff, а загрузки пользователей отдаются как SVG или HTML с основного домена)

### vector-search-no-owner-filter

Сканер `scan_code`, уровень P2.

**Что ловит:** векторный поиск без фильтра по владельцу.

**Как исправить:** В ответ модели попадут чужие заметки и переписка: добавь WHERE user_id = $1 в тот же запрос.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-28 · RAG и память на pgvector без фильтра по владельцу, отравление памяти)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-24 · LLM-ассистент и боты с памятью: ПДн в векторной базе и промптах)

### weak-token-source

Сканер `scan_code`, уровень P2.

**Что ловит:** токен из uuid1, Date.now() или короче 16 байт.

**Как исправить:** Токен из uuid1, Date.now() или короче 16 байт подбирается: бери crypto.randomBytes(32).toString("base64url") или secrets.token_urlsafe(32).

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-23 · Токен в ссылке /order/\<token>: слабая энтропия и утечка через Referer)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-08 · Предсказуемые или утекающие токены заказов /order/\<token>)

### caddy-file-server-no-hide

Сканер `scan_code`, уровень INFO.

**Что ловит:** Caddy file_server без hide (проверь, что root не папка репозитория).

**Как исправить:** Caddy по умолчанию отдаёт .git, .env и бэкапы из root: укажи root на папку сборки и добавь hide .git .env\* \*.db \*.bak или закрой их отдельным handle.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-17 · file_server с browse и корнем шире нужного)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### csv-export-formula

Сканер `scan_code`, уровень INFO.

**Что ловит:** экспорт CSV без нейтрализации формул (= + - @).

**Как исправить:** Ячейки, которые начинаются с = + - @, Excel выполняет как формулы: при экспорте данных пользователей ставь перед ними апостроф.

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-25 · CSV-инъекции при экспорте)

### gha-self-hosted-runner

Сканер `scan_code`, уровень INFO.

**Что ловит:** workflow на self-hosted runner (опасно в публичном репозитории).

**Как исправить:** В публичном репозитории чужой PR выполняет код на твоей машине: держи self-hosted runner только для приватных репозиториев или событий push от себя.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-30 · Публичные репозитории: секреты в истории, выключенный secret scanning, self-hosted runner)

### git-dir-in-webroot

Сканер `scan_code`, уровень INFO.

**Что ловит:** .git рядом с index.html в корне проекта без сборщика.

**Как исправить:** Проверь снаружи (scan_live) или закрой на сервере: location ~ /\\.git { deny all; }.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### jwt-anon-key

Сканер `scan_code`, уровень INFO.

**Что ловит:** anon-ключ Supabase (публичный, безопасен только с RLS).

**Как исправить:** Проверь, что RLS включён на всех таблицах и политики сверяют auth.uid().

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-17 · Публичная Supabase/БД без RLS, ключ в клиенте)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-02 · Клиентский ключ BaaS (Supabase, Firebase) без RLS и правил доступа)

### next-server-actions-body-limit

Сканер `scan_code`, уровень INFO.

**Что ловит:** serverActions.bodySizeLimit больше 10 МБ.

**Как исправить:** Проверь, что большие тела запросов нужны: лимит выше 10 МБ упрощает забивание сервера.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-01 · bodySizeLimit 12 МБ действует на все Server Actions)
- [threats/04-browser.md](threats/04-browser.md) (BR-17 · Server Actions: широкие allowedOrigins, запросы без Origin и лимит тела 12 МБ)
- [threats/05-infra.md](threats/05-infra.md) (INF-19 · Нет лимита тела запроса и таймаутов на прокси)

### ratelimit-in-memory

Сканер `scan_code`, уровень INFO.

**Что ловит:** счётчик лимита в памяти процесса (new Map).

**Как исправить:** Счётчик обнуляется при каждом рестарте и деплое: для входа и отправки кодов держи его в SQLite или Redis.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)

### suppress-no-reason

Сканер `scan_code`, уровень INFO.

**Что ловит:** подавление security-ok без причины.

**Как исправить:** Допиши причину: security-ok: \<rule-id>: <почему это безопасно>.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-18 · Слишком широкие правки, удалённые тесты, пропуск хуков)

## scan_deps

`scripts/scan_deps.py`, 22 правила. Проверяет зависимости: уязвимые и вредоносные версии, выдуманные и похожие на опечатку пакеты, скрипты установки, lock-файлы, Actions без SHA, образы без тега.

### malicious-package

Сканер `scan_deps`, уровень P0.

**Что ловит:** Версия пакета помечена как вредоносная (OSV MAL-\*).

**Как исправить:** удали пакет, поставь чистую версию, с другого компьютера смени все токены, пароли и ключи с этой машины и из CI.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-20 · Python: заражённые версии и автозапуск через .pth)
- [threats/06-supply.md](threats/06-supply.md) (SUP-06 · Тайпсквоттинг и поддельные форки библиотек)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-17 · Выдуманные и устаревшие пакеты)

### insecure-registry-url

Сканер `scan_deps`, уровень P1.

**Что ловит:** Реестр или индекс пакетов по http:// (без TLS).

**Как исправить:** используй реестр по https://.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-10 · Зависимости из git, по URL и из дополнительных индексов)

### no-lockfile

Сканер `scan_deps`, уровень P1.

**Что ловит:** У package.json с зависимостями нет lock-файла.

**Как исправить:** выполни npm install и закоммить package-lock.json, на сервере ставь через npm ci.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-09 · Lock-файл не закоммичен или игнорируется при сборке)

### package-not-found

Сканер `scan_deps`, уровень P1.

**Что ловит:** Прямой зависимости нет в реестре (slopsquatting или приватный пакет).

**Как исправить:** проверь имя: нейросети выдумывают пакеты; для приватного убедись, что он ставится из своего реестра.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-05 · Slopsquatting: нейросеть придумала пакет)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-17 · Выдуманные и устаревшие пакеты)

### package-too-new

Сканер `scan_deps`, уровень P1.

**Что ловит:** Пакет опубликован в реестре меньше 90 дней назад.

**Как исправить:** проверь автора, репозиторий и код нового пакета или замени известным аналогом.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-08 · Нет карантина свежих версий)

### possible-typosquat

Сканер `scan_deps`, уровень P1.

**Что ловит:** Имя на расстоянии 1-2 правки от популярного пакета (тайпсквоттинг).

**Как исправить:** проверь, что нужен именно этот пакет, а не популярный с похожим именем.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-06 · Тайпсквоттинг и поддельные форки библиотек)

### vulnerable-dependency

Сканер `scan_deps`, уровень P1.

**Что ловит:** Известная уязвимость в точной версии пакета.

**Как исправить:** обнови пакет до исправленной версии (у прод-зависимости CRITICAL/CVSS>=9 это P0).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-01 · Устаревший Next.js / React Server Components)
- [threats/03-injection.md](threats/03-injection.md) (INJ-28 · Устаревший Next.js/React: RCE и DoS через десериализацию RSC)
- [threats/06-supply.md](threats/06-supply.md) (SUP-04 · Нет регулярного аудита зависимостей)

### action-docker-unpinned

Сканер `scan_deps`, уровень P2.

**Что ловит:** uses: docker://образ без @sha256.

**Как исправить:** укажи образ с digest: docker://образ@sha256:...

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-13 · GitHub Actions подключены по тегу, а не по SHA)
- [threats/06-supply.md](threats/06-supply.md) (SUP-17 · Docker-образы по latest, без digest, от случайных издателей)

### action-not-pinned

Сканер `scan_deps`, уровень P2.

**Что ловит:** GitHub Action подключён по тегу или ветке, а не по SHA.

**Как исправить:** закрепи действие на полном SHA коммита (uses: owner/repo@<40 символов>).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-13 · GitHub Actions подключены по тегу, а не по SHA)
- [threats/05-infra.md](threats/05-infra.md) (INF-29 · GitHub Actions: pull_request_target, лишние права GITHUB_TOKEN, action по тегу)

### base-image-unpinned

Сканер `scan_deps`, уровень P2.

**Что ловит:** Базовый образ Docker без тега или с :latest.

**Как исправить:** укажи конкретный тег и лучше digest (node:22-alpine@sha256:...).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-17 · Docker-образы по latest, без digest, от случайных издателей)

### framework-outdated

Сканер `scan_deps`, уровень P2.

**Что ловит:** Устаревшая мажорная версия next или react.

**Как исправить:** обнови Next.js или React: старые ветки не получают исправлений безопасности.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-01 · Устаревший Next.js / React Server Components)
- [threats/03-injection.md](threats/03-injection.md) (INJ-28 · Устаревший Next.js/React: RCE и DoS через десериализацию RSC)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-06 · Next.js ниже патча: анонимный DoS одним запросом)

### fresh-version

Сканер `scan_deps`, уровень P2.

**Что ловит:** Точная версия зависимости опубликована в реестре меньше 7 суток назад (карантин).

**Как исправить:** подожди несколько дней перед обновлением: свежие версии чаще оказываются взломанными (захват аккаунта сопровождающего); карантин: min-release-age=7 в .npmrc, exclude-newer = "7 days" в \[tool.uv].

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-08 · Нет карантина свежих версий)

### install-script

Сканер `scan_deps`, уровень P2.

**Что ловит:** Пакет со скриптом установки не из белого списка.

**Как исправить:** проверь, зачем пакету install-скрипт; ставь через npm ci --ignore-scripts, нужные сборки запускай явно.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-07 · Install-скрипты зависимостей выполняются автоматически)

### lockfile-out-of-sync

Сканер `scan_deps`, уровень P2.

**Что ловит:** Зависимость из package.json отсутствует в lock-файле.

**Как исправить:** выполни установку и закоммить обновлённый lock-файл.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-09 · Lock-файл не закоммичен или игнорируется при сборке)

### lockfile-untracked

Сканер `scan_deps`, уровень P2.

**Что ловит:** lock-файл есть, но не добавлен в git.

**Как исправить:** закоммить lock-файл: без него сервер и CI ставят другие версии.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-09 · Lock-файл не закоммичен или игнорируется при сборке)

### node-engine-outdated

Сканер `scan_deps`, уровень P2.

**Что ловит:** engines.node допускает Node ниже 20.

**Как исправить:** подними минимальную версию Node в engines до LTS (22 или 24).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-26 · Заброшенные и устаревшие пакеты)

### package-low-downloads

Сканер `scan_deps`, уровень P2.

**Что ловит:** Меньше 200 скачиваний npm за неделю.

**Как исправить:** проверь репозиторий, автора и install-скрипты, при сомнении возьми популярный аналог.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-06 · Тайпсквоттинг и поддельные форки библиотек)
- [threats/06-supply.md](threats/06-supply.md) (SUP-26 · Заброшенные и устаревшие пакеты)

### pip-extra-index-url

Сканер `scan_deps`, уровень P2.

**Что ловит:** --extra-index-url: риск подмены приватного пакета публичным.

**Как исправить:** используй один --index-url с прокси или uv с index-strategy first-index.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-10 · Зависимости из git, по URL и из дополнительных индексов)

### runtime-outdated

Сканер `scan_deps`, уровень P2.

**Что ловит:** Node или Python в .nvmrc/Dockerfile ниже поддерживаемой версии.

**Как исправить:** перейди на поддерживаемую версию (Node 22/24, Python 3.12+).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-26 · Заброшенные и устаревшие пакеты)
- [threats/06-supply.md](threats/06-supply.md) (SUP-17 · Docker-образы по latest, без digest, от случайных издателей)
- [threats/06-supply.md](threats/06-supply.md) (SUP-27 · Сервер и среда выполнения без обновлений безопасности)

### unpinned-deps

Сканер `scan_deps`, уровень P2.

**Что ловит:** Python-зависимости без точной версии и без lock-файла.

**Как исправить:** зафиксируй версии lock-файлом (uv lock или poetry lock) и закоммить его.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-09 · Lock-файл не закоммичен или игнорируется при сборке)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-17 · Выдуманные и устаревшие пакеты)

### vulnerable-range

Сканер `scan_deps`, уровень P2.

**Что ловит:** Диапазон из манифеста допускает уязвимую версию (нет lock-файла).

**Как исправить:** закоммить lock-файл, чтобы знать точную версию, и обнови пакет.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-09 · Lock-файл не закоммичен или игнорируется при сборке)
- [threats/06-supply.md](threats/06-supply.md) (SUP-01 · Устаревший Next.js / React Server Components)

### install-script-allowed

Сканер `scan_deps`, уровень INFO.

**Что ловит:** Скрипты установки у известных пакетов из белого списка.

**Как исправить:** это ожидаемо (нативные модули), но с ignore-scripts их надо запускать явно.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-07 · Install-скрипты зависимостей выполняются автоматически)

## scan_live

`scripts/scan_live.py`, 93 правила. Проверяет живой сайт: TLS и срок сертификата, редирект на https, заголовки и CSP, куки, CORS, открытые служебные файлы, секреты и source maps в отдаваемом JS, смешанный контент, SRI, формы, раскрытие ошибок, открытый редирект, порты, SPF, DMARC, CAA, захват поддомена.

Общие с другим сканером правила описаны в его части: [cors-wildcard-credentials](#cors-wildcard-credentials), [csp-unsafe-eval](#csp-unsafe-eval), [csp-unsafe-inline](#csp-unsafe-inline), [open-redirect](#open-redirect).

### cert-expired

Сканер `scan_live`, уровень P0.

**Что ловит:** TLS: сертификат просрочен.

**Как исправить:** перевыпусти сертификат немедленно (Let's Encrypt, автопродление certbot).

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-01 · Нет мониторинга аптайма, сертификата и cron-задач)

### cert-hostname-mismatch

Сканер `scan_live`, уровень P0.

**Что ловит:** TLS: сертификат выдан не на этот хост.

**Как исправить:** поставь сертификат, выданный на этот домен.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)

### cors-reflect-credentials

Сканер `scan_live`, уровень P0.

**Что ловит:** CORS отражает чужой Origin при credentials=true.

**Как исправить:** не отражай Origin: белый список доменов, без credentials с ним вместе.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-11 · CORS для всех и отражение Origin)
- [threats/04-browser.md](threats/04-browser.md) (BR-18 · CORS: ACAO * вместе с credentials, отражение Origin, null)

### exposed-backup

Сканер `scan_live`, уровень P0.

**Что ловит:** бэкап backup.zip.

**Как исправить:** удали архив из веб-корня: это полный слепок сайта, часто с ключами и базой.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### exposed-database

Сканер `scan_live`, уровень P0.

**Что ловит:** база db.sqlite.

**Как исправить:** убери базу из веб-корня: любой скачает все данные пользователей.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### exposed-db-port

Сканер `scan_live`, уровень P0.

**Что ловит:** Открыт порт базы или кэша.

**Как исправить:** закрой порт БД фаерволом, слушай только 127.0.0.1.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-09 · Postgres с trust и Redis без пароля)

### exposed-env-file

Сканер `scan_live`, уровень P0.

**Что ловит:** .env с ключами.

**Как исправить:** .env нельзя класть в веб-корень: вынеси за пределы docroot и смени все ключи из него.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-03 · .env закоммичен в git или лежит в истории)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### exposed-git-dir

Сканер `scan_live`, уровень P0.

**Что ловит:** рабочий .git.

**Как исправить:** закрой доступ к /.git на сервере (deny в nginx/Caddy), выложи только собранную статику.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### exposed-htpasswd

Сканер `scan_live`, уровень P0.

**Что ловит:** .htpasswd с хешами паролей.

**Как исправить:** закрой .htpasswd на сервере, смени пароли basic-auth.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)

### exposed-private-key

Сканер `scan_live`, уровень P0.

**Что ловит:** приватный ключ id_rsa.

**Как исправить:** удали ключ из веб-корня и сгенерируй новую пару: старый ключ считай скомпрометированным.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)

### exposed-sql-dump

Сканер `scan_live`, уровень P0.

**Что ловит:** дамп dump.sql.

**Как исправить:** удали SQL-дамп из веб-корня: в нём вся база текстом.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### middleware-subrequest-bypass

Сканер `scan_live`, уровень P0.

**Что ловит:** Обход авторизации через x-middleware-subrequest (CVE-2025-29927).

**Как исправить:** обнови Next.js до пропатченной версии и режь заголовок x-middleware-subrequest на прокси.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-04 · Обход middleware/proxy: x-middleware-subrequest (CVE-2025-29927))
- [threats/06-supply.md](threats/06-supply.md) (SUP-02 · Проверка доступа только в middleware/proxy)

### password-on-http

Сканер `scan_live`, уровень P0.

**Что ловит:** Поле пароля на странице без https.

**Как исправить:** переведи страницу с формой пароля на https.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-07 · HSTS: нет заголовка, короткий max-age или преждевременный preload)
- [threats/04-browser.md](threats/04-browser.md) (BR-27 · Смешанный контент: http:// ресурсы на HTTPS-страницах)

### secret-in-served-js

Сканер `scan_live`, уровень P0.

**Что ловит:** Секрет в отдаваемом клиенту JS.

**Как исправить:** убери секрет из клиентского JS: перенеси вызов на сервер и смени ключ.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-01 · Секрет в клиентском бандле через публичный префикс)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-04 · Захардкоженный ключ известного сервиса в исходнике)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-01 · Секреты из чата попали в код, в репозиторий или в клиентский бандл)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-25 · Ключ LLM API на фронте и «публичные» ключи, которые стали секретными)
- [threats/04-browser.md](threats/04-browser.md) (BR-20 · Секреты в клиентском коде: NEXT_PUBLIC_, PUBLIC_ и токен бота в статичном сайте)

### spf-plusall

Сканер `scan_live`, уровень P0.

**Что ловит:** SPF заканчивается +all (отправка с любого сервера).

**Как исправить:** убери +all из SPF, поставь -all.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-26 · Почта домена: нет DMARC, мягкий SPF, домены без почты не закрыты)

### subdomain-takeover

Сканер `scan_live`, уровень P0.

**Что ловит:** Висячий CNAME на внешний сервис (захват поддомена).

**Как исправить:** убери CNAME или верни ресурс на сервис.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-24 · Висячий CNAME: поддомен указывает на удалённый сервис)

### analytics-on-private-page

Сканер `scan_live`, уровень P1.

**Что ловит:** Счётчик аналитики на личной странице (заказ, кабинет, админка).

**Как исправить:** убери сторонние счётчики со страниц заказа, кабинета и админки.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-23 · Токен в ссылке /order/\<token>: слабая энтропия и утечка через Referer)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-13 · Секретный адрес админки (ADMIN_PATH) как мера защиты, а не сокрытия)
- [threats/04-browser.md](threats/04-browser.md) (BR-10 · Токены в адресе утекают через Referer, логи и счётчики (/order/\<token>, коды входа))
- [threats/04-browser.md](threats/04-browser.md) (BR-23 · Яндекс Метрика с Вебвизором: запись полей форм, токены в адресах, 152-ФЗ)

### api-personal-data

Сканер `scan_live`, уровень P1.

**Что ловит:** Ответ /api без авторизации содержит email/phone.

**Как исправить:** закрой /api авторизацией: персональные данные не должны отдаваться без входа.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-06 · Route Handler без проверки прав)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-03 · Server Actions и route handlers без проверки прав внутри функции)

### cert-expiring

Сканер `scan_live`, уровень P1.

**Что ловит:** TLS: сертификат скоро истекает.

**Как исправить:** продли сертификат и настрой автопродление.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-01 · Нет мониторинга аптайма, сертификата и cron-задач)
- [threats/05-infra.md](threats/05-infra.md) (INF-15 · Нет мониторинга, оповещений и журналов: о поломке узнают от пользователей)

### cert-untrusted

Сканер `scan_live`, уровень P1.

**Что ловит:** TLS: сертификат не проходит проверку доверия.

**Как исправить:** поставь сертификат доверенного УЦ (Let's Encrypt).

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)

### cookie-no-httponly

Сканер `scan_live`, уровень P1.

**Что ловит:** Сессионная кука без HttpOnly.

**Как исправить:** добавь HttpOnly сессионным кукам (недоступны из JS).

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-14 · Слабые атрибуты cookie сессии (httpOnly/secure/sameSite/path))
- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)

### cookie-no-secure

Сканер `scan_live`, уровень P1.

**Что ловит:** Кука без Secure на https.

**Как исправить:** добавь флаг Secure всем кукам на https.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-14 · Слабые атрибуты cookie сессии (httpOnly/secure/sameSite/path))
- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)

### cookie-samesite-none-insecure

Сканер `scan_live`, уровень P1.

**Что ловит:** Кука SameSite=None без Secure.

**Как исправить:** SameSite=None допустим только вместе с Secure.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-14 · Слабые атрибуты cookie сессии (httpOnly/secure/sameSite/path))
- [threats/02-auth.md](threats/02-auth.md) (AUTH-20 · Telegram Mini App: cookie сессии не переживают iframe (SameSite))
- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)

### cors-null-origin

Сканер `scan_live`, уровень P1.

**Что ловит:** CORS: ACAO=null.

**Как исправить:** не разрешай Origin null в CORS.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-11 · CORS для всех и отражение Origin)
- [threats/04-browser.md](threats/04-browser.md) (BR-18 · CORS: ACAO * вместе с credentials, отражение Origin, null)

### csp-wildcard-script

Сканер `scan_live`, уровень P1.

**Что ловит:** CSP: script-src с широким источником (\* или https:).

**Как исправить:** перечисли конкретные источники или используй nonce/strict-dynamic.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/06-supply.md](threats/06-supply.md) (SUP-11 · Скрипты с чужого CDN без SRI и с плавающей версией)
- [threats/04-browser.md](threats/04-browser.md) (BR-05 · Слабые директивы CSP: https:, *, data:, CDN в списке, нет object-src и base-uri)

### dir-listing

Сканер `scan_live`, уровень P1.

**Что ловит:** Открытый листинг каталога.

**Как исправить:** выключи автолистинг каталогов (autoindex off).

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-17 · file_server с browse и корнем шире нужного)

### error-disclosure

Сканер `scan_live`, уровень P1.

**Что ловит:** Стектрейс или отладка в теле ответа.

**Как исправить:** выключи режим отладки в проде, отдавай общую страницу ошибки.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-03 · Секреты, коды и персональные данные в логах)
- [threats/04-browser.md](threats/04-browser.md) (BR-28 · Стектрейсы на страницах ошибок, dev-режим на сервере, текст исключения в ответе)

### exposed-claude-config

Сканер `scan_live`, уровень P1.

**Что ловит:** локальные настройки Claude Code.

**Как исправить:** не выкладывай .claude в веб-корень: там разрешения, хуки и пути; закрой на сервере.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-15 · Секрет в .claude, .mcp.json и settings.local.json)

### exposed-deploy-config

Сканер `scan_live`, уровень P1.

**Что ловит:** docker-compose.yml.

**Как исправить:** не выкладывай docker-compose.yml: в нём порты, пароли и структура сервисов.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-08 · Секреты в Docker-образе и его слоях)

### exposed-dev-port

Сканер `scan_live`, уровень P1.

**Что ловит:** Открыт dev или служебный порт.

**Как исправить:** закрой dev-порт фаерволом, наружу только 443 через реверс-прокси.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-05 · VPS 2 ГБ без лимитов памяти и таймаутов)
- [threats/05-infra.md](threats/05-infra.md) (INF-05 · Приложение слушает 0.0.0.0 и доступно в обход Caddy)

### exposed-dsstore

Сканер `scan_live`, уровень P1.

**Что ловит:** .DS_Store (карта файлов Mac).

**Как исправить:** удали .DS_Store, он раскрывает имена файлов и папок; добавь его в .gitignore.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)

### exposed-ftp-port

Сканер `scan_live`, уровень P1.

**Что ловит:** Открыт порт FTP (пароли открытым текстом).

**Как исправить:** закрой FTP (21), используй SFTP.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)

### exposed-internal-doc

Сканер `scan_live`, уровень P1.

**Что ловит:** CLAUDE.md (внутренние инструкции).

**Как исправить:** не клади CLAUDE.md в веб-корень: он раскрывает устройство проекта.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-20 · Секрет в README, DEPLOY.md, SERVER.md, скриншотах репозитория)

### exposed-server-info

Сканер `scan_live`, уровень P1.

**Что ловит:** Apache server-status.

**Как исправить:** закрой /server-status на IP владельца (mod_status), он показывает запросы и клиентов.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)
- [threats/04-browser.md](threats/04-browser.md) (BR-28 · Стектрейсы на страницах ошибок, dev-режим на сервере, текст исключения в ответе)

### exposed-sftp-config

Сканер `scan_live`, уровень P1.

**Что ловит:** sftp.json (доступ к серверу).

**Как исправить:** срочно смени пароль SFTP: файл sftp.json обычно содержит логин и пароль деплоя.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)

### exposed-telnet-port

Сканер `scan_live`, уровень P1.

**Что ловит:** Открыт порт Telnet.

**Как исправить:** закрой Telnet (23): устаревший открытый протокол.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)

### exposed-wpconfig

Сканер `scan_live`, уровень P1.

**Что ловит:** wp-config.php.bak (пароль БД).

**Как исправить:** удали резервную копию wp-config: сервер отдаёт её как текст с паролем базы; смени пароль БД.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)

### form-insecure-action

Сканер `scan_live`, уровень P1.

**Что ловит:** Форма отправляется на http://.

**Как исправить:** смени action формы на https.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-27 · Смешанный контент: http:// ресурсы на HTTPS-страницах)

### form-third-party

Сканер `scan_live`, уровень P1.

**Что ловит:** Форма шлёт данные на чужой домен (152-ФЗ).

**Как исправить:** собирай персональные данные на своём домене и сервере.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-03 · Формы и базы в иностранных сервисах: нарушение локализации)

### missing-sri

Сканер `scan_live`, уровень P1.

**Что ловит:** Скрипт с CDN без integrity (SRI).

**Как исправить:** добавь integrity (SRI) и crossorigin к скриптам с CDN.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-11 · Скрипты с чужого CDN без SRI и с плавающей версией)
- [threats/04-browser.md](threats/04-browser.md) (BR-22 · Скрипты с CDN без SRI и без точной версии)

### mixed-content

Сканер `scan_live`, уровень P1.

**Что ловит:** Смешанный контент: http-ресурсы на https-странице.

**Как исправить:** грузи ресурсы по https.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-27 · Смешанный контент: http:// ресурсы на HTTPS-страницах)

### no-clickjacking-protection

Сканер `scan_live`, уровень P1.

**Что ловит:** Нет X-Frame-Options и нет frame-ancestors.

**Как исправить:** добавь X-Frame-Options: DENY или CSP frame-ancestors 'none'.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-18 · Telegram Mini App: доверие initDataUnsafe без проверки HMAC на сервере)
- [threats/04-browser.md](threats/04-browser.md) (BR-08 · Встраивание во фрейм: frame-ancestors, X-Frame-Options и Telegram Mini App)

### no-csp

Сканер `scan_live`, уровень P1.

**Что ловит:** Нет Content-Security-Policy.

**Как исправить:** добавь CSP: default-src 'self'; object-src 'none'; base-uri 'self'.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/03-injection.md](threats/03-injection.md) (INJ-02 · dangerouslySetInnerHTML / innerHTML с недоверенными данными)
- [threats/04-browser.md](threats/04-browser.md) (BR-01 · 'unsafe-inline' в script-src без nonce или хэша)
- [threats/04-browser.md](threats/04-browser.md) (BR-03 · Статичные сайты (Astro, HTML, GitHub Pages): CSP только через meta или вовсе без неё)

### no-dmarc

Сканер `scan_live`, уровень P1.

**Что ловит:** Нет DMARC-записи.

**Как исправить:** настрой DMARC: v=DMARC1; p=quarantine (или reject).

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-26 · Почта домена: нет DMARC, мягкий SPF, домены без почты не закрыты)

### no-hsts

Сканер `scan_live`, уровень P1.

**Что ловит:** Нет заголовка HSTS.

**Как исправить:** включи HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/04-browser.md](threats/04-browser.md) (BR-07 · HSTS: нет заголовка, короткий max-age или преждевременный preload)
- [threats/05-infra.md](threats/05-infra.md) (INF-20 · Заголовки безопасности есть только у одного сайта, HSTS не задан)

### no-https

Сканер `scan_live`, уровень P1.

**Что ловит:** Сайт открыт по http:// без TLS.

**Как исправить:** поставь сертификат Let's Encrypt и включи https.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-07 · HSTS: нет заголовка, короткий max-age или преждевременный preload)
- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)

### no-https-redirect

Сканер `scan_live`, уровень P1.

**Что ловит:** http:// не перенаправляется на https.

**Как исправить:** настрой 301-редирект с http на https.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-07 · HSTS: нет заголовка, короткий max-age или преждевременный preload)
- [threats/05-infra.md](threats/05-infra.md) (INF-20 · Заголовки безопасности есть только у одного сайта, HSTS не задан)

### no-spf

Сканер `scan_live`, уровень P1.

**Что ловит:** Нет SPF-записи (письма легко подделать).

**Как исправить:** настрой SPF: v=spf1 ... -all.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-26 · Почта домена: нет DMARC, мягкий SPF, домены без почты не закрыты)

### old-tls

Сканер `scan_live`, уровень P1.

**Что ловит:** TLS: сервер принимает устаревший TLS 1.0/1.1.

**Как исправить:** отключи TLS 1.0/1.1, оставь только TLS 1.2 и 1.3.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)

### private-page-referrer

Сканер `scan_live`, уровень P1.

**Что ловит:** Личная страница с токеном без Referrer-Policy: no-referrer.

**Как исправить:** добавь Referrer-Policy: no-referrer страницам с токеном в пути.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-23 · Токен в ссылке /order/\<token>: слабая энтропия и утечка через Referer)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-22 · Токен и секрет в URL, утечка через Referer и логи прокси)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (PAY-08 · Предсказуемые или утекающие токены заказов /order/\<token>)
- [threats/04-browser.md](threats/04-browser.md) (BR-10 · Токены в адресе утекают через Referer, логи и счётчики (/order/\<token>, коды входа))

### reflected-input

Сканер `scan_live`, уровень P1.

**Что ловит:** Ввод вернулся в ответ без экранирования.

**Как исправить:** экранируй пользовательский ввод в HTML (защита от XSS).

**Подробно:**

- [threats/03-injection.md](threats/03-injection.md) (INJ-02 · dangerouslySetInnerHTML / innerHTML с недоверенными данными)

### weak-tls-version

Сканер `scan_live`, уровень P1.

**Что ловит:** TLS: согласован протокол ниже TLS 1.2.

**Как исправить:** отключи протоколы ниже TLS 1.2 в конфиге сервера.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)

### cookie-broad-domain

Сканер `scan_live`, уровень P2.

**Что ловит:** Сессионная кука с широким Domain.

**Как исправить:** не расширяй Domain у сессионной куки на родительский домен.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-14 · Слабые атрибуты cookie сессии (httpOnly/secure/sameSite/path))
- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)

### cookie-no-samesite

Сканер `scan_live`, уровень P2.

**Что ловит:** Кука без SameSite.

**Как исправить:** задай SameSite=Lax (или Strict) кукам.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-14 · Слабые атрибуты cookie сессии (httpOnly/secure/sameSite/path))
- [threats/04-browser.md](threats/04-browser.md) (BR-14 · Сессионные куки без __Host-, Secure, HttpOnly и явного SameSite)

### csp-no-base-uri

Сканер `scan_live`, уровень P2.

**Что ловит:** CSP: нет base-uri.

**Как исправить:** добавь base-uri 'self' в CSP.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/04-browser.md](threats/04-browser.md) (BR-05 · Слабые директивы CSP: https:, *, data:, CDN в списке, нет object-src и base-uri)

### csp-no-object-src

Сканер `scan_live`, уровень P2.

**Что ловит:** CSP: нет object-src 'none'.

**Как исправить:** добавь object-src 'none' в CSP.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/04-browser.md](threats/04-browser.md) (BR-05 · Слабые директивы CSP: https:, *, data:, CDN в списке, нет object-src и base-uri)

### csp-report-only

Сканер `scan_live`, уровень P2.

**Что ловит:** CSP только в режиме Report-Only.

**Как исправить:** переведи CSP из Report-Only в рабочий Content-Security-Policy.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/04-browser.md](threats/04-browser.md) (BR-06 · Нет отчётов о нарушениях CSP и нет режима Report-Only при раскатке)

### dmarc-none

Сканер `scan_live`, уровень P2.

**Что ловит:** DMARC p=none (подделки не блокируются).

**Как исправить:** переведи DMARC на p=quarantine или reject.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-26 · Почта домена: нет DMARC, мягкий SPF, домены без почты не закрыты)

### exposed-composer-json

Сканер `scan_live`, уровень P2.

**Что ловит:** composer.json.

**Как исправить:** убери composer.json из веб-корня: он раскрывает зависимости PHP.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-01 · Устаревший Next.js / React Server Components)

### exposed-db-admin

Сканер `scan_live`, уровень P2.

**Что ловит:** Adminer (веб-доступ к БД).

**Как исправить:** удали adminer.php из веб-корня или закрой его паролем и по IP.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)

### exposed-env-example

Сканер `scan_live`, уровень P2.

**Что ловит:** пример .env.

**Как исправить:** пример без значений можно оставить, но проверь, что там нет реальных ключей.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-07 · .env.example с настоящими значениями)

### exposed-htaccess

Сканер `scan_live`, уровень P2.

**Что ловит:** .htaccess.

**Как исправить:** закрой доступ к .htaccess (обычно Apache уже блокирует, проверь конфиг).

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)

### exposed-idea-config

Сканер `scan_live`, уровень P2.

**Что ловит:** .idea/workspace.xml.

**Как исправить:** закрой папку .idea на сервере: она раскрывает структуру и иногда пути/задачи.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-20 · Секрет в README, DEPLOY.md, SERVER.md, скриншотах репозитория)

### exposed-npmrc

Сканер `scan_live`, уровень P2.

**Что ловит:** .npmrc (может быть с \_authToken).

**Как исправить:** убери .npmrc из веб-корня, если внутри \_authToken: отзови токен npm.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-16 · Токены реестров и GitHub в репозитории)

### exposed-vcs-dir

Сканер `scan_live`, уровень P2.

**Что ловит:** каталог .svn.

**Как исправить:** закрой /.svn на сервере: он раскрывает историю кода.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### no-caa

Сканер `scan_live`, уровень P2.

**Что ловит:** Нет записи CAA.

**Как исправить:** добавь CAA-запись, разреши выпуск только своему УЦ.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)

### no-nosniff

Сканер `scan_live`, уровень P2.

**Что ловит:** Нет X-Content-Type-Options: nosniff.

**Как исправить:** добавь заголовок X-Content-Type-Options: nosniff.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-09 · Нет nosniff, а загрузки пользователей отдаются как SVG или HTML с основного домена)
- [threats/05-infra.md](threats/05-infra.md) (INF-20 · Заголовки безопасности есть только у одного сайта, HSTS не задан)

### no-referrer-policy

Сканер `scan_live`, уровень P2.

**Что ловит:** Нет или небезопасный Referrer-Policy.

**Как исправить:** добавь Referrer-Policy: strict-origin-when-cross-origin.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-22 · Токен и секрет в URL, утечка через Referer и логи прокси)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-23 · Токен в ссылке /order/\<token>: слабая энтропия и утечка через Referer)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)
- [threats/04-browser.md](threats/04-browser.md) (BR-10 · Токены в адресе утекают через Referer, логи и счётчики (/order/\<token>, коды входа))

### private-cacheable

Сканер `scan_live`, уровень P2.

**Что ловит:** Личная страница без Cache-Control private/no-store.

**Как исправить:** добавь Cache-Control: private, no-store личным страницам.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-23 · Токен в ссылке /order/\<token>: слабая энтропия и утечка через Referer)
- [threats/04-browser.md](threats/04-browser.md) (BR-26 · Cache-Control на личных страницах: общий кэш отдаёт чужие данные)

### robots-admin-path

Сканер `scan_live`, уровень P2.

**Что ловит:** robots.txt раскрывает адрес админки.

**Как исправить:** убери адрес админки из robots.txt: он публичен.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-05 · Перечисление аккаунтов и парсинг ботами)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-13 · Секретный адрес админки (ADMIN_PATH) как мера защиты, а не сокрытия)
- [threats/04-browser.md](threats/04-browser.md) (BR-30 · Нет security.txt, а robots.txt перечисляет скрытые адреса)

### sitemap-private-page

Сканер `scan_live`, уровень P2.

**Что ловит:** Личные страницы попали в sitemap.xml.

**Как исправить:** убери /order, /account и подобные пути из sitemap.xml.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-15 · Страницы заказа и кабинета: токены, индексация, аналитика)

### source-map-exposed

Сканер `scan_live`, уровень P2.

**Что ловит:** Доступна карта исходников (.map).

**Как исправить:** не выкладывай .map в прод (убери sourcemap или закрой доступ).

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-06 · Source maps в проде выкладывают исходники и секреты)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-15 · Отладочные эндпоинты и подробные ошибки)
- [threats/04-browser.md](threats/04-browser.md) (BR-13 · Раскрытие версий и исходников: X-Powered-By, Server, source maps, адрес админки в бандле)

### spf-softall

Сканер `scan_live`, уровень P2.

**Что ловит:** SPF мягкий (~all/?all).

**Как исправить:** ужесточи SPF до -all.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-26 · Почта домена: нет DMARC, мягкий SPF, домены без почты не закрыты)

### tma-frame-ancestors

Сканер `scan_live`, уровень P2.

**Что ловит:** Telegram Mini App без frame-ancestors для telegram.

**Как исправить:** задай CSP frame-ancestors для telegram и проверяй подпись initData на сервере.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-18 · Telegram Mini App: доверие initDataUnsafe без проверки HMAC на сервере)
- [threats/02-auth.md](threats/02-auth.md) (AUTH-20 · Telegram Mini App: cookie сессии не переживают iframe (SameSite))
- [threats/04-browser.md](threats/04-browser.md) (BR-08 · Встраивание во фрейм: frame-ancestors, X-Frame-Options и Telegram Mini App)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-34 · Заголовки и cookie, ослабленные ради Telegram Mini App и работы во фрейме)

### trace-enabled

Сканер `scan_live`, уровень P2.

**Что ловит:** Разрешён метод TRACE.

**Как исправить:** запрети TRACE на сервере (TraceEnable off).

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-28 · Стектрейсы на страницах ошибок, dev-режим на сервере, текст исключения в ответе)

### version-disclosure

Сканер `scan_live`, уровень P2.

**Что ловит:** Раскрытие версии сервера или фреймворка.

**Как исправить:** убери X-Powered-By и спрячь версию в заголовке Server.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-01 · Устаревший Next.js / React Server Components)
- [threats/04-browser.md](threats/04-browser.md) (BR-13 · Раскрытие версий и исходников: X-Powered-By, Server, source maps, адрес админки в бандле)

### weak-hsts

Сканер `scan_live`, уровень P2.

**Что ловит:** HSTS с коротким max-age (меньше 180 суток).

**Как исправить:** подними max-age HSTS минимум до 15552000 (180 суток).

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-07 · HSTS: нет заголовка, короткий max-age или преждевременный preload)
- [threats/05-infra.md](threats/05-infra.md) (INF-20 · Заголовки безопасности есть только у одного сайта, HSTS не задан)

### alt-https-port-open

Сканер `scan_live`, уровень INFO.

**Что ловит:** Открыт альтернативный HTTPS-порт.

**Как исправить:** проверь валидность сертификата, не забытый ли это сервис.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)

### dnssec

Сканер `scan_live`, уровень INFO.

**Что ловит:** Состояние DNSSEC.

**Как исправить:** по желанию включи DNSSEC у регистратора.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-25 · Домен: аккаунт регистратора без 2FA, срок оплаты, почта восстановления, DNSSEC)

### exposed-package-json

Сканер `scan_live`, уровень INFO.

**Что ловит:** package.json.

**Как исправить:** package.json на статике обычно не страшен, но раскрывает зависимости и скрипты.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-01 · Устаревший Next.js / React Server Components)

### http-versions

Сканер `scan_live`, уровень INFO.

**Что ловит:** Поддержка HTTP/2 и HTTP/3.

**Как исправить:** по желанию включи HTTP/2 и HTTP/3 для скорости.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-04 · Фаервол закрыт для IPv4, а IPv6 открыт)

### mail-info

Сканер `scan_live`, уровень INFO.

**Что ловит:** Почтовые записи MX (справочно).

**Как исправить:** справочно: домен принимает почту, важны SPF/DMARC.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-05 · Трансграничная передача без уведомления: почта, LLM, распознавание речи)

### no-permissions-policy

Сканер `scan_live`, уровень INFO.

**Что ловит:** Нет Permissions-Policy.

**Как исправить:** по желанию добавь Permissions-Policy (камера, микрофон, геолокация).

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-11 · Permissions-Policy: не отключены лишние API, Web Serial разрешён всем)

### no-security-txt

Сканер `scan_live`, уровень INFO.

**Что ловит:** Нет /.well-known/security.txt.

**Как исправить:** по желанию добавь security.txt с контактом.

**Подробно:**

- [threats/04-browser.md](threats/04-browser.md) (BR-30 · Нет security.txt, а robots.txt перечисляет скрытые адреса)

### robots-disallow

Сканер `scan_live`, уровень INFO.

**Что ловит:** robots.txt раскрывает скрытые адреса.

**Как исправить:** помни: robots.txt публичен, не прячь им приватное.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-05 · Перечисление аккаунтов и парсинг ботами)
- [threats/04-browser.md](threats/04-browser.md) (BR-30 · Нет security.txt, а robots.txt перечисляет скрытые адреса)

### smtp-port-open

Сканер `scan_live`, уровень INFO.

**Что ловит:** Открыт порт SMTP.

**Как исправить:** проверь, что это не открытый релей.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/05-infra.md](threats/05-infra.md) (INF-26 · Почта домена: нет DMARC, мягкий SPF, домены без почты не закрыты)

### ssh-port-open

Сканер `scan_live`, уровень INFO.

**Что ловит:** Открыт порт SSH.

**Как исправить:** держи вход по ключу, отключи пароль, поставь fail2ban.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)

### third-party-scripts

Сканер `scan_live`, уровень INFO.

**Что ловит:** Внешние скрипты на странице.

**Как исправить:** проверь, что каждому внешнему скрипту можно доверять.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-04 · Иностранные счётчики, пиксели, капчи, шрифты и встраивания)
- [threats/06-supply.md](threats/06-supply.md) (SUP-11 · Скрипты с чужого CDN без SRI и с плавающей версией)

### yandex-webvisor

Сканер `scan_live`, уровень INFO.

**Что ловит:** Яндекс Метрика с записью ввода в формы.

**Как исправить:** отключи запись полей форм в Вебвизоре или предупреди в политике.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-04 · Иностранные счётчики, пиксели, капчи, шрифты и встраивания)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-19 · Избыточный сбор: IP и user-agent в счётчиках, лишние поля)
- [threats/04-browser.md](threats/04-browser.md) (BR-23 · Яндекс Метрика с Вебвизором: запись полей форм, токены в адресах, 152-ФЗ)

## server_audit

`scripts/server_audit_parse.py`, 65 правил. Проверяет сервер: вывод `server_audit.sh` (ОС и обновления, пользователи и ключи, sshd, fail2ban, порты, фаервол и Docker, службы, права на `.env` и базы, веб-корни, Caddy, сертификаты, бэкапы, cron), разобранный `server_audit_parse.py`.

Общие с другим сканером правила описаны в его части: [backup-unencrypted](#backup-unencrypted), [caddy-browse](#caddy-browse), [nginx-autoindex](#nginx-autoindex).

### caddy-admin-public

Сканер `server_audit`, уровень P0.

**Что ловит:** admin API Caddy открыт на всех адресах.

**Как исправить:** Верни admin API на localhost:2019 (или admin off) в глобальном блоке Caddyfile.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/03-injection.md](threats/03-injection.md) (INJ-13 · SSRF: fetch/requests по URL от пользователя)
- [threats/05-infra.md](threats/05-infra.md) (INF-16 · Admin API Caddy доступен локальным процессам, контейнерам или всему интернету)

### db-listens-public

Сканер `server_audit`, уровень P0.

**Что ловит:** База слушает на публичном адресе.

**Как исправить:** Привяжи базу к 127.0.0.1 (или к сети Docker без публикации порта) и закрой порт фаерволом.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-05 · Приложение слушает 0.0.0.0 и доступно в обход Caddy)
- [threats/05-infra.md](threats/05-infra.md) (INF-09 · Postgres с trust и Redis без пароля)

### docker-api-public

Сканер `server_audit`, уровень P0.

**Что ловит:** API Docker открыт наружу.

**Как исправить:** Немедленно закрой API Docker: убери -H tcp:// из настроек dockerd и оставь только unix-сокет.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-31 · Docker API открыт по TCP (2375/2376) без TLS)

### docker-db-port-public

Сканер `server_audit`, уровень P0.

**Что ловит:** Контейнер публикует порт базы на всех адресах.

**Как исправить:** Убери публикацию порта базы из compose (ports) или замени её на 127.0.0.1:порт:порт.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-08 · Опубликованный порт Docker обходит фаервол)

### extra-uid0

Сканер `server_audit`, уровень P0.

**Что ловит:** Второй пользователь с UID 0 (след взлома).

**Как исправить:** Выясни, откуда второй пользователь с UID 0 (частый след взлома): удали его и проверь сервер целиком.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (IR-01 · Нет плана на первый час после взлома или утечки)

### sensitive-in-webroot

Сканер `server_audit`, уровень P0.

**Что ловит:** Служебный файл в веб-корне (.git, .env, бэкап).

**Как исправить:** Убери файл из веб-корня (выкладывай только папку сборки) и закрой служебные пути в Caddy: respond 404 для /.git/\*, /.env\* и архивов.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-11 · Caddy отдаёт .env, .git, бэкапы и логи из веб-корня)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-02 · База, дампы и логи с ПДн в git, CI и публичной папке)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-03 · Бэкапы, дампы и база доступны из веба или из Git)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-18 · Из веб-корня отдаются .git, .env, базы и бэкапы)

### ssh-empty-passwords

Сканер `server_audit`, уровень P0.

**Что ловит:** Разрешены пустые пароли SSH.

**Как исправить:** Немедленно поставь PermitEmptyPasswords no и PasswordAuthentication no, затем перезапусти ssh.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### ssh-password-auth

Сканер `server_audit`, уровень P0.

**Что ловит:** Разрешён вход по паролю по SSH.

**Как исправить:** Поставь PasswordAuthentication no в /etc/ssh/sshd_config.d/00-hardening.conf, проверь вход по ключу во второй сессии и перезапусти ssh.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)
- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### world-readable-secret

Сканер `server_audit`, уровень P0.

**Что ловит:** Секрет или ключ читается всеми пользователями.

**Как исправить:** Закрой файл от чужих: chmod 600, владелец пользователь службы; ключи и .env не храни в веб-корне.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-01 · Секрет в клиентском бандле через публичный префикс)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-26 · Нет базовых мер по ст. 18.1, 19 и ПП № 1119)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-14 · Файлы проекта раздаются наружу: .env, .git, SQLite, бэкапы, sourcemaps)
- [threats/05-infra.md](threats/05-infra.md) (INF-11 · .env, база SQLite и бэкапы читаются любым пользователем сервера)

### backup-stale

Сканер `server_audit`, уровень P1.

**Что ловит:** Самый свежий бэкап слишком старый.

**Как исправить:** Проверь задание бэкапа в cron или таймере и его логи: последний бэкап слишком старый.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-02 · Бэкапы только на том же сервере, без шифрования и без проверки восстановления)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-01 · Нет мониторинга аптайма, сертификата и cron-задач)
- [threats/05-infra.md](threats/05-infra.md) (INF-14 · Бэкапы без шифрования, на том же сервере и без проверки восстановления)

### backup-world-readable

Сканер `server_audit`, уровень P1.

**Что ловит:** Бэкапы читаются всеми пользователями.

**Как исправить:** Поставь права 600 на файлы бэкапов и 700 на их каталог.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-02 · Бэкапы только на том же сервере, без шифрования и без проверки восстановления)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-16 · Бэкапы: без шифрования, читаемы всеми, бессрочные или за рубежом)
- [threats/05-infra.md](threats/05-infra.md) (INF-14 · Бэкапы без шифрования, на том же сервере и без проверки восстановления)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-25 · Бэкапы с секретами читаемы всем или ключ age лежит рядом с ними)

### cron-pipe-to-shell

Сканер `server_audit`, уровень P1.

**Что ловит:** cron скачивает код и передаёт в shell.

**Как исправить:** Держи скрипт на сервере или скачивай его в файл, сверяй хэш и только потом запускай.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-25 · Установка по команде «скачай и выполни»)

### docker-bypasses-firewall

Сканер `server_audit`, уровень P1.

**Что ловит:** Docker публикует порты в обход фаервола.

**Как исправить:** Публикуй порты контейнеров как 127.0.0.1:порт:порт или добавь запрещающие правила в цепочку DOCKER-USER.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/05-infra.md](threats/05-infra.md) (INF-08 · Опубликованный порт Docker обходит фаервол)

### docker-privileged

Сканер `server_audit`, уровень P1.

**Что ловит:** Контейнер запущен с --privileged.

**Как исправить:** Убери privileged: true и выдай только нужные capabilities (cap_add) или устройства.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста)

### docker-sock-mounted

Сканер `server_audit`, уровень P1.

**Что ловит:** В контейнер смонтирован docker.sock.

**Как исправить:** Не монтируй /var/run/docker.sock в контейнер; если он нужен, ставь docker-socket-proxy с ограничением API.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста)

### env-file-owner

Сканер `server_audit`, уровень P1.

**Что ловит:** EnvironmentFile принадлежит не той учётке.

**Как исправить:** Сделай владельцем файла root (chown root:root) или пользователя самой службы.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-10 · Секрет в systemd unit через Environment=)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-26 · Нет базовых мер по ст. 18.1, 19 и ПП № 1119)
- [threats/05-infra.md](threats/05-infra.md) (INF-11 · .env, база SQLite и бэкапы читаются любым пользователем сервера)

### env-file-perms

Сканер `server_audit`, уровень P1.

**Что ловит:** EnvironmentFile с широкими правами.

**Как исправить:** Поставь на файл с переменными права 600 (владелец root или пользователь службы).

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-10 · Секрет в systemd unit через Environment=)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-26 · Нет базовых мер по ст. 18.1, 19 и ПП № 1119)
- [threats/05-infra.md](threats/05-infra.md) (INF-11 · .env, база SQLite и бэкапы читаются любым пользователем сервера)

### firewall-open

Сканер `server_audit`, уровень P1.

**Что ловит:** Фаервол не закрывает лишние порты (IPv4).

**Как исправить:** Разреши только SSH, 80 и 443, поставь политику INPUT DROP и сохрани правила (netfilter-persistent save).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-04 · Фаервол закрыт для IPv4, а IPv6 открыт)

### firewall-open-ipv6

Сканер `server_audit`, уровень P1.

**Что ловит:** Фаервол не закрывает лишние порты (IPv6).

**Как исправить:** Повтори правила для IPv6 в ip6tables с политикой INPUT DROP и сохрани их (netfilter-persistent save).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-04 · Фаервол закрыт для IPv4, а IPv6 открыт)

### no-auto-updates

Сканер `server_audit`, уровень P1.

**Что ловит:** Не включены автообновления безопасности.

**Как исправить:** Поставь и включи автообновления: apt install unattended-upgrades, затем dpkg-reconfigure -plow unattended-upgrades.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-03 · Автообновления безопасности выключены или не доходят до перезагрузки)
- [threats/06-supply.md](threats/06-supply.md) (SUP-27 · Сервер и среда выполнения без обновлений безопасности)

### no-backups

Сканер `server_audit`, уровень P1.

**Что ловит:** Не найдено бэкапов своих данных.

**Как исправить:** Настрой ежедневный бэкап баз и данных (restic или borg) с шифрованием и копией вне сервера.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-01 · Копия SQLite через cp при работающей базе)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-02 · Бэкапы только на том же сервере, без шифрования и без проверки восстановления)
- [threats/05-infra.md](threats/05-infra.md) (INF-14 · Бэкапы без шифрования, на том же сервере и без проверки восстановления)

### pending-security-updates

Сканер `server_audit`, уровень P1.

**Что ловит:** Не установлены обновления безопасности.

**Как исправить:** Установи обновления безопасности: apt update и apt upgrade (или unattended-upgrade -v).

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-03 · Автообновления безопасности выключены или не доходят до перезагрузки)
- [threats/06-supply.md](threats/06-supply.md) (SUP-27 · Сервер и среда выполнения без обновлений безопасности)

### secret-in-unit

Сканер `server_audit`, уровень P1.

**Что ловит:** Секрет в systemd unit (Environment= или ExecStart).

**Как исправить:** Перенеси секреты в EnvironmentFile с правами 600 root:root (или в LoadCredential) и убери их из Environment= и аргументов.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-10 · Секрет в systemd unit через Environment=)
- [threats/05-infra.md](threats/05-infra.md) (INF-12 · Токены в Environment= unit-файла видны любому пользователю)

### service-listens-public

Сканер `server_audit`, уровень P1.

**Что ловит:** Служба слушает на публичном адресе.

**Как исправить:** Привяжи сервис к 127.0.0.1 и отдавай наружу через Caddy, либо закрой порт фаерволом.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-05 · VPS 2 ГБ без лимитов памяти и таймаутов)
- [threats/05-infra.md](threats/05-infra.md) (INF-05 · Приложение слушает 0.0.0.0 и доступно в обход Caddy)

### ssh-dss-key

Сканер `server_audit`, уровень P1.

**Что ловит:** Слабый ключ ssh-dss в authorized_keys.

**Как исправить:** Удали ключ ssh-dss из authorized_keys и замени его на ed25519 (ssh-keygen -t ed25519).

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-02 · Лишние и неограниченные SSH-ключи, ключ без пароля на рабочей машине)

### ssh-kbd-interactive

Сканер `server_audit`, уровень P1.

**Что ловит:** Разрешён keyboard-interactive вход.

**Как исправить:** Поставь KbdInteractiveAuthentication no, если не используешь двухфакторный вход через PAM.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### ssh-root-login

Сканер `server_audit`, уровень P1.

**Что ловит:** Разрешён вход root по SSH.

**Как исправить:** Поставь PermitRootLogin prohibit-password (или no) в /etc/ssh/sshd_config.d/ и перезапусти ssh, проверив вход во второй сессии.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### tls-cert-expiring

Сканер `server_audit`, уровень P1.

**Что ловит:** Сертификат истёк или скоро истекает.

**Как исправить:** Посмотри journalctl -u caddy: обычно мешает закрытый порт 80 или 443, DNS не на этот сервер или лимит Let's Encrypt.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-01 · Нет мониторинга аптайма, сертификата и cron-задач)
- [threats/05-infra.md](threats/05-infra.md) (INF-22 · TLS: продление без контроля, CAA против запасного УЦ, on-demand без ask)

### crowdsec-no-bouncer

Сканер `server_audit`, уровень P2.

**Что ловит:** crowdsec без bouncer (только пишет атаки).

**Как исправить:** Поставь bouncer (crowdsec-firewall-bouncer-iptables), иначе crowdsec только записывает атаки.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)
- [threats/05-infra.md](threats/05-infra.md) (INF-06 · fail2ban или CrowdSec стоят, но ничего не блокируют)

### docker-port-public

Сканер `server_audit`, уровень P2.

**Что ловит:** Контейнер публикует порт на всех адресах.

**Как исправить:** Публикуй порт как 127.0.0.1:порт:порт, если к нему ходит только Caddy.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/05-infra.md](threats/05-infra.md) (INF-08 · Опубликованный порт Docker обходит фаервол)

### docker-root-user

Сканер `server_audit`, уровень P2.

**Что ловит:** Контейнер работает от root.

**Как исправить:** Задай пользователя без прав root в образе или compose (USER или user: 1000:1000).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)
- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)

### f2b-no-sshd-jail

Сканер `server_audit`, уровень P2.

**Что ловит:** fail2ban без jail sshd.

**Как исправить:** Включи jail sshd в /etc/fail2ban/jail.local (\[sshd] enabled = true) и перезапусти fail2ban.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/05-infra.md](threats/05-infra.md) (INF-06 · fail2ban или CrowdSec стоят, но ничего не блокируют)

### firewall-not-persistent

Сканер `server_audit`, уровень P2.

**Что ловит:** Правила фаервола не сохраняются при перезагрузке.

**Как исправить:** Сохрани правила (netfilter-persistent save) и включи службу netfilter-persistent, чтобы они пережили перезагрузку.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/05-infra.md](threats/05-infra.md) (INF-04 · Фаервол закрыт для IPv4, а IPv6 открыт)

### no-bruteforce-protection

Сканер `server_audit`, уровень P2.

**Что ловит:** Нет защиты от перебора (fail2ban/crowdsec).

**Как исправить:** Поставь fail2ban с jail sshd (или crowdsec с bouncer), даже если вход по паролю выключен.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-03 · Рейт-лимит по подделываемому IP или только в памяти процесса)
- [threats/05-infra.md](threats/05-infra.md) (INF-06 · fail2ban или CrowdSec стоят, но ничего не блокируют)

### ntp-not-synced

Сканер `server_audit`, уровень P2.

**Что ловит:** Часы не синхронизированы по NTP.

**Как исправить:** Включи синхронизацию времени: timedatectl set-ntp true (и проверь systemd-timesyncd).

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-12 · TOTP админки: окно, повтор кода, отсутствие блокировки)
- [threats/05-infra.md](threats/05-infra.md) (INF-15 · Нет мониторинга, оповещений и журналов: о поломке узнают от пользователей)

### reboot-required

Сканер `server_audit`, уровень P2.

**Что ловит:** Нужна перезагрузка после обновлений.

**Как исправить:** Перезагрузи сервер в спокойное время, чтобы заработали обновлённое ядро и библиотеки.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-03 · Автообновления безопасности выключены или не доходят до перезагрузки)
- [threats/06-supply.md](threats/06-supply.md) (SUP-27 · Сервер и среда выполнения без обновлений безопасности)

### secret-in-cron

Сканер `server_audit`, уровень P2.

**Что ловит:** Секрет в строке cron (виден в ps).

**Как исправить:** Вынеси секрет в файл с правами 600 и читай его в скрипте, а не в строке crontab.

**Подробно:**

- [threats/01-secrets.md](threats/01-secrets.md) (SEC-10 · Секрет в systemd unit через Environment=)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-03 · Секреты, коды и персональные данные в логах)

### ssh-maxauthtries

Сканер `server_audit`, уровень P2.

**Что ловит:** MaxAuthTries больше 3.

**Как исправить:** Поставь MaxAuthTries 3 в конфигурации sshd.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)
- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### ssh-rsa-weak

Сканер `server_audit`, уровень P2.

**Что ловит:** Короткий RSA-ключ SSH.

**Как исправить:** Замени короткий RSA-ключ на ed25519 (ssh-keygen -t ed25519) и удали старый из authorized_keys.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-02 · Лишние и неограниченные SSH-ключи, ключ без пароля на рабочей машине)

### ssh-x11-forwarding

Сканер `server_audit`, уровень P2.

**Что ловит:** Включён X11Forwarding.

**Как исправить:** Поставь X11Forwarding no в конфигурации sshd.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-02 · Лишние и неограниченные SSH-ключи, ключ без пароля на рабочей машине)
- [threats/06-supply.md](threats/06-supply.md) (SUP-15 · Деплой на VPS из Actions под root)

### world-readable-xray-config

Сканер `server_audit`, уровень P2.

**Что ловит:** Конфигурация xray читается всеми.

**Как исправить:** Поставь на конфигурацию xray права 600 (или 640 с группой службы).

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-26 · Нет базовых мер по ст. 18.1, 19 и ПП № 1119)
- [threats/01-secrets.md](threats/01-secrets.md) (SEC-27 · Конфиг xray, приватный ключ REALITY и ссылки vless в репозитории, скрине или чате)

### apparmor-disabled

Сканер `server_audit`, уровень INFO.

**Что ловит:** AppArmor выключен.

**Как исправить:** Включи AppArmor (в Ubuntu он есть по умолчанию) и проверь aa-status.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-13 · Службы в /opt работают от root без песочницы systemd)

### apt-lists-stale

Сканер `server_audit`, уровень INFO.

**Что ловит:** Списки пакетов apt устарели.

**Как исправить:** Обнови списки пакетов (apt update) и проверь, что работает apt-daily.timer.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-03 · Автообновления безопасности выключены или не доходят до перезагрузки)
- [threats/06-supply.md](threats/06-supply.md) (SUP-27 · Сервер и среда выполнения без обновлений безопасности)

### backup-local-only

Сканер `server_audit`, уровень INFO.

**Что ловит:** Бэкапы не выгружаются вне сервера.

**Как исправить:** Добавь копию вне сервера (rclone в облако, restic или borg на другой хост) и проверь восстановление.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (BAK-02 · Бэкапы только на том же сервере, без шифрования и без проверки восстановления)
- [threats/05-infra.md](threats/05-infra.md) (INF-14 · Бэкапы без шифрования, на том же сервере и без проверки восстановления)

### caddy-basicauth

Сканер `server_audit`, уровень INFO.

**Что ловит:** В Caddy есть basicauth.

**Как исправить:** Проверь, что хэши созданы через caddy hash-password и пароль длинный и уникальный.

**Подробно:**

- [threats/02-auth.md](threats/02-auth.md) (AUTH-11 · Пароль админа: слабые параметры scrypt/argon2/bcrypt)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)

### caddy-missing-headers

Сканер `server_audit`, уровень INFO.

**Что ловит:** В Caddyfile нет заголовков безопасности.

**Как исправить:** Добавь в сайт блок header с Strict-Transport-Security, Content-Security-Policy и X-Content-Type-Options nosniff.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-09 · XSS: markdown без санитайзера, innerHTML и 'unsafe-inline' в CSP)
- [threats/05-infra.md](threats/05-infra.md) (INF-20 · Заголовки безопасности есть только у одного сайта, HSTS не задан)

### caddy-no-access-log

Сканер `server_audit`, уровень INFO.

**Что ловит:** Access-логи Caddy не включены.

**Как исправить:** Включи log в сайтах Caddyfile (output file /var/log/caddy/access.log с roll_size).

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-02 · Нет журнала аудита админки и оповещений о входах)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (IR-01 · Нет плана на первый час после взлома или утечки)
- [threats/05-infra.md](threats/05-infra.md) (INF-15 · Нет мониторинга, оповещений и журналов: о поломке узнают от пользователей)

### caddy-no-body-limit

Сканер `server_audit`, уровень INFO.

**Что ловит:** Не задан request_body max_size в Caddy.

**Как исправить:** Добавь request_body { max_size 10MB } (под размер своих загрузок) в сайты с формами и загрузками.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (DOS-01 · bodySizeLimit 12 МБ действует на все Server Actions)
- [threats/05-infra.md](threats/05-infra.md) (INF-19 · Нет лимита тела запроса и таймаутов на прокси)

### docker-host-network

Сканер `server_audit`, уровень INFO.

**Что ловит:** Контейнер в сети host.

**Как исправить:** Используй сеть bridge и публикуй только нужные порты на 127.0.0.1.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-18 · Контейнер с правами хоста: root, privileged, docker.sock)
- [threats/05-infra.md](threats/05-infra.md) (INF-10 · Контейнеру дали docker.sock, privileged или сеть хоста)

### docker-image-latest

Сканер `server_audit`, уровень INFO.

**Что ловит:** Контейнер на образе latest или без тега.

**Как исправить:** Закрепи версию образа (тег с номером или digest), чтобы обновление было осознанным.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-17 · Docker-образы по latest, без digest, от случайных издателей)

### ip-forward-open

Сканер `server_audit`, уровень INFO.

**Что ловит:** Пересылка пакетов при политике FORWARD ACCEPT.

**Как исправить:** Поставь политику FORWARD DROP и разреши пересылку только нужным интерфейсам (Docker добавляет свои правила сам).

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)
- [threats/05-infra.md](threats/05-infra.md) (INF-08 · Опубликованный порт Docker обходит фаервол)

### journald-volatile

Сканер `server_audit`, уровень INFO.

**Что ловит:** Журнал systemd только в памяти.

**Как исправить:** Включи постоянный журнал: Storage=persistent и SystemMaxUse=500M в /etc/systemd/journald.conf.

**Подробно:**

- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-17 · Бессрочное хранение: коды, сессии, неподтверждённые заявки, логи с IP)
- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (MON-02 · Нет журнала аудита админки и оповещений о входах)
- [threats/05-infra.md](threats/05-infra.md) (INF-15 · Нет мониторинга, оповещений и журналов: о поломке узнают от пользователей)

### nginx-server-tokens

Сканер `server_audit`, уровень INFO.

**Что ловит:** nginx показывает свою версию.

**Как исправить:** Добавь server_tokens off; в блок http.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-01 · Устаревший Next.js / React Server Components)

### public-service-expected

Сканер `server_audit`, уровень INFO.

**Что ловит:** Открытый порт (проверь, что так и надо).

**Как исправить:** Проверь, что этот порт действительно должен быть открыт наружу.

**Подробно:**

- [threats/06-supply.md](threats/06-supply.md) (SUP-19 · Порты базы и служб опубликованы в интернет в обход фаервола)

### service-runs-as-root

Сканер `server_audit`, уровень INFO.

**Что ловит:** Служба приложения работает от root.

**Как исправить:** Заведи службе отдельного пользователя (User= в unit-файле) и включи NoNewPrivileges=yes и ProtectSystem=strict.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/07-privacy-legal.md](threats/07-privacy-legal.md) (PRIV-26 · Нет базовых мер по ст. 18.1, 19 и ПП № 1119)
- [threats/05-infra.md](threats/05-infra.md) (INF-13 · Службы в /opt работают от root без песочницы systemd)

### ssh-allowlist

Сканер `server_audit`, уровень INFO.

**Что ловит:** Проверь AllowUsers/AllowGroups.

**Как исправить:** Проверь, что в AllowUsers и AllowGroups нет лишних пользователей.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)
- [threats/05-infra.md](threats/05-infra.md) (INF-02 · Лишние и неограниченные SSH-ключи, ключ без пароля на рабочей машине)

### ssh-failed-logins

Сканер `server_audit`, уровень INFO.

**Что ловит:** Неуспешные входы по SSH (фон интернета).

**Как исправить:** Это фон интернета: при выключенных паролях не опасно, при большом числе включи fail2ban.

**Подробно:**

- [threats/09-abuse-payments.md](threats/09-abuse-payments.md) (ABU-01 · Перебор кода входа, пароля и TOTP без лимита попыток)

### ssh-match-blocks

Сканер `server_audit`, уровень INFO.

**Что ловит:** Блоки Match в sshd (проверить вручную).

**Как исправить:** Проверь блоки Match вручную (sshd -T -C user=...,host=...,addr=...): в них может снова включаться вход по паролю.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### ssh-pubkey-disabled

Сканер `server_audit`, уровень INFO.

**Что ловит:** Вход по ключу отключён.

**Как исправить:** Включи PubkeyAuthentication yes и входи по ключу, а не по паролю.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### ssh-root-key-only

Сканер `server_audit`, уровень INFO.

**Что ловит:** Root входит только по ключу.

**Как исправить:** Для VPS с входом по ключу это нормально; строже: входить обычным пользователем и поставить PermitRootLogin no.

**Подробно:**

- [threats/08-ai-risks.md](threats/08-ai-risks.md) (AI-12 · «Чтобы заработало»: 777, privileged, порты БД наружу, выключенный фаервол)
- [threats/05-infra.md](threats/05-infra.md) (INF-01 · Вход по паролю остался включён через sshd_config.d)

### sudo-nopasswd

Сканер `server_audit`, уровень INFO.

**Что ловит:** sudo без пароля.

**Как исправить:** Убедись, что sudo без пароля нужен именно этим пользователям и их ключи SSH под контролем.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-33 · root выполняет то, что может изменить служба: cron, systemd и sudo без пароля)

### unprivileged-bpf

Сканер `server_audit`, уровень INFO.

**Что ловит:** Разрешён непривилегированный BPF.

**Как исправить:** Поставь kernel.unprivileged_bpf_disabled=1 в файле /etc/sysctl.d/.

**Подробно:**

- [threats/05-infra.md](threats/05-infra.md) (INF-03 · Автообновления безопасности выключены или не доходят до перезагрузки)
- [threats/05-infra.md](threats/05-infra.md) (INF-13 · Службы в /opt работают от root без песочницы systemd)
