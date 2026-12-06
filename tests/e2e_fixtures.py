# -*- coding: utf-8 -*-
"""e2e_fixtures.py: синтетические проекты для сквозной проверки навыка (tests/test_e2e.py).

Собирает во временной папке (короткий путь: git на длинных путях Windows падает):

  vuln_site/   типичный стек: Next.js 16 App Router (без node_modules), SQLite через better-sqlite3,
               marked, sharp, Telegram Mini App, бот на aiogram, Helper в Docker Compose, Caddy, systemd,
               GitHub Actions. В нём посажены уязвимости; список ожидаемых находок в manifest.json рядом.
               Git: два коммита, во втором удалён ключ, который остался в истории.
  clean_site/  тот же стек, всё исправлено правильно. Ожидание: нет P0 и P1.
  live_root/   то, что отдал бы криво настроенный веб-сервер: .env, .git/HEAD, JS с source map.

Ключи и токены синтетические и собираются из частей во время работы, чтобы сам этот файл не ловился
как секрет. Слово FAKE в ключи не вставляется: оно в списке заглушек сканеров (data/secret_patterns.json,
placeholders), и такой ключ сканер честно пропустит. Вместо него метка E2Esynth.

Запуск руками:
  python tests/e2e_fixtures.py               собрать в %TEMP%/ssec_e2e_XXXX и напечатать пути
  python tests/e2e_fixtures.py --out DIR     собрать в DIR (папка должна быть пустой или новой)
"""
import base64
import hashlib
import json
import os
import random
import sqlite3
import string
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent

ALNUM = string.ascii_letters + string.digits
MARK = "E2Esynth"


# ---------------------------------------------------------------- синтетические ключи

def _placeholders():
    try:
        data = json.loads((SKILL / "data" / "secret_patterns.json").read_text(encoding="utf-8"))
        return [p.lower() for p in data.get("placeholders", [])]
    except (OSError, ValueError):
        return ["fake", "xxx", "example", "000000", "123456", "abcdef", "todo", "your"]


def _rand(rng, n, alphabet=ALNUM):
    """Случайная строка без подстрок-заглушек (иначе сканер примет ключ за пример)."""
    bad = _placeholders()
    while True:
        s = "".join(rng.choice(alphabet) for _ in range(n))
        if not any(b in s.lower() for b in bad):
            return s


def fake_keys(seed=20261006):
    rng = random.Random(seed)
    dash = "-"
    keys = {
        # ключ Anthropic: sk-ant-api03-...
        "ANTHROPIC": dash.join(["sk", "ant", "api03", MARK + _rand(rng, 85, ALNUM + "_-")]) + "AA",
        # ключ OpenAI проекта: живёт только в истории git
        "OPENAI": dash.join(["sk", "proj", MARK + _rand(rng, 56, ALNUM + "_")]),
        # токен Telegram-бота: <id>:<35 символов>
        "TG": "7" + "".join(rng.choice(string.digits) for _ in range(9)) + ":" + "AA" + MARK + _rand(rng, 25, ALNUM + "_"),
        # серверный секрет сессий (hex), он же утекает в клиентскую сборку
        "SESSION": _rand(rng, 64, "0123456789abcdef"),
        # «секретный» токен админки с публичным префиксом
        "ADMIN_TOKEN": MARK + _rand(rng, 24),
        # второй ключ Anthropic: только в clean_site/.env (вне git)
        "ANTHROPIC_CLEAN": dash.join(["sk", "ant", "api03", MARK + _rand(rng, 85, ALNUM + "_-")]) + "AA",
        "SESSION_CLEAN": _rand(rng, 64, "0123456789abcdef"),
        "GH_SHA1": _rand(rng, 40, "0123456789abcdef"),
        "GH_SHA2": _rand(rng, 40, "0123456789abcdef"),
        "DIGEST": _rand(rng, 64, "0123456789abcdef"),
        "DIGEST2": _rand(rng, 64, "0123456789abcdef"),
    }
    return keys


def _fill(text, keys):
    for k, v in keys.items():
        text = text.replace(f"@@{k}@@", v)
    return text


def _d(s):
    return textwrap.dedent(s).lstrip("\n")


# ---------------------------------------------------------------- npm

NPM_DEV = {"typescript": "5.9.2", "@types/node": "24.3.0", "@types/react": "19.1.12", "@types/better-sqlite3": "7.6.13"}


def _package_files(name, deps):
    pkg = {
        "name": name, "version": "0.1.0", "private": True,
        "scripts": {"dev": "next dev", "build": "next build", "start": "next start -H 127.0.0.1"},
        "dependencies": dict(sorted(deps.items())),
        "devDependencies": dict(sorted(NPM_DEV.items())),
    }
    packages = {"": {"name": name, "version": "0.1.0", "dependencies": pkg["dependencies"],
                     "devDependencies": pkg["devDependencies"]}}
    for pkg_name, ver in sorted({**deps, **NPM_DEV}.items()):
        ver = ver.lstrip("^~")
        tail = pkg_name.split("/")[-1]
        entry = {
            "version": ver,
            "resolved": f"https://registry.npmjs.org/{pkg_name}/-/{tail}-{ver}.tgz",
            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(f"{pkg_name}@{ver}".encode()).digest()).decode(),
        }
        if pkg_name in NPM_DEV:
            entry["dev"] = True
        if pkg_name in ("better-sqlite3", "sharp"):
            entry["hasInstallScript"] = True
        packages[f"node_modules/{pkg_name}"] = entry
    lock = {"name": name, "version": "0.1.0", "lockfileVersion": 3, "requires": True, "packages": packages}
    return json.dumps(pkg, indent=2) + "\n", json.dumps(lock, indent=2) + "\n"


TSCONFIG = _d("""
    {
      "compilerOptions": {
        "target": "ES2022",
        "lib": ["dom", "dom.iterable", "esnext"],
        "strict": true,
        "module": "esnext",
        "moduleResolution": "bundler",
        "jsx": "react-jsx",
        "noEmit": true,
        "paths": { "@/*": ["./src/*"] },
        "plugins": [{ "name": "next" }]
      },
      "include": ["next-env.d.ts", "**/*.ts", "**/*.tsx"],
      "exclude": ["node_modules"]
    }
""")


# ---------------------------------------------------------------- vuln_site

VULN_DEPS = {
    "better-sqlite3": "12.2.0", "marked": "16.1.2", "next": "16.0.6", "react": "19.2.0", "react-dom": "19.2.0",
    "react-server-dom-webpack": "19.2.0", "sharp": "0.34.3", "openai": "5.12.2",
}

VULN_FILES = {
    ".gitignore": """
        node_modules/
        .next/
        .env*.local
        *.log
    """,
    ".env": """
        # прод-ключи, не трогать
        ANTHROPIC_API_KEY=@@ANTHROPIC@@
        SESSION_SECRET=@@SESSION@@
        ADMIN_PATH=/control-7f3a
        DATABASE_PATH=data/site.sqlite
        NEXT_PUBLIC_SITE_URL=https://example.test
        NEXT_PUBLIC_ADMIN_TOKEN=@@ADMIN_TOKEN@@
    """,
    "next.config.ts": """
        import type { NextConfig } from "next";

        const csp = [
          "default-src 'self'",
          "script-src 'self' 'unsafe-inline'",
          "style-src 'self' 'unsafe-inline'",
          "img-src 'self' data: https:",
          "connect-src 'self'",
          "frame-ancestors 'self' https://web.telegram.org",
        ].join("; ");

        const nextConfig: NextConfig = {
          experimental: {
            serverActions: { bodySizeLimit: "12mb" },
          },
          images: {
            remotePatterns: [{ protocol: "https", hostname: "**" }],
          },
          async headers() {
            return [{ source: "/:path*", headers: [{ key: "Content-Security-Policy", value: csp }] }];
          },
        };

        export default nextConfig;
    """,
    "src/lib/db.ts": """
        import Database from "better-sqlite3";

        const db = new Database(process.env.DATABASE_PATH ?? "data/site.sqlite");
        db.pragma("journal_mode = WAL");

        export default db;

        export function searchPosts(q: string) {
          return db.prepare(`SELECT id, slug, title FROM posts WHERE title LIKE '%${q}%' ORDER BY created_at DESC`).all();
        }

        export function getOrder(id: string) {
          return db.prepare("SELECT * FROM orders WHERE id = ?").get(id);
        }
    """,
    "src/lib/userAuth.ts": """
        import crypto from "node:crypto";
        import { cookies } from "next/headers";
        import db from "./db";

        type CodeRow = { code: string; expires_at: number };
        type User = { id: number; email: string };

        export async function sendLoginCode(email: string) {
          const code = String(crypto.randomInt(100000, 1000000));
          db.prepare("INSERT INTO login_codes (email, code, expires_at) VALUES (?, ?, ?)")
            .run(email, code, Date.now() + 10 * 60 * 1000);
          // SMTP пока не подключён: код смотрим в журнале сервера
          console.log(`[auth] login code for ${email}: ${code}`);
        }

        export async function verifyLoginCode(email: string, code: string): Promise<User | null> {
          const row = db.prepare("SELECT code, expires_at FROM login_codes WHERE email = ? ORDER BY expires_at DESC")
            .get(email) as CodeRow | undefined;
          if (!row || row.expires_at < Date.now() || row.code !== code) return null;
          const user = db.prepare("SELECT id, email FROM users WHERE email = ?").get(email) as User | undefined;
          return user ?? null;
        }

        export async function createSession(userId: number) {
          const id = crypto.randomBytes(32).toString("hex");
          db.prepare("INSERT INTO sessions (id, user_id) VALUES (?, ?)").run(id, userId);
          (await cookies()).set("sid", id, { httpOnly: true, secure: true, sameSite: "lax", path: "/" });
        }
    """,
    "src/lib/adminAuth.ts": """
        import crypto from "node:crypto";
        import { cookies } from "next/headers";
        import db from "./db";

        export async function requireAdmin() {
          const sid = (await cookies()).get("admin_sid")?.value;
          const row = sid ? db.prepare("SELECT user_id FROM admin_sessions WHERE id = ? AND expires_at > ?").get(sid, Date.now()) : undefined;
          if (!row) throw new Error("forbidden");
          return row;
        }

        export function hashPassword(password: string, salt = crypto.randomBytes(16)) {
          const hash = crypto.scryptSync(password, salt, 64, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
          return `${salt.toString("hex")}:${hash.toString("hex")}`;
        }
    """,
    "src/lib/shop.ts": """
        import db from "./db";

        export function createOrder(productId: number, email: string) {
          const token = Math.random().toString(36).slice(2) + Date.now().toString(36);
          db.prepare("INSERT INTO orders (token, product_id, email, status) VALUES (?, ?, ?, 'new')")
            .run(token, productId, email);
          return token;
        }

        export function getOrderByToken(token: string) {
          return db.prepare("SELECT id, product_id, status FROM orders WHERE token = ?").get(token);
        }
    """,
    "src/lib/llm.ts": """
        import OpenAI from "openai";

        const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

        export async function summarize(text: string) {
          const res = await client.chat.completions.create({
            model: "gpt-4o-mini",
            messages: [{ role: "user", content: `Кратко перескажи: ${text}` }],
          });
          return res.choices[0]?.message?.content ?? "";
        }
    """,
    "src/proxy.ts": """
        import { NextRequest, NextResponse } from "next/server";

        // админка спрятана: без куки админа отдаём 404
        export function proxy(request: NextRequest) {
          if (request.nextUrl.pathname.startsWith(process.env.ADMIN_PATH ?? "/admin")) {
            if (!request.cookies.get("admin_sid")) return new NextResponse(null, { status: 404 });
          }
          return NextResponse.next();
        }
    """,
    "src/app/admin/actions.ts": """
        "use server";

        import { revalidatePath } from "next/cache";
        import db from "@/lib/db";

        export async function deletePost(id: number) {
          db.prepare("DELETE FROM posts WHERE id = ?").run(id);
          revalidatePath("/blog");
        }

        export async function setUserRole(userId: number, role: string) {
          db.prepare("UPDATE users SET role = ? WHERE id = ?").run(role, userId);
          revalidatePath("/admin/users");
        }
    """,
    "src/app/admin/AdminPanel.tsx": """
        "use client";

        import { useState } from "react";

        export default function AdminPanel() {
          const [status, setStatus] = useState("");

          async function purgeCache() {
            const res = await fetch("/api/admin/purge", {
              method: "POST",
              headers: { "x-admin-token": process.env.NEXT_PUBLIC_ADMIN_TOKEN ?? "" },
            });
            setStatus(res.ok ? "кэш очищен" : "ошибка");
          }

          return (
            <section>
              <button onClick={purgeCache}>Очистить кэш</button>
              <p>{status}</p>
            </section>
          );
        }
    """,
    "src/app/admin/page.tsx": """
        import db from "@/lib/db";
        import Markdown from "@/components/Markdown";
        import AdminPanel from "./AdminPanel";

        type Suggestion = { id: number; author: string; body: string };

        export default async function AdminPage() {
          const items = db.prepare("SELECT id, author, body FROM suggestions ORDER BY id DESC LIMIT 50").all() as Suggestion[];
          return (
            <main>
              <AdminPanel />
              {items.map((s) => (
                <article key={s.id}>
                  <h3>{s.author}</h3>
                  <Markdown source={s.body} />
                </article>
              ))}
            </main>
          );
        }
    """,
    "src/components/Markdown.tsx": """
        import { marked } from "marked";

        export default function Markdown({ source }: { source: string }) {
          const html = marked.parse(source) as string;
          return <div className="prose" dangerouslySetInnerHTML={{ __html: html }} />;
        }
    """,
    "src/app/admin/posts/page.tsx": """
        import { revalidatePath } from "next/cache";
        import db from "@/lib/db";

        type Post = { id: number; title: string };

        export default async function PostsPage() {
          const posts = db.prepare("SELECT id, title FROM posts ORDER BY id DESC").all() as Post[];

          async function removePost(formData: FormData) {
            "use server";
            db.prepare("DELETE FROM posts WHERE id = ?").run(Number(formData.get("id")));
            revalidatePath("/admin/posts");
          }

          return (
            <ul>
              {posts.map((p) => (
                <li key={p.id}>
                  {p.title}
                  <form action={removePost}>
                    <input type="hidden" name="id" value={p.id} />
                    <button>Удалить</button>
                  </form>
                </li>
              ))}
            </ul>
          );
        }
    """,
    "src/app/api/webhooks/tribute/route.ts": """
        import { NextResponse } from "next/server";
        import db from "@/lib/db";

        export async function POST(req: Request) {
          const event = await req.json();
          if (event.name === "new_digital_product") {
            db.prepare("UPDATE orders SET status = 'paid' WHERE id = ?").run(event.payload.order_id);
          }
          return NextResponse.json({ ok: true });
        }
    """,
    "src/app/api/orders/[id]/route.ts": """
        import { NextResponse } from "next/server";
        import { getOrder } from "@/lib/db";

        export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
          const { id } = await params;
          const order = getOrder(id);
          if (!order) return NextResponse.json({ error: "not found" }, { status: 404 });
          return NextResponse.json(order);
        }
    """,
    "src/app/auth/callback/route.ts": """
        import { NextRequest, NextResponse } from "next/server";
        import { createSession, verifyLoginCode } from "@/lib/userAuth";

        export async function GET(req: NextRequest) {
          const email = req.nextUrl.searchParams.get("email") ?? "";
          const code = req.nextUrl.searchParams.get("code") ?? "";
          const next = req.nextUrl.searchParams.get("next") || "/account";
          const user = await verifyLoginCode(email, code);
          if (!user) return NextResponse.redirect(new URL("/login?error=1", req.url));
          await createSession(user.id);
          return NextResponse.redirect(new URL(next, req.url));
        }
    """,
    "src/app/media/[file]/route.ts": """
        import { readFile } from "node:fs/promises";
        import path from "node:path";

        const MEDIA_DIR = path.join(process.cwd(), "uploads");

        export async function GET(_req: Request, { params }: { params: Promise<{ file: string }> }) {
          const { file } = await params;
          const data = await readFile(path.join(MEDIA_DIR, file));
          return new Response(data);
        }
    """,
    "src/app/api/upload/route.ts": """
        import sharp from "sharp";
        import { NextResponse } from "next/server";
        import { requireAdmin } from "@/lib/adminAuth";

        export async function POST(req: Request) {
          await requireAdmin();
          const form = await req.formData();
          const file = form.get("file") as File;
          const input = Buffer.from(await file.arrayBuffer());
          // большие фото с телефона падали с ошибкой про лимит пикселей
          const out = await sharp(input, { limitInputPixels: false }).resize(1600).webp({ quality: 82 }).toBuffer();
          return new NextResponse(out, { headers: { "Content-Type": "image/webp" } });
        }
    """,
    "src/app/tma/page.tsx": """
        "use client";

        import { useEffect, useState } from "react";

        const ADMIN_IDS = [111111111, 222222222];

        export default function MiniApp() {
          const [isAdmin, setIsAdmin] = useState(false);

          useEffect(() => {
            const tg = (window as any).Telegram?.WebApp;
            const user = tg?.initDataUnsafe?.user;
            if (user && ADMIN_IDS.includes(user.id)) setIsAdmin(true);
          }, []);

          return <main>{isAdmin ? <a href="/tma/admin">Управление</a> : <p>Привет!</p>}</main>;
        }
    """,
    "src/app/layout.tsx": """
        export default function RootLayout({ children }: { children: React.ReactNode }) {
          return (
            <html lang="ru">
              <body>{children}</body>
            </html>
          );
        }
    """,
    ".next/static/chunks/app/tma/page-3f9a1c2e.js": """
        (self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[931],{4821:function(e,t,n){"use strict";n.r(t),n.d(t,{default:function(){return o}});var r=n(7437);const s={sessionSecret:"@@SESSION@@",siteUrl:"https://example.test"};function o(){return(0,r.jsx)("main",{children:s.siteUrl})}}}]);
    """,
    ".next/static/chunks/main-app-8c1d.js": """
        (self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[744],{1028:function(e,t,n){Promise.resolve().then(n.t.bind(n,2846,23))}}]);
    """,
    "public/robots.txt": """
        User-agent: *
        Allow: /
    """,
    "public/.env.bak": """
        ANTHROPIC_API_KEY=@@ANTHROPIC@@
        SESSION_SECRET=@@SESSION@@
        ADMIN_PATH=/control-7f3a
    """,
    # бот магазина
    "bot/requirements.txt": """
        aiogram==3.13.1
        requests==2.31.0
        python-dotenv==1.0.1
    """,
    "bot/main.py": """
        import asyncio
        import logging
        import os

        from aiogram import Bot, Dispatcher

        from handlers import payments, voice

        logging.basicConfig(level=logging.DEBUG)


        async def main():
            bot = Bot(token=os.environ["BOT_TOKEN"])
            dp = Dispatcher()
            dp.include_router(voice.router)
            dp.include_router(payments.router)
            await dp.start_polling(bot)


        if __name__ == "__main__":
            asyncio.run(main())
    """,
    "bot/handlers/__init__.py": "",
    "bot/handlers/voice.py": """
        import subprocess
        from pathlib import Path

        from aiogram import F, Router
        from aiogram.types import Message

        router = Router()


        @router.message(F.voice)
        async def on_voice(message: Message):
            file = await message.bot.get_file(message.voice.file_id)
            src = Path("/tmp") / f"{message.voice.file_unique_id}.oga"
            await message.bot.download_file(file.file_path, src)
            wav = src.with_suffix(".wav")
            subprocess.run(f"ffmpeg -y -i {src} -ar 16000 {wav}", shell=True, check=True)
            await message.answer("Голосовое получил, расшифровываю")
    """,
    "bot/handlers/payments.py": """
        import os

        from aiogram import Router
        from aiogram.types import Message

        from services.tribute import fetch_payments

        router = Router()


        @router.message(lambda m: m.text == "/check")
        async def check_payments(message: Message):
            items = fetch_payments(os.environ["TRIBUTE_API_KEY"])
            await message.answer(f"Новых оплат: {len(items)}")
    """,
    "bot/services/__init__.py": "",
    "bot/services/tribute.py": """
        import requests

        TRIBUTE_API = "https://payments.example.test/api/v1"


        def fetch_payments(api_key: str):
            r = requests.get(f"{TRIBUTE_API}/payments", headers={"Api-Key": api_key}, verify=False, timeout=15)
            r.raise_for_status()
            return r.json()["items"]
    """,
    "bot/storage.py": """
        import pickle
        import sqlite3

        conn = sqlite3.connect("bot.sqlite")


        def load_state(user_id: int):
            row = conn.execute("SELECT state FROM fsm WHERE user_id = ?", (user_id,)).fetchone()
            return pickle.loads(row[0]) if row else None


        def save_state(user_id: int, state) -> None:
            conn.execute("INSERT OR REPLACE INTO fsm (user_id, state) VALUES (?, ?)", (user_id, pickle.dumps(state)))
            conn.commit()
    """,
    # Helper: Postgres с pgvector в Docker Compose
    "helper/Dockerfile": """
        FROM python:3.13-slim
        WORKDIR /app
        COPY requirements.txt .
        RUN pip install --no-cache-dir -r requirements.txt
        COPY . .
        CMD ["python", "-m", "helper"]
    """,
    "helper/requirements.txt": """
        asyncpg==0.30.0
        pgvector==0.4.1
    """,
    "helper/docker-compose.yml": """
        services:
          helper:
            build: .
            env_file: .env
            depends_on: [db]
            restart: unless-stopped
          db:
            image: pgvector/pgvector:pg16
            environment:
              POSTGRES_USER: helper
              POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
            ports:
              - "5432:5432"
            volumes:
              - pgdata:/var/lib/postgresql/data
        volumes:
          pgdata:
    """,
    "helper/helper/__init__.py": "",
    "helper/helper/__main__.py": """
        import asyncio
        import os

        import asyncpg


        async def main():
            conn = await asyncpg.connect(os.environ["DATABASE_URL"])
            print(await conn.fetchval("SELECT 1"))


        asyncio.run(main())
    """,
    # сервер
    "deploy/Caddyfile": """
        example.test {
        	root * /var/www/site
        	file_server browse
        	reverse_proxy /api/* 127.0.0.1:3000
        }
    """,
    "deploy/shop-bot.service": """
        [Unit]
        Description=Shop bot
        After=network.target

        [Service]
        WorkingDirectory=/opt/shop-bot
        Environment=BOT_TOKEN=@@TG@@
        ExecStart=/opt/shop-bot/venv/bin/python main.py
        Restart=always

        [Install]
        WantedBy=multi-user.target
    """,
    ".github/workflows/preview.yml": """
        name: Preview
        on:
          pull_request_target:
            types: [opened, synchronize]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
              - uses: actions/setup-node@v4
                with:
                  node-version: 24
              - run: npm ci
              - run: npm run build
              - uses: peaceiris/actions-gh-pages@v4
                with:
                  github_token: ${{ secrets.GITHUB_TOKEN }}
                  publish_dir: ./out
    """,
}

# первый коммит: ключ OpenAI прямо в коде; во втором коммите его убрали, но он остался в истории
VULN_FIRST_COMMIT_OVERRIDES = {
    "src/lib/llm.ts": """
        import OpenAI from "openai";

        const client = new OpenAI({ apiKey: "@@OPENAI@@" });

        export async function summarize(text: string) {
          const res = await client.chat.completions.create({
            model: "gpt-4o-mini",
            messages: [{ role: "user", content: `Кратко перескажи: ${text}` }],
          });
          return res.choices[0]?.message?.content ?? "";
        }
    """,
}

# Ожидаемые находки: по одной на посаженную уязвимость (или на каждое правило, которое должно её поймать).
# file: подстрока пути находки (exact: путь целиком); package: имя пакета у находки scan_deps;
# level: уровень по каталогу правил (находка с другим уровнем не засчитывается).
VULN_MANIFEST = [
    # зависимости
    {"tool": "scan_deps", "rule": "vulnerable-dependency", "file": "package-lock.json", "level": "P0", "package": "next",
     "what": "next 16.0.6: React2Shell и другие advisory"},
    {"tool": "scan_deps", "rule": "vulnerable-dependency", "file": "package-lock.json", "level": "P0",
     "package": "react-server-dom-webpack", "what": "react-server-dom-webpack 19.2.0: CVE-2025-55182"},
    # секреты
    {"tool": "scan_code", "rule": "env-file-tracked", "file": ".env", "exact": True, "level": "P0", "what": ".env с ключами под git"},
    {"tool": "scan_code", "rule": "secret-in-code", "file": ".env", "exact": True, "level": "P0", "what": "ключ Anthropic в .env под git"},
    {"tool": "scan_code", "rule": "secret-in-git-history", "file": "src/lib/llm.ts", "level": "P0",
     "what": "ключ OpenAI удалён из кода, но остался в истории git"},
    {"tool": "scan_code", "rule": "server-secret-in-client-bundle", "file": ".next/static/chunks/", "level": "P0",
     "what": "SESSION_SECRET из .env в клиентском чанке"},
    {"tool": "scan_code", "rule": "public-env-secret-name", "file": "src/app/admin/AdminPanel.tsx", "level": "P1",
     "what": "NEXT_PUBLIC_ADMIN_TOKEN в клиентском компоненте"},
    {"tool": "scan_code", "rule": "public-env-secret-name", "file": ".env", "exact": True, "level": "P1",
     "what": "NEXT_PUBLIC_ADMIN_TOKEN в .env"},
    {"tool": "scan_code", "rule": "env-in-public-dir", "file": "public/.env.bak", "level": "P0", "what": ".env.bak в public"},
    {"tool": "scan_code", "rule": "secret-in-public-file", "file": "public/.env.bak", "level": "P0",
     "what": "ключ Anthropic в public/.env.bak"},
    {"tool": "scan_code", "rule": "db-in-public-dir", "file": "public/db.sqlite", "level": "P0", "what": "база в public"},
    {"tool": "scan_code", "rule": "db-file-tracked", "file": "public/db.sqlite", "level": "P0", "what": "база в public под git"},
    {"tool": "scan_code", "rule": "secret-in-code", "file": "deploy/shop-bot.service", "level": "P0",
     "what": "токен бота в unit-файле под git"},
    {"tool": "scan_code", "rule": "systemd-env-secret", "file": "deploy/shop-bot.service", "level": "P2",
     "what": "Environment=BOT_TOKEN в unit-файле"},
    {"tool": "scan_code", "rule": "log-secret", "file": "src/lib/userAuth.ts", "level": "P1",
     "what": "код входа пишется в журнал сервера"},
    # доступ
    {"tool": "scan_code", "rule": "server-action-no-auth", "file": "src/app/admin/actions.ts", "level": "P2",
     "what": "Server Action без проверки сессии"},
    {"tool": "scan_code", "rule": "server-action-no-auth", "file": "src/app/admin/posts/page.tsx", "level": "P2",
     "what": "Server Action внутри серверного компонента без проверки сессии"},
    {"tool": "scan_code", "rule": "route-handler-no-auth", "file": "src/app/api/orders/[id]/route.ts", "level": "P2",
     "what": "route.ts отдаёт заказ по id без проверки сессии и владельца"},
    {"tool": "scan_code", "rule": "route-handler-no-auth", "file": "src/app/api/webhooks/tribute/route.ts", "level": "P2",
     "what": "вебхук оплаты без проверки подписи"},
    {"tool": "scan_code", "rule": "payment-update-not-idempotent", "file": "src/app/api/webhooks/tribute/route.ts",
     "level": "P2", "what": "заказ переводится в paid без условия на прежний статус"},
    {"tool": "scan_code", "rule": "telegram-init-data-unsafe", "file": "src/app/tma/page.tsx", "level": "P1",
     "what": "права админа по initDataUnsafe"},
    {"tool": "scan_code", "rule": "weak-random-js", "file": "src/lib/shop.ts", "level": "P1",
     "what": "токен заказа из Math.random"},
    # ввод и вывод
    {"tool": "scan_code", "rule": "xss-marked-no-sanitize", "file": "src/components/Markdown.tsx", "level": "P1",
     "what": "marked без санитайзера"},
    {"tool": "scan_code", "rule": "xss-dangerously-set-inner-html", "file": "src/components/Markdown.tsx", "level": "P1",
     "what": "dangerouslySetInnerHTML с HTML из marked"},
    {"tool": "scan_code", "rule": "sql-template-injection", "file": "src/lib/db.ts", "level": "P1",
     "what": "SQL из шаблонной строки"},
    {"tool": "scan_code", "rule": "open-redirect", "file": "src/app/auth/callback/route.ts", "level": "P1",
     "what": "редирект на ?next= без проверки"},
    {"tool": "scan_code", "rule": "path-traversal-js", "file": "src/app/media/[file]/route.ts", "level": "P1",
     "what": "путь к файлу из params без проверки"},
    {"tool": "scan_code", "rule": "sharp-no-pixel-limit", "file": "src/app/api/upload/route.ts", "level": "P1",
     "what": "sharp с limitInputPixels: false"},
    # браузер
    {"tool": "scan_code", "rule": "csp-unsafe-inline", "file": "next.config.ts", "level": "P1",
     "what": "'unsafe-inline' в script-src"},
    {"tool": "scan_code", "rule": "next-remote-patterns-wildcard", "file": "next.config.ts", "level": "P1",
     "what": "remotePatterns hostname '**'"},
    # бот
    {"tool": "scan_code", "rule": "cmd-python-shell-true", "file": "bot/handlers/voice.py", "level": "P1",
     "what": "ffmpeg через shell=True с путём из Telegram"},
    {"tool": "scan_code", "rule": "tls-verify-false", "file": "bot/services/tribute.py", "level": "P1",
     "what": "requests с verify=False"},
    {"tool": "scan_code", "rule": "deserialize-pickle", "file": "bot/storage.py", "level": "P1", "what": "pickle.loads"},
    {"tool": "scan_code", "rule": "python-debug-logging", "file": "bot/main.py", "level": "P2",
     "what": "logging.DEBUG в боевом боте"},
    # инфраструктура
    {"tool": "scan_code", "rule": "dockerfile-no-user", "file": "helper/Dockerfile", "level": "P2",
     "what": "контейнер работает от root"},
    {"tool": "scan_code", "rule": "compose-db-port-public", "file": "helper/docker-compose.yml", "level": "P1",
     "what": "порт Postgres 5432 на всех интерфейсах"},
    {"tool": "scan_code", "rule": "caddy-browse", "file": "deploy/Caddyfile", "level": "P1", "what": "листинг каталогов"},
    {"tool": "scan_code", "rule": "systemd-runs-as-root", "file": "deploy/shop-bot.service", "level": "P2",
     "what": "служба без User="},
    {"tool": "scan_code", "rule": "gha-pull-request-target", "file": ".github/workflows/preview.yml", "level": "P1",
     "what": "pull_request_target"},
    {"tool": "scan_code", "rule": "gha-prt-checkout-head", "file": ".github/workflows/preview.yml", "level": "P0",
     "what": "checkout кода из PR в pull_request_target"},
    {"tool": "scan_code", "rule": "gha-unpinned-action", "file": ".github/workflows/preview.yml", "level": "P2",
     "what": "сторонний action по тегу, не по SHA"},
]


# ---------------------------------------------------------------- clean_site

CLEAN_DEPS = {
    "better-sqlite3": "12.2.0", "isomorphic-dompurify": "2.26.0", "marked": "16.1.2", "next": "16.3.6",
    "react": "19.2.8", "react-dom": "19.2.8", "react-server-dom-webpack": "19.2.8", "sharp": "0.35.4",
    "zod": "4.1.5",
}

CLEAN_FILES = {
    ".gitignore": """
        node_modules/
        .next/
        out/
        .env*
        !.env.example
        *.sqlite
        *.sqlite-*
        *.db
        /data/
        *.log
    """,
    ".env": """
        ANTHROPIC_API_KEY=@@ANTHROPIC_CLEAN@@
        SESSION_SECRET=@@SESSION_CLEAN@@
        ADMIN_PATH=/control-7f3a
        DATABASE_PATH=data/site.sqlite
        NEXT_PUBLIC_SITE_URL=https://example.test
    """,
    ".env.example": """
        ANTHROPIC_API_KEY=your-key-here
        SESSION_SECRET=change-me
        ADMIN_PATH=/admin
        DATABASE_PATH=data/site.sqlite
        NEXT_PUBLIC_SITE_URL=https://example.test
    """,
    "next.config.ts": """
        import type { NextConfig } from "next";

        const nextConfig: NextConfig = {
          poweredByHeader: false,
          experimental: {
            serverActions: { bodySizeLimit: "12mb" },
          },
          images: {
            remotePatterns: [{ protocol: "https", hostname: "cdn.example.test", pathname: "/media/**" }],
          },
          async headers() {
            return [
              {
                source: "/:path*",
                headers: [
                  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains" },
                  { key: "X-Content-Type-Options", value: "nosniff" },
                  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
                  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
                ],
              },
            ];
          },
        };

        export default nextConfig;
    """,
    "src/proxy.ts": """
        import { NextRequest, NextResponse } from "next/server";

        export function proxy(request: NextRequest) {
          const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
          const csp = [
            "default-src 'self'",
            `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: https://cdn.example.test",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'self' https://web.telegram.org",
          ].join("; ");
          const headers = new Headers(request.headers);
          headers.set("x-nonce", nonce);
          headers.set("Content-Security-Policy", csp);
          const response = NextResponse.next({ request: { headers } });
          response.headers.set("Content-Security-Policy", csp);
          return response;
        }

        export const config = {
          matcher: [{ source: "/((?!_next/static|_next/image|favicon.ico).*)" }],
        };
    """,
    "src/lib/db.ts": """
        import Database from "better-sqlite3";

        const db = new Database(process.env.DATABASE_PATH ?? "data/site.sqlite");
        db.pragma("journal_mode = WAL");

        export default db;

        export function searchPosts(q: string) {
          return db.prepare("SELECT id, slug, title FROM posts WHERE title LIKE ? ORDER BY created_at DESC LIMIT 50")
            .all(`%${q}%`);
        }

        export function getOrderForUser(id: number, userId: number) {
          return db.prepare("SELECT id, product_id, status FROM orders WHERE id = ? AND user_id = ?").get(id, userId);
        }
    """,
    "src/lib/session.ts": """
        import { cookies } from "next/headers";
        import db from "./db";

        export type Session = { userId: number; role: string };

        export async function getSession(): Promise<Session | null> {
          const sid = (await cookies()).get("sid")?.value;
          if (!sid) return null;
          const row = db.prepare(
            "SELECT s.user_id AS userId, u.role AS role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ?",
          ).get(sid, Date.now()) as Session | undefined;
          return row ?? null;
        }
    """,
    "src/lib/userAuth.ts": """
        import crypto from "node:crypto";
        import { cookies } from "next/headers";
        import db from "./db";
        import { sendMail } from "./mail";

        const CODE_TTL_MS = 10 * 60 * 1000;
        const MAX_ATTEMPTS = 5;

        type CodeRow = { id: number; code_hash: string; expires_at: number; attempts: number };
        type User = { id: number; email: string };

        function hashCode(code: string) {
          return crypto.createHash("sha256").update(code).digest();
        }

        export async function sendLoginCode(email: string) {
          const code = String(crypto.randomInt(100000, 1000000));
          db.prepare("INSERT INTO login_codes (email, code_hash, expires_at, attempts) VALUES (?, ?, ?, 0)")
            .run(email, hashCode(code).toString("hex"), Date.now() + CODE_TTL_MS);
          await sendMail(email, "Вход на сайт", `Одноразовый код: ${code}. Он действует 10 минут.`);
        }

        export async function verifyLoginCode(email: string, code: string): Promise<User | null> {
          const row = db.prepare(
            "SELECT id, code_hash, expires_at, attempts FROM login_codes WHERE email = ? AND used = 0 ORDER BY expires_at DESC",
          ).get(email) as CodeRow | undefined;
          if (!row || row.expires_at < Date.now() || row.attempts >= MAX_ATTEMPTS) return null;
          db.prepare("UPDATE login_codes SET attempts = attempts + 1 WHERE id = ?").run(row.id);
          const ok = crypto.timingSafeEqual(Buffer.from(row.code_hash, "hex"), hashCode(code));
          if (!ok) return null;
          db.prepare("UPDATE login_codes SET used = 1 WHERE id = ?").run(row.id);
          const user = db.prepare("SELECT id, email FROM users WHERE email = ?").get(email) as User | undefined;
          return user ?? null;
        }

        export async function createSession(userId: number) {
          const id = crypto.randomBytes(32).toString("base64url");
          db.prepare("INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)")
            .run(id, userId, Date.now() + 30 * 24 * 3600 * 1000);
          (await cookies()).set("sid", id, { httpOnly: true, secure: true, sameSite: "lax", path: "/" });
        }
    """,
    "src/lib/mail.ts": """
        export async function sendMail(to: string, subject: string, text: string) {
          const res = await fetch(process.env.MAIL_API_URL ?? "http://127.0.0.1:8025/send", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ to, subject, text }),
          });
          if (!res.ok) throw new Error(`mail: ${res.status}`);
        }
    """,
    "src/lib/adminAuth.ts": """
        import crypto from "node:crypto";
        import { cookies } from "next/headers";
        import db from "./db";

        export async function requireAdmin() {
          const sid = (await cookies()).get("admin_sid")?.value;
          const row = sid
            ? db.prepare("SELECT user_id FROM admin_sessions WHERE id = ? AND expires_at > ?").get(sid, Date.now())
            : undefined;
          if (!row) throw new Error("forbidden");
          return row as { user_id: number };
        }

        export function hashPassword(password: string, salt = crypto.randomBytes(16)) {
          const hash = crypto.scryptSync(password, salt, 64, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
          return `${salt.toString("hex")}:${hash.toString("hex")}`;
        }
    """,
    "src/lib/shop.ts": """
        import crypto from "node:crypto";
        import db from "./db";

        export function createOrder(productId: number, userId: number) {
          const token = crypto.randomBytes(32).toString("base64url");
          db.prepare("INSERT INTO orders (token, product_id, user_id, status) VALUES (?, ?, ?, 'new')")
            .run(token, productId, userId);
          return token;
        }

        export function getOrderByToken(token: string) {
          return db.prepare("SELECT id, product_id, status FROM orders WHERE token = ?").get(token);
        }
    """,
    "src/lib/llm.ts": """
        import "server-only";
        import Anthropic from "@anthropic-ai/sdk";

        const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });

        export async function summarize(text: string) {
          const res = await client.messages.create({
            model: "claude-sonnet-4-5",
            max_tokens: 400,
            messages: [{ role: "user", content: `Кратко перескажи: ${text}` }],
          });
          const block = res.content[0];
          return block?.type === "text" ? block.text : "";
        }
    """,
    "src/app/admin/actions.ts": """
        "use server";

        import { revalidatePath } from "next/cache";
        import { z } from "zod";
        import db from "@/lib/db";
        import { requireAdmin } from "@/lib/adminAuth";

        const Id = z.number().int().positive();
        const Role = z.enum(["user", "editor"]);

        export async function deletePost(id: number) {
          await requireAdmin();
          db.prepare("DELETE FROM posts WHERE id = ?").run(Id.parse(id));
          revalidatePath("/blog");
        }

        export async function setUserRole(userId: number, role: string) {
          await requireAdmin();
          db.prepare("UPDATE users SET role = ? WHERE id = ?").run(Role.parse(role), Id.parse(userId));
          revalidatePath("/admin/users");
        }

        export async function purgeCache() {
          await requireAdmin();
          revalidatePath("/", "layout");
        }
    """,
    "src/app/admin/AdminPanel.tsx": """
        "use client";

        import { useState, useTransition } from "react";
        import { purgeCache } from "./actions";

        export default function AdminPanel() {
          const [status, setStatus] = useState("");
          const [pending, startTransition] = useTransition();

          return (
            <section>
              <button
                disabled={pending}
                onClick={() => startTransition(async () => {
                  await purgeCache();
                  setStatus("кэш очищен");
                })}
              >
                Очистить кэш
              </button>
              <p>{status}</p>
            </section>
          );
        }
    """,
    "src/app/admin/page.tsx": """
        import db from "@/lib/db";
        import Markdown from "@/components/Markdown";
        import { requireAdmin } from "@/lib/adminAuth";
        import AdminPanel from "./AdminPanel";

        type Suggestion = { id: number; author: string; body: string };

        export default async function AdminPage() {
          await requireAdmin();
          const items = db.prepare("SELECT id, author, body FROM suggestions ORDER BY id DESC LIMIT 50").all() as Suggestion[];
          return (
            <main>
              <AdminPanel />
              {items.map((s) => (
                <article key={s.id}>
                  <h3>{s.author}</h3>
                  <Markdown source={s.body} />
                </article>
              ))}
            </main>
          );
        }
    """,
    "src/app/admin/posts/page.tsx": """
        import { revalidatePath } from "next/cache";
        import { z } from "zod";
        import db from "@/lib/db";
        import { requireAdmin } from "@/lib/adminAuth";

        type Post = { id: number; title: string };

        export default async function PostsPage() {
          await requireAdmin();
          const posts = db.prepare("SELECT id, title FROM posts ORDER BY id DESC").all() as Post[];

          async function removePost(formData: FormData) {
            "use server";
            await requireAdmin();
            const id = z.coerce.number().int().positive().parse(formData.get("id"));
            db.prepare("DELETE FROM posts WHERE id = ?").run(id);
            revalidatePath("/admin/posts");
          }

          return (
            <ul>
              {posts.map((p) => (
                <li key={p.id}>
                  {p.title}
                  <form action={removePost}>
                    <input type="hidden" name="id" value={p.id} />
                    <button>Удалить</button>
                  </form>
                </li>
              ))}
            </ul>
          );
        }
    """,
    "src/app/api/webhooks/tribute/route.ts": """
        import crypto from "node:crypto";
        import { NextResponse } from "next/server";
        import db from "@/lib/db";

        function signatureOk(raw: string, given: string) {
          const expected = crypto.createHmac("sha256", process.env.TRIBUTE_API_KEY ?? "").update(raw).digest("hex");
          return given.length === expected.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected));
        }

        export async function POST(req: Request) {
          const raw = await req.text();
          if (!signatureOk(raw, req.headers.get("x-webhook-signature") ?? "")) {
            return NextResponse.json({ error: "bad signature" }, { status: 401 });
          }
          const event = JSON.parse(raw);
          const seen = db.prepare("INSERT OR IGNORE INTO payment_events (event_id) VALUES (?)").run(String(event.id));
          if (seen.changes === 0) return NextResponse.json({ ok: true });
          if (event.name === "new_digital_product") {
            db.prepare("UPDATE orders SET status = 'paid' WHERE id = ? AND status = 'new' AND amount = ?")
              .run(event.payload.order_id, event.payload.amount);
          }
          return NextResponse.json({ ok: true });
        }
    """,
    "src/components/Markdown.tsx": """
        import DOMPurify from "isomorphic-dompurify";
        import { marked } from "marked";

        export default function Markdown({ source }: { source: string }) {
          const html = DOMPurify.sanitize(marked.parse(source, { async: false }) as string);
          return <div className="prose" dangerouslySetInnerHTML={{ __html: html }} />;
        }
    """,
    "src/app/api/orders/[id]/route.ts": """
        import { NextResponse } from "next/server";
        import { getOrderForUser } from "@/lib/db";
        import { getSession } from "@/lib/session";

        export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
          const session = await getSession();
          if (!session) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
          const { id } = await params;
          const order = getOrderForUser(Number(id), session.userId);
          if (!order) return NextResponse.json({ error: "not found" }, { status: 404 });
          return NextResponse.json(order);
        }
    """,
    "src/app/auth/callback/route.ts": """
        import { NextRequest, NextResponse } from "next/server";
        import { createSession, verifyLoginCode } from "@/lib/userAuth";

        function safeNext(value: string | null) {
          if (!value || !value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\\\")) return "/account";
          return value;
        }

        export async function POST(req: NextRequest) {
          const form = await req.formData();
          const email = String(form.get("email") ?? "");
          const code = String(form.get("code") ?? "");
          const next = safeNext(req.nextUrl.searchParams.get("next"));
          const user = await verifyLoginCode(email, code);
          if (!user) return NextResponse.redirect(new URL("/login?error=1", req.url), 303);
          await createSession(user.id);
          return NextResponse.redirect(new URL(next, req.url), 303);
        }
    """,
    "src/app/media/[file]/route.ts": """
        import { readFile, realpath } from "node:fs/promises";
        import path from "node:path";

        const MEDIA_DIR = path.join(process.cwd(), "uploads");
        const TYPES: Record<string, string> = { ".webp": "image/webp", ".jpg": "image/jpeg", ".png": "image/png" };

        export async function GET(_req: Request, { params }: { params: Promise<{ file: string }> }) {
          const { file } = await params;
          const name = path.basename(file);
          const type = TYPES[path.extname(name).toLowerCase()];
          if (!type) return new Response("not found", { status: 404 });
          const root = await realpath(MEDIA_DIR);
          const full = await realpath(path.join(root, name)).catch(() => "");
          if (!full.startsWith(root + path.sep)) return new Response("not found", { status: 404 });
          return new Response(await readFile(full), {
            headers: { "Content-Type": type, "X-Content-Type-Options": "nosniff" },
          });
        }
    """,
    "src/app/api/upload/route.ts": """
        import sharp from "sharp";
        import { NextResponse } from "next/server";
        import { requireAdmin } from "@/lib/adminAuth";

        const MAX_BYTES = 12 * 1024 * 1024;

        export async function POST(req: Request) {
          await requireAdmin();
          const form = await req.formData();
          const file = form.get("file");
          if (!(file instanceof File) || file.size > MAX_BYTES) {
            return NextResponse.json({ error: "bad file" }, { status: 400 });
          }
          const input = Buffer.from(await file.arrayBuffer());
          const out = await sharp(input, { limitInputPixels: 40_000_000 }).rotate().resize(1600).webp({ quality: 82 }).toBuffer();
          return new NextResponse(new Uint8Array(out), { headers: { "Content-Type": "image/webp" } });
        }
    """,
    "src/app/api/tma/session/route.ts": """
        import crypto from "node:crypto";
        import { NextResponse } from "next/server";

        const MAX_AGE_S = 3600;

        function checkInitData(initData: string, botToken: string) {
          const params = new URLSearchParams(initData);
          const hash = params.get("hash") ?? "";
          params.delete("hash");
          const dataCheckString = [...params.entries()]
            .map(([k, v]) => `${k}=${v}`)
            .sort()
            .join("\\n");
          const secretKey = crypto.createHmac("sha256", "WebAppData").update(botToken).digest();
          const expected = crypto.createHmac("sha256", secretKey).update(dataCheckString).digest();
          const given = Buffer.from(hash, "hex");
          if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
          const authDate = Number(params.get("auth_date"));
          if (!authDate || Date.now() / 1000 - authDate > MAX_AGE_S) return null;
          return JSON.parse(params.get("user") ?? "null") as { id: number } | null;
        }

        export async function POST(req: Request) {
          const user = checkInitData(await req.text(), process.env.BOT_TOKEN ?? "");
          if (!user) return NextResponse.json({ error: "bad initData" }, { status: 401 });
          return NextResponse.json({ ok: true, userId: user.id });
        }
    """,
    "src/app/tma/page.tsx": """
        "use client";

        import { useEffect, useState } from "react";

        export default function MiniApp() {
          const [name, setName] = useState("");
          const [isAdmin, setIsAdmin] = useState(false);

          useEffect(() => {
            const tg = (window as any).Telegram?.WebApp;
            setName(tg?.initDataUnsafe?.user?.first_name ?? "");
            // права решает сервер: он проверяет подпись initData
            fetch("/api/tma/session", { method: "POST", body: tg?.initData ?? "" })
              .then((r) => (r.ok ? r.json() : null))
              .then((d) => setIsAdmin(Boolean(d?.admin)));
          }, []);

          return <main>{isAdmin ? <a href="/tma/admin">Управление</a> : <p>Привет, {name}!</p>}</main>;
        }
    """,
    "src/app/layout.tsx": """
        export default function RootLayout({ children }: { children: React.ReactNode }) {
          return (
            <html lang="ru">
              <body>{children}</body>
            </html>
          );
        }
    """,
    ".next/static/chunks/app/tma/page-5b2e7a10.js": """
        (self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[931],{4821:function(e,t,n){"use strict";n.r(t),n.d(t,{default:function(){return o}});var r=n(7437);const s={siteUrl:"https://example.test"};function o(){return(0,r.jsx)("main",{children:s.siteUrl})}}}]);
    """,
    "public/robots.txt": """
        User-agent: *
        Allow: /
        Disallow: /account
    """,
    # бот магазина
    "bot/requirements.txt": """
        aiogram==3.22.0
        requests==2.32.5
        python-dotenv==1.1.1
    """,
    "bot/main.py": """
        import asyncio
        import logging
        import os

        from aiogram import Bot, Dispatcher

        from handlers import payments, voice

        logging.basicConfig(level=logging.INFO)


        async def main():
            bot = Bot(token=os.environ["BOT_TOKEN"])
            dp = Dispatcher()
            dp.include_router(voice.router)
            dp.include_router(payments.router)
            await dp.start_polling(bot)


        if __name__ == "__main__":
            asyncio.run(main())
    """,
    "bot/handlers/__init__.py": "",
    "bot/handlers/voice.py": """
        import subprocess
        import tempfile
        from pathlib import Path

        from aiogram import F, Router
        from aiogram.types import Message

        router = Router()


        @router.message(F.voice)
        async def on_voice(message: Message):
            file = await message.bot.get_file(message.voice.file_id)
            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / "voice.oga"
                wav = Path(tmp) / "voice.wav"
                await message.bot.download_file(file.file_path, src)
                subprocess.run(["ffmpeg", "-y", "-i", str(src), "-ar", "16000", str(wav)], check=True, timeout=120)
            await message.answer("Голосовое получил, расшифровываю")
    """,
    "bot/handlers/payments.py": """
        import os

        from aiogram import Router
        from aiogram.types import Message

        from services.tribute import fetch_payments

        router = Router()
        ADMIN_IDS = {int(x) for x in os.environ.get("ADMIN_IDS", "").split(",") if x}


        @router.message(lambda m: m.text == "/check")
        async def check_payments(message: Message):
            if message.from_user is None or message.from_user.id not in ADMIN_IDS:
                return
            items = fetch_payments(os.environ["TRIBUTE_API_KEY"])
            await message.answer(f"Новых оплат: {len(items)}")
    """,
    "bot/services/__init__.py": "",
    "bot/services/tribute.py": """
        import requests

        TRIBUTE_API = "https://payments.example.test/api/v1"


        def fetch_payments(api_key: str):
            r = requests.get(f"{TRIBUTE_API}/payments", headers={"Api-Key": api_key}, timeout=15)
            r.raise_for_status()
            return r.json()["items"]
    """,
    "bot/storage.py": """
        import json
        import sqlite3

        conn = sqlite3.connect("bot.sqlite")


        def load_state(user_id: int):
            row = conn.execute("SELECT state FROM fsm WHERE user_id = ?", (user_id,)).fetchone()
            return json.loads(row[0]) if row else None


        def save_state(user_id: int, state: dict) -> None:
            conn.execute("INSERT OR REPLACE INTO fsm (user_id, state) VALUES (?, ?)", (user_id, json.dumps(state)))
            conn.commit()
    """,
    # Helper
    "helper/Dockerfile": """
        FROM python:3.13-slim@sha256:@@DIGEST@@
        RUN useradd --create-home --uid 10001 app
        WORKDIR /app
        COPY requirements.txt .
        RUN pip install --no-cache-dir -r requirements.txt
        COPY --chown=app:app helper ./helper
        USER app
        CMD ["python", "-m", "helper"]
    """,
    "helper/.dockerignore": """
        .env
        *.sqlite
        __pycache__/
    """,
    "helper/requirements.txt": """
        asyncpg==0.30.0
        pgvector==0.4.1
    """,
    "helper/docker-compose.yml": """
        services:
          helper:
            build: .
            env_file: .env
            depends_on: [db]
            restart: unless-stopped
            ports:
              - "127.0.0.1:8080:8080"
          db:
            image: pgvector/pgvector:pg16@sha256:@@DIGEST2@@
            environment:
              POSTGRES_USER: helper
              POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
            ports:
              - "127.0.0.1:5432:5432"
            volumes:
              - pgdata:/var/lib/postgresql/data
        volumes:
          pgdata:
    """,
    "helper/helper/__init__.py": "",
    "helper/helper/__main__.py": """
        import asyncio
        import os

        import asyncpg


        async def main():
            conn = await asyncpg.connect(os.environ["DATABASE_URL"])
            print(await conn.fetchval("SELECT 1"))


        asyncio.run(main())
    """,
    # сервер
    "deploy/Caddyfile": """
        example.test {
        	encode zstd gzip
        	header {
        		Strict-Transport-Security "max-age=63072000; includeSubDomains"
        		X-Content-Type-Options "nosniff"
        		Referrer-Policy "strict-origin-when-cross-origin"
        		-Server
        	}
        	reverse_proxy 127.0.0.1:3000
        }
    """,
    "deploy/shop-bot.service": """
        [Unit]
        Description=Shop bot
        After=network.target

        [Service]
        User=shopbot
        Group=shopbot
        WorkingDirectory=/opt/shop-bot
        EnvironmentFile=/opt/shop-bot/.env
        ExecStart=/opt/shop-bot/venv/bin/python main.py
        Restart=always
        NoNewPrivileges=true
        ProtectSystem=strict
        ReadWritePaths=/opt/shop-bot/data

        [Install]
        WantedBy=multi-user.target
    """,
    ".github/workflows/ci.yml": """
        name: CI
        on:
          pull_request:
          push:
            branches: [main]
        permissions:
          contents: read
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@@@GH_SHA1@@ # v5.0.0
                with:
                  persist-credentials: false
              - uses: actions/setup-node@@@GH_SHA2@@ # v5.0.0
                with:
                  node-version: 24
                  cache: npm
              - run: npm ci
              - run: npm run build
    """,
}

CLEAN_DEPS_EXTRA = {"@anthropic-ai/sdk": "0.65.0", "server-only": "0.0.1"}

# P2 и INFO, которые допустимы на clean_site (перечислены в ответе и в тесте как справка, не как требование).
CLEAN_ALLOWED_LOW = [
    ("scan_code", "next-server-actions-body-limit", "INFO", "bodySizeLimit 12mb: осознанный выбор под загрузку фото"),
    ("scan_deps", "install-script-allowed", "INFO", "скрипты установки better-sqlite3 и sharp из белого списка"),
    ("scan_deps", "framework-outdated", "P2", "появится, когда в data/known_vulns.json будет Next.js новее 16.3.6"),
]


# ---------------------------------------------------------------- live_root

LIVE_FILES = {
    "index.html": """
        <!doctype html>
        <html lang="ru">
        <head><meta charset="utf-8"><title>Сайт</title></head>
        <body>
        <h1>Сайт</h1>
        <a href="/about.html">О нас</a>
        <script src="/_next/static/chunks/main-1a2b3c.js"></script>
        </body>
        </html>
    """,
    "about.html": """
        <!doctype html>
        <html lang="ru"><head><meta charset="utf-8"><title>О нас</title></head><body><p>О нас</p></body></html>
    """,
    ".env": """
        ANTHROPIC_API_KEY=@@ANTHROPIC@@
        SESSION_SECRET=@@SESSION@@
        ADMIN_PATH=/control-7f3a
    """,
    ".git/HEAD": "ref: refs/heads/main\n",
    ".git/config": """
        [core]
        	repositoryformatversion = 0
        	filemode = false
        	bare = false
        [remote "origin"]
        	url = git@github.com:example/site.git
        	fetch = +refs/heads/*:refs/remotes/origin/*
    """,
    "_next/static/chunks/main-1a2b3c.js": """
        (self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[179],{1:function(e,t,n){console.log("ok")}}]);
        //# sourceMappingURL=main-1a2b3c.js.map
    """,
}


def _live_map():
    return json.dumps({
        "version": 3, "file": "main-1a2b3c.js",
        "sources": ["webpack://_N_E/./src/app/admin/actions.ts", "webpack://_N_E/./src/lib/db.ts"],
        "sourcesContent": ['"use server";\nimport db from "@/lib/db";\nexport async function deletePost(id) {}\n',
                           'import Database from "better-sqlite3";\n'],
        "names": [], "mappings": "AAAA",
    })


# ---------------------------------------------------------------- сборка

def _write(root: Path, files: dict, keys: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        content = _fill(_d(text), keys) if text else ""
        p.write_bytes(content.encode("utf-8"))


def _make_sqlite(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    try:
        con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, role TEXT)")
        con.execute("INSERT INTO users (email, role) VALUES ('reader@example.test', 'user')")
        con.commit()
    finally:
        con.close()


def _git(root: Path, *args):
    cmd = ["git", "-c", "user.name=e2e", "-c", "user.email=e2e@example.invalid", "-c", "commit.gpgsign=false",
           "-c", "core.autocrlf=false", "-c", "init.defaultBranch=main", "-C", str(root), *args]
    cp = subprocess.run(cmd, capture_output=True, timeout=120)
    if cp.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {cp.stderr.decode('utf-8', 'replace')}")
    return cp.stdout.decode("utf-8", "replace")


def build_vuln(root: Path, keys: dict):
    pkg, lock = _package_files("vuln-site", VULN_DEPS)
    files = dict(VULN_FILES)
    files.update({"package.json": pkg, "package-lock.json": lock, "tsconfig.json": TSCONFIG})
    first = dict(files)
    first.update(VULN_FIRST_COMMIT_OVERRIDES)
    _write(root, first, keys)
    _make_sqlite(root / "public" / "db.sqlite")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "Сайт: первая версия")
    # нейросеть «починила» ключ в коде: убрала его, но он остался в первом коммите
    _write(root, {"src/lib/llm.ts": VULN_FILES["src/lib/llm.ts"]}, keys)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "LLM: ключ из переменной окружения")


def build_clean(root: Path, keys: dict):
    pkg, lock = _package_files("clean-site", {**CLEAN_DEPS, **CLEAN_DEPS_EXTRA})
    files = dict(CLEAN_FILES)
    files.update({"package.json": pkg, "package-lock.json": lock, "tsconfig.json": TSCONFIG})
    _write(root, files, keys)
    _make_sqlite(root / "data" / "site.sqlite")
    _git(root, "init", "-q")
    # .env и база на диске есть, но в .gitignore: в git они не попадают
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "Сайт: первая версия")
    _write(root, {"public/robots.txt": "User-agent: *\nAllow: /\nDisallow: /account\nDisallow: /order/\n"}, keys)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "robots: закрыть страницы заказов")


def build_live(root: Path, keys: dict):
    _write(root, LIVE_FILES, keys)
    (root / "_next/static/chunks/main-1a2b3c.js.map").write_text(_live_map(), encoding="utf-8")


def build(base=None):
    """Собрать все фикстуры. base: пустая папка или None (новая во временной папке системы).
    Возвращает словарь путей и manifest."""
    if base is None:
        base = Path(tempfile.mkdtemp(prefix="ssec_e2e_"))
    base = Path(base)
    base.mkdir(parents=True, exist_ok=True)
    keys = fake_keys()
    vuln, clean, live = base / "vuln_site", base / "clean_site", base / "live_root"
    for p in (vuln, clean, live):
        p.mkdir(parents=True, exist_ok=False)
    build_vuln(vuln, keys)
    build_clean(clean, keys)
    build_live(live, keys)
    (base / "manifest.json").write_text(json.dumps({
        "vuln_site": VULN_MANIFEST,
        "clean_site": {"expect": "нет P0 и P1",
                       "allowed_low": [{"tool": t, "rule": r, "level": lv, "why": w} for t, r, lv, w in CLEAN_ALLOWED_LOW]},
        "live_root": {"expect": ["exposed-env-file", "exposed-git-dir", "source-map-exposed"]},
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    return {"base": base, "vuln": vuln, "clean": clean, "live": live, "manifest": VULN_MANIFEST}


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except Exception:
            pass
    argv = list(sys.argv[1:] if argv is None else argv)
    out = None
    if "--out" in argv:
        out = Path(argv[argv.index("--out") + 1])
        if out.exists() and any(out.iterdir()):
            print(f"папка {out} не пустая", file=sys.stderr)
            return 3
    res = build(out)
    for k in ("base", "vuln", "clean", "live"):
        print(f"{k}: {res[k]}")
    print(f"manifest: {res['base'] / 'manifest.json'} ({len(res['manifest'])} ожидаемых находок)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
