<p align="center">
  <img src="docs/assets/logo.png" alt="Clean IP Scanner logo" width="120" />
</p>

<h1 align="center">Clean IP Scanner — Web Edition</h1>

<p align="center">
  <a href="https://github.com/CheginiSoroush/clean-ip-scanner/actions/workflows/ci.yml"><img src="https://github.com/CheginiSoroush/clean-ip-scanner/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/version-7.8.0--web-10b981" alt="version" />
  <img src="https://img.shields.io/badge/license-MIT-10b981" alt="license" />
  <img src="https://img.shields.io/badge/Next.js-16-black" alt="Next.js" />
  <img src="https://img.shields.io/badge/TypeScript-5-10b981" alt="TypeScript" />
  <img src="https://img.shields.io/badge/Bun-1.3-f472b6" alt="Bun" />
  <a href="https://cheginisoroush.github.io/clean-ip-scanner/"><img src="https://img.shields.io/badge/%F0%9F%93%96-Handbook-10b981" alt="Handbook" /></a>
</p>

<p align="center">
  <b>English</b> · Find clean, fast, CDN-friendly IPs in real time — live scanner, Google IP hunter,
  WARP endpoint probing, server-side hunt scheduler and Telegram digests, behind an RTL-first bilingual UI.
</p>

<div dir="rtl">
<p align="center">
  <b>فارسی</b> · پیدا کردن IPهای پاک، سریع و سازگار با CDNها در لحظه — اسکنر زنده، شکارچی IP گوگل،
  پروب WARP، زمان‌بان شکار سمت سرور و خلاصه‌سازی تلگرام، همه با رابط دوزبانه و راست‌به‌چپ.
</p>
</div>

---

<p align="center">
  <img src="docs/assets/demo.gif" alt="Clean IP Scanner in action" width="860" />
</p>


## 📑 Contents

[Handbook](#-handbook-github-pages) · [Screenshots](#-screenshots) · [Features](#-features) ·
[Architecture](#-architecture) · [Getting started](#-getting-started) ·
[Security](#-security) · [Scripts](#-scripts) · [Project structure](#-project-structure)

## 📖 Handbook (GitHub Pages)

The full illustrated user manual — setup, first scan, hunt scheduler, WARP,
Telegram digests, troubleshooting and FAQ — lives on **GitHub Pages**:

**→ [cheginisoroush.github.io/clean-ip-scanner](https://cheginisoroush.github.io/clean-ip-scanner/)**

It is bilingual (فارسی / English), fully animated and deployed automatically
via GitHub Actions from [`docs/`](./docs/).

## 📸 Screenshots

| Dashboard (fa) | Scan configuration |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Scan config](docs/screenshots/scan-config.png) |

| WARP scanner | Integrations |
| --- | --- |
| ![WARP](docs/screenshots/warp.png) | ![Integrations](docs/screenshots/integrations.png) |

| Scan history | Mobile (390×844) |
| --- | --- |
| ![History](docs/screenshots/history.png) | ![Mobile](docs/screenshots/mobile.png) |

<details>
<summary><b>More views</b></summary>

| Telegram digest | Favorites | English UI |
| --- | --- | --- |
| ![Telegram](docs/screenshots/telegram.png) | ![Favorites](docs/screenshots/favorites.png) | ![English](docs/screenshots/english.png) |

</details>

## ✨ Features

- **Live scanner** — TCP/TLS latency scanning across a configurable port matrix
  with verify levels, batch sizing, concurrency control and hard caps
- **CDN presets** — Cloudflare (1.5M+), Google Cloud (300K+), Fastly (150K+),
  CloudFront, Azure, ArvanCloud and Gcore out of the box; custom CIDR lists and
  IPv6 sampling supported
- **Google IP hunter** — hunts Google-facing IPs from live, reverse-engineered
  CIDR sources (SPF records, API ranges, RIPE snapshots…) with source health
  reporting and a built-in knowledge base
- **Hunt scheduler** — server-side recurring hunts with a persisted run journal;
  every fire records a compact **settings echo** (provider, target, batch,
  concurrency, host:port, speed, verify) that survives restarts
- **WARP scanner** — Cloudflare WARP endpoint probing with alive-rate reporting
  and history
- **Favorites & history** — tracked favorites with health checks, scan history
  with search/filter/sort, time-range chips (24h / 7d / all) and one-click
  **CSV export** for hunt history, WARP history and the scheduler journal
- **Telegram integration** — result digests (manual or auto-on-finish);
  scheduled-run digests automatically **attach the scheduler-journal CSV** via
  `sendDocument`
- **Cloudflare DDNS** — push the best clean IP straight to an A record
- **Polished UI** — RTL-first Persian + English (1,096-key dictionary), dark &
  light themes, keyboard shortcuts, mobile-first responsive layout

<div dir="rtl">

## ✨ امکانات (خلاصه فارسی)

- **اسکنر زنده** — اسکن تأخیر TCP/TLS با ماتریس پورت، سطوح تأیید، اندازه دسته، کنترل همزمانی و سقف‌های سخت
- **پریست‌های CDN** — کلادفلر، گوگل کلاد، فستلی، کلادفرانت، آژور، آروان کلاد و جیکور؛ به‌علاوه رنج‌های CIDR سفارشی و نمونه‌برداری IPv6
- **شکارچی IP گوگل** — شکار IPهای رو‌به‌گوگل از منابع زنده (رکوردهای SPF، رنج‌های API، اسنپ‌شات‌های RIPE…) با گزارش سلامت منابع و دانش‌نامه داخلی
- **زمان‌بان شکار** — شکارهای دوره‌ای سمت سرور با ژورنال ماندگار؛ هر اجرا یک **بازتاب تنظیمات** فشرده ثبت می‌کند که از ری‌استارت جان سالم می‌برد
- **اسکنر WARP** — پروب اندپوینت‌های کلادفلر WARP با نرخ زنده‌بودن و تاریخچه
- **علاقه‌مندی‌ها و تاریخچه** — جست‌وجو/فیلتر/مرتب‌سازی، بازه‌های زمانی (۲۴ساعت / ۷روز / همه) و خروجی CSV تک‌کلیکی
- **یکپارچه‌سازی تلگرام** — خلاصه نتایج (دستی یا خودکار)؛ اجراهای زمان‌بندی‌شده به‌طور خودکار CSV ژورنال را پیوست می‌کنند
- **DDNS کلادفلر** — ارسال بهترین IP پاک به رکورد A با یک کلیک

</div>

## 🏗 Architecture

```
Browser
  │
  ▼
Caddy gateway :81 ──▶ Next.js 16 (App Router) :3000
                          │  REST (Prisma + SQLite)  ·  socket.io client
                          ▼
                      Bun scan engine :3003
                      (socket.io · hunt scheduler · WARP probe · recon)
```

- **Web app** — Next.js 16, TypeScript 5, Tailwind CSS 4, shadcn/ui,
  TanStack Query, Zustand, Prisma (SQLite)
- **Scan engine** — standalone Bun + socket.io service (`mini-services/scan-service`)
  owning all network I/O: scans, hunts, scheduling, WARP, CIDR recon
- **Gateway** — Caddy front proxy unifying app and engine behind one port

## 🚀 Getting started

Requirements: [Bun](https://bun.sh) 1.1+

```bash
# 1. install
bun install

# 2. prepare the database
bun run db:push

# 3. start the web app (port 3000)
bun run dev

# 4. start the scan engine (port 3003)
cd mini-services/scan-service && ./run.sh
```

| Service     | Port | Notes                                  |
| ----------- | ---- | -------------------------------------- |
| Web app     | 3000 | Next.js dev/prod server                |
| Scan engine | 3003 | Bun + socket.io, started via `run.sh`  |
| Gateway     | 81   | Optional Caddy front proxy             |

> 🔒 The scan engine binds to `127.0.0.1` by default and, when the dashboard
> PIN lock is enabled, requires the dashboard unlock cookie. To expose it
> beyond loopback set `SCAN_BIND_HOST=0.0.0.0` **and** a long random
> `SCAN_ENGINE_TOKEN` (the engine refuses non-loopback binds without one);
> `SCAN_ALLOWED_ORIGINS` adds extra CORS origins if ever needed.

## 🔐 Security

This tool scans networks and stores your Telegram/Cloudflare credentials, so it is
**local-first by default** and hardened for the case where you deliberately expose it:

- **Loopback by default** — the scan engine binds `127.0.0.1` only. A non-loopback
  bind is refused unless a long random `SCAN_ENGINE_TOKEN` is set, and socket
  clients must then present that token (or the dashboard unlock cookie).
- **PIN lock** — an optional 4–8 digit dashboard PIN (stored salted+hashed, never
  in plain text). While enabled, API routes and the engine socket require the
  httpOnly `cis-unlock` cookie, and the lock guard **fails closed** (`503`) if
  its machinery errors instead of opening the gate.
- **Private/metadata target blocking** — when the engine is network-exposed
  (non-loopback bind or `SCAN_EXPOSED=1` behind a reverse proxy), scan/probe
  targets touching private or cloud-metadata space are rejected, so the scanner
  cannot be turned into an internal-network or SSRF tool. Trusted home-LAN use
  can opt out explicitly with `SCAN_ALLOW_PRIVATE_TARGETS=1`.
- **Rate limits** — scan/hunt/WARP/probe/webhook events are throttled per client,
  outgoing webhooks are capped globally, and `POST /api/webhook-test` is limited
  per client IP.
- **Authenticated subscription feed** — `/api/sub` requires a token (shown and
  rotatable in the Saved Configs tab) or a valid unlock cookie; legacy
  un-tokenized links return `401`.
- **Secrets stay out of logs** — Prisma query logging is off by default and,
  when enabled, never prints bound parameter values.
- **Gateway allowlist** — the bundled Caddyfile only proxies the engine port
  (`XTransformPort=3003`); it cannot be used to reach other localhost services.
  Engine CORS is same-origin/localhost unless `SCAN_ALLOWED_ORIGINS` is set.

<div dir="rtl">

### 🔐 امنیت (خلاصه فارسی)

موتور اسکن به‌صورت پیش‌فرض فقط روی `127.0.0.1` گوش می‌دهد و بدون توکن روی شبکه باز
نمی‌شود. قفل PIN داشبورد اختیاری است و هنگام خطا در را باز نمی‌کند. وقتی موتور در
معرض شبکه باشد، اسکن رنج‌های خصوصی و متادیتای ابری بلاک می‌شود تا ابزار اسکن داخلی
شبکه نشود؛ برای استفاده مطمئن خانگی مسیر صریح وجود دارد. محدودیت نرخ، احراز هویت
لینک اشتراک `/api/sub` و بیرون‌ماندن توکن‌ها از لاگ هم فعال‌اند.

</div>

### 🛡️ Hardening reference (environment variables)

| Env var                    | Default | Purpose                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SCAN_EXPOSED`             | off     | Declare that a reverse proxy (e.g. the bundled Caddyfile routes `/?XTransformPort=3003` to the loopback engine) makes the engine reachable from the network — enables the private-target guard without changing the bind.                                                                                                                                                                                                                                              |
| `SCAN_ALLOW_PRIVATE_TARGETS` | off   | **Explicit opt-out for trusted local use.** While the engine is network-exposed (non-loopback bind or `SCAN_EXPOSED=1`), every scan/probe target that touches private or metadata space (RFC1918, CGNAT, loopback, link-local `169.254.0.0/16` — cloud metadata —, ULA, multicast, …) is rejected — across scan CIDRs, hunt custom/selected ranges, WARP custom ranges, Xray probes and IP health checks. Set `=1` on a trusted home LAN to scan your own router/NAS as before. |
| `PRISMA_LOG_QUERY`         | off     | Opt in to Prisma query logging. Queries are printed as events WITHOUT bound parameter values — the Telegram bot token, Cloudflare API token and lock secret never reach the logs. |

Also in this round:

- **Rate limits** — the engine throttles scan/hunt/warp/probe/webhook socket events per client (e.g. `scan:start` 4/min), and outgoing webhooks globally (120/h). `POST /api/webhook-test` is limited to 10 req/min per client IP.
- **`/api/sub` requires auth** — the subscription feed now needs `?token=…` (the Saved Configs tab shows/copies the tokenized link; the ↻ button rotates the token). A valid unlock cookie also works from the dashboard browser. **Breaking change:** old un-tokenized links return `401` — rotate once from the dashboard.
- **Lock guard fails closed** — if the PIN-lock machinery errors, guarded API routes answer `503` instead of letting a DB hiccup swing the gate open.

> 📖 Step-by-step illustrated guide: **[the Handbook](https://cheginisoroush.github.io/clean-ip-scanner/)**

### ✅ Exposing it beyond your machine — checklist

1. Enable the dashboard PIN lock.
2. Keep the engine on loopback behind the Caddy gateway, or set
   `SCAN_BIND_HOST=0.0.0.0` **with** a long random `SCAN_ENGINE_TOKEN`.
3. If a reverse proxy makes the engine reachable, set `SCAN_EXPOSED=1` so the
   private-target guard turns on.
4. Copy the tokenized `/api/sub` link from Saved Configs; rotate it if shared.
5. Put TLS in front (the gateway is plain HTTP) before any internet exposure.

## 🔧 Scripts

| Script            | Purpose                              |
| ----------------- | ------------------------------------ |
| `bun run dev`     | Start the Next.js app in dev mode    |
| `bun run build`   | Production build (standalone output) |
| `bun run start`   | Run the standalone production server |
| `bun run lint`    | ESLint                               |
| `bun run db:push` | Push the Prisma schema to SQLite     |

## 📁 Project structure

```
├── src/
│   ├── app/               # App Router pages & API routes
│   ├── components/        # scanner panels, UI shell (shadcn/ui based)
│   ├── hooks/             # socket state & app hooks
│   └── lib/               # scan protocol, i18n, CSV builders, utils
├── mini-services/
│   └── scan-service/      # Bun scan engine (socket.io)
├── docs/                  # GitHub Pages handbook (static, animated)
├── .github/workflows/     # CI + Pages deployment
├── prisma/                # schema (SQLite)
└── Caddyfile              # gateway config
```

## 🌍 Internationalization

Persian is the default language (RTL). Every visible string lives in a single
symmetric dictionary (`src/lib/i18n.ts`, fa = en); English flips the layout to
LTR at runtime.

## 📄 License

[MIT](./LICENSE) © [Soroush Chegini](https://github.com/CheginiSoroush)
