# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-03

### Fixed

- The GitHub Action works out of the box. It used to run `npx leakboy@latest` by default, which failed because the
  package is not on npm yet. The new default, `version: auto`, runs the npm release that matches the action's tag
  and builds the action's own checkout when that release is not published. CI now tests the default.
- No longer gives a score when the target answers with an error or a bot challenge (Vercel Security Checkpoint,
  Vercel Deployment Protection, Cloudflare, Netlify password). It explains why and suggests scanning the build folder.
- Folder scans skip output that is never deployed (`.next/dev`, `.next/server`, `.next/cache`, Nitro/SvelteKit
  server output), also when the folder itself is passed (`npx leakboy .next`).

### Security

- The web version rejects URLs with credentials, ports other than 80 and 443, and hosts that are not domain names
  or IP addresses before scanning.

## [0.1.0] - 2026-11-16

### Added

- `npx leakboy <url | folder>` CLI with text, JSON, Markdown and SARIF output, `--fail-under`, `--only` and `--no-probe`.
- Crawler for Next.js, Vite, Nuxt, SvelteKit, Astro, Remix, CRA and Angular bundles, including lazy chunks and public
  and hidden source maps.
- 31 secret rules (Supabase, Stripe, OpenAI, Anthropic, Gemini, AWS, GitHub, Midtrans, Xendit, database URLs and more),
  with masked evidence.
- Read-only Supabase probe: exposed schema, tables readable by anon (row counts and column names only), listable
  storage buckets, instant sign-up.
- Read-only Firebase probe: Realtime Database, Firestore collections, Cloud Storage listing.
- Exposed file checks (`.env`, `.git`, `.npmrc`, SQL dumps, `docker-compose.yml`, `.DS_Store`) and security header
  checks, including reflected CORS with credentials.
- Explainable 0–100 score with A–F grades.
- Web app with SSRF protection, rate limiting, shareable reports and README badges.
- GitHub Action.
- Vulnerable/hardened lab app for tests and demos.
