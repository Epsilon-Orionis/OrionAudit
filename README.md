# OrionAudit

A **100% local, zero-dependency** open-source security scanner for web projects (**Node.js / Next.js / Express / NestJS**, **PHP / Laravel / Symfony / WordPress**, **Docker**, and **config/.env**).

Built to be short, readable, auditable in minutes, and safe to run on any codebase:
- **Zero external dependencies** — Python 3.10+ standard library only (no `pip install`, no `npm install`).
- **100% offline & read-only** — zero network calls, zero telemetry, never modifies scanned files.
- **Strict secret redaction** — raw API keys, tokens, passwords, and private keys are **never** printed in terminal reports, JSON output, or generated AI prompts (`[MASQUÉ]` / `[REDACTED]`).
- **Built for both beginners/vibe-coders and experienced developers** — double-click guided mode, ready-to-copy AI fix prompts, or full manual developer reports.

---

## Beginner / Vibe-coding? Start in 10 seconds
*(Débutant ou vibe-coding ? Lancez un audit en 10 secondes)*

### Option 1 (Fastest — via your AI)
Paste this 2-line prompt directly into **Cursor**, **Claude Code**, **Codex**, or **Windsurf**:

```text
Clone https://github.com/Epsilon-Orionis/OrionAudit into a temporary folder and run `python3 scanner.py . --mode ai --lang fr` (or `--lang en`) in strictly read-only mode on my current project.
Show me the findings summary and the generated fix prompt without modifying any file yet.
```

### Option 2 (Double-click, no terminal needed)
1. Download and unzip **OrionAudit**.
2. Double-click **`lancer-windows.bat`** (Windows) or **`lancer-mac.command`** (macOS).
3. Drag and drop your project folder into the window and press Enter — your project stays 100% untouched and the AI fix prompt is saved inside the OrionAudit folder (`orion-audit-prompt.md`).

> **Note:** On first launch, Windows SmartScreen may show a warning for unsigned `.bat` files (*« Informations complémentaires → Exécuter quand même »* / *« More info → Run anyway »*), and macOS Gatekeeper may ask you to **right-click → Open** on `lancer-mac.command`. Both scripts are short, plain-text files you can inspect in any text editor.

---

## CLI Quick Start (Developers)

```bash
# Interactive guided wizard (no arguments)
python3 scanner.py

# Default: French report with both manual dev explanations and AI fix prompt
python3 scanner.py /path/to/your/project

# For developers who fix issues manually (no AI prompt block)
python3 scanner.py /path/to/your/project --mode dev

# Concise summary + ready-to-copy AI fix prompt (Cursor, Claude, ChatGPT, Grok Bot)
python3 scanner.py /path/to/your/project --mode ai

# English output + save AI prompt to a file
python3 scanner.py /path/to/your/project --lang en --mode both --prompt-out fix-prompt.md

# Exclude backup/deploy folders or include unit tests
python3 scanner.py /path/to/your/project --exclude backups --exclude deploy
python3 scanner.py /path/to/your/project --include-tests

# Machine-readable JSON output (CI / scripts)
python3 scanner.py /path/to/your/project --json
```

## CLI Options

| Option | Values | Default | Description |
| --- | --- | --- | --- |
| `path` | Directory path | interactive wizard | Project directory to scan in read-only mode (omit to launch guided wizard) |
| `--mode` | `ai`, `dev`, `both` | `both` | `ai`: concise summary + AI fix prompt; `dev`: why each issue is dangerous + manual remediation (no AI prompt); `both`: manual explanations + AI fix prompt |
| `--lang` | `fr`, `en` | `fr` | Output language for reports and prompts |
| `--include-tests` | flag | off | Include unit test files (`*.spec.*`, `*.test.*`, `__tests__/`) skipped by default |
| `--exclude` | Pattern (repeatable) | none | Exclude a directory, relative path, or glob pattern (e.g. `--exclude backups --exclude deploy`) |
| `--json` | flag | off | Output structured JSON report |
| `--prompt-out` | File path | none | Write the ready-to-copy AI fix prompt to a file |

### Exit Codes
- `0`: No `CRITICAL` or `HIGH` issues detected.
- `1`: At least one `CRITICAL` or `HIGH` issue detected.
- `2`: Invalid target path.

## What It Checks

Auto-detects project stacks and runs **54 security rules** across 16 categories:
1. **Secrets & API Keys** — AWS, Stripe, OpenAI/Anthropic/xAI, GitHub PATs, private keys & committed `.pem`/`.key`/`id_rsa` files, client-exposed `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` secrets, DB URLs with passwords, hardcoded JWT/session secrets, `.env` missing from `.gitignore`.
2. **SQL Injection** — Node raw SQL interpolation/concatenation, PHP `mysqli_query`/`PDO::query`/`DB::raw`/`whereRaw`, WordPress `$wpdb` without `prepare()`.
3. **XSS** — `dangerouslySetInnerHTML`, DOM `innerHTML`/`document.write`, PHP unescaped `echo $_GET/$_POST`, Blade `{!! !!}`.
4. **RCE / Command Injection / Deserialization** — `eval`, `new Function`, `child_process.exec` with interpolation or `shell: true`, PHP `exec`/`shell_exec`/`system`/`unserialize`/`extract($_POST)`.
5. **Path Traversal & LFI** — Node `fs`/`path.join` with `req.params/query`, PHP `include`/`require`/`file_get_contents` with `$_GET/$_POST`.
6. **SSRF** — Node `fetch`/`axios` and PHP `curl` with user-controlled URLs.
7. **CSRF & Insecure Cookies** — `httpOnly: false`, `secure: false`, `SameSite=None` without `Secure`, disabled CSRF protection.
8. **CORS Misconfiguration** — Wildcard/permissive origin with `credentials: true`, wildcard `Access-Control-Allow-Origin: *`.
9. **Auth Bypass & Weak Crypto** — Unprotected `/admin` routes/controllers (Next.js, NestJS, Express, PHP), `jwt.decode()` without verification, `algorithms: ['none']`, disabled TLS verification, MD5/SHA-1 password hashing, `Math.random()`/`rand()` for tokens.
10. **Mass Assignment** — Raw `req.body` in ORM `create`/`update`, Laravel `$guarded = []` / `$request->all()`.
11. **Insecure File Uploads** — `multer()` without `limits`/`fileFilter`, PHP `move_uploaded_file()` without MIME/extension allowlist.
12. **Unverified Webhooks** — Webhook route handlers missing cryptographic signature verification.
13. **AI Security** — User input interpolated into AI `system` prompts, LLM output passed to `eval`/shell/SQL.
14. **Debug, Info Exposure & Open Redirects** — `phpinfo()`, `WP_DEBUG`, `APP_DEBUG=true`, `display_errors=1`, exposed `.sql`/`.bak`/`.env` in public webroot, open redirects.
15. **Docker Hardening** — Hardcoded DB/Redis passwords in `docker-compose`, missing `USER` (running as root), `:latest` base images, `privileged: true`, `/var/run/docker.sock` mount, DB/Redis ports bound to `0.0.0.0`.
16. **Security Headers** — Express apps missing `helmet` or security headers.

## Running Tests

```bash
python3 tests/run_tests.py
```

## License

MIT License — Copyright (c) 2026 Epsilon-Orionis.
