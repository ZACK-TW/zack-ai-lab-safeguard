# zack-ai-lab-safeguard v3.1 — Security Gate

> [繁體中文](./README.md) | **English**

> **`.env` secret isolation · Multi-platform AI Agent `PreToolUse` & native Git (`pre-commit` + `pre-push`) belt-and-braces hard blocking**
>
> A zero-dependency security gate written in pure Node.js. One single core script works natively across **Antigravity**, **Claude Code**, **OpenAI Codex CLI**, **Grok Build**, and **native Git (`pre-commit` + `pre-push`)** — complete with a standalone repository scanner (`--scan`), self-protection for installed hook files, and a redacted local audit log (`--audit`).

---

## Supported Platforms at a Glance

| Platform | Global Config Path | Project Config Path | Protocol Compatibility |
| :--- | :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/config/hooks.json` | `.agents/hooks.json` | `toolCall` protocol (including `view_file_outline` / `view_code_item`), strict protojson output |
| **Claude Code** | `~/.claude/settings.json` | `.claude/settings.json` | `tool_name` / `tool_input` (`Bash` / `PowerShell` / `pwsh` / `Read` / `Write` / `Edit` / `MultiEdit` / `Grep` / `Glob`), standard `hookSpecificOutput` response |
| **OpenAI Codex CLI** | `~/.codex/hooks.json` | `.codex/hooks.json` | Supports `Bash` / `shell` (both string and array commands), `apply_patch`, and aligned tool names; run `/hooks` inside Codex once to trust and activate |
| **Grok Build** | `~/.grok/hooks/zack-ai-lab-safeguard.json` | `.grok/hooks/zack-ai-lab-safeguard.json` | Handles both camelCase (`toolName`/`toolInput`) and snake_case; project-level hooks require `/hooks-trust` or `--trust` |
| **Native Git Double-Lock** | `git config --global core.hooksPath` | `.git/hooks/{pre-commit,pre-push}` | Independent last line of defence outside any AI tool; `pre-push` parses Git's stdin ref updates (including non-HEAD branches, whilst skipping branch deletions) |

---

## Repository Layout

```text
zack-ai-lab-safeguard/
├── package.json                       # npm test / scan / status / audit / install:global scripts
├── README.md                          # Traditional Chinese documentation (繁體中文)
├── README.en.md                       # English documentation
├── hooks.json                         # Antigravity PreToolUse configuration
├── hooks/
│   └── zack-ai-lab-safeguard.mjs      # Unified 4-platform + native Git + standalone scanner engine (zero dependencies)
├── templates/
│   ├── claude-settings.json           # Claude Code hook template
│   ├── codex-hooks.json               # OpenAI Codex CLI hook template
│   ├── grok-hook.json                 # Grok Build hook template
│   ├── git-pre-commit                 # Native Git pre-commit shim
│   ├── git-pre-push                   # Native Git pre-push shim
│   ├── .gitignore                     # Standard .env and private key isolation template
│   └── .env.example                   # Safe placeholder env template (LINE / n8n / AI keys)
├── scripts/
│   ├── install.mjs                    # Cross-platform installer, status checker, audit viewer & uninstaller
│   ├── install-global.ps1             # Windows PowerShell global install wrapper
│   └── install-project.ps1            # Windows PowerShell per-project install wrapper
└── tests/
    └── verify-safeguard.mjs           # Automated red-team verification & latency test suite
```

---

## Five-Layer Defence & Honest Security Boundaries

1. **Static `.gitignore` Isolation (Repository Layer)**
   - Keeps `.env`, `.env.*`, `*.env`, private keys (`*.pem`, `*.key`, `id_rsa`, `id_ed25519`), and cloud credentials out of version control, whilst explicitly allowing safe templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`).
2. **`.env` & Anti-Bypass Isolation (Agent `PreToolUse` Layer)**
   - Guards file read/write/search tools and resolves symlinks on disc via `fs.realpathSync` so an alias pointing at `.env` cannot slip through.
   - Uses quote-aware command splitting, single-pipe splitting (`splitPipeParts`), and command-substitution unwrapping (`$(...)` and backticks, whilst ignoring harmless single-quoted literals such as `'$(env)'`).
   - Blocks common and red-team bypass techniques:
     - Globs, dotfile wildcards & multi-group brace expansion: `cat .env*`, `cat .en?`, `cat *.env`, `cat .*`, `cat {.,src}/{.env,a.js}`, `glob: "*.{env,json}"`
     - Quote, backslash & ANSI-C obfuscation: `cat .e'n'v`, `cat .e"n"v`, `cat \.env`, `cat $'\x2e\x65\x6e\x76'`
     - Nested subshells & PowerShell encoded commands: `bash -c "cd . ; cat .env"`, `sh -c "true | git push"`, `powershell -EncodedCommand ...`, `pwsh -ec ...`
     - Environment dumps & piped exfiltration: `env`, `echo ok | env`, `echo $(env)`, `echo y | git commit --no-verify`, `python -c "print(os.getenv('LINE_CHANNEL_ACCESS_TOKEN'))"`, `node -e "console.log(process.env)"` (whilst allowing `process.env.NODE_ENV`, `env NODE_ENV=production npm run build`, and `ls -la .*`)
     - Inline string-concatenation reads & shell file-write scanning: `fs.readFileSync('.e'+'nv')`, `open('.env' + '.local')`, `echo "k='n8n_api_...'" > config.js`
     - Indirect secret reads: `grep -r TOKEN .`, `findstr /s`, `rg --hidden / -u / --no-ignore`, `docker compose config` (without `--no-interpolate`), `docker inspect ... Env`, and secret `Grep` searches inside folders containing `.env` (whilst allowing `Grep { pattern: ".env" }` as a literal code search, `grep -r --exclude='.env*'`, and `glob: "*.ts"`)
     - Git file-reading commands: `git diff --no-index /dev/null .env`, `git show HEAD:.env`, `git grep KEY .env`
3. **Git Staging, Commit, Push, Anti-Tampering & Non-Destructive Hook Chaining (Agent + Native Git Double-Lock)**
   - Handles non-ASCII paths cleanly (`core.quotepath=false`) and intercepts `git add .env*`, blanket `git add .`, `git commit` (including `-a` and direct positional files such as `git commit secret.js -m "..."`), and `git push`.
   - Native `pre-push` parses Git's stdin `<local_ref> <local_oid> <remote_ref> <remote_oid>` lines, catching secrets on non-HEAD branches and inspecting all unpushed commits (`HEAD --not --remotes`) on first push.
   - **Backup & chaining**: `--project --git-hook` backs up any pre-existing `pre-commit` / `pre-push` hook to `.pre-safeguard` (automatically restored on `--uninstall`); the global `core.hooksPath` shim also chains each repository's own local `.git/hooks/*` hook once the safeguard check passes.
   - Blocks `--no-verify` / `-n`, `command git ...` wrappers, `git -c core.hooksPath=/dev/null`, and `git config core.hooksPath` tampering (whilst allowing read-only `git config --global --get core.hooksPath`).
4. **Self-Protection & Redacted Local Audit Log**
   - Prevents an agent from modifying or deleting your **installed** global configs (including `~/.claude/settings.json` and `~/.claude/settings.local.json`), project-level `.claude/`, `.agents/`, `.codex/`, `.grok/`, and `.git/hooks/` safeguard files, or `.gitconfig` `hooksPath` via `write_file` / `edit_file` / `apply_patch` or `rm` / `mv` / `sed` / `>` (without getting in the way of editing the source repository or running `install.mjs`).
   - Every blocked action is logged as a redacted one-line JSONL entry (no raw secrets ever written) in `~/.zack-ai-lab-safeguard/audit.jsonl`, with automatic rotation at 1 MB (set `SAFEGUARD_AUDIT=0` to disable).
5. **Fail-Closed Behaviour — and Being Straight About Its Limits**
   - Empty stdin, malformed JSON, unrecognised payload shapes, unexpected runtime exceptions, or failed Git queries all return an explicit `deny`.
   - There is no filename self-exclusion backdoor: any file named `zack-ai-lab-safeguard.mjs` is scanned just like any other file.
   - **Honest boundary**: if a host tool's external config is corrupted or `node` is missing so the hook never launches in the first place, user-level AI CLI hooks generally fail open by design. That is precisely why pairing this with the **native Git double-lock (`--git-hook`)** and `.gitignore` gives you proper belt-and-braces protection.

---

## Quick Start & Everyday Commands

### Cross-Platform (Windows / macOS / Linux — Recommended)

```bash
# Install across all 4 platforms + global native Git double-lock (pre-commit + pre-push)
node scripts/install.mjs --global --git-hook

# Install into a single repository (ideal for sharing with a team via Git)
node scripts/install.mjs --project /path/to/your-project --gitignore --git-hook

# Check version / installation health / recent blocked events / scan any folder
node scripts/install.mjs --version
node scripts/install.mjs --status
node scripts/install.mjs --audit 20
node hooks/zack-ai-lab-safeguard.mjs --scan /path/to/repo

# Tidy removal (preserves all your other existing hooks and settings)
node scripts/install.mjs --global --uninstall --git-hook
```

Handy npm scripts are also wired up: `npm test`, `npm run scan`, `npm run status`, `npm run audit`, and `npm run install:global`.

### Windows PowerShell Wrappers

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-global.ps1 -AddGitGlobalHook
powershell -ExecutionPolicy Bypass -File .\scripts\install-project.ps1 -TargetRepo "C:\path\to\your-project" -AddGitignore -AddGitHook
```

> Both installation and removal use idempotent JSON merging, so your existing hooks and settings stay untouched.

---

## Secret Detection Coverage

| Category | Recognised Patterns |
| :--- | :--- |
| **LINE** | Long-Lived Channel Access Token (~172-char Base64, excluding `data:image;base64`), LINE JWT, `LINE_CHANNEL_ACCESS_TOKEN`, `LINE_CHANNEL_SECRET`, `LINE_NOTIFY_TOKEN`, `LINE_TOKEN`, `channelAccessToken`, `channelSecret`, `notifyToken` |
| **n8n** | `n8n_api_...` prefix, **automatic JWT payload decoding (`iss:"n8n"` / `aud:"public-api"`)**, `X-N8N-API-KEY`, `N8N_API_KEY`, `N8N_ENCRYPTION_KEY`, `N8N_WEBHOOK_SECRET` |
| **AI Models & Search** | OpenAI (`sk-...` / `sk-proj-...`), Anthropic (`sk-ant-...`), xAI Grok (`xai-...`), Google / Gemini / Firebase (`AIza...`), Google OAuth (`ya29....`), Groq (`gsk_...`), Perplexity (`pplx-...`), Replicate (`r8_...`), Tavily (`tvly-...`), Firecrawl (`fc-...`), HuggingFace (`hf_...`) |
| **Automation / SaaS / HTTP** | `Authorization: Bearer <token>` (32+ high-entropy chars), GitHub (`ghp_` / `github_pat_`), GitLab (`glpat-...`), Discord Bot Token, Notion (`secret_...` / `ntn_...`), Linear (`lin_api_...`), Airtable (`pat...`), Resend (`re_...`), SendGrid (`SG....`), DigitalOcean (`dop_v1_...`), Databricks (`dapi...`), PostHog (`phx_...` / `phc_...`), AWS (`AKIA` / `ASIA`), Supabase (`sbp_...` / `service_role` JWT), Stripe (`sk_live_` / `rk_live_`), Slack (`xox...`), Telegram Bot Token, npm (`npm_...`), PyPI (`pypi-...`) |
| **Private Keys & Databases** | `-----BEGIN ... PRIVATE KEY-----`, database URIs with embedded passwords (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`), hardcoded JWTs and high-entropy secret assignments (**Shannon entropy >= 3.0** to filter out repetitive dummy strings, alongside placeholder, `process.env`, and jwt.io demo exclusions) |

---

## Running the Verification Suite

```bash
npm test
# or: node tests/verify-safeguard.mjs
```

Verifies all 4 platform protocols, every secret pattern and Shannon entropy filter, all red-team bypass vectors (pipes, `$(...)`, PowerShell `-EncodedCommand`, `.*`, multi-group braces, `os.getenv`, `git diff --no-index`, `git show HEAD:.env`), symlink realpath resolution, installed-hook self-protection, non-HEAD `pre-push` stdin handling, standalone `--scan`, `--version` / `--status` / `--audit` / `--uninstall` lifecycle flows, and median hook latency (< 250 ms; measured ~50 ms on Windows).
