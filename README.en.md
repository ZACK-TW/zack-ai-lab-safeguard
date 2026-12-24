# zack-ai-lab-safeguard v3.2 — Security Gate

> [繁體中文](./README.md) | **English** | [Release notes](./CHANGELOG.md)

> **`.env` secret isolation · Belt-and-braces `PreToolUse` and native Git (`pre-commit` + `pre-push`) blocking across four AI platforms**

One dependency-free Node.js script guards AI tool calls, Git commits and outgoing pushes, and doubles as an on-demand directory scanner. Requires Node.js 18 or later and a Git build supporting `--diff-merges=first-parent`. Run `npm test` and `npm run scan` straight from the repository — no package installation needed.

**Upgrading an existing setup?** Start with `node scripts/install.mjs --status`. Updating this checkout leaves installed copies untouched, so reinstall for the same scope and review hook trust in each host straight away.

---

## Supported Platforms at a Glance

| Platform | Global Config Path | Project Config Path | Protocol Compatibility |
| :--- | :--- | :--- | :--- |
| **[Antigravity](https://antigravity.google/docs/hooks/)** | `~/.gemini/config/hooks.json` | `.agents/hooks.json` | Reads `toolCall.name` and `args`, returns `decision` and recognises current and legacy tool names. |
| **[Claude Code](https://code.claude.com/docs/en/hooks)** | `~/.claude/settings.json` | `.claude/settings.json` | Checks Bash, PowerShell, file edits, reads and searches. Project commands use `CLAUDE_PROJECT_DIR`. |
| **[OpenAI Codex CLI](https://developers.openai.com/codex/hooks/)** | `$CODEX_HOME/hooks.json` or `~/.codex/hooks.json` by default | `.codex/hooks.json` | Checks `tool_input.command` for `Bash` and `apply_patch`. Review changed hooks in `/hooks` before use. |
| **[Grok Build](https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/custom-hooks.md)** | `~/.grok/hooks/zack-ai-lab-safeguard.json` | `.grok/hooks/zack-ai-lab-safeguard.json` | Supports `toolName`, `tool_name`, `run_terminal_cmd` and `search_replace`. Project hooks require trust, for example via `/hooks-trust`. |
| **[Native Git](https://git-scm.com/docs/githooks)** | `git config --global core.hooksPath` | `.git/hooks/{pre-commit,pre-push}` | Checks the index and each ref update supplied on standard input by Git. |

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
│   ├── install.mjs                    # Installation, status, audit and removal
│   ├── install-files.mjs              # Ownership checks, preflight and rollback
│   ├── install-global.ps1             # Global Windows installer
│   └── install-project.ps1            # Project Windows installer
├── CHANGELOG.md                       # Release notes and upgrade details
└── tests/
    ├── verify-safeguard.mjs           # Core checks and startup latency
    └── *.test.mjs                     # Protocol, command, Git, install, scan and version tests
```

---

## Coverage and honest limits

1. **Project files** — `--gitignore` preserves local entries and appends missing rules. Only the exact filenames `.env.example`, `.env.sample`, `.env.template` and `.env.dist` are exempt from the environment filename check, and their contents are still scanned. Adding an ignore rule leaves previously tracked files in Git.
2. **AI tools** — `PreToolUse` inspects file access, searches, both ends of a patch, common shell commands and changes to installed controls. It unwraps environment prefixes and wrapper commands (such as `env`, `command`, `sudo` and `&`), blocks inline scripts from altering installed hook files, catches Git global-option and environment bypasses (`--git-dir`, `--work-tree`, `--config-env`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_GLOBAL`) and refuses `GIT binary patch` payloads. Path checks resolve symlinks and Windows directory junctions. Narrow searches with `*.ts`, `*.{ts,ps1}` or `type: "ts"`, and `grep -r` accepts safe `--include='*.ts'` filters. Empty, unrecognised, incomplete or explicitly truncated requests are refused straight away.
3. **Git** — The agent previews `git add` using selected changes and untracked files. `pre-commit` checks complete added or modified staged files, including pre-existing lines. `pre-push` checks commit messages, annotated tags, merge results and non-HEAD refs. It scans reachable history for new refs and `remote..local` for existing refs, skipping deletions. Large histories can take a while. Unreadable objects, malformed updates or Git metadata over 32 MiB halt the check. The agent preview refuses `--pathspec-from-file`.
4. **Local audit** — Blocked events write a timestamp, version, protocol, tool and fixed reason category to `~/.zack-ai-lab-safeguard/audit.jsonl`. Logs rotate at 1 MiB, keeping one previous file. Set `SAFEGUARD_AUDIT=0` to disable logging. Log failures never affect blocking decisions.
5. **Honest limits** — Protection covers only matching events the host actually sends. Complex shell syntax, dynamically generated code, binary data, archives, external services and custom credential formats all have detection limits. Untrusted hooks, a missing Node.js runtime or a timeout can leave a tool call unchecked. Pair these hooks with native Git checks and server-side guards. If a real credential appears exposed, revoke or rotate it straight away.

---

## Installation and daily use

Choose the required scope. Global installation changes user settings. Project installation writes to the selected root. Installing both can trigger more than one check for a single event.

```bash
# Install all four platforms and native Git globally
node scripts/install.mjs --global --git-hook

# Or install selected platforms in a single repository
node scripts/install.mjs --project /path/to/repo --platforms=antigravity,codex --gitignore --git-hook

# Read-only checks
node scripts/install.mjs --version
node scripts/install.mjs --status
node scripts/install.mjs --status --project /path/to/repo
node scripts/install.mjs --audit 20

# Tidy removal for the matching scope, preserving other settings and .gitignore
node scripts/install.mjs --project /path/to/repo --platforms=antigravity,codex --uninstall --git-hook
node scripts/install.mjs --global --uninstall --git-hook
```

The installer runs core verification before writing by default. Use `--home-dir <dir>` to isolate global installation files without touching global Git config. `[INSTALLED]` means local files and config match; double-check trust in each host separately. `[OUTDATED]` flags an older release, `[DRIFT]` a file, command or path mismatch, and `[INVALID]` an unreadable or broken config.

Install project `--git-hook` in the primary working tree with a `.git` directory. Linked worktrees share its native hooks. Existing hooks are backed up to `.pre-safeguard`. Executable hooks run after the check and the originals are restored on removal. Review any competing `core.hooksPath`, backup collisions or local edits before retrying. A clone needs its own native hook installation.

### Standalone scanning

```bash
node hooks/zack-ai-lab-safeguard.mjs --scan /path/to/repo
node hooks/zack-ai-lab-safeguard.mjs --scan . --respect-gitignore --json
```

The default scan inspects text **including ignored files**. An ignored untracked filename alone does not raise an alert. Inside a Git worktree, `--respect-gitignore` restricts content checks to tracked and non-ignored untracked files. Both modes skip `.git`, `node_modules`, link targets, binary and special files, reporting counts for each category. Findings list the first matching line for up to six distinct rules per file, with credential values fully redacted.

| Exit code | Meaning |
| --- | --- |
| `0` | Scan completed with no findings in scope |
| `1` | Sensitive filenames or suspected secrets detected |
| `2` | Scan incomplete. Inspect `errors` even if some findings were returned. |

### Windows PowerShell

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\scripts\install-global.ps1 -AddGitGlobalHook
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\scripts\install-project.ps1 -TargetRepo "C:\path\to\repo" -AddGitignore -AddGitHook
```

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

## Running the verification suite

```bash
npm test
npm run scan
```

`npm test` runs `tests/verify-safeguard.mjs` followed by the Node.js `*.test.mjs` suite. Synthetic fixtures and temporary repositories exercise installation, restoration, live Git hooks and a median startup budget below 250 ms. Systems without permission to create file symlinks report that test as skipped. The tests use `git hook run --to-stdin` and SHA-256 repositories.
