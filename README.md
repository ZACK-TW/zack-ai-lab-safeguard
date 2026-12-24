# zack-ai-lab-safeguard v3.1 — 安全門禁

> **繁體中文** | [English](./README.en.md)

> **`.env` 密鑰隔離 · 多平台 AI Agent `PreToolUse` 與原生 Git（`pre-commit` + `pre-push`）雙鎖硬攔截**
>
> 一套零外部依賴的安全門禁引擎，單一核心腳本同時原生相容 **Antigravity**、**Claude Code**、**OpenAI Codex CLI**、**Grok Build** 與 **原生 Git（`pre-commit` + `pre-push`）**，內建獨立 repo 掃描器（`--scan`）、已安裝檔案自我保護與遮蔽稽核日誌（`--audit`）。

---

## 支援平台總覽

| 平台 | 全域設定位置 | 專案設定位置 | 協議相容細節 |
| :--- | :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/config/hooks.json` | `.agents/hooks.json` | `toolCall` 協議（含 `view_file_outline` / `view_code_item`），嚴格 protojson 輸出 |
| **Claude Code** | `~/.claude/settings.json` | `.claude/settings.json` | `tool_name` / `tool_input`（`Bash` / `PowerShell` / `pwsh` / `Read` / `Write` / `Edit` / `MultiEdit` / `Grep` / `Glob`），標準 `hookSpecificOutput` 輸出 |
| **OpenAI Codex CLI** | `~/.codex/hooks.json` | `.codex/hooks.json` | 支援 `Bash` / `shell`（字串與陣列指令）、`apply_patch` 與對齊工具名稱；安裝後於 Codex 執行 `/hooks` 信任即可啟用 |
| **Grok Build** | `~/.grok/hooks/zack-ai-lab-safeguard.json` | `.grok/hooks/zack-ai-lab-safeguard.json` | 同時相容 camelCase（`toolName`/`toolInput`）與 snake_case，專案內需 `/hooks-trust` 或 `--trust` |
| **原生 Git 雙鎖** | `git config --global core.hooksPath` | `.git/hooks/{pre-commit,pre-push}` | 獨立於 AI 工具外的硬防線；`pre-push` 完整解析 Git stdin 推送信號（含非 HEAD 分支，自動略過刪分支） |

---

## 目錄結構

```text
zack-ai-lab-safeguard/
├── package.json                       # npm test / scan / status / audit / install:global 指令
├── README.md                          # 繁體中文說明文件
├── README.en.md                       # English 說明文件
├── hooks.json                         # Antigravity PreToolUse 設定
├── hooks/
│   └── zack-ai-lab-safeguard.mjs      # 跨四平台 + 原生 Git + 獨立掃描核心引擎（零外部依賴）
├── templates/
│   ├── claude-settings.json           # Claude Code 設定範本
│   ├── codex-hooks.json               # OpenAI Codex CLI 設定範本
│   ├── grok-hook.json                 # Grok Build 設定範本
│   ├── git-pre-commit                 # 原生 Git pre-commit 腳本範本
│   ├── git-pre-push                   # 原生 Git pre-push 腳本範本
│   ├── .gitignore                     # 標準 .env 與私鑰隔離規則範本
│   └── .env.example                   # 安全環境變數範本（含 LINE / n8n / AI Keys）
├── scripts/
│   ├── install.mjs                    # 跨平台安裝／狀態檢查／稽核查詢／解除安裝引擎
│   ├── install-global.ps1             # Windows PowerShell 全域安裝包裝腳本
│   └── install-project.ps1            # Windows PowerShell 專案安裝包裝腳本
└── tests/
    └── verify-safeguard.mjs           # 全方位自動化紅隊驗證與延遲測試套件
```

---

## 五層防禦與安全邊界

1. **`.gitignore` 靜態隔離（專案層）**
   - 永遠忽略 `.env`、`.env.*`、`*.env`、私鑰（`*.pem`、`*.key`、`id_rsa`、`id_ed25519`）與雲端憑證；白名單放行 `.env.example` / `.env.sample` / `.env.template` / `.env.dist`。
2. **`.env` 與紅隊混淆繞過隔離（Agent 工具層 `PreToolUse`）**
   - 攔截檔案讀寫／搜尋工具與符號連結（`fs.realpathSync` 解析指向 `.env` 的軟連結）。
   - Quote-aware 分段、單管線分段（`splitPipeParts`）與命令替換展開（`$(...)` / `` `...` ``，自動略過單引號字面量 `'$(env)'`）。
   - 攔截紅隊繞過手法：
     - Glob / 隱藏檔 / 多層大括號展開：`cat .env*`、`cat .en?`、`cat *.env`、`cat .*`、`cat {.,src}/{.env,a.js}`、`glob: "*.{env,json}"`
     - 引號／跳脫／ANSI-C 混淆：`cat .e'n'v`、`cat .e"n"v`、`cat \.env`、`cat $'\x2e\x65\x6e\x76'`
     - 巢狀 Subshell 與 PowerShell 編碼指令：`bash -c "cd . ; cat .env"`、`sh -c "true | git push"`、`powershell -EncodedCommand ...`、`pwsh -ec ...`
     - 環境變數外洩與管道／替換：`env`、`echo ok | env`、`echo $(env)`、`echo y | git commit --no-verify`、`python -c "print(os.getenv('LINE_CHANNEL_ACCESS_TOKEN'))"`、`node -e "console.log(process.env)"`（不誤擋 `process.env.NODE_ENV`、`env NODE_ENV=production npm run build`、`ls -la .*`）
     - 腳本字串拼接讀檔與 Shell 寫檔密鑰掃描：`fs.readFileSync('.e'+'nv')`、`open('.env' + '.local')`、`echo "k='n8n_api_...'" > config.js`
     - 間接讀取防護：`grep -r TOKEN .`、`findstr /s`、`rg --hidden / -u / --no-ignore`、`docker compose config`（無 `--no-interpolate`）、`docker inspect ... Env` 與含 `.env` 資料夾內的密鑰 `Grep` 查詢（同時保留 `Grep { pattern: ".env" }` 搜尋程式碼文字不誤擋，以及 `grep -r --exclude='.env*'` / `glob: "*.ts"` 放行）
     - Git 讀檔命令：`git diff --no-index /dev/null .env`、`git show HEAD:.env`、`git grep KEY .env`
3. **Git 暫存／提交／推送、防竄改與既有 Hook 無損串接（Agent + 原生 Git 雙鎖）**
   - 支援非 ASCII／中文檔名（`core.quotepath=false`），攔截 `git add .env*`、全域 `git add .`、`git commit`（含 `-a` 與直接帶檔名）與 `git push`。
   - 原生 `pre-push` 完整解析 Git stdin `<local_ref> <local_oid> <remote_ref> <remote_oid>`，支援檢查非 HEAD 分支推送信號並略過刪分支。
   - **自動備份與串接**：`--project --git-hook` 會在安裝前備份既有 `pre-commit` / `pre-push` 為 `.pre-safeguard`（解除安裝時自動還原）；全域 `core.hooksPath` 通過安全檢查後也會自動串接該專案自己的 `.git/hooks/*`。
   - 攔截 `--no-verify` / `-n`、`command git ...`、`git -c core.hooksPath=/dev/null`、`git config core.hooksPath` 竄改。
4. **自我保護與遮蔽稽核日誌（Audit Log）**
   - 阻擋 Agent 透過 `write_file` / `edit_file` / `apply_patch` 或 `rm` / `mv` / `sed` / `>` 修改本機**已安裝**的全域設定（含 `~/.claude/settings.json`、`~/.claude/settings.local.json`）以及任何專案內已安裝的 `.claude/`、`.agents/`、`.codex/`、`.grok/`、`.git/hooks/` 門禁檔案與 `.gitconfig` `hooksPath`（不影響本專案原始碼開發與 `install.mjs` 更新）。
   - 每次攔截會以 JSONL 寫入遮蔽後摘要（不含原始密鑰）至 `~/.zack-ai-lab-safeguard/audit.jsonl`（超過 1 MB 自動輪替；可用 `SAFEGUARD_AUDIT=0` 停用）。
5. **Fail-Closed 與誠實的安全邊界**
   - 腳本內遇到空輸入、壞 JSON、未知格式、例外或 Git 異常一律明確回傳 `deny`。
   - 移除檔名自我排除規則（任何檔名包含 `zack-ai-lab-safeguard.mjs` 仍受完整密鑰掃描）。
   - 若宿主工具本身的外部設定檔損毀或 `node` 遺失導致 hook 無法啟動，多數 AI CLI 的使用者層 hook 仍採 fail-open；因此務必同時啟用**原生 Git 雙鎖（`--git-hook`）**與 `.gitignore`。

---

## 快速安裝與日常指令

### 跨平台（Windows / macOS / Linux，推薦）

```bash
# 一次安裝四平台 + 全域原生 Git 雙鎖（pre-commit + pre-push）
node scripts/install.mjs --global --git-hook

# 單一專案安裝（適合團隊版控共享）
node scripts/install.mjs --project /path/to/your-project --gitignore --git-hook

# 檢視版本 / 健康檢查 / 檢視最近攔截紀錄 / 獨立掃描任意資料夾
node scripts/install.mjs --version
node scripts/install.mjs --status
node scripts/install.mjs --audit 20
node hooks/zack-ai-lab-safeguard.mjs --scan /path/to/repo

# 乾淨解除安裝（保留其他既有 hooks 與設定）
node scripts/install.mjs --global --uninstall --git-hook
```

亦提供 npm scripts 捷徑：`npm test`、`npm run scan`、`npm run status`、`npm run audit`、`npm run install:global`。

### Windows PowerShell 包裝腳本

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-global.ps1 -AddGitGlobalHook
powershell -ExecutionPolicy Bypass -File .\scripts\install-project.ps1 -TargetRepo "C:\path\to\your-project" -AddGitignore -AddGitHook
```

---

## 偵測的密鑰規則清單

| 類別 | 偵測特徵 |
| :--- | :--- |
| **LINE** | Long-Lived Channel Access Token（~172 字元 Base64，排除 `data:image;base64`）、LINE JWT、`LINE_CHANNEL_ACCESS_TOKEN`、`LINE_CHANNEL_SECRET`、`LINE_NOTIFY_TOKEN`、`LINE_TOKEN`、`channelAccessToken`、`channelSecret`、`notifyToken` |
| **n8n** | `n8n_api_...` 前綴、**JWT Payload 自動解碼（`iss:"n8n"` / `aud:"public-api"`）**、`X-N8N-API-KEY`、`N8N_API_KEY`、`N8N_ENCRYPTION_KEY`、`N8N_WEBHOOK_SECRET` |
| **AI 模型與搜尋** | OpenAI（`sk-...` / `sk-proj-...`）、Anthropic（`sk-ant-...`）、xAI Grok（`xai-...`）、Google / Gemini / Firebase（`AIza...`）、Google OAuth（`ya29....`）、Groq（`gsk_...`）、Perplexity（`pplx-...`）、Replicate（`r8_...`）、Tavily（`tvly-...`）、Firecrawl（`fc-...`）、HuggingFace（`hf_...`） |
| **自動化 / SaaS / HTTP** | `Authorization: Bearer <token>`（32+ 高熵）、GitHub（`ghp_` / `github_pat_`）、GitLab（`glpat-...`）、Discord Bot Token、Notion（`secret_...` / `ntn_...`）、Linear（`lin_api_...`）、Airtable（`pat...`）、Resend（`re_...`）、SendGrid（`SG....`）、DigitalOcean（`dop_v1_...`）、Databricks（`dapi...`）、PostHog（`phx_...` / `phc_...`）、AWS（`AKIA` / `ASIA`）、Supabase（`sbp_...` / `service_role` JWT）、Stripe（`sk_live_` / `rk_live_`）、Slack（`xox...`）、Telegram Bot Token、npm（`npm_...`）、PyPI（`pypi-...`） |
| **私鑰與資料庫** | `-----BEGIN ... PRIVATE KEY-----`、含密碼連線 URI（`postgres://`、`mysql://`、`mongodb+srv://`、`redis://`）、其他硬編碼 JWT 與高熵密鑰指派（含 **Shannon entropy >= 3.0** 濾除重複假字串，並過濾 `placeholder`、`process.env` 與 jwt.io 範例） |

---

## 執行自動化驗證測試

```bash
npm test
# 或 node tests/verify-safeguard.mjs
```

涵蓋四平台協議、全部密鑰前綴與 Shannon entropy 濾除、全部紅隊繞過向量（含管線、`$(...)`、PowerShell `-EncodedCommand`、`.*`、多層大括號、`os.getenv`、`git diff --no-index` / `git show HEAD:.env`）、符號連結解析、已安裝檔案自我保護、非 HEAD 分支 `pre-push` stdin 解析、`--scan` 獨立掃描、`--status` / `--audit` / `--uninstall` 生命週期與延遲基準測試（median < 250ms）。
