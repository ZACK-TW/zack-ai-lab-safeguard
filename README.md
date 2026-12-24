# zack-ai-lab-safeguard — 安全門禁

> **`.env` 密鑰隔離 · 多平台 AI Agent `PreToolUse` 與原生 Git 提交前硬攔截**
>
> 一套零外部依賴的安全門禁引擎，單一核心腳本同時原生相容 **Antigravity**、**Claude Code**、**OpenAI Codex CLI**、**Grok Build** 與 **原生 Git `pre-commit`**，在讀寫檔案、執行終端機指令、套用 patch 與 `git add / commit / push` 前自動硬攔截 `.env`、私鑰、LINE Token、n8n API Key 與常見雲端憑證外洩。

---

## 支援平台總覽

| 平台 | 全域設定位置 | 專案設定位置 | 協議相容細節 |
| :--- | :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/config/hooks.json` | `.agents/hooks.json` | `toolCall` 協議，嚴格 protojson 輸出（`decision: "deny"`） |
| **Claude Code** | `~/.claude/settings.json` | `.claude/settings.json` | `tool_name` / `tool_input`（`Bash` / `Read` / `Write` / `Edit` / `MultiEdit` / `Grep` / `Glob`），標準 `hookSpecificOutput` 輸出 |
| **OpenAI Codex CLI** | `~/.codex/hooks.json` | `.codex/hooks.json` | 支援 `Bash` / `shell`（字串與陣列指令）與 **`apply_patch`** 補丁掃描；安裝後於 Codex 執行 `/hooks` 信任即可啟用 |
| **Grok Build** | `~/.grok/hooks/zack-ai-lab-safeguard.json` | `.grok/hooks/zack-ai-lab-safeguard.json` | 同時相容 camelCase（`toolName`/`toolInput`）與 snake_case，專案內需 `/hooks-trust` 或 `--trust` |
| **原生 Git** | `git config --global core.hooksPath` | `.git/hooks/pre-commit` | 獨立於 AI 工具之外的最後硬防線，直接以 `--git-pre-commit` 模式運作（exit 1 強制中止 commit） |

---

## 目錄結構

```text
zack-ai-lab-safeguard/
├── README.md                          # 多平台安裝與安全架構說明
├── hooks.json                         # Antigravity PreToolUse 設定
├── hooks/
│   └── zack-ai-lab-safeguard.mjs      # 跨四平台 + 原生 Git 單一核心門禁引擎（零外部依賴）
├── templates/
│   ├── claude-settings.json           # Claude Code 設定範本
│   ├── codex-hooks.json               # OpenAI Codex CLI 設定範本
│   ├── grok-hook.json                 # Grok Build 設定範本
│   ├── git-pre-commit                 # 原生 Git pre-commit 腳本範本
│   ├── .gitignore                     # 標準 .env 與私鑰隔離規則範本
│   └── .env.example                   # 安全環境變數範本（含 LINE / n8n / AI Keys）
├── scripts/
│   ├── install-global.ps1             # 一鍵全域安裝（支援四平台 + 原生 Git）
│   └── install-project.ps1            # 一鍵單一專案安裝（團隊版控共享）
└── tests/
    └── verify-safeguard.mjs           # 全方位自動化驗證測試（涵蓋四平台、LINE/n8n、glob 繞過與 Fail-Closed）
```

---

## 四層防禦與安全邊界

1. **`.gitignore` 靜態隔離（專案層）**
   - 永遠忽略 `.env`、`.env.*`、`*.env`、私鑰（`*.pem`、`*.key`、`id_rsa`、`id_ed25519`）與雲端憑證；白名單放行 `.env.example` / `.env.sample` / `.env.template` / `.env.dist`。
2. **`.env` 與萬用字元隔離（Agent 工具層 `PreToolUse`）**
   - 攔截檔案讀取／寫入／搜尋工具（`Read`、`Write`、`Edit`、`MultiEdit`、`Grep`、`Glob`、`apply_patch`、`read_file`、`write_file`、`edit_file`、`grep_search`）。
   - 攔截終端機與繞過手法：`cat .env`、`cat .env*`、`cat .en?`、`cat *.env`、`cat [.]env`、`cat<.env`、`Get-Content .env*`、`Get-ChildItem Env:`、`printenv`、管線讀取與腳本 inline 讀檔（不誤擋 `Test-Path .env` 與 `git check-ignore .env`）。
3. **Git 暫存／提交／推送硬攔截（Agent + 原生 Git 雙重守門）**
   - 攔截 `git add .env*`、全域 `git add .` 帶入未忽略敏感檔或未暫存密鑰、`git commit` / `git commit -a`、`git push` 待推送歷史提交，並封鎖 `--no-verify` / `-n`。
4. **腳本內 Fail-Closed（出錯即拒絕）**
   - 收到空輸入、無法解析的 JSON、未知請求結構、未預期例外或 Git 查詢失敗時，腳本一律回傳明確 `deny`（不預設放行）。
   - **誠實的安全邊界說明**：若宿主工具本身的外部設定檔損毀或 `node` 遺失導致 hook 根本沒啟動，多數 AI CLI 的使用者層 hook 仍採 fail-open；因此建議同時啟用**原生 Git `pre-commit`（`-AddGitHook` / `-AddGitGlobalHook`）**與 `.gitignore` 作為底層保險箱。

---

## 快速安裝（Windows PowerShell）

### 方式 A：本機全域安裝（一次裝好四平台）

```powershell
# 一次安裝 Antigravity + Claude Code + Codex CLI + Grok Build
powershell -ExecutionPolicy Bypass -File .\scripts\install-global.ps1

# 若要連同全域原生 Git pre-commit 一起啟用
powershell -ExecutionPolicy Bypass -File .\scripts\install-global.ps1 -AddGitGlobalHook

# 或只安裝指定平台
powershell -ExecutionPolicy Bypass -File .\scripts\install-global.ps1 -Platforms antigravity,claude
```

> 安裝腳本採**安全合併（Idempotent Merge）**，不會覆蓋您既有的其他 Hook 或 Claude 設定。

### 方式 B：單一專案安裝（適合團隊版控共享）

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-project.ps1 `
  -TargetRepo "C:\path\to\your-project" `
  -AddGitignore `
  -AddGitHook
```

---

## 偵測的密鑰規則清單

| 類別 | 偵測特徵 |
| :--- | :--- |
| **LINE** | Long-Lived Channel Access Token（~172 字元 Base64，自動排除 `data:image;base64`）、LINE JWT Token、`LINE_CHANNEL_ACCESS_TOKEN`、`LINE_CHANNEL_SECRET`（32 碼 hex）、`LINE_NOTIFY_TOKEN`、`LINE_TOKEN` |
| **n8n** | `n8n_api_...` 前綴、**自動解碼 JWT Payload 辨識 `iss:"n8n"` / `aud:"public-api"`**、`X-N8N-API-KEY`、`N8N_API_KEY`、`N8N_ENCRYPTION_KEY`、`N8N_WEBHOOK_SECRET` |
| **AI 模型** | OpenAI（`sk-...` / `sk-proj-...`）、Anthropic（`sk-ant-...`）、Google / Gemini / Firebase（`AIza...`）、HuggingFace（`hf_...`） |
| **雲端與開發** | GitHub PAT（`ghp_` / `github_pat_`）、AWS Access Key（`AKIA` / `ASIA`）、Supabase Service Role JWT、Stripe Live Key（`sk_live_` / `rk_live_`）、Slack（`xox...`）、Telegram Bot Token |
| **私鑰與資料庫** | `-----BEGIN ... PRIVATE KEY-----`、含密碼連線 URI（`postgres://`、`mysql://`、`mongodb+srv://`、`redis://`）、其他硬編碼 JWT 與高熵密鑰變數指派（自動過濾 `your_...`、`placeholder`、`process.env` 與 jwt.io 範例） |

---

## 執行自動化驗證測試

```powershell
node .\tests\verify-safeguard.mjs
```

測試涵蓋：Antigravity、Claude Code、Codex CLI（含陣列指令與 `apply_patch`）、Grok Build（camelCase）、LINE Token、n8n JWT & API Key、`cat .env*` / `cat .en?` / `cat<.env` 繞過攔截、Fail-Closed 異常輸入拒絕，以及原生 Git `--git-pre-commit` 硬攔截。
