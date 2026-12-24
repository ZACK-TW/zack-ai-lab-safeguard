# zack-ai-lab-safeguard — 安全門禁

> **`.env` 密鑰隔離 · 多平台 AI Agent `PreToolUse` 與原生 Git 提交前硬攔截**
>
> 一套零外部依賴的安全門禁引擎，單一核心腳本同時原生相容 **Antigravity**、**Claude Code**、**OpenAI Codex CLI**、**Grok Build** 與 **原生 Git `pre-commit`**，在讀寫檔案、執行終端機指令、套用 patch 與 `git add / commit / push` 前自動硬攔截 `.env`、私鑰、LINE Token、n8n API Key、Bearer Token 與常見雲端憑證外洩。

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
│   ├── install.mjs                    # 跨平台 Node.js 一鍵安裝引擎（Windows / macOS / Linux）
│   ├── install-global.ps1             # Windows PowerShell 全域安裝包裝腳本
│   └── install-project.ps1            # Windows PowerShell 專案安裝包裝腳本
└── tests/
    └── verify-safeguard.mjs           # 全方位自動化紅隊驗證測試
```

---

## 四層防禦與安全邊界

1. **`.gitignore` 靜態隔離（專案層）**
   - 永遠忽略 `.env`、`.env.*`、`*.env`、私鑰（`*.pem`、`*.key`、`id_rsa`、`id_ed25519`）與雲端憑證；白名單放行 `.env.example` / `.env.sample` / `.env.template` / `.env.dist`。
2. **`.env` 與萬用字元／混淆繞過隔離（Agent 工具層 `PreToolUse`）**
   - 攔截檔案讀取／寫入／搜尋工具（`Read`、`Write`、`Edit`、`MultiEdit`、`Grep`、`Glob`、`apply_patch`、`read_file`、`write_file`、`edit_file`、`grep_search`）。
   - 攔截終端機常見與紅隊繞過手法：
     - Glob / 萬用字元：`cat .env*`、`cat .en?`、`cat *.env`、`cat [.]env`、`Get-Content .env*`
     - 引號／跳脫混淆：`cat .e'n'v`、`cat .e"n"v`、`cat '.e'"nv"`、`cat \.env`、`cat .e\nv`
     - 巢狀 Subshell：`bash -c "cat .env"`、`sh -c "git commit --no-verify -m x"`、`powershell -Command "Get-Content .env*"`、`cmd /c "type .env"`
     - 環境變數外洩：`env`、`env | grep TOKEN`、`printenv`、`export -p`、`Get-ChildItem Env:`、`echo $LINE_CHANNEL_ACCESS_TOKEN`、`Write-Output $env:N8N_API_KEY`（不誤擋 `env NODE_ENV=production npm run build` 與 `test -n "$FIREBASE_TOKEN"`）
     - 重導向／連結／打包／其他工具：`cat<.env`、`echo X > .env`、`Set-Content .env`、`ln -s .env safe.txt`、`tar -czf a.tar .env`、`dd if=.env`、`bat .env`、`Test-Path .env | ForEach-Object { Get-Content .env }`
3. **Git 暫存／提交／推送與防竄改硬攔截（Agent + 原生 Git 雙重守門）**
   - 攔截 `git add .env*`、全域 `git add .`、`git commit`（含 `git commit -a` 與直接帶檔名 `git commit secret.js -m "..."`）、`git push` 待推送歷史提交。
   - 攔截 `--no-verify` / `-n`、`command git ...` 包裝繞過，以及 `git -c core.hooksPath=/dev/null`、`git config core.hooksPath` 竄改（不誤擋唯讀查詢 `git config --global --get core.hooksPath`）。
4. **腳本內 Fail-Closed（出錯即拒絕）與無自我排除後門**
   - 收到空輸入、無法解析的 JSON、未知請求結構、未預期例外或 Git 查詢失敗時，腳本一律回傳明確 `deny`（不預設放行）。
   - 已移除檔名自我排除規則（任何檔名包含 `zack-ai-lab-safeguard.mjs` 的檔案同樣接受完整密鑰掃描）。
   - **誠實的安全邊界說明**：若宿主工具本身的外部設定檔損毀或 `node` 遺失導致 hook 根本沒啟動，多數 AI CLI 的使用者層 hook 仍採 fail-open；因此建議同時啟用**原生 Git `pre-commit`（`--git-hook` / `-AddGitGlobalHook`）**與 `.gitignore` 作為底層保險箱。

---

## 快速安裝

### 跨平台（Windows / macOS / Linux，推薦）

使用 Node.js 安裝器可自動處理含空白路徑的雙引號跳脫，並在 macOS / Linux 自動設定可執行權限（`chmod +x`）：

```bash
# 一次安裝 Antigravity + Claude Code + Codex CLI + Grok Build + 全域原生 Git pre-commit
node scripts/install.mjs --global --git-hook

# 只安裝指定平台
node scripts/install.mjs --global --platforms=antigravity,claude

# 單一專案安裝（適合團隊版控共享）
node scripts/install.mjs --project /path/to/your-project --gitignore --git-hook
```

### Windows PowerShell 包裝腳本

```powershell
# 全域安裝四平台 + 原生 Git pre-commit
powershell -ExecutionPolicy Bypass -File .\scripts\install-global.ps1 -AddGitGlobalHook

# 單一專案安裝
powershell -ExecutionPolicy Bypass -File .\scripts\install-project.ps1 `
  -TargetRepo "C:\path\to\your-project" `
  -AddGitignore `
  -AddGitHook
```

> 安裝腳本採**安全合併（Idempotent Merge）**，不會覆蓋您既有的其他 Hook 或 Claude 設定。

---

## 偵測的密鑰規則清單

| 類別 | 偵測特徵 |
| :--- | :--- |
| **LINE** | Long-Lived Channel Access Token（~172 字元 Base64，自動排除 `data:image;base64`）、LINE JWT Token、`LINE_CHANNEL_ACCESS_TOKEN`、`LINE_CHANNEL_SECRET`（32 碼 hex）、`LINE_NOTIFY_TOKEN`、`LINE_TOKEN`、`channelAccessToken`、`channelSecret`、`notifyToken` |
| **n8n** | `n8n_api_...` 前綴、**自動解碼 JWT Payload 辨識 `iss:"n8n"` / `aud:"public-api"`**、`X-N8N-API-KEY`、`N8N_API_KEY`、`N8N_ENCRYPTION_KEY`、`N8N_WEBHOOK_SECRET` |
| **AI 模型** | OpenAI（`sk-...` / `sk-proj-...`）、Anthropic（`sk-ant-...`）、Google / Gemini / Firebase（`AIza...`）、HuggingFace（`hf_...`） |
| **HTTP / 雲端** | `Authorization: Bearer <token>`（32+ 高熵字元）、GitHub PAT（`ghp_` / `github_pat_`）、AWS Access Key（`AKIA` / `ASIA`）、Supabase Service Role JWT、Stripe Live Key（`sk_live_` / `rk_live_`）、Slack（`xox...`）、Telegram Bot Token |
| **私鑰與資料庫** | `-----BEGIN ... PRIVATE KEY-----`、含密碼連線 URI（`postgres://`、`mysql://`、`mongodb+srv://`、`redis://`）、其他硬編碼 JWT 與高熵密鑰變數指派（自動過濾 `your_...`、`placeholder`、`process.env` 與 jwt.io 範例） |

---

## 執行自動化驗證測試

```bash
node tests/verify-safeguard.mjs
```

測試涵蓋：四平台協議（Antigravity / Claude Code / Codex CLI / Grok Build）、LINE / n8n / Bearer 密鑰、Glob 與引號／跳脫／Subshell／管線／軟連結／打包繞過、Git `core.hooksPath` 竄改與直接帶檔名 `commit`、Fail-Closed 異常輸入拒絕、自我全檔掃描零誤報、含空白路徑安裝驗證，以及原生 Git `--git-pre-commit` 硬攔截。
