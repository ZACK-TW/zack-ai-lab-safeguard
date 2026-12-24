# zack-ai-lab-safeguard v3.2 — 安全門禁

> **繁體中文** | [English](./README.en.md) | [版本與升級紀錄](./CHANGELOG.md)

> **`.env` 密鑰隔離 · 四平台 AI Agent `PreToolUse` 與原生 Git（`pre-commit` + `pre-push`）雙鎖硬攔截**

用一份零外部相依的 Node.js 腳本檢查 AI 工具操作、Git 提交與推送。也可以單獨掃描資料夾。需要 Node.js 18 以上版本。Git 功能需要支援 `--diff-merges=first-parent` 的 Git。建議先在專案執行 `npm test` 和 `npm run scan`，無須安裝依賴。

**從舊版升級**時，先以 `node scripts/install.mjs --status` 確認安裝範圍。更新原始碼不會更新已複製的 Hook。依原本範圍重新安裝，並在宿主工具重新檢查信任設定。

---

## 支援平台總覽

| 平台 | 全域設定位置 | 專案設定位置 | 協議相容細節 |
| :--- | :--- | :--- | :--- |
| **[Antigravity](https://antigravity.google/docs/hooks/)** | `~/.gemini/config/hooks.json` | `.agents/hooks.json` | 讀取 `toolCall.name` 與 `args`，回傳 `decision`。支援現行及舊版工具名稱。 |
| **[Claude Code](https://code.claude.com/docs/en/hooks)** | `~/.claude/settings.json` | `.claude/settings.json` | 檢查 Bash、PowerShell、讀寫、編輯及搜尋工具。專案指令使用 `CLAUDE_PROJECT_DIR`。 |
| **[OpenAI Codex CLI](https://developers.openai.com/codex/hooks/)** | `$CODEX_HOME/hooks.json`，預設 `~/.codex/hooks.json` | `.codex/hooks.json` | 檢查 `Bash`、`apply_patch` 的 `tool_input.command` 等欄位。變更設定後以 `/hooks` 審查並信任。 |
| **[Grok Build](https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/custom-hooks.md)** | `~/.grok/hooks/zack-ai-lab-safeguard.json` | `.grok/hooks/zack-ai-lab-safeguard.json` | 支援 `toolName`、`tool_name` 與 `run_terminal_cmd`、`search_replace`。專案需經 `/hooks-trust` 等方式信任。 |
| **[原生 Git](https://git-scm.com/docs/githooks)** | `git config --global core.hooksPath` | `.git/hooks/{pre-commit,pre-push}` | 檢查實際暫存內容和 Git 從 stdin 傳入的每一筆推送更新。 |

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
│   ├── install.mjs                    # 安裝、狀態、稽核與解除安裝
│   ├── install-files.mjs              # 檔案歸屬、變更前檢查和失敗還原
│   ├── install-global.ps1             # Windows 全域安裝
│   └── install-project.ps1            # Windows 專案安裝
├── CHANGELOG.md                       # 版本與升級注意事項
└── tests/
    ├── verify-safeguard.mjs           # 核心驗證與啟動延遲基準
    └── *.test.mjs                     # 平台、指令、Git、安裝、掃描與版本回歸測試
```

---

## 檢查範圍與限制

1. **專案檔案**　`--gitignore` 會保留原有內容並補上缺少的規則。只有 `.env.example`、`.env.sample`、`.env.template`、`.env.dist` 這四個完整檔名享有環境檔例外，內容仍會掃描。已追蹤檔案不會因新增忽略規則而自動取消追蹤。
2. **AI 工具**　`PreToolUse` 檢查讀寫、搜尋、修補檔來源與目的地、常見終端指令，以及已安裝的設定和腳本。會自動展開環境變數前綴與包裝指令（如 `env`、`command`、`sudo`、`&`）、攔截行內腳本竄改已安裝門禁檔、Git 全域參數與環境變數繞過（`--git-dir`、`--work-tree`、`--config-env`、`GIT_CONFIG_PARAMETERS`、`GIT_CONFIG_GLOBAL`）以及 `GIT binary patch`。檔案路徑會檢查符號連結與 Windows 目錄連結。搜尋可用 `*.ts`、`*.{ts,ps1}` 或 `type: "ts"` 縮小範圍，`grep -r` 亦支援 `--include='*.ts'`。空白、無法辨識、必要欄位缺失或標示已截斷的請求會被拒絕。
3. **Git**　Agent 的 `git add` 預檢會依指定路徑檢查變動與未追蹤檔案。`pre-commit` 讀取暫存區每個新增或修改後的完整檔案，包含原來已存在的文字。`pre-push` 檢查提交訊息、附註標籤、合併結果和非目前分支。新遠端分支檢查可追溯的全部歷史，既有分支檢查 `remote..local`，刪除分支會略過。大型歷史可能較慢。無法讀取物件、無法驗證推送資料或 Git 清單超過 32 MiB 時會中止。Agent 預檢不接受 `--pathspec-from-file`。
4. **本機稽核**　阻擋時嘗試寫入 `~/.zack-ai-lab-safeguard/audit.jsonl`，只保存時間、版本、協議、工具名稱和固定原因分類。檔案滿 1 MiB 時輪替，保留一份前檔。`SAFEGUARD_AUDIT=0` 可停用。稽核失敗不會改變攔截決定。
5. **安全邊界**　工具只處理宿主實際送來且符合 matcher 的請求。終端語法、動態產生的程式、二進位檔、封裝檔、外部服務及自訂憑證格式都有偵測限制。當宿主未信任設定、找不到 Node.js 或 Hook 逾時，防護可能不會執行。建議同時使用原生 Git Hook 和伺服器端檢查。若疑似真實憑證已外洩，應先撤銷或輪替。

---

## 快速安裝與日常指令

選擇需要的範圍。全域模式會更新使用者層設定，專案模式會寫入指定的根目錄。兩種模式同時啟用時，同一個事件可能被多次檢查。

```bash
# 全域安裝四個平台及原生 Git
node scripts/install.mjs --global --git-hook

# 或只安裝指定專案，依需求選擇平台
node scripts/install.mjs --project /path/to/repo --platforms=antigravity,codex --gitignore --git-hook

# 唯讀檢查
node scripts/install.mjs --version
node scripts/install.mjs --status
node scripts/install.mjs --status --project /path/to/repo
node scripts/install.mjs --audit 20

# 按原安裝範圍移除，保留既有設定與 .gitignore
node scripts/install.mjs --project /path/to/repo --platforms=antigravity,codex --uninstall --git-hook
node scripts/install.mjs --global --uninstall --git-hook
```

安裝預設會在寫入前執行核心驗證。`--home-dir <dir>` 將全域檔案導向隔離目錄，且不改動 Git 全域設定。`--status` 中的 `[INSTALLED]` 代表檔案和設定相符，宿主信任仍須在各平台查核。`[OUTDATED]` 表示舊版，`[DRIFT]` 表示設定、腳本或路徑不一致，`[INVALID]` 表示讀取或驗證設定失敗。

專案 `--git-hook` 需在有 `.git` 目錄的主工作樹安裝，其他 linked worktree 共享其原生 Hook。原有 Hook 以 `.pre-safeguard` 備份，通過檢查後串接可執行檔，解除安裝時還原。若有其他 `core.hooksPath`、備份衝突或自行修改的安裝檔，請先比對原件。Git Hook 不會隨 clone 自動安裝。

### 獨立掃描

```bash
node hooks/zack-ai-lab-safeguard.mjs --scan /path/to/repo
node hooks/zack-ai-lab-safeguard.mjs --scan . --respect-gitignore --json
```

預設會檢查**包含已忽略檔在內**的文字內容。未追蹤且已忽略的敏感檔名不會單獨觸發警示。在 Git 工作樹內可加 `--respect-gitignore`，只掃描已追蹤檔和未被忽略的未追蹤檔。兩種模式都略過 `.git`、`node_modules`、連結目標、二進位與特殊檔，並回報統計。每個檔案最多列出六種規則，附首次命中的行號，不顯示密鑰片段。

| 結束碼 | 意義 |
| --- | --- |
| `0` | 掃描完成，指定範圍內無命中 |
| `1` | 發現敏感檔名或疑似密鑰 |
| `2` | 掃描未完成，請查看 `errors`，即使已有命中仍回傳 `2` |

### Windows PowerShell

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\scripts\install-global.ps1 -AddGitGlobalHook
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\scripts\install-project.ps1 -TargetRepo "C:\path\to\repo" -AddGitignore -AddGitHook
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
npm run scan
```

`npm test` 依序執行 `tests/verify-safeguard.mjs` 和 Node.js 的 `*.test.mjs` 測試。使用合成資料與暫存倉庫，包含安裝、還原、實際 Git Hook 和單次啟動延遲中位數低於 250 ms 的檢查。檔案符號連結測試在作業系統不允許時會明示略過。測試使用 `git hook run --to-stdin` 與 SHA-256 倉庫功能。
