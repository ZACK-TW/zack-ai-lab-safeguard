# zack-ai-lab-safeguard — 04 安全門禁

> **`.env` 密鑰隔離 · `hooks.json` 提交前硬攔截**
>
> 一套可直接安裝在 Antigravity（本機全域或單一專案）的零外部依賴安全門禁套件，透過 `PreToolUse` 生命週期鉤子在 Agent 讀寫檔案、執行終端機指令與 `git add / commit / push` 前自動硬攔截敏感密鑰與憑證外洩。

---

## 目錄結構

```text
zack-ai-lab-safeguard/
├── README.md                          # 建立方式、架構說明與日常操作手冊
├── hooks.json                         # Antigravity PreToolUse Hook 註冊設定
├── hooks/
│   └── zack-ai-lab-safeguard.mjs      # 安全門禁核心腳本（純 Node.js，零外部套件）
├── templates/
│   ├── .gitignore                     # 標準 .env 與私鑰隔離規則範本
│   └── .env.example                   # 安全環境變數範本（可提交 Git）
├── scripts/
│   ├── install-global.ps1             # 一鍵安裝到本機全域 (~/.gemini/config/)
│   └── install-project.ps1            # 一鍵安裝到指定專案 (.agents/) 供團隊共享
└── tests/
    └── verify-safeguard.mjs           # 17 項自動化安全驗證測試
```

---

## 三層防禦架構

1. **`.gitignore` 靜態隔離（專案層）**
   - 永遠忽略 `.env`、`.env.*`、`*.env`、私鑰（`*.pem`、`*.key`、`id_rsa`、`id_ed25519`）與雲端憑證（`*firebase-adminsdk*.json`、`serviceAccount*.json`、`credentials.json`）。
   - 白名單放行 `.env.example`、`.env.sample`、`.env.template`、`.env.dist`，確保團隊協作與文件不受影響。
2. **`.env` 與敏感檔案隔離（Agent 工具層 `PreToolUse`）**
   - 攔截 `read_file` / `view_file` / `write_file` / `edit_file` 等檔案工具對真實 `.env` 與私鑰的讀寫。
   - 攔截 `run_command` 透過 `Get-Content` / `cat` / `grep` / `curl` / `node` / `python` 讀取 `.env`，或透過 `Get-ChildItem Env:` / `printenv` 傾印環境變數。
   - 寫入程式碼檔案時即時掃描硬編碼密鑰，攔截並僅回傳遮蔽預覽（例如 `AIza...4567`），不回顯完整密鑰。
3. **Git 提交前／推送前硬攔截（VCS 層 `PreToolUse`）**
   - `git add`：攔截直接暫存 `.env`／私鑰，並在 `git add .` / `-A` 前預先掃描工作區未忽略敏感檔與未暫存變更內容。
   - `git commit`：掃描 staged diff（含 `commit -a`）是否夾帶敏感檔或密鑰，並封鎖 `--no-verify` / `-n` 繞過。
   - `git push`：掃描尚未推送的 commits，確保沒有歷史提交把密鑰送出遠端。

---

## 環境需求

- **Node.js 18+**（`node` 位於系統 `PATH`）
- **Git**（用於掃描暫存區與未推送提交）
- Windows PowerShell 5.1+（或於 macOS / Linux 手動複製 `hooks.json` 與 `hooks/zack-ai-lab-safeguard.mjs`）

---

## 建立與安裝方式

### 方式 A：本機全域安裝（推薦 — 這台電腦所有專案都生效）

在 PowerShell 執行：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-global.ps1
```

腳本會自動完成：
1. 複製 `hooks/zack-ai-lab-safeguard.mjs` 至 `%USERPROFILE%\.gemini\config\hooks\`。
2. 安全合併 `"zack-ai-lab-safeguard"` 區塊進 `%USERPROFILE%\.gemini\config\hooks.json`（保留你原有的其他 Hook）。
3. 自動執行 17 項驗證測試。

> **macOS / Linux 手動全域安裝**：將 `hooks/zack-ai-lab-safeguard.mjs` 複製到 `~/.gemini/config/hooks/`，並將 `hooks.json` 的 `"zack-ai-lab-safeguard"` 區塊合併到 `~/.gemini/config/hooks.json`。

---

### 方式 B：單一專案安裝（適合提交到 Git 讓整個團隊共享）

在 PowerShell 指定目標專案目錄：

```powershell
# 只安裝 .agents/hooks.json 與門禁腳本
powershell -ExecutionPolicy Bypass -File .\scripts\install-project.ps1 -TargetRepo "C:\path\to\your-project"

# 同時自動補上／附加 .env 安全隔離 .gitignore 規則
powershell -ExecutionPolicy Bypass -File .\scripts\install-project.ps1 -TargetRepo "C:\path\to\your-project" -AddGitignore
```

安裝後會在目標專案產生：
- `<project>/.agents/hooks.json`
- `<project>/.agents/hooks/zack-ai-lab-safeguard.mjs`

---

## 執行驗證測試

驗證本資料夾內的門禁套件：

```powershell
node .\tests\verify-safeguard.mjs
```

驗證本機全域已安裝版本：

```powershell
node .\tests\verify-safeguard.mjs --config-dir "$env:USERPROFILE\.gemini\config"
```

預期輸出：`Summary: 17/17 passed`。

---

## 偵測的密鑰規則清單

| 類別 | 範例前綴 / 特徵 |
| :--- | :--- |
| 私鑰區塊 | `-----BEGIN (RSA/EC/OPENSSH/PGP) PRIVATE KEY-----` |
| OpenAI API Key | `sk-...`、`sk-proj-...`、`sk-svcacct-...` |
| Anthropic API Key | `sk-ant-...` |
| Google / Gemini / Firebase Key | `AIza...`（39 字元） |
| GitHub Token | `ghp_`、`gho_`、`ghu_`、`ghs_`、`ghr_`、`github_pat_` |
| AWS Access Key ID | `AKIA...`、`ASIA...` |
| Slack Token | `xoxb-`、`xoxp-`、`xoxa-`、`xoxr-`、`xoxs-` |
| Stripe Live Key | `sk_live_...`、`rk_live_...` |
| HuggingFace Token | `hf_...` |
| Telegram Bot Token | `<digits>:AA...` |
| 含密碼資料庫 URI | `postgres://user:pass@host`、`mongodb+srv://...`、`redis://...` |
| 常見硬編碼指派 | `OPENAI_API_KEY=...`、`FIREBASE_TOKEN=...`、`SECRET_KEY=...` 等（自動過濾 `your_...`、`placeholder`、`process.env`） |

---

## 日常管理與自訂

- **生效時機**：安裝或修改 `hooks.json` 後，新開啟的 Antigravity 對話會自動載入。
- **暫時停用**：打開 `hooks.json`，將 `"enabled": true` 改為 `"enabled": false` 即可一鍵暫停，不需刪除設定。
- **新增自訂規則**：直接編輯 `hooks/zack-ai-lab-safeguard.mjs` 中的 `SECRET_PATTERNS` 陣列或 `SAFE_ENV_SUFFIXES` 白名單，改完後執行 `node tests/verify-safeguard.mjs` 驗證即可。
- **注意**：使用者與專案層級的 `hooks.json` 在腳本異常崩潰時會採 fail-open 設計，因此務必保留 `.gitignore` 作為底層保險，並定期以驗證腳本確認門禁正常運作。
