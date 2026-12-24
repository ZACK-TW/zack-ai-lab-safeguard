# 版本紀錄 / Changelog

## v3.2（3.2.0）· 2026-12-24

從 `v3.1`（`a717aad`）升級。執行方式見 [繁體中文](./README.md) 或 [English](./README.en.md)。

| 範圍 | 變更 |
| --- | --- |
| AI Hook | 檢查 Codex 的 `tool_input.command`、修補檔改名及刪除、Grok 原生工具、Antigravity 替換欄位與工作目錄。拒絕無法檢查的輸入與 `GIT binary patch`，並修補 `---` / `+++` hunk 內新增行密鑰漏檢。 |
| 繞過防護 | 統一展開環境變數前綴與包裝指令（`env`、`command`、`sudo`、`&`、`nice`、`timeout`），強化萬用字元混淆（`.?nv`、`id_rs?`）、PowerShell `-Force` 管線讀取、`-Path:` 參數語法、行內腳本竄改門禁檔與 Hook 目錄自我保護。 |
| 安裝 | 保留同群組其他指令和既有設定，寫入前檢查全部目標。以暫存檔替換，失敗時嘗試還原且保留並行編輯。補齊 npm 打包清單與忽略規則。 |
| Git | 依路徑選擇預檢工作檔，直接讀取暫存區及待推送的 Git 物件，涵蓋合併提交、提交訊息與附註標籤。攔截 `--git-dir`、`--work-tree`、`--config-env`、縮寫 `--no-ver` 與 `GIT_CONFIG_PARAMETERS`／`GIT_CONFIG_GLOBAL` 繞過。串接原有 Hook，於其變更暫存內容後重新檢查。 |
| 掃描 | 分段讀取大型文字與 UTF-16。新增行號、略過統計、`--respect-gitignore`，以及未完成時的結束碼 `2`。 |
| 誤報修正 | 避免把分段讀取的邊界誤當成字串結尾。只略過以反引號標記、帳號與主機等欄位皆為指定占位字樣的資料庫網址範例。支援 `*.ps1`、`Grep` 的 `type` 過濾與 `grep -r --include='*.ts'` 安全副檔名過濾。 |
| 隱私 | 移除密鑰首尾預覽。新稽核事件只記固定分類，不寫入命令、檔案路徑或原始錯誤訊息。 |

### 升級注意事項

- 原始碼與安裝副本各自獨立。以 `--status` 或 `--status --project <repo>` 檢查原範圍，重新執行對應安裝指令。若已用全域 Git Hook，先更新全域版本，再處理各專案。
- 安裝器可辨認未修改的 `v3.0`、`v3.1` 正式檔案。自訂副本、連結或不明備份可能需要人工比對。新版檔案的 SHA-256 校驗值只用於辨識本機編輯。
- 環境檔例外收斂為四個完整檔名。Git 檢查會掃描變更後整份文字檔，可能發現舊行中的既有密鑰。新遠端分支會掃描可追溯的歷史。
- JSON 使用者請檢查 `complete`、`errors` 和結束碼。`preview` 固定為 `[REDACTED]`。舊稽核紀錄不會被改寫，檢視器會隱藏舊版自由文字原因。

### Upgrade notes

Reinstall the same scope after checking `--status`. Update a global native hook before project hooks. Review changed definitions in each host. The installer recognises intact v3.0 and v3.1 files and stops on unrecognised edits or conflicting backups.

The four exact template filenames are listed in the README. Changed staged files are checked in full. New remote refs include their reachable history. Scan clients should handle exit code `2`, `complete` and `errors`. Findings report line numbers and fully redacted previews. The audit viewer hides legacy free-form reasons without rewriting existing logs.

The scanner checks text on both sides of read boundaries and recognises the exact inline database URI example from earlier documentation. A short password on its own still triggers the database rule.

Further v3.2 hardening unwraps environment prefixes and shell wrappers (`env`, `command`, `sudo`, `&`, `nice`, `timeout`), strengthens wildcard obfuscation checks (`.?nv`, `id_rs?`), blocks inline scripts and shell commands from modifying installed hook directories or PowerShell `-Path:` targets, rejects `GIT binary patch` payloads, inspects `+++` lines inside unified diff hunks, closes Git global-option and environment bypasses (`--git-dir`, `--work-tree`, `--config-env`, abbreviated `--no-ver`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_GLOBAL`), and recognises `*.ps1`, `Grep` `type` and `grep -r --include` code filters.

## v3.1 · `a717aad`

加入 PowerShell 工具、間接讀取與安裝檔案保護，並支援原生 Git Hook 串接。

## v3.0 · `7cc274a`

提供跨平台安裝、獨立掃描、稽核紀錄、原生 Git Hook 及中英文說明。
