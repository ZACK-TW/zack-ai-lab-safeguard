<#
.SYNOPSIS
  安裝 zack-ai-lab-safeguard 到本機全域 Antigravity 設定 (~/.gemini/config/)
.DESCRIPTION
  安全合併（不會覆蓋既有其他 hook）zack-ai-lab-safeguard 設定至 ~/.gemini/config/hooks.json，
  並複製 hooks/zack-ai-lab-safeguard.mjs。
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$RootDir = Split-Path -Parent $PSScriptRoot
$GlobalConfigDir = Join-Path $env:USERPROFILE '.gemini\config'
$TargetHooksDir = Join-Path $GlobalConfigDir 'hooks'
$TargetScript = Join-Path $TargetHooksDir 'zack-ai-lab-safeguard.mjs'
$TargetHooksJson = Join-Path $GlobalConfigDir 'hooks.json'

$SourceScript = Join-Path $RootDir 'hooks\zack-ai-lab-safeguard.mjs'
$SourceHooksJson = Join-Path $RootDir 'hooks.json'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw '找不到 node，請先安裝 Node.js 18+ 再執行安裝。'
}

New-Item -ItemType Directory -Path $TargetHooksDir -Force | Out-Null
Copy-Item -Path $SourceScript -Destination $TargetScript -Force

# 安全合併 hooks.json（保留既有其他 hook 設定）
$mergeScript = @'
const fs = require('node:fs');
const [srcPath, dstPath] = process.argv.slice(1);
const incoming = JSON.parse(fs.readFileSync(srcPath, 'utf8'));
let current = {};
if (fs.existsSync(dstPath)) {
  const raw = fs.readFileSync(dstPath, 'utf8').trim();
  if (raw) current = JSON.parse(raw);
}
for (const [key, val] of Object.entries(incoming)) {
  current[key] = val;
}
fs.writeFileSync(dstPath, JSON.stringify(current, null, 2) + '\n', 'utf8');
'@

node -e $mergeScript $SourceHooksJson $TargetHooksJson
if ($LASTEXITCODE -ne 0) {
    throw '合併 hooks.json 失敗。'
}

Write-Host "[OK] 已安裝全域腳本：$TargetScript" -ForegroundColor Green
Write-Host "[OK] 已更新全域設定：$TargetHooksJson" -ForegroundColor Green

$VerifyScript = Join-Path $RootDir 'tests\verify-safeguard.mjs'
if (Test-Path $VerifyScript) {
    Write-Host "`n正在執行安裝後驗證測試..." -ForegroundColor Cyan
    node $VerifyScript --config-dir $GlobalConfigDir
    if ($LASTEXITCODE -ne 0) {
        throw '驗證測試未通過，請檢查上方輸出。'
    }
}
