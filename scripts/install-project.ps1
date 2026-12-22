<#
.SYNOPSIS
  安裝 zack-ai-lab-safeguard 到指定單一專案的 .agents/（適合團隊版控共享）
.PARAMETER TargetRepo
  目標專案根目錄路徑（例如：C:\path\to\my-project）
.PARAMETER AddGitignore
  加上此參數時，會將 .env 與密鑰隔離規則補進目標專案的 .gitignore
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TargetRepo,
    [switch]$AddGitignore
)

$ErrorActionPreference = 'Stop'

$ResolvedRepo = (Resolve-Path -Path $TargetRepo).Path
$RootDir = Split-Path -Parent $PSScriptRoot
$AgentsDir = Join-Path $ResolvedRepo '.agents'
$TargetHooksDir = Join-Path $AgentsDir 'hooks'
$TargetScript = Join-Path $TargetHooksDir 'zack-ai-lab-safeguard.mjs'
$TargetHooksJson = Join-Path $AgentsDir 'hooks.json'

$SourceScript = Join-Path $RootDir 'hooks\zack-ai-lab-safeguard.mjs'
$SourceHooksJson = Join-Path $RootDir 'hooks.json'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw '找不到 node，請先安裝 Node.js 18+ 再執行安裝。'
}

New-Item -ItemType Directory -Path $TargetHooksDir -Force | Out-Null
Copy-Item -Path $SourceScript -Destination $TargetScript -Force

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
    throw '合併 .agents/hooks.json 失敗。'
}

Write-Host "[OK] 已安裝專案腳本：$TargetScript" -ForegroundColor Green
Write-Host "[OK] 已更新專案設定：$TargetHooksJson" -ForegroundColor Green

if ($AddGitignore) {
    $TargetGitignore = Join-Path $ResolvedRepo '.gitignore'
    $TemplateGitignore = Join-Path $RootDir 'templates\.gitignore'
    if (-not (Test-Path $TargetGitignore)) {
        Copy-Item -Path $TemplateGitignore -Destination $TargetGitignore
        Write-Host "[OK] 已建立 .gitignore：$TargetGitignore" -ForegroundColor Green
    } else {
        $existing = Get-Content -Path $TargetGitignore -Raw -ErrorAction SilentlyContinue
        if ($existing -notmatch '(?m)^\.env\s*$') {
            $block = Get-Content -Path $TemplateGitignore -Raw
            Add-Content -Path $TargetGitignore -Value ("`n" + $block)
            Write-Host "[OK] 已附加 .env 安全隔離規則至：$TargetGitignore" -ForegroundColor Green
        } else {
            Write-Host "[INFO] 目標 .gitignore 已包含 .env 規則，略過修改。" -ForegroundColor Yellow
        }
    }
}
