<#
.SYNOPSIS
  安裝 zack-ai-lab-safeguard 安全門禁到單一專案（支援 Antigravity / Claude Code / Codex CLI / Grok Build + .gitignore + 原生 Git pre-commit）
.PARAMETER TargetRepo
  目標專案根目錄路徑
.PARAMETER Platforms
  要安裝的平台清單，預設全部四平台：antigravity, claude, codex, grok
.PARAMETER AddGitignore
  自動補上或附加 .env 與密鑰隔離規則至目標專案 .gitignore
.PARAMETER AddGitHook
  安裝原生 .git/hooks/pre-commit（獨立於 AI 工具外的終端硬防線）
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TargetRepo,
    [ValidateSet('antigravity', 'claude', 'codex', 'grok')]
    [string[]]$Platforms = @('antigravity', 'claude', 'codex', 'grok'),
    [switch]$AddGitignore,
    [switch]$AddGitHook
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw '找不到 node，請先安裝 Node.js 18+ 再執行安裝。'
}

$ResolvedRepo = (Resolve-Path -Path $TargetRepo).Path
$RootDir = Split-Path -Parent $PSScriptRoot
$SourceScript = Join-Path $RootDir 'hooks\zack-ai-lab-safeguard.mjs'
$SourceAntigravityJson = Join-Path $RootDir 'hooks.json'
$TemplateGitPreCommit = Join-Path $RootDir 'templates\git-pre-commit'

$mergeStandardHooksScript = @'
const fs = require('node:fs');
const [dstPath, matcher, command, timeoutKey, timeoutVal, statusMsg] = process.argv.slice(1);
let current = {};
if (fs.existsSync(dstPath)) {
  const raw = fs.readFileSync(dstPath, 'utf8').trim();
  if (raw) current = JSON.parse(raw);
}
if (!current.hooks || typeof current.hooks !== 'object') current.hooks = {};
if (!Array.isArray(current.hooks.PreToolUse)) current.hooks.PreToolUse = [];

current.hooks.PreToolUse = current.hooks.PreToolUse.filter((group) => {
  const arr = Array.isArray(group?.hooks) ? group.hooks : [];
  return !arr.some((h) => String(h?.command || '').includes('zack-ai-lab-safeguard.mjs'));
});

const hookObj = { type: 'command', command };
hookObj[timeoutKey] = Number(timeoutVal);
if (statusMsg) hookObj.statusMessage = statusMsg;

current.hooks.PreToolUse.push({ matcher, hooks: [hookObj] });
fs.writeFileSync(dstPath, JSON.stringify(current, null, 2) + '\n', 'utf8');
'@

$mergeAntigravityScript = @'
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

foreach ($p in ($Platforms | Select-Object -Unique)) {
    switch ($p) {
        'antigravity' {
            $dir = Join-Path $ResolvedRepo '.agents'
            $hooksDir = Join-Path $dir 'hooks'
            $dstScript = Join-Path $hooksDir 'zack-ai-lab-safeguard.mjs'
            $dstJson = Join-Path $dir 'hooks.json'
            New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
            Copy-Item -Path $SourceScript -Destination $dstScript -Force
            node -e $mergeAntigravityScript $SourceAntigravityJson $dstJson
            if ($LASTEXITCODE -ne 0) { throw '.agents/hooks.json 合併失敗。' }
            Write-Host "[OK] Antigravity（專案）：$dstJson" -ForegroundColor Green
        }
        'claude' {
            $dir = Join-Path $ResolvedRepo '.claude'
            $hooksDir = Join-Path $dir 'hooks'
            $dstScript = Join-Path $hooksDir 'zack-ai-lab-safeguard.mjs'
            $dstJson = Join-Path $dir 'settings.json'
            New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
            Copy-Item -Path $SourceScript -Destination $dstScript -Force
            node -e $mergeStandardHooksScript $dstJson 'Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob' 'node .claude/hooks/zack-ai-lab-safeguard.mjs --platform=claude' 'timeout' '15' ''
            if ($LASTEXITCODE -ne 0) { throw '.claude/settings.json 合併失敗。' }
            Write-Host "[OK] Claude Code（專案）：$dstJson" -ForegroundColor Green
        }
        'codex' {
            $dir = Join-Path $ResolvedRepo '.codex'
            $hooksDir = Join-Path $dir 'hooks'
            $dstScript = Join-Path $hooksDir 'zack-ai-lab-safeguard.mjs'
            $dstJson = Join-Path $dir 'hooks.json'
            New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
            Copy-Item -Path $SourceScript -Destination $dstScript -Force
            node -e $mergeStandardHooksScript $dstJson '^(Bash|shell|shell_command|exec_command|local_shell|run_shell_command|apply_patch|read_file|write_file|edit_file)$' 'node .codex/hooks/zack-ai-lab-safeguard.mjs --platform=codex' 'timeout_sec' '15' '安全門禁檢查中...'
            if ($LASTEXITCODE -ne 0) { throw '.codex/hooks.json 合併失敗。' }
            Write-Host "[OK] Codex CLI（專案）：$dstJson" -ForegroundColor Green
        }
        'grok' {
            $dir = Join-Path $ResolvedRepo '.grok'
            $hooksDir = Join-Path $dir 'hooks'
            $dstScript = Join-Path $hooksDir 'zack-ai-lab-safeguard.mjs'
            $dstJson = Join-Path $hooksDir 'zack-ai-lab-safeguard.json'
            New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
            Copy-Item -Path $SourceScript -Destination $dstScript -Force
            node -e $mergeStandardHooksScript $dstJson 'Bash|Read|Write|Edit|MultiEdit|Grep|Glob|shell|exec|read_file|write_file|edit_file|patch|apply_patch' 'node .grok/hooks/zack-ai-lab-safeguard.mjs --platform=grok' 'timeout' '15' ''
            if ($LASTEXITCODE -ne 0) { throw '.grok/hooks/zack-ai-lab-safeguard.json 寫入失敗。' }
            Write-Host "[OK] Grok Build（專案）：$dstJson" -ForegroundColor Green
        }
    }
}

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

if ($AddGitHook) {
    $gitHooksDir = Join-Path $ResolvedRepo '.git\hooks'
    if (-not (Test-Path $gitHooksDir)) {
        Write-Host "[WARN] 目標目錄尚未初始化 Git（找不到 .git/hooks），略過原生 pre-commit 安裝。" -ForegroundColor Yellow
    } else {
        $gitScript = Join-Path $gitHooksDir 'zack-ai-lab-safeguard.mjs'
        $preCommitFile = Join-Path $gitHooksDir 'pre-commit'
        Copy-Item -Path $SourceScript -Destination $gitScript -Force
        $posixGitScript = $gitScript -replace '\\', '/'
        $shim = (Get-Content -Path $TemplateGitPreCommit -Raw) -replace '__SAFEGUARD_SCRIPT_PATH__', $posixGitScript
        [System.IO.File]::WriteAllText($preCommitFile, ($shim -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding $false))
        Write-Host "[OK] 原生 Git pre-commit 已安裝：$preCommitFile" -ForegroundColor Green
    }
}
