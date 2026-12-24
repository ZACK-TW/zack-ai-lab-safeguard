<#
.SYNOPSIS
  安裝 zack-ai-lab-safeguard 安全門禁到本機全域（支援 Antigravity / Claude Code / Codex CLI / Grok Build / 原生 Git）
.PARAMETER Platforms
  要安裝的 AI 平台清單，可選：antigravity, claude, codex, grok（預設全部安裝）
.PARAMETER AddGitGlobalHook
  同時安裝本機全域原生 Git pre-commit hook（設定 git config --global core.hooksPath）
#>
[CmdletBinding()]
param(
    [ValidateSet('antigravity', 'claude', 'codex', 'grok')]
    [string[]]$Platforms = @('antigravity', 'claude', 'codex', 'grok'),
    [switch]$AddGitGlobalHook
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw '找不到 node，請先安裝 Node.js 18+ 再執行安裝。'
}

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

// Idempotent: remove previous zack-ai-lab-safeguard entry before adding updated one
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
            $dir = Join-Path $env:USERPROFILE '.gemini\config'
            $hooksDir = Join-Path $dir 'hooks'
            $dstScript = Join-Path $hooksDir 'zack-ai-lab-safeguard.mjs'
            $dstJson = Join-Path $dir 'hooks.json'
            New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
            Copy-Item -Path $SourceScript -Destination $dstScript -Force
            node -e $mergeAntigravityScript $SourceAntigravityJson $dstJson
            if ($LASTEXITCODE -ne 0) { throw 'Antigravity hooks.json 合併失敗。' }
            Write-Host "[OK] Antigravity 已安裝：$dstJson" -ForegroundColor Green
        }
        'claude' {
            $dir = Join-Path $env:USERPROFILE '.claude'
            $hooksDir = Join-Path $dir 'hooks'
            $dstScript = Join-Path $hooksDir 'zack-ai-lab-safeguard.mjs'
            $dstJson = Join-Path $dir 'settings.json'
            New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
            Copy-Item -Path $SourceScript -Destination $dstScript -Force
            $posixPath = $dstScript -replace '\\', '/'
            $cmd = "node `"$posixPath`" --platform=claude"
            node -e $mergeStandardHooksScript $dstJson 'Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob' $cmd 'timeout' '15' ''
            if ($LASTEXITCODE -ne 0) { throw 'Claude Code settings.json 合併失敗。' }
            Write-Host "[OK] Claude Code 已安裝：$dstJson" -ForegroundColor Green
        }
        'codex' {
            $dir = Join-Path $env:USERPROFILE '.codex'
            $hooksDir = Join-Path $dir 'hooks'
            $dstScript = Join-Path $hooksDir 'zack-ai-lab-safeguard.mjs'
            $dstJson = Join-Path $dir 'hooks.json'
            New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
            Copy-Item -Path $SourceScript -Destination $dstScript -Force
            $posixPath = $dstScript -replace '\\', '/'
            $cmd = "node `"$posixPath`" --platform=codex"
            node -e $mergeStandardHooksScript $dstJson '^(Bash|shell|shell_command|exec_command|local_shell|run_shell_command|apply_patch|read_file|write_file|edit_file)$' $cmd 'timeout_sec' '15' '安全門禁檢查中...'
            if ($LASTEXITCODE -ne 0) { throw 'Codex CLI hooks.json 合併失敗。' }
            Write-Host "[OK] Codex CLI 已安裝：$dstJson（提示：在 Codex 內執行 /hooks 信任後即啟用）" -ForegroundColor Green
        }
        'grok' {
            $dir = Join-Path $env:USERPROFILE '.grok'
            $hooksDir = Join-Path $dir 'hooks'
            $dstScript = Join-Path $hooksDir 'zack-ai-lab-safeguard.mjs'
            $dstJson = Join-Path $hooksDir 'zack-ai-lab-safeguard.json'
            New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
            Copy-Item -Path $SourceScript -Destination $dstScript -Force
            $posixPath = $dstScript -replace '\\', '/'
            $cmd = "node `"$posixPath`" --platform=grok"
            node -e $mergeStandardHooksScript $dstJson 'Bash|Read|Write|Edit|MultiEdit|Grep|Glob|shell|exec|read_file|write_file|edit_file|patch|apply_patch' $cmd 'timeout' '15' ''
            if ($LASTEXITCODE -ne 0) { throw 'Grok Build hook 寫入失敗。' }
            Write-Host "[OK] Grok Build 已安裝：$dstJson" -ForegroundColor Green
        }
    }
}

if ($AddGitGlobalHook) {
    $existingHooksPath = (git config --global --get core.hooksPath 2>$null)
    if ($existingHooksPath -and ($existingHooksPath.Trim() -ne '') -and ($existingHooksPath.Trim() -notmatch 'zack-ai-lab-safeguard')) {
        Write-Host "[WARN] 偵測到既有的 git core.hooksPath：$existingHooksPath，為避免覆蓋請改用 install-project.ps1 -AddGitHook 或手動整合 pre-commit。" -ForegroundColor Yellow
    } else {
        $gitHooksDir = Join-Path $env:USERPROFILE '.zack-ai-lab-safeguard\git-hooks'
        $gitScript = Join-Path $gitHooksDir 'zack-ai-lab-safeguard.mjs'
        $preCommitFile = Join-Path $gitHooksDir 'pre-commit'
        New-Item -ItemType Directory -Path $gitHooksDir -Force | Out-Null
        Copy-Item -Path $SourceScript -Destination $gitScript -Force
        $posixGitScript = $gitScript -replace '\\', '/'
        $shim = (Get-Content -Path $TemplateGitPreCommit -Raw) -replace '__SAFEGUARD_SCRIPT_PATH__', $posixGitScript
        # Write LF line endings so Git Bash / macOS / Linux sh executes cleanly
        [System.IO.File]::WriteAllText($preCommitFile, ($shim -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding $false))
        $posixHooksDir = $gitHooksDir -replace '\\', '/'
        git config --global core.hooksPath $posixHooksDir
        Write-Host "[OK] 全域原生 Git pre-commit 已安裝：$preCommitFile" -ForegroundColor Green
    }
}

$VerifyScript = Join-Path $RootDir 'tests\verify-safeguard.mjs'
if (Test-Path $VerifyScript) {
    Write-Host "`n正在執行安裝後自動化驗證測試..." -ForegroundColor Cyan
    node $VerifyScript
    if ($LASTEXITCODE -ne 0) {
        throw '驗證測試未通過，請檢查上方輸出。'
    }
}
