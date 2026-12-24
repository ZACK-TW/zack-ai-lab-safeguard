<#
.SYNOPSIS
  安裝 zack-ai-lab-safeguard 安全門禁到本機全域（委派給跨平台 scripts/install.mjs）
.PARAMETER Platforms
  要安裝的 AI 平台清單，可選：antigravity, claude, codex, grok（預設全部安裝）
.PARAMETER AddGitGlobalHook
  同時安裝全域 Git pre-commit 與 pre-push（設定 git config --global core.hooksPath）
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

$Installer = Join-Path $PSScriptRoot 'install.mjs'
$ArgsList = @($Installer, '--global', "--platforms=$($Platforms -join ',')")
if ($AddGitGlobalHook) {
    $ArgsList += '--git-hook'
}

& node @ArgsList
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
