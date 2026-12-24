<#
.SYNOPSIS
  安裝 zack-ai-lab-safeguard 安全門禁到單一專案（委派給跨平台 scripts/install.mjs）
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
$Installer = Join-Path $PSScriptRoot 'install.mjs'
$ArgsList = @($Installer, '--project', $ResolvedRepo, "--platforms=$($Platforms -join ',')")
if ($AddGitignore) {
    $ArgsList += '--gitignore'
}
if ($AddGitHook) {
    $ArgsList += '--git-hook'
}

& node @ArgsList
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
