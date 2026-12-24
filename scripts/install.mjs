#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard 跨平台一鍵安裝／狀態檢查／解除安裝工具（Windows / macOS / Linux）
 *
 * 用法：
 *   node scripts/install.mjs --global [--platforms=antigravity,claude,codex,grok] [--git-hook]
 *   node scripts/install.mjs --project /path/to/repo [--platforms=...] [--gitignore] [--git-hook]
 *   node scripts/install.mjs --status [--home-dir <dir>]
 *   node scripts/install.mjs --audit [N] [--home-dir <dir>]
 *   node scripts/install.mjs --global --uninstall [--platforms=...] [--git-hook] [--home-dir <dir>]
 *   node scripts/install.mjs --project /path/to/repo --uninstall [--platforms=...] [--git-hook]
 */

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const SOURCE_SCRIPT = path.join(ROOT_DIR, 'hooks', 'zack-ai-lab-safeguard.mjs');
const SOURCE_ANTIGRAVITY_JSON = path.join(ROOT_DIR, 'hooks.json');
const TEMPLATE_GITIGNORE = path.join(ROOT_DIR, 'templates', '.gitignore');
const TEMPLATE_GIT_PRE_COMMIT = path.join(ROOT_DIR, 'templates', 'git-pre-commit');
const TEMPLATE_GIT_PRE_PUSH = path.join(ROOT_DIR, 'templates', 'git-pre-push');
const VERIFY_SCRIPT = path.join(ROOT_DIR, 'tests', 'verify-safeguard.mjs');

const ALL_PLATFORMS = ['antigravity', 'claude', 'codex', 'grok'];
const SAFEGUARD_VERSION = 'v3.1';
const CODEX_MATCHER =
  '^(Bash|PowerShell|pwsh|shell|shell_command|exec_command|local_shell|run_shell_command|apply_patch|patch|read_file|view_file|write_file|edit_file|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob|grep_search|find_by_name)$';
const CLAUDE_MATCHER = 'Bash|PowerShell|pwsh|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob';
const GROK_MATCHER =
  '^(Bash|PowerShell|pwsh|Read|Write|Edit|MultiEdit|Grep|Glob|shell|exec|run_terminal_cmd|read_file|write_file|edit_file|search_replace|patch|apply_patch)$';

function toPosix(p) {
  return p.replace(/\\/g, '/');
}

function chmodExecutable(filePath) {
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(filePath, 0o755);
    } catch {
      // ignore chmod errors on filesystems without POSIX perms
    }
  }
}

function readJsonOrEmpty(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const raw = fs.readFileSync(filePath, 'utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

function mergeAntigravityHooks(dstJsonPath) {
  const incoming = JSON.parse(fs.readFileSync(SOURCE_ANTIGRAVITY_JSON, 'utf8'));
  const current = readJsonOrEmpty(dstJsonPath);
  for (const [k, v] of Object.entries(incoming)) {
    current[k] = v;
  }
  fs.writeFileSync(dstJsonPath, JSON.stringify(current, null, 2) + '\n', 'utf8');
}

function mergeStandardHooks(dstJsonPath, { matcher, command, timeoutKey, timeoutVal, statusMessage }) {
  const current = readJsonOrEmpty(dstJsonPath);
  if (!current.hooks || typeof current.hooks !== 'object') current.hooks = {};
  if (!Array.isArray(current.hooks.PreToolUse)) current.hooks.PreToolUse = [];

  current.hooks.PreToolUse = current.hooks.PreToolUse.filter((group) => {
    const arr = Array.isArray(group?.hooks) ? group.hooks : [];
    return !arr.some((h) => String(h?.command || '').includes('zack-ai-lab-safeguard.mjs'));
  });

  const hookObj = { type: 'command', command };
  hookObj[timeoutKey] = timeoutVal;
  if (statusMessage) hookObj.statusMessage = statusMessage;

  current.hooks.PreToolUse.push({ matcher, hooks: [hookObj] });
  fs.writeFileSync(dstJsonPath, JSON.stringify(current, null, 2) + '\n', 'utf8');
}

function removeAntigravityHook(dstJsonPath) {
  if (!fs.existsSync(dstJsonPath)) return false;
  const current = readJsonOrEmpty(dstJsonPath);
  if (!('zack-ai-lab-safeguard' in current)) return false;
  delete current['zack-ai-lab-safeguard'];
  fs.writeFileSync(dstJsonPath, JSON.stringify(current, null, 2) + '\n', 'utf8');
  return true;
}

function removeStandardHook(dstJsonPath) {
  if (!fs.existsSync(dstJsonPath)) return false;
  const current = readJsonOrEmpty(dstJsonPath);
  if (!Array.isArray(current?.hooks?.PreToolUse)) return false;
  const before = current.hooks.PreToolUse.length;
  current.hooks.PreToolUse = current.hooks.PreToolUse.filter((group) => {
    const arr = Array.isArray(group?.hooks) ? group.hooks : [];
    return !arr.some((h) => String(h?.command || '').includes('zack-ai-lab-safeguard.mjs'));
  });
  if (current.hooks.PreToolUse.length === before) return false;
  fs.writeFileSync(dstJsonPath, JSON.stringify(current, null, 2) + '\n', 'utf8');
  return true;
}

function copyScript(dstScriptPath) {
  fs.mkdirSync(path.dirname(dstScriptPath), { recursive: true });
  fs.copyFileSync(SOURCE_SCRIPT, dstScriptPath);
  chmodExecutable(dstScriptPath);
}

function writeGitHookShim(hookPath, templatePath, scriptPath, scope = 'project') {
  const template = fs.readFileSync(templatePath, 'utf8');
  const content = template
    .replace('__SAFEGUARD_SCRIPT_PATH__', toPosix(scriptPath))
    .replace('__SAFEGUARD_HOOK_SCOPE__', scope)
    .replace(/\r\n/g, '\n');
  fs.writeFileSync(hookPath, content, 'utf8');
  chmodExecutable(hookPath);
}

function backupExistingProjectHook(hookPath) {
  if (!fs.existsSync(hookPath)) return;
  const content = fs.readFileSync(hookPath, 'utf8');
  if (content.includes('zack-ai-lab-safeguard')) return;
  const backupPath = `${hookPath}.pre-safeguard`;
  if (!fs.existsSync(backupPath)) {
    fs.copyFileSync(hookPath, backupPath);
    chmodExecutable(backupPath);
    console.log(`[BACKUP] 已備份既有 ${path.basename(hookPath)} 至 ${path.basename(backupPath)}（門禁通過後會自動串接執行）`);
  }
}

function getGlobalGitHooksPath() {
  try {
    return execFileSync('git', ['config', '--global', '--get', 'core.hooksPath'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return '';
  }
}

function installGlobal(platforms, addGitHook, homeDirOverride) {
  const home = homeDirOverride ? path.resolve(homeDirOverride) : os.homedir();

  for (const p of platforms) {
    if (p === 'antigravity') {
      const dir = path.join(home, '.gemini', 'config');
      const dstScript = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(dir, 'hooks.json');
      copyScript(dstScript);
      mergeAntigravityHooks(dstJson);
      console.log(`[OK] Antigravity 已安裝：${dstJson}`);
    } else if (p === 'claude') {
      const dir = path.join(home, '.claude');
      const dstScript = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(dir, 'settings.json');
      copyScript(dstScript);
      mergeStandardHooks(dstJson, {
        matcher: CLAUDE_MATCHER,
        command: `node "${toPosix(dstScript)}" --platform=claude`,
        timeoutKey: 'timeout',
        timeoutVal: 15,
      });
      console.log(`[OK] Claude Code 已安裝：${dstJson}`);
    } else if (p === 'codex') {
      const dir = path.join(home, '.codex');
      const dstScript = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(dir, 'hooks.json');
      copyScript(dstScript);
      mergeStandardHooks(dstJson, {
        matcher: CODEX_MATCHER,
        command: `node "${toPosix(dstScript)}" --platform=codex`,
        timeoutKey: 'timeout',
        timeoutVal: 15,
        statusMessage: `安全門禁 ${SAFEGUARD_VERSION} 檢查中...`,
      });
      console.log(`[OK] Codex CLI 已安裝：${dstJson}（提示：開啟 Codex 後執行 /hooks 信任即啟用）`);
    } else if (p === 'grok') {
      const hooksDir = path.join(home, '.grok', 'hooks');
      const dstScript = path.join(hooksDir, 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(hooksDir, 'zack-ai-lab-safeguard.json');
      copyScript(dstScript);
      mergeStandardHooks(dstJson, {
        matcher: GROK_MATCHER,
        command: `node "${toPosix(dstScript)}" --platform=grok`,
        timeoutKey: 'timeout',
        timeoutVal: 15,
      });
      console.log(`[OK] Grok Build 已安裝：${dstJson}`);
    }
  }

  if (addGitHook) {
    const existing = homeDirOverride ? '' : getGlobalGitHooksPath();
    if (existing && !existing.includes('zack-ai-lab-safeguard')) {
      console.warn(
        `[WARN] 偵測到既有的 git core.hooksPath：${existing}，為避免覆蓋請改用 --project <repo> --git-hook 或手動整合。`
      );
    } else {
      const gitHooksDir = path.join(home, '.zack-ai-lab-safeguard', 'git-hooks');
      const gitScript = path.join(gitHooksDir, 'zack-ai-lab-safeguard.mjs');
      const preCommitPath = path.join(gitHooksDir, 'pre-commit');
      const prePushPath = path.join(gitHooksDir, 'pre-push');
      copyScript(gitScript);
      writeGitHookShim(preCommitPath, TEMPLATE_GIT_PRE_COMMIT, gitScript, 'global');
      writeGitHookShim(prePushPath, TEMPLATE_GIT_PRE_PUSH, gitScript, 'global');
      if (!homeDirOverride) {
        execFileSync('git', ['config', '--global', 'core.hooksPath', toPosix(gitHooksDir)], {
          stdio: 'ignore',
        });
      }
      console.log(`[OK] 全域原生 Git pre-commit 已安裝：${preCommitPath}`);
      console.log(`[OK] 全域原生 Git pre-push 已安裝：${prePushPath}`);
    }
  }
}

function installProject(targetRepo, platforms, addGitignore, addGitHook) {
  const repoDir = path.resolve(targetRepo);
  if (!fs.existsSync(repoDir)) {
    throw new Error(`目標專案目錄不存在：${repoDir}`);
  }

  for (const p of platforms) {
    if (p === 'antigravity') {
      const dir = path.join(repoDir, '.agents');
      const dstScript = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(dir, 'hooks.json');
      copyScript(dstScript);
      mergeAntigravityHooks(dstJson);
      console.log(`[OK] Antigravity（專案）：${dstJson}`);
    } else if (p === 'claude') {
      const dir = path.join(repoDir, '.claude');
      const dstScript = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(dir, 'settings.json');
      copyScript(dstScript);
      mergeStandardHooks(dstJson, {
        matcher: CLAUDE_MATCHER,
        command: 'node .claude/hooks/zack-ai-lab-safeguard.mjs --platform=claude',
        timeoutKey: 'timeout',
        timeoutVal: 15,
      });
      console.log(`[OK] Claude Code（專案）：${dstJson}`);
    } else if (p === 'codex') {
      const dir = path.join(repoDir, '.codex');
      const dstScript = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(dir, 'hooks.json');
      copyScript(dstScript);
      mergeStandardHooks(dstJson, {
        matcher: CODEX_MATCHER,
        command: 'node .codex/hooks/zack-ai-lab-safeguard.mjs --platform=codex',
        timeoutKey: 'timeout',
        timeoutVal: 15,
        statusMessage: `安全門禁 ${SAFEGUARD_VERSION} 檢查中...`,
      });
      console.log(`[OK] Codex CLI（專案）：${dstJson}`);
    } else if (p === 'grok') {
      const hooksDir = path.join(repoDir, '.grok', 'hooks');
      const dstScript = path.join(hooksDir, 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(hooksDir, 'zack-ai-lab-safeguard.json');
      copyScript(dstScript);
      mergeStandardHooks(dstJson, {
        matcher: GROK_MATCHER,
        command: 'node .grok/hooks/zack-ai-lab-safeguard.mjs --platform=grok',
        timeoutKey: 'timeout',
        timeoutVal: 15,
      });
      console.log(`[OK] Grok Build（專案）：${dstJson}`);
    }
  }

  if (addGitignore) {
    const dstGitignore = path.join(repoDir, '.gitignore');
    const block = fs.readFileSync(TEMPLATE_GITIGNORE, 'utf8');
    if (!fs.existsSync(dstGitignore)) {
      fs.writeFileSync(dstGitignore, block, 'utf8');
      console.log(`[OK] 已建立 .gitignore：${dstGitignore}`);
    } else {
      const existing = fs.readFileSync(dstGitignore, 'utf8');
      if (!/^\.env\s*$/m.test(existing)) {
        fs.appendFileSync(dstGitignore, '\n' + block, 'utf8');
        console.log(`[OK] 已附加 .env 安全隔離規則至：${dstGitignore}`);
      } else {
        console.log('[INFO] 目標 .gitignore 已包含 .env 規則，略過修改。');
      }
    }
  }

  if (addGitHook) {
    const gitHooksDir = path.join(repoDir, '.git', 'hooks');
    if (!fs.existsSync(gitHooksDir)) {
      console.warn('[WARN] 目標目錄尚未初始化 Git（找不到 .git/hooks），略過原生 Git hook 安裝。');
    } else {
      const gitScript = path.join(gitHooksDir, 'zack-ai-lab-safeguard.mjs');
      const preCommitPath = path.join(gitHooksDir, 'pre-commit');
      const prePushPath = path.join(gitHooksDir, 'pre-push');
      copyScript(gitScript);
      backupExistingProjectHook(preCommitPath);
      backupExistingProjectHook(prePushPath);
      writeGitHookShim(preCommitPath, TEMPLATE_GIT_PRE_COMMIT, gitScript, 'project');
      writeGitHookShim(prePushPath, TEMPLATE_GIT_PRE_PUSH, gitScript, 'project');
      console.log(`[OK] 原生 Git pre-commit 已安裝：${preCommitPath}`);
      console.log(`[OK] 原生 Git pre-push 已安裝：${prePushPath}`);
    }
  }
}

function uninstallGlobal(platforms, removeGitHook, homeDirOverride) {
  const home = homeDirOverride ? path.resolve(homeDirOverride) : os.homedir();

  for (const p of platforms) {
    if (p === 'antigravity') {
      const dir = path.join(home, '.gemini', 'config');
      const removed = removeAntigravityHook(path.join(dir, 'hooks.json'));
      const script = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      if (fs.existsSync(script)) fs.rmSync(script, { force: true });
      console.log(`[OK] Antigravity 已解除安裝（config updated: ${removed}）`);
    } else if (p === 'claude') {
      const dir = path.join(home, '.claude');
      const removed = removeStandardHook(path.join(dir, 'settings.json'));
      const script = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      if (fs.existsSync(script)) fs.rmSync(script, { force: true });
      console.log(`[OK] Claude Code 已解除安裝（config updated: ${removed}）`);
    } else if (p === 'codex') {
      const dir = path.join(home, '.codex');
      const removed = removeStandardHook(path.join(dir, 'hooks.json'));
      const script = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      if (fs.existsSync(script)) fs.rmSync(script, { force: true });
      console.log(`[OK] Codex CLI 已解除安裝（config updated: ${removed}）`);
    } else if (p === 'grok') {
      const hooksDir = path.join(home, '.grok', 'hooks');
      const jsonFile = path.join(hooksDir, 'zack-ai-lab-safeguard.json');
      const script = path.join(hooksDir, 'zack-ai-lab-safeguard.mjs');
      if (fs.existsSync(jsonFile)) fs.rmSync(jsonFile, { force: true });
      if (fs.existsSync(script)) fs.rmSync(script, { force: true });
      console.log('[OK] Grok Build 已解除安裝');
    }
  }

  if (removeGitHook) {
    if (!homeDirOverride) {
      const existing = getGlobalGitHooksPath();
      if (existing && existing.includes('zack-ai-lab-safeguard')) {
        try {
          execFileSync('git', ['config', '--global', '--unset', 'core.hooksPath'], { stdio: 'ignore' });
          console.log('[OK] 已移除全域 git core.hooksPath');
        } catch {
          // ignore unset failure
        }
      } else if (existing) {
        console.warn(`[WARN] 既有的 core.hooksPath 非本工具設定，保留不變：${existing}`);
      }
    }
    const gitHooksDir = path.join(home, '.zack-ai-lab-safeguard', 'git-hooks');
    for (const f of ['zack-ai-lab-safeguard.mjs', 'pre-commit', 'pre-push']) {
      const full = path.join(gitHooksDir, f);
      if (fs.existsSync(full)) fs.rmSync(full, { force: true });
    }
    console.log(`[OK] 全域原生 Git hooks 已清理：${gitHooksDir}`);
  }
}

function uninstallProject(targetRepo, platforms, removeGitHook) {
  const repoDir = path.resolve(targetRepo);
  for (const p of platforms) {
    if (p === 'antigravity') {
      const dir = path.join(repoDir, '.agents');
      removeAntigravityHook(path.join(dir, 'hooks.json'));
      const script = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      if (fs.existsSync(script)) fs.rmSync(script, { force: true });
      console.log('[OK] Antigravity（專案）已解除安裝');
    } else if (p === 'claude') {
      const dir = path.join(repoDir, '.claude');
      removeStandardHook(path.join(dir, 'settings.json'));
      const script = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      if (fs.existsSync(script)) fs.rmSync(script, { force: true });
      console.log('[OK] Claude Code（專案）已解除安裝');
    } else if (p === 'codex') {
      const dir = path.join(repoDir, '.codex');
      removeStandardHook(path.join(dir, 'hooks.json'));
      const script = path.join(dir, 'hooks', 'zack-ai-lab-safeguard.mjs');
      if (fs.existsSync(script)) fs.rmSync(script, { force: true });
      console.log('[OK] Codex CLI（專案）已解除安裝');
    } else if (p === 'grok') {
      const hooksDir = path.join(repoDir, '.grok', 'hooks');
      const jsonFile = path.join(hooksDir, 'zack-ai-lab-safeguard.json');
      const script = path.join(hooksDir, 'zack-ai-lab-safeguard.mjs');
      if (fs.existsSync(jsonFile)) fs.rmSync(jsonFile, { force: true });
      if (fs.existsSync(script)) fs.rmSync(script, { force: true });
      console.log('[OK] Grok Build（專案）已解除安裝');
    }
  }

  if (removeGitHook) {
    const gitHooksDir = path.join(repoDir, '.git', 'hooks');
    for (const f of ['zack-ai-lab-safeguard.mjs', 'pre-commit', 'pre-push']) {
      const full = path.join(gitHooksDir, f);
      if (fs.existsSync(full)) {
        const isScript = f.endsWith('.mjs');
        const content = isScript ? '' : fs.readFileSync(full, 'utf8');
        if (isScript || content.includes('zack-ai-lab-safeguard')) {
          fs.rmSync(full, { force: true });
        }
      }
      if (!f.endsWith('.mjs')) {
        const backupPath = `${full}.pre-safeguard`;
        if (fs.existsSync(backupPath) && !fs.existsSync(full)) {
          fs.renameSync(backupPath, full);
          chmodExecutable(full);
          console.log(`[RESTORE] 已還原原本的 ${f}`);
        }
      }
    }
    console.log(`[OK] 專案原生 Git hooks 已清理：${gitHooksDir}`);
  }
}

function hasStandardHookEntry(jsonPath) {
  if (!fs.existsSync(jsonPath)) return false;
  try {
    const cfg = readJsonOrEmpty(jsonPath);
    const groups = Array.isArray(cfg?.hooks?.PreToolUse) ? cfg.hooks.PreToolUse : [];
    return groups.some((g) =>
      Array.isArray(g?.hooks) &&
      g.hooks.some((h) => String(h?.command || '').includes('zack-ai-lab-safeguard.mjs'))
    );
  } catch {
    return false;
  }
}

function printStatus(homeDirOverride) {
  const home = homeDirOverride ? path.resolve(homeDirOverride) : os.homedir();
  const checks = [
    {
      name: 'Antigravity',
      cfgPath: path.join(home, '.gemini', 'config', 'hooks.json'),
      scriptPath: path.join(home, '.gemini', 'config', 'hooks', 'zack-ai-lab-safeguard.mjs'),
      configured: () => {
        const p = path.join(home, '.gemini', 'config', 'hooks.json');
        if (!fs.existsSync(p)) return false;
        try {
          const cfg = readJsonOrEmpty(p);
          return Boolean(cfg['zack-ai-lab-safeguard']);
        } catch {
          return false;
        }
      },
    },
    {
      name: 'Claude Code',
      cfgPath: path.join(home, '.claude', 'settings.json'),
      scriptPath: path.join(home, '.claude', 'hooks', 'zack-ai-lab-safeguard.mjs'),
      configured: () => hasStandardHookEntry(path.join(home, '.claude', 'settings.json')),
    },
    {
      name: 'Codex CLI',
      cfgPath: path.join(home, '.codex', 'hooks.json'),
      scriptPath: path.join(home, '.codex', 'hooks', 'zack-ai-lab-safeguard.mjs'),
      configured: () => hasStandardHookEntry(path.join(home, '.codex', 'hooks.json')),
    },
    {
      name: 'Grok Build',
      cfgPath: path.join(home, '.grok', 'hooks', 'zack-ai-lab-safeguard.json'),
      scriptPath: path.join(home, '.grok', 'hooks', 'zack-ai-lab-safeguard.mjs'),
      configured: () =>
        hasStandardHookEntry(path.join(home, '.grok', 'hooks', 'zack-ai-lab-safeguard.json')),
    },
  ];

  console.log(`zack-ai-lab-safeguard ${SAFEGUARD_VERSION} 安裝狀態檢查（${home}）\n`);
  for (const c of checks) {
    const okCfg = c.configured();
    const okScript = fs.existsSync(c.scriptPath);
    const label = okCfg && okScript ? '[INSTALLED]' : '[NOT INSTALLED]';
    console.log(`${label.padEnd(16)} ${c.name.padEnd(12)} config=${c.cfgPath} (script=${okScript ? 'ok' : 'missing'})`);
  }

  const gitHooksDir = path.join(home, '.zack-ai-lab-safeguard', 'git-hooks');
  const hasPreCommit = fs.existsSync(path.join(gitHooksDir, 'pre-commit'));
  const hasPrePush = fs.existsSync(path.join(gitHooksDir, 'pre-push'));
  const hasGitScript = fs.existsSync(path.join(gitHooksDir, 'zack-ai-lab-safeguard.mjs'));
  const globalHooksPath = homeDirOverride ? '' : getGlobalGitHooksPath();
  const gitOk = hasPreCommit && hasPrePush && hasGitScript && (homeDirOverride ? true : globalHooksPath.includes('zack-ai-lab-safeguard'));
  console.log(
    `${(gitOk ? '[INSTALLED]' : '[NOT INSTALLED]').padEnd(16)} ${'Git Native'.padEnd(12)} pre-commit=${hasPreCommit ? 'ok' : 'missing'} pre-push=${hasPrePush ? 'ok' : 'missing'} core.hooksPath=${globalHooksPath || '(override/unset)'}`
  );
}

function printAudit(homeDirOverride, limit = 20) {
  const home = homeDirOverride ? path.resolve(homeDirOverride) : os.homedir();
  const auditFile = path.join(home, '.zack-ai-lab-safeguard', 'audit.jsonl');
  console.log(`zack-ai-lab-safeguard ${SAFEGUARD_VERSION} 攔截稽核紀錄（${auditFile}）\n`);
  if (!fs.existsSync(auditFile)) {
    console.log('[INFO] 尚無攔截紀錄。');
    return;
  }
  const lines = fs
    .readFileSync(auditFile, 'utf8')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  const slice = lines.slice(-Math.max(1, limit));
  console.log(`總紀錄數：${lines.length}（顯示最近 ${slice.length} 筆）\n`);
  const reasons = new Set(['invalid-input-or-check-failed', 'hook-protection', 'secret-detected',
    'environment-access', 'sensitive-file-or-command']);
  for (const line of slice) {
    try {
      const e = JSON.parse(line);
      const ts = new Date(e.ts).toISOString();
      const protocol = ['antigravity', 'standard', 'git-native'].includes(e.protocol) ? e.protocol : 'unknown';
      const tool = typeof e.tool === 'string' && /^[a-z_-]{1,28}$/.test(e.tool) ? e.tool : 'unknown';
      const reason = reasons.has(e.reason) ? e.reason : '[redacted]';
      console.log(`${ts} | ${protocol.padEnd(11)} | ${tool.padEnd(14)} | ${reason}`);
    } catch {
      console.log('[WARN] 已略過格式不符的稽核紀錄。');
    }
  }
}

function parseArgs(argv) {
  const opts = {
    mode: null,
    auditLimit: 20,
    uninstall: false,
    project: null,
    platforms: [...ALL_PLATFORMS],
    gitHook: false,
    gitignore: false,
    skipVerify: false,
    homeDir: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--version' || a === '-v') {
      opts.mode = 'version';
    } else if (a === '--status') {
      opts.mode = 'status';
    } else if (a === '--audit') {
      opts.mode = 'audit';
      if (argv[i + 1] && /^\d+$/.test(argv[i + 1])) {
        opts.auditLimit = Number(argv[++i]);
      }
    } else if (a === '--uninstall') {
      opts.uninstall = true;
    } else if (a === '--global') {
      opts.mode = 'global';
    } else if (a === '--project') {
      opts.mode = 'project';
      opts.project = argv[++i];
    } else if (a.startsWith('--project=')) {
      opts.mode = 'project';
      opts.project = a.slice('--project='.length);
    } else if (a === '--platforms') {
      opts.platforms = String(argv[++i] || '')
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
    } else if (a.startsWith('--platforms=')) {
      opts.platforms = a
        .slice('--platforms='.length)
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
    } else if (a === '--home-dir') {
      opts.homeDir = argv[++i];
    } else if (a.startsWith('--home-dir=')) {
      opts.homeDir = a.slice('--home-dir='.length);
    } else if (a === '--git-hook') {
      opts.gitHook = true;
    } else if (a === '--gitignore') {
      opts.gitignore = true;
    } else if (a === '--skip-verify') {
      opts.skipVerify = true;
    }
  }

  for (const p of opts.platforms) {
    if (!ALL_PLATFORMS.includes(p)) {
      throw new Error(`不支援的平台：${p}（可選：${ALL_PLATFORMS.join(', ')}）`);
    }
  }
  opts.platforms = [...new Set(opts.platforms)];
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.mode) {
    console.log(
      [
        `zack-ai-lab-safeguard ${SAFEGUARD_VERSION} 跨平台安裝／管理工具（Windows / macOS / Linux）`,
        '',
        '用法：',
        '  node scripts/install.mjs --version',
        '  node scripts/install.mjs --global [--platforms=antigravity,claude,codex,grok] [--git-hook]',
        '  node scripts/install.mjs --project <repoPath> [--platforms=...] [--gitignore] [--git-hook]',
        '  node scripts/install.mjs --status [--home-dir <dir>]',
        '  node scripts/install.mjs --audit [N] [--home-dir <dir>]',
        '  node scripts/install.mjs --global --uninstall [--platforms=...] [--git-hook]',
        '  node scripts/install.mjs --project <repoPath> --uninstall [--platforms=...] [--git-hook]',
      ].join('\n')
    );
    process.exit(1);
  }

  if (opts.mode === 'version') {
    console.log(`zack-ai-lab-safeguard ${SAFEGUARD_VERSION}`);
    return;
  }
  if (opts.mode === 'status') {
    printStatus(opts.homeDir);
    return;
  }
  if (opts.mode === 'audit') {
    printAudit(opts.homeDir, opts.auditLimit);
    return;
  }

  if (opts.uninstall) {
    if (opts.mode === 'global') {
      uninstallGlobal(opts.platforms, opts.gitHook, opts.homeDir);
    } else {
      if (!opts.project) throw new Error('請透過 --project <repoPath> 指定目標專案路徑。');
      uninstallProject(opts.project, opts.platforms, opts.gitHook);
    }
    return;
  }

  if (opts.mode === 'global') {
    installGlobal(opts.platforms, opts.gitHook, opts.homeDir);
  } else {
    if (!opts.project) throw new Error('請透過 --project <repoPath> 指定目標專案路徑。');
    installProject(opts.project, opts.platforms, opts.gitignore, opts.gitHook);
  }

  if (!opts.skipVerify && fs.existsSync(VERIFY_SCRIPT)) {
    console.log('\n正在執行安裝後自動化驗證測試...');
    const res = spawnSync(process.execPath, [VERIFY_SCRIPT], { stdio: 'inherit' });
    if (res.status !== 0) {
      process.exit(res.status || 1);
    }
  }
}

try {
  main();
} catch (err) {
  console.error(`[ERROR] ${err?.message || err}`);
  process.exit(1);
}
