#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard 跨平台一鍵安裝工具（Windows / macOS / Linux）
 *
 * 用法：
 *   node scripts/install.mjs --global
 *   node scripts/install.mjs --global --git-hook
 *   node scripts/install.mjs --global --platforms=antigravity,claude,codex,grok
 *   node scripts/install.mjs --project /path/to/repo --gitignore --git-hook
 *   node scripts/install.mjs --global --home-dir "/tmp/User With Spaces" --skip-verify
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
const VERIFY_SCRIPT = path.join(ROOT_DIR, 'tests', 'verify-safeguard.mjs');

const ALL_PLATFORMS = ['antigravity', 'claude', 'codex', 'grok'];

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

function copyScript(dstScriptPath) {
  fs.mkdirSync(path.dirname(dstScriptPath), { recursive: true });
  fs.copyFileSync(SOURCE_SCRIPT, dstScriptPath);
  chmodExecutable(dstScriptPath);
}

function writeGitPreCommitShim(preCommitPath, scriptPath) {
  const template = fs.readFileSync(TEMPLATE_GIT_PRE_COMMIT, 'utf8');
  const content = template.replace('__SAFEGUARD_SCRIPT_PATH__', toPosix(scriptPath)).replace(/\r\n/g, '\n');
  fs.writeFileSync(preCommitPath, content, 'utf8');
  chmodExecutable(preCommitPath);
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
        matcher: 'Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob',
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
        matcher: '^(Bash|shell|shell_command|exec_command|local_shell|run_shell_command|apply_patch|read_file|write_file|edit_file)$',
        command: `node "${toPosix(dstScript)}" --platform=codex`,
        timeoutKey: 'timeout_sec',
        timeoutVal: 15,
        statusMessage: '安全門禁檢查中...',
      });
      console.log(`[OK] Codex CLI 已安裝：${dstJson}（提示：開啟 Codex 後執行 /hooks 信任即啟用）`);
    } else if (p === 'grok') {
      const hooksDir = path.join(home, '.grok', 'hooks');
      const dstScript = path.join(hooksDir, 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(hooksDir, 'zack-ai-lab-safeguard.json');
      copyScript(dstScript);
      mergeStandardHooks(dstJson, {
        matcher: 'Bash|Read|Write|Edit|MultiEdit|Grep|Glob|shell|exec|read_file|write_file|edit_file|patch|apply_patch',
        command: `node "${toPosix(dstScript)}" --platform=grok`,
        timeoutKey: 'timeout',
        timeoutVal: 15,
      });
      console.log(`[OK] Grok Build 已安裝：${dstJson}`);
    }
  }

  if (addGitHook) {
    let existing = '';
    try {
      existing = execFileSync('git', ['config', '--global', '--get', 'core.hooksPath'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
    } catch {
      existing = '';
    }

    if (existing && !existing.includes('zack-ai-lab-safeguard')) {
      console.warn(
        `[WARN] 偵測到既有的 git core.hooksPath：${existing}，為避免覆蓋請改用 --project <repo> --git-hook 或手動整合 pre-commit。`
      );
    } else {
      const gitHooksDir = path.join(home, '.zack-ai-lab-safeguard', 'git-hooks');
      const gitScript = path.join(gitHooksDir, 'zack-ai-lab-safeguard.mjs');
      const preCommitPath = path.join(gitHooksDir, 'pre-commit');
      copyScript(gitScript);
      writeGitPreCommitShim(preCommitPath, gitScript);
      if (!homeDirOverride) {
        execFileSync('git', ['config', '--global', 'core.hooksPath', toPosix(gitHooksDir)], {
          stdio: 'ignore',
        });
      }
      console.log(`[OK] 全域原生 Git pre-commit 已安裝：${preCommitPath}`);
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
        matcher: 'Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob',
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
        matcher: '^(Bash|shell|shell_command|exec_command|local_shell|run_shell_command|apply_patch|read_file|write_file|edit_file)$',
        command: 'node .codex/hooks/zack-ai-lab-safeguard.mjs --platform=codex',
        timeoutKey: 'timeout_sec',
        timeoutVal: 15,
        statusMessage: '安全門禁檢查中...',
      });
      console.log(`[OK] Codex CLI（專案）：${dstJson}`);
    } else if (p === 'grok') {
      const hooksDir = path.join(repoDir, '.grok', 'hooks');
      const dstScript = path.join(hooksDir, 'zack-ai-lab-safeguard.mjs');
      const dstJson = path.join(hooksDir, 'zack-ai-lab-safeguard.json');
      copyScript(dstScript);
      mergeStandardHooks(dstJson, {
        matcher: 'Bash|Read|Write|Edit|MultiEdit|Grep|Glob|shell|exec|read_file|write_file|edit_file|patch|apply_patch',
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
      console.warn('[WARN] 目標目錄尚未初始化 Git（找不到 .git/hooks），略過原生 pre-commit 安裝。');
    } else {
      const gitScript = path.join(gitHooksDir, 'zack-ai-lab-safeguard.mjs');
      const preCommitPath = path.join(gitHooksDir, 'pre-commit');
      copyScript(gitScript);
      writeGitPreCommitShim(preCommitPath, gitScript);
      console.log(`[OK] 原生 Git pre-commit 已安裝：${preCommitPath}`);
    }
  }
}

function parseArgs(argv) {
  const opts = {
    mode: null,
    project: null,
    platforms: [...ALL_PLATFORMS],
    gitHook: false,
    gitignore: false,
    skipVerify: false,
    homeDir: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--global') {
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
        'zack-ai-lab-safeguard 跨平台安裝工具（Windows / macOS / Linux）',
        '',
        '用法：',
        '  node scripts/install.mjs --global [--platforms=antigravity,claude,codex,grok] [--git-hook]',
        '  node scripts/install.mjs --project <repoPath> [--platforms=...] [--gitignore] [--git-hook]',
      ].join('\n')
    );
    process.exit(1);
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
