#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard 跨平台一鍵安裝／狀態檢查／解除安裝工具（Windows / macOS / Linux）
 *
 * 用法：
 *   node scripts/install.mjs --global [--platforms=antigravity,claude,codex,grok] [--git-hook]
 *   node scripts/install.mjs --project /path/to/repo [--platforms=...] [--gitignore] [--git-hook]
 *   node scripts/install.mjs --status [--project <repo> | --home-dir <dir>]
 *   node scripts/install.mjs --audit [N] [--home-dir <dir>]
 *   node scripts/install.mjs --global --uninstall [--platforms=...] [--git-hook] [--home-dir <dir>]
 *   node scripts/install.mjs --project /path/to/repo --uninstall [--platforms=...] [--git-hook]
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { InstallPlan, isManaged, managedContent } from './install-files.mjs';

const ROOT_DIR = fileURLToPath(new URL('../', import.meta.url));
const NAME = 'zack-ai-lab-safeguard';
const SCRIPT = NAME + '.mjs';
const VERIFY_SCRIPT = path.join(ROOT_DIR, 'tests', 'verify-safeguard.mjs');
const SAFEGUARD_VERSION = 'v' + JSON.parse(readSource('package.json')).version.replace(/\.0$/, '');
const PLATFORMS = {
  antigravity: { label: 'Antigravity', config: 'hooks.json', template: 'hooks.json' },
  claude: { label: 'Claude Code', config: 'settings.json', template: 'templates/claude-settings.json' },
  codex: { label: 'Codex CLI', config: 'hooks.json', template: 'templates/codex-hooks.json' },
  grok: { label: 'Grok Build', config: 'hooks/' + NAME + '.json', template: 'templates/grok-hook.json' },
};
const ALL_PLATFORMS = Object.keys(PLATFORMS);
const HOOK_NAMES = ['pre-commit', 'pre-push'];
const toPosix = (file) => file.replace(/\\/g, '/');
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

function readSource(file) {
  return fs.readFileSync(path.join(ROOT_DIR, file), 'utf8').replace(/\r\n/g, '\n');
}

function parseConfig(data, file) {
  const raw = data?.toString('utf8').trim();
  if (!raw) return {};
  try {
    const config = JSON.parse(raw);
    if (isObject(config)) return config;
  } catch {
    // JSON errors may contain unrelated private settings. Report only the filename.
  }
  throw new Error(`設定檔必須為有效的 JSON 物件，已保留原檔：${file}`);
}

function pathsFor(opts, platform) {
  let base = opts.root;
  let dir = '.' + platform;
  if (platform === 'antigravity') dir = opts.project ? '.agents' : '.gemini/config';
  if (platform === 'codex' && !opts.project && !opts.homeDir && process.env.CODEX_HOME) {
    base = path.resolve(process.env.CODEX_HOME);
    dir = '';
  }
  return {
    base,
    file: path.join(base, dir, PLATFORMS[platform].config),
    script: path.join(base, dir, 'hooks', SCRIPT),
  };
}

function groupFor(opts, platform, script) {
  const template = JSON.parse(readSource(PLATFORMS[platform].template));
  const group = (platform === 'antigravity' ? template[NAME] : template.hooks).PreToolUse[0];
  const handler = group.hooks[0];
  if (!opts.project) {
    if (/["$%`\r\n]/.test(script)) throw new Error('全域安裝路徑包含無法跨 Shell 安全引用的字元。');
    const flag = platform === 'antigravity' ? '' : ' --platform=' + platform;
    handler.command = `node "${toPosix(script)}"${flag}`;
    delete handler.commandWindows;
  } else if (platform === 'codex' && !fs.existsSync(path.join(opts.root, '.git'))) {
    handler.command = `node .codex/hooks/${SCRIPT} --platform=codex`;
    delete handler.commandWindows;
  }
  return group;
}

function groupsIn(config, key, file) {
  if (!Object.hasOwn(config, key)) return [];
  const section = config[key];
  if (!isObject(section) || (Object.hasOwn(section, 'PreToolUse') &&
      (!Array.isArray(section.PreToolUse) || section.PreToolUse.some((g) => !Array.isArray(g?.hooks))))) {
    throw new Error(`無法合併 PreToolUse，已保留原檔：${file}`);
  }
  return section.PreToolUse ?? [];
}

function updateConfig(plan, opts, platform, paths) {
  const { base, file, script } = paths;
  const existing = plan.read(base, file);
  if (!existing && opts.uninstall) return;
  const config = parseConfig(existing?.data, file);
  const key = platform === 'antigravity' ? NAME : 'hooks';
  const incoming = groupFor(opts, platform, script);
  const commands = new Set([incoming.hooks[0].command]);
  if (platform === 'antigravity') commands.add('node hooks/' + SCRIPT);
  else if (opts.project) {
    commands.add(`node .${platform}/hooks/${SCRIPT} --platform=${platform}`);
    const template = JSON.parse(readSource(PLATFORMS[platform].template));
    commands.add(template.hooks.PreToolUse[0].hooks[0].command);
  }

  const groups = [];
  let removed = false;
  for (const group of groupsIn(config, key, file)) {
    const hooks = group.hooks.filter((h) => !commands.has(h?.command));
    if (hooks.length === group.hooks.length) groups.push(group);
    else {
      removed = true;
      if (hooks.length) groups.push({ ...group, hooks });
    }
  }

  if (opts.uninstall && !removed) return;
  if (!opts.uninstall) groups.push(incoming);
  const section = { ...config[key], PreToolUse: groups };
  if (platform === 'antigravity' && !opts.uninstall) section.enabled = true;
  config[key] = section;
  if (opts.uninstall && !groups.length) {
    delete section.PreToolUse;
    if (platform === 'antigravity' && Object.keys(section).every((k) => k === 'enabled')) delete config[key];
    else if (!Object.keys(section).length) delete config[key];
    if (platform === 'grok' && !Object.keys(config).length) {
      plan.set(base, file, null);
      return;
    }
  }
  plan.set(base, file, JSON.stringify(config, null, 2) + '\n');
}

function planScript(plan, base, script, uninstall) {
  const existing = plan.read(base, script);
  if (existing && !isManaged(existing.data)) throw new Error(`保留非本工具安裝或已自行修改的腳本：${script}`);
  plan.set(base, script, uninstall ? null : managedContent(readSource('hooks/' + SCRIPT)), 0o755);
}

function planIgnore(plan, root) {
  const file = path.join(root, '.gitignore');
  const previous = plan.read(root, file)?.data.toString('utf8') ?? '';
  const template = readSource('templates/.gitignore');
  if (!previous) {
    plan.set(root, file, template, 0o644);
    return;
  }
  const existing = new Set(previous.split(/\r?\n/));
  const missing = template.split('\n').filter((line) => line && !line.startsWith('#') &&
    (!existing.has(line) || (line.startsWith('!.env.') && !existing.has('.env.*'))));
  if (missing.length) {
    const newline = previous.includes('\r\n') ? '\r\n' : '\n';
    const block = ['', '# ' + NAME, ...missing, ''].join(newline);
    plan.set(root, file, previous + block);
  }
}

function gitHooksPath(root, global) {
  const args = ['config', ...(global ? ['--global'] : []), '--path', '--get', 'core.hooksPath'];
  const result = spawnSync('git', args, {
    cwd: root, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (result.status === 1 && !result.stderr) return '';
  if (result.status !== 0 || !result.stdout.trim()) throw new Error('無法確認 Git core.hooksPath，已停止變更。');
  return result.stdout.trim();
}

function gitDir(opts) {
  return path.join(opts.root, ...(opts.project ? ['.git', 'hooks'] : ['.' + NAME, 'git-hooks']));
}

function gitTemplate(name, opts) {
  const template = readSource('templates/git-' + name);
  return managedContent(template.replace('__SAFEGUARD_HOOK_SCOPE__', opts.project ? 'project' : 'global'), '#');
}

function samePath(a, b) {
  return path.relative(path.resolve(a), path.resolve(b)) === '';
}

function gitRouting(opts) {
  const dir = gitDir(opts);
  if (opts.homeDir) return { active: true, current: '(isolated)' };
  if (opts.project && !fs.lstatSync(path.join(opts.root, '.git'), { throwIfNoEntry: false })?.isDirectory()) {
    return { active: false, current: '(missing .git directory)' };
  }
  const current = gitHooksPath(opts.root, !opts.project);
  if (!current) return { active: Boolean(opts.project), current: '' };
  if (!opts.project && !path.isAbsolute(current)) return { active: false, current };
  const resolved = path.resolve(opts.root, current);
  const globalDir = path.join(os.homedir(), '.' + NAME, 'git-hooks');
  const chained = opts.project && samePath(resolved, globalDir) && HOOK_NAMES.every((name) => {
    const shim = path.join(globalDir, name);
    return fs.existsSync(shim) && fs.readFileSync(shim, 'utf8') === gitTemplate(name, { project: false });
  });
  return { active: samePath(resolved, dir) || chained, current };
}

function planGit(plan, opts) {
  const { root, project, uninstall } = opts;
  const { current, active } = gitRouting(opts);
  if (project) {
    const repo = spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd: root, encoding: 'utf8', windowsHide: true });
    if (!fs.lstatSync(path.join(root, '.git'), { throwIfNoEntry: false })?.isDirectory() ||
        repo.status !== 0 || !samePath(fs.realpathSync(root), fs.realpathSync(repo.stdout.trim()))) {
      throw new Error('請在已初始化的 Git 主工作樹根目錄安裝或移除 --git-hook。');
    }
  }
  if (!active && !uninstall && (current || project)) {
    throw new Error('Git core.hooksPath 指向其他工具或舊版全域 Hook，保留原設定。請先確認串接方式或更新全域安裝。');
  }
  const dir = gitDir(opts);
  if (!uninstall) planScript(plan, root, path.join(dir, SCRIPT), false);
  for (const name of HOOK_NAMES) {
    const file = path.join(dir, name);
    const backup = file + '.pre-safeguard';
    const previous = plan.read(root, file);
    const saved = plan.read(root, backup);
    const ours = previous && isManaged(previous.data);
    if (uninstall) {
      if (!ours) {
        if (previous?.data.toString().includes('zack-ai-lab-safeguard managed ')) {
          throw new Error(`保留已修改的 Hook：${file}`);
        }
        continue;
      }
      if (project && saved) {
        plan.set(root, file, saved.data, saved.mode);
        plan.set(root, backup, null);
      } else {
        plan.set(root, file, null);
      }
      continue;
    }
    const edited = previous?.data.toString().includes('zack-ai-lab-safeguard managed ');
    if (!ours && (saved || (previous && (!project || edited)))) {
      throw new Error(`Hook 與既有檔案或備份衝突，已保留原件：${file}`);
    }
    if (previous && !ours) plan.set(root, backup, previous.data, previous.mode);
    plan.set(root, file, gitTemplate(name, opts), 0o755);
  }
  if (uninstall) planScript(plan, root, path.join(dir, SCRIPT), true);
  if (project || opts.homeDir || (uninstall ? !active : active)) return;
  return () => {
    if (gitHooksPath(root, true) !== current) throw new Error('Git core.hooksPath 已變更，停止安裝。');
    const args = uninstall ? ['--unset', 'core.hooksPath'] : ['core.hooksPath', toPosix(dir)];
    const result = spawnSync('git', ['config', '--global', ...args], { stdio: 'ignore', windowsHide: true });
    if (result.status !== 0) throw new Error('無法更新全域 Git core.hooksPath。');
  };
}

function printStatus(opts) {
  const { root } = opts;
  const expected = managedContent(readSource('hooks/' + SCRIPT));
  function scriptStatus(file) {
    if (!fs.existsSync(file)) return { version: 'missing' };
    const source = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
    const version = /^const SAFEGUARD_VERSION = '(v[\d.]+)'/m.exec(source)?.[1] || 'unknown';
    return { version, matches: source === expected, managed: isManaged(source) };
  }
  const stateFor = (script, found) => {
    if (script.managed && script.version !== SAFEGUARD_VERSION) return '[OUTDATED]';
    return found ? '[DRIFT]' : '[NOT INSTALLED]';
  };
  const report = (name, state, detail) => console.log(`${state.padEnd(16)} ${name.padEnd(12)} ${detail}`);
  console.log(`${NAME} ${SAFEGUARD_VERSION} 安裝狀態檢查（${root}）\n`);
  for (const platform of opts.platforms) {
    const { file, script } = pathsFor(opts, platform);
    const label = PLATFORMS[platform].label;
    try {
      const cfg = parseConfig(fs.existsSync(file) ? fs.readFileSync(file) : null, file);
      const key = platform === 'antigravity' ? NAME : 'hooks';
      const groups = groupsIn(cfg, key, file);
      const wanted = groupFor(opts, platform, script);
      const handler = wanted.hooks[0];
      const configured = groups.some((g) =>
        g?.matcher === wanted.matcher && Array.isArray(g.hooks) && g.hooks.some((h) =>
          h?.type === 'command' && h.command === handler.command && h.timeout === handler.timeout &&
          !h.async && h.commandWindows === handler.commandWindows && !h.if));
      const engine = scriptStatus(script);
      const active = configured && cfg[key]?.enabled !== false && !cfg.disableAllHooks && engine.matches;
      const found = fs.existsSync(script) || groups.some((g) => g.hooks.some((h) => h?.command?.includes?.(SCRIPT)));
      report(label, active ? '[INSTALLED]' : stateFor(engine, found), `script=${engine.version} config=${file}`);
    } catch {
      report(label, '[INVALID]', 'config=' + file);
    }
  }
  try {
    const dir = gitDir(opts);
    const { active, current } = gitRouting(opts);
    const script = path.join(dir, SCRIPT);
    const shims = HOOK_NAMES.map((name) => {
      const file = path.join(dir, name);
      const exists = fs.existsSync(file);
      const valid = exists && fs.readFileSync(file, 'utf8') === gitTemplate(name, opts) &&
        (process.platform === 'win32' || (fs.statSync(file).mode & 0o111) !== 0);
      return name + '=' + (valid ? 'ok' : exists ? 'other' : 'missing');
    });
    const engine = scriptStatus(script);
    const valid = active && engine.matches && shims.every((s) => s.endsWith('=ok'));
    const state = valid ? '[INSTALLED]' : stateFor(engine, fs.existsSync(script));
    report('Git Native', state, `script=${engine.version} ${shims.join(' ')} core.hooksPath=${current || '(default)'}`);
  } catch {
    report('Git Native', '[INVALID]', '請確認 Git 安裝、權限與 core.hooksPath。');
  }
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
  const opts = { platforms: ALL_PLATFORMS, auditLimit: 20 };
  const seen = new Set();
  for (let i = 0; i < argv.length; i++) {
    const [flag] = argv[i].split('=', 1);
    const inline = argv[i].includes('=');
    if (seen.has(flag)) throw new Error('請勿重複指定安裝參數。');
    seen.add(flag);
    if (inline && !['--project', '--home-dir', '--platforms'].includes(flag)) throw new Error('參數格式錯誤。');
    const value = () => {
      const arg = inline ? argv[i].slice(flag.length + 1) : argv[++i];
      if (!arg?.trim() || arg.startsWith('-')) throw new Error(`${flag} 缺少有效的值。`);
      return arg;
    };
    switch (flag) {
      case '--project': opts.project = path.resolve(value()); break;
      case '--global': opts.global = true; break;
      case '--home-dir': opts.homeDir = path.resolve(value()); break;
      case '--platforms': {
        const platforms = value().split(',').map((s) => s.trim().toLowerCase());
        if (!platforms.every((p) => ALL_PLATFORMS.includes(p))) {
          throw new Error(`平台清單無效，可選：${ALL_PLATFORMS.join(', ')}。`);
        }
        opts.platforms = [...new Set(platforms)];
        break;
      }
      case '--git-hook': opts.gitHook = true; break;
      case '--gitignore': opts.gitignore = true; break;
      case '--skip-verify': opts.skipVerify = true; break;
      case '--uninstall': opts.uninstall = true; break;
      case '--status': opts.status = true; break;
      case '--version': case '-v': opts.version = true; break;
      case '--help': case '-h': opts.help = true; break;
      case '--audit':
        opts.audit = true;
        if (/^\d+$/.test(argv[i + 1])) {
          opts.auditLimit = Number(argv[++i]);
          if (!Number.isSafeInteger(opts.auditLimit) || opts.auditLimit < 1) throw new Error('稽核筆數必須是正整數。');
        }
        break;
      default: throw new Error('不支援的參數，請執行 --help。');
    }
  }
  const readOnly = [opts.status, opts.audit, opts.version, opts.help].filter(Boolean).length;
  if ((opts.project && (opts.global || opts.homeDir || opts.audit)) ||
      (opts.gitignore && (!opts.project || opts.uninstall)) || readOnly > 1 ||
      (readOnly && (opts.uninstall || opts.gitHook || opts.gitignore || opts.skipVerify)) ||
      ((opts.version || opts.help) && argv.length !== 1)) {
    throw new Error('參數組合衝突，未變更任何檔案。請執行 --help。');
  }
  opts.root = opts.project || opts.homeDir || os.homedir();
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.version) return console.log(`${NAME} ${SAFEGUARD_VERSION}`);
  if (opts.status) return printStatus(opts);
  if (opts.audit) return printAudit(opts.homeDir, opts.auditLimit);
  if (opts.help || (!opts.project && !opts.global)) {
    console.log([
      `${NAME} ${SAFEGUARD_VERSION} 跨平台安裝／管理工具（Windows / macOS / Linux）`,
      '  node scripts/install.mjs --global [--platforms=antigravity,claude,codex,grok] [--git-hook] [--uninstall]',
      '  node scripts/install.mjs --project <repoPath> [--platforms=...] [--gitignore] [--git-hook] [--uninstall]',
      '  node scripts/install.mjs --status [--project <repoPath> | --home-dir <dir>]',
      '  node scripts/install.mjs --audit [N] [--home-dir <dir>]',
      '  node scripts/install.mjs --version',
      '  --home-dir <dir> 隔離全域安裝檔案，略過 Git 全域設定。--skip-verify 略過原始碼測試。',
    ].join('\n'));
    if (!opts.help) process.exitCode = 1;
    return;
  }
  if (opts.project && !fs.statSync(opts.root, { throwIfNoEntry: false })?.isDirectory()) {
    throw new Error('請指定已存在的專案根目錄。');
  }
  const plan = new InstallPlan();
  for (const platform of opts.platforms) {
    const paths = pathsFor(opts, platform);
    if (!opts.uninstall) planScript(plan, paths.base, paths.script, false);
    updateConfig(plan, opts, platform, paths);
    if (opts.uninstall) planScript(plan, paths.base, paths.script, true);
  }
  if (opts.gitignore) planIgnore(plan, opts.root);
  const finalize = opts.gitHook ? planGit(plan, opts) : undefined;
  if (!opts.uninstall && !opts.skipVerify && fs.existsSync(VERIFY_SCRIPT)) {
    console.log('正在執行安裝前自動化驗證測試...');
    const result = spawnSync(process.execPath, [VERIFY_SCRIPT], { stdio: 'inherit', windowsHide: true });
    if (result.status !== 0) throw new Error('驗證失敗，未變更任何安裝檔案。');
  }
  plan.apply(finalize);
  for (const platform of opts.platforms) {
    const file = pathsFor(opts, platform).file;
    console.log(`[OK] ${PLATFORMS[platform].label} 已${opts.uninstall ? '解除安裝' : '安裝'}：${file}`);
  }
  if (opts.gitHook) console.log(`[OK] Git pre-commit / pre-push：${gitDir(opts)}`);
  if (opts.gitignore) console.log('[OK] 已檢查並補齊 .gitignore。');
  if (opts.homeDir) console.log('[INFO] 隔離模式未修改 Git 全域設定。');
  if (!opts.uninstall && opts.platforms.includes('codex')) console.log('[INFO] 請於 Codex 執行 /hooks 檢查並信任新版設定。');
}

try {
  main();
} catch (err) {
  console.error(`[ERROR] ${err?.message || err}`);
  process.exit(1);
}
