import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fixture, git, installer, ok, repo, root, run, synthetic } from './fixtures.mjs';
import { InstallPlan } from '../scripts/install-files.mjs';

const name = 'zack-ai-lab-safeguard';
const read = (file) => fs.readFileSync(file, 'utf8');
const json = (file) => JSON.parse(read(file));
const install = (dir, ...args) => run(dir, process.execPath, [installer, '--project', dir, '--skip-verify', ...args]);
const save = (file, content, mode = 0o600) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, { mode });
};

test('upgrades and removal preserve sibling commands, groups, properties and Grok settings', (t) => {
  const dir = fixture(t);
  const configs = ['.claude/settings.json', '.codex/hooks.json', '.grok/hooks/' + name + '.json'];
  const sibling = { type: 'command', command: 'echo keep-' + name + '.mjs' };
  const group = { matcher: 'Read', hooks: [sibling], custom: 42 };
  const previous = { custom: true, hooks: { PreToolUse: [group], Stop: [] } };
  for (const file of configs) save(path.join(dir, file), JSON.stringify(previous));
  ok(install(dir));
  for (const file of configs) {
    const cfg = json(path.join(dir, file));
    assert.deepEqual(cfg.hooks.PreToolUse[0], group);
    cfg.hooks.PreToolUse[1].hooks.push({ type: 'command', command: 'echo neighbour' });
    save(path.join(dir, file), JSON.stringify(cfg));
  }
  ok(install(dir));
  const before = configs.map((file) => read(path.join(dir, file)));
  ok(install(dir));
  assert.deepEqual(configs.map((file) => read(path.join(dir, file))), before);
  ok(install(dir, '--uninstall'));
  ok(install(dir, '--uninstall'));
  for (const file of configs) {
    const cfg = json(path.join(dir, file));
    assert.equal(cfg.custom, true);
    assert.deepEqual(cfg.hooks.Stop, []);
    assert.deepEqual(cfg.hooks.PreToolUse[0], group);
    assert.deepEqual(cfg.hooks.PreToolUse[1].hooks, [{ type: 'command', command: 'echo neighbour' }]);
    assert.equal(cfg.hooks.PreToolUse.length, 2);
  }
});

test('Antigravity keeps unrelated events and groups inside the same namespace', (t) => {
  const dir = fixture(t);
  const file = path.join(dir, '.agents', 'hooks.json');
  const custom = { matcher: 'run_command', hooks: [{ type: 'command', command: 'echo third-party' }] };
  const previous = { [name]: { enabled: true, PreToolUse: [custom], Stop: [] }, other: { enabled: false } };
  save(file, JSON.stringify(previous));
  ok(install(dir, '--platforms=antigravity'));
  assert.equal(json(file)[name].PreToolUse.length, 2);
  ok(install(dir, '--platforms=antigravity', '--uninstall'));
  assert.deepEqual(json(file), previous);
});

test('malformed config stops install and uninstall before changes, without echoing its contents', (t) => {
  const dir = fixture(t);
  const file = path.join(dir, '.codex', 'hooks.json');
  for (const bad of [synthetic + ' something', 'null', '[]', '{"hooks":[]}', '{"hooks":{"PreToolUse":{}}}']) {
    save(file, bad);
    const result = install(dir);
    assert.notEqual(result.status, 0);
    assert.ok(!result.stderr.includes(synthetic));
    assert.equal(read(file), bad);
    assert.ok(!fs.existsSync(path.join(dir, '.agents')));
    assert.ok(!fs.existsSync(path.join(dir, '.codex', 'hooks')));
  }
  save(file, '{}');
  ok(install(dir));
  save(file, 'broken');
  assert.notEqual(install(dir, '--uninstall').status, 0);
  assert.ok(json(path.join(dir, '.agents', 'hooks.json'))[name]);
});

test('unknown flags, missing values and conflicting scopes do not trigger a write', (t) => {
  const dir = fixture(t);
  for (const args of [
    ['--project', dir, '--uninstal'], ['--project', dir, '--platforms='],
    ['--project', dir, '--global', '--home-dir', dir], ['--global', '--home-dir', dir, '--gitignore'],
    ['--project', dir, '--uninstall', '--status'], ['--project', dir, '--home-dir', ''],
    ['--project', dir, '--platforms', '--git-hook'], ['--project', dir, '--project', dir],
  ]) {
    assert.notEqual(run(dir, process.execPath, [installer, '--skip-verify', ...args]).status, 0);
  }
  assert.deepEqual(fs.readdirSync(dir), []);
});

test('gitignore fills missing rules, preserves local lines and stays stable on repeat', (t) => {
  const dir = repo(t);
  const file = path.join(dir, '.gitignore');
  const original = '# local\r\n.env\r\nlocal-data/';
  save(file, original);
  ok(install(dir, '--gitignore'));
  const first = read(file);
  assert.ok(first.startsWith(original));
  assert.equal(first.split(/\r?\n/).filter((line) => line === '.env').length, 1);
  ok(install(dir, '--gitignore'));
  assert.equal(read(file), first);
  for (const target of ['.env.local', 'a.pem', 'keys/.netrc', 'keys/.pypirc', '.aws/credentials', 'local-data/a']) {
    assert.equal(run(dir, 'git', ['check-ignore', '-q', '--', target]).status, 0, target);
  }
  assert.equal(run(dir, 'git', ['check-ignore', '-q', '--', '.env.example']).status, 1);
});

test('a directory link inside a project cannot redirect installer writes', (t) => {
  const dir = fixture(t);
  const other = fixture(t);
  fs.symlinkSync(other, path.join(dir, '.claude'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.notEqual(install(dir).status, 0);
  assert.deepEqual(fs.readdirSync(other), []);
  assert.ok(!fs.existsSync(path.join(dir, '.agents')));
});

test('foreign or locally edited scripts and backup collisions are never overwritten', (t) => {
  const dir = repo(t);
  const script = path.join(dir, '.claude', 'hooks', name + '.mjs');
  save(script, '// foreign file');
  assert.notEqual(install(dir).status, 0);
  assert.equal(read(script), '// foreign file');
  assert.notEqual(install(dir, '--uninstall').status, 0);
  assert.equal(read(script), '// foreign file');
  const pre = path.join(dir, '.git', 'hooks', 'pre-commit');
  save(pre, '#!/bin/sh\n# ' + name + '\necho custom\n', 0o755);
  save(pre + '.pre-safeguard', 'older backup');
  assert.notEqual(install(dir, '--platforms=codex', '--git-hook').status, 0);
  assert.equal(read(pre + '.pre-safeguard'), 'older backup');
  assert.ok(read(pre).includes('echo custom'));
  assert.ok(!fs.existsSync(path.join(dir, '.codex')));
});

test('an existing custom core.hooksPath is reported without installing inactive project hooks', (t) => {
  const dir = repo(t);
  git(dir, 'config', 'core.hooksPath', '.custom');
  const result = install(dir, '--git-hook');
  assert.notEqual(result.status, 0);
  assert.ok(result.stderr.includes('core.hooksPath'));
  assert.equal(git(dir, 'config', 'core.hooksPath'), '.custom');
  assert.ok(!fs.existsSync(path.join(dir, '.git', 'hooks', 'pre-commit')));
});

test('project status is read-only, detects drift and validates template matchers and timeouts', (t) => {
  const dir = repo(t);
  const status = () => ok(run(dir, process.execPath, [installer, '--status', '--project', dir]));
  assert.ok(!status().includes('[INSTALLED]'));
  assert.ok(!fs.existsSync(path.join(dir, '.agents')));
  ok(install(dir, '--git-hook'));
  assert.equal(status().match(/\[INSTALLED\]/g)?.length, 5);
  for (const [file, template] of [
    ['.claude/settings.json', 'claude-settings.json'],
    ['.codex/hooks.json', 'codex-hooks.json'],
    ['.grok/hooks/' + name + '.json', 'grok-hook.json'],
  ]) {
    const actual = json(path.join(dir, file)).hooks.PreToolUse[0];
    const expected = json(path.join(root, 'templates', template)).hooks.PreToolUse[0];
    assert.equal(actual.matcher, expected.matcher);
    assert.equal(actual.hooks[0].timeout, 15);
    assert.equal(actual.hooks[0].command, expected.hooks[0].command);
  }
  const script = path.join(dir, '.codex', 'hooks', name + '.mjs');
  fs.appendFileSync(script, '\n// local changes');
  assert.ok(status().includes('[DRIFT]'));
  assert.notEqual(install(dir, '--git-hook').status, 0);
  assert.ok(read(script).endsWith('// local changes'));
});

test('late failures restore original files and leave concurrent edits intact', (t) => {
  const dir = fixture(t);
  const first = path.join(dir, 'first');
  const second = path.join(dir, 'second');
  save(first, 'original');
  const plan = new InstallPlan();
  plan.set(dir, first, 'updated');
  plan.set(dir, second, 'added');
  assert.throws(() => plan.apply(() => { throw new Error('late error'); }), /late error/);
  assert.equal(read(first), 'original');
  assert.ok(!fs.existsSync(second));
  save(second, 'concurrent edit');
  assert.throws(() => plan.apply(), /已變更/);
  assert.equal(read(first), 'original');
  assert.equal(read(second), 'concurrent edit');
});

test('project commands run from a nested directory, and Antigravity from its config folder', (t) => {
  const dir = repo(t);
  const sub = path.join(dir, 'nested');
  fs.mkdirSync(sub);
  ok(install(dir));
  const sh = process.platform === 'win32'
    ? path.resolve(git(dir, '--exec-path'), '../../../bin/sh.exe') : 'sh';
  const env = { CLAUDE_PROJECT_DIR: dir.replace(/\\/g, '/'), GROK_WORKSPACE_ROOT: dir.replace(/\\/g, '/') };
  for (const config of ['.claude/settings.json', '.codex/hooks.json', '.grok/hooks/' + name + '.json']) {
    const group = json(path.join(dir, config)).hooks.PreToolUse[0];
    const input = { tool_name: 'Read', tool_input: { file_path: '.env' }, cwd: sub };
    const out = ok(run(sub, sh, ['-c', group.hooks[0].command], JSON.stringify(input), env));
    assert.equal(JSON.parse(out).hookSpecificOutput.permissionDecision, 'deny');
  }
  const agent = path.join(dir, '.agents');
  const command = json(path.join(agent, 'hooks.json'))[name].PreToolUse[0].hooks[0].command;
  const input = { toolCall: { name: 'read_file', args: { Path: '.env' } }, cwd: sub };
  assert.equal(JSON.parse(ok(run(agent, sh, ['-c', command], JSON.stringify(input)))).decision, 'deny');
  if (process.platform === 'win32') {
    const { commandWindows } = json(path.join(dir, '.codex/hooks.json')).hooks.PreToolUse[0].hooks[0];
    const payload = { cwd: sub, tool_name: 'apply_patch', tool_input: { command: '*** Add File: .env\n+x' } };
    for (const [bin, args] of [['cmd.exe', ['/d', '/c']], ['powershell.exe', ['-NoProfile', '-NonInteractive', '-Command']]]) {
      const result = run(sub, bin, [...args, commandWindows], JSON.stringify(payload));
      assert.equal(JSON.parse(ok(result)).hookSpecificOutput.permissionDecision, 'deny', bin);
    }
  }
});

test('global and project shims preserve arguments, ref input, failure status and executable backups', (t) => {
  const dir = repo(t);
  const home = fixture(t);
  const env = {
    HOME: home, USERPROFILE: home, GIT_CONFIG_GLOBAL: path.join(home, '.gitconfig'),
    CODEX_HOME: path.join(home, 'custom-codex'), XDG_CONFIG_HOME: path.join(home, '.config'),
  };
  assert.equal(ok(run(dir, process.execPath, ['-p', 'require("node:os").homedir()'], '', env)).trim(), home);
  const setup = (...args) => run(dir, process.execPath, [installer, '--git-hook', '--skip-verify', ...args], '', env);
  const invoke = (...args) => run(dir, 'git', args, '', env);
  const pre = path.join(dir, '.git/hooks/pre-commit');
  const push = path.join(dir, '.git/hooks/pre-push');
  const preBody = '#!/bin/sh\n# zack-ai-lab-safeguard mentioned in a comment\necho ran >> visits\n';
  const pushBody = '#!/bin/sh\necho "$1 $2" >> args\ncat >> refs\nexit 7\n';
  save(pre, preBody, 0o755);
  save(push, pushBody, 0o755);
  ok(setup('--global'));
  assert.ok(fs.existsSync(path.join(env.CODEX_HOME, 'hooks.json')));
  assert.ok(ok(invoke('config', '--global', '--get', 'core.hooksPath')).includes(name));
  ok(setup('--project', dir));
  ok(setup('--project', dir));
  assert.equal(read(pre + '.pre-safeguard'), preBody);
  assert.equal(read(push + '.pre-safeguard'), pushBody);
  save(path.join(dir, 'ok'), 'safe');
  git(dir, 'add', 'ok');
  ok(invoke('commit', '-m', 'safe'));
  assert.equal(read(path.join(dir, 'visits')).trim(), 'ran');
  const oid = git(dir, 'rev-parse', 'HEAD');
  const updates = `refs/heads/main ${oid} refs/heads/main ${'0'.repeat(oid.length)}\n`;
  save(path.join(dir, 'updates'), updates);
  const result = invoke('hook', 'run', '--to-stdin=updates', 'pre-push', '--', 'origin', 'local-test');
  assert.notEqual(result.status, 0);
  assert.equal(read(path.join(dir, 'refs')), updates);
  assert.equal(read(path.join(dir, 'args')).trim(), 'origin local-test');
  ok(setup('--project', dir, '--uninstall'));
  assert.equal(read(pre), preBody);
  assert.equal(read(push), pushBody);
  assert.ok(!fs.existsSync(push + '.pre-safeguard'));
  ok(setup('--global', '--uninstall'));
  assert.equal(invoke('config', '--global', '--get', 'core.hooksPath').status, 1);
  assert.ok(!fs.existsSync(path.join(env.CODEX_HOME, 'hooks', name + '.mjs')));
});

test('a similar-looking third-party global hooksPath is never replaced or unset', (t) => {
  const dir = fixture(t);
  const config = path.join(dir, 'isolated.gitconfig');
  const env = { HOME: dir, USERPROFILE: dir, GIT_CONFIG_GLOBAL: config };
  assert.equal(ok(run(dir, process.execPath, ['-p', 'require("node:os").homedir()'], '', env)).trim(), dir);
  const foreign = '[core]\n hooksPath = /other/' + name + '-custom\n';
  save(config, foreign);
  const args = [installer, '--global', '--platforms=claude', '--git-hook', '--skip-verify'];
  assert.notEqual(run(dir, process.execPath, args, '', env).status, 0);
  assert.equal(read(config), foreign);
  ok(run(dir, process.execPath, [...args, '--uninstall'], '', env));
  assert.equal(read(config), foreign);
});

test('a local formatter changing the index is checked before commit completes', (t) => {
  const dir = repo(t);
  save(path.join(dir, '.git/hooks/pre-commit'), '#!/bin/sh\ngit add generated.js\n', 0o755);
  save(path.join(dir, 'ok'), 'safe');
  save(path.join(dir, 'generated.js'), synthetic);
  ok(install(dir, '--git-hook'));
  git(dir, 'add', 'ok');
  const result = run(dir, 'git', ['commit', '-m', 'attempt']);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /GitHub Personal Access Token/);
  assert.ok(!result.stderr.includes(synthetic));
});
