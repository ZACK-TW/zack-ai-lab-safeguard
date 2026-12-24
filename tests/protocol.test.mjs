import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { decision, fixture, hook, installer, ok, root, run, shell, synthetic } from './fixtures.mjs';

const patch = (command) => decision({ tool_name: 'apply_patch', tool_input: { command } });

test('Codex command field handles additions, moves, write protection and clean edits', () => {
  for (const body of [
    '*** Add File: .env\n+X=1',
    '*** Update File: config\n*** Move to: .env.local\n@@\n+X=1',
    '*** Update File: docs\n*** Move to: .codex/hooks.json\n@@\n+{}',
    '*** Update File: .git/config\n@@\n+ hooksPath = hooks',
    '*** Update File: config.js\n@@\n+++' + synthetic,
    '*** Update File: config.js\n@@\n+const token = "' + synthetic + '"',
  ]) {
    assert.equal(patch('*** Begin Patch\n' + body + '\n*** End Patch'), 'deny');
  }
  assert.equal(patch('*** Begin Patch\n*** Update File: a.txt\n@@\n-' + synthetic + '\n+clean\n*** End Patch'), 'allow');
});

test('unified diffs inspect both paths, timestamps, renames and actual added lines', () => {
  assert.equal(patch('--- a/.env\n+++ /dev/null\n@@ -1 +0,0 @@\n-x'), 'deny');
  assert.equal(patch('--- /dev/null\n+++ b/.env\t2026-12-24\n@@ -0,0 +1 @@\n+x'), 'deny');
  assert.equal(patch('diff --git a/a b/.env\nrename from a\nrename to .env'), 'deny');
  assert.equal(patch('--- a/ok\n+++ b/ok\n@@ -1 +1 @@\n-x\n+++ ' + synthetic), 'deny');
  assert.equal(patch('--- a/ok\n+++ b/ok\n@@ -1 +1 @@\n-x\n+++ fine'), 'allow');
  assert.equal(patch('--- a/ok\n+++ b/ok\n@@ -1 +1 @@\n--- old\n+++ ' + synthetic), 'deny');
  assert.equal(patch('diff --git a/.env b/.env\nGIT binary patch\nliteral 0'), 'deny');
  assert.equal(patch('diff --git a/bin.dat b/bin.dat\nGIT binary patch\nliteral 0'), 'deny');
});

test('MultiEdit and Antigravity Edits cannot alter hooksPath in git config', () => {
  assert.equal(decision({
    tool_name: 'MultiEdit',
    tool_input: { file_path: '.gitconfig', edits: [{ old_string: 'hooksPath = /a', new_string: '' }] },
  }), 'deny');
  assert.equal(decision({
    toolCall: {
      name: 'edit_file',
      args: { Path: '.gitconfig', Edits: [{ Target: 'hooksPath = /a', Replacement: '' }] },
    },
  }), 'deny');
});

test('Grok internal names reach the same check as the public aliases', () => {
  const grok = (toolName, toolInput) => decision({ hookEventName: 'pre_tool_use', toolName, toolInput });
  assert.equal(grok('run_terminal_cmd', { command: 'cat .env' }), 'deny');
  assert.equal(grok('run_terminal_cmd', { command: 'npm test' }), 'allow');
  assert.equal(grok('search_replace', { file_path: 'app.js', new_string: synthetic }), 'deny');
  assert.equal(grok('search_replace', { file_path: 'app.js', new_string: '' }), 'allow');
  assert.equal(grok('read_file', { target_file: '.env' }), 'deny');
  assert.equal(grok('read_file', { target_file: 'notes.md' }), 'allow');
});

test('missing, malformed or truncated protected calls fail closed', () => {
  for (const data of [
    { tool_name: 'Read', tool_input: {} },
    { tool_name: 'Write', tool_input: { file_path: 'safe', content: 123 } },
    { tool_name: 'Bash', tool_input: { command: ['sh', null] } },
    { tool_name: 'Bash', tool_input: { command: '  ' } },
    { tool_name: 'apply_patch', tool_input: { input: 'unrecognised' } },
    { tool_name: 'Glob', tool_input: {} },
    { tool_name: 'Read', toolInputTruncated: true, tool_input: { file_path: 'notes' } },
    { toolCall: { name: '' } },
    { toolCall: { name: 'edit_file', args: { Path: 'a' } } },
    { toolCall: { name: 'run_command', args: {} } },
  ]) assert.equal(decision(data), 'deny');
});

test('Antigravity replacement fields and safe empty replacements', () => {
  const edit = (args) => decision({ toolCall: { name: 'replace_file_content', args } });
  assert.equal(edit({ TargetFile: 'app.js', ReplacementContent: synthetic }), 'deny');
  assert.equal(edit({ TargetFile: 'app.js', ReplacementContent: '' }), 'allow');
  assert.equal(decision({ toolCall: { name: 'edit_file', args: { Path: 'app.js', Replacement: 'clean' } } }), 'allow');
});

test('sensitive suffixes cannot become templates through an intermediate component', () => {
  for (const file of ['.env.sample.local', '.env.example.production', 'backup.env', 'secret.key', '.netrc']) {
    assert.equal(decision({ tool_name: 'Read', tool_input: { file_path: file } }), 'deny', file);
  }
  for (const file of ['.env.example', '.env.sample', '.env.template', '.env.dist', 'id_ed25519.pub']) {
    assert.equal(decision({ tool_name: 'Read', tool_input: { file_path: file } }), 'allow', file);
  }
});

test('directory links and tool working directories resolve to protected installation paths', (t) => {
  const dir = fixture(t);
  const sub = path.join(dir, 'sub');
  const config = path.join(dir, '.codex');
  fs.mkdirSync(config);
  fs.mkdirSync(sub);
  fs.symlinkSync(config, path.join(sub, 'alias'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.equal(shell(dir, 'echo ok > alias/hooks.json', { workdir: sub }), 'deny');
  assert.equal(decision({ cwd: sub, tool_name: 'Write', tool_input: { file_path: 'alias/hooks.json', content: '{}' } }), 'deny');
  assert.equal(decision({ cwd: sub, tool_name: 'apply_patch', tool_input: { command: '*** Add File: alias/hooks.json\n+{}' } }), 'deny');
  assert.equal(shell(sub, 'echo ok > alias/notes.md'), 'allow');
});

test('invalid JSON and sensitive path components never enter audit log or rejection output', (t) => {
  const dir = fixture(t);
  const env = { SAFEGUARD_NO_AUDIT: '0', SAFEGUARD_HOME_DIR: dir };
  for (const input of [
    synthetic + ' {broken',
    JSON.stringify({ tool_name: 'Read', tool_input: { file_path: '.env.' + synthetic } }),
    JSON.stringify({ tool_name: 'Write', tool_input: { file_path: 'config', content: synthetic } }),
  ]) {
    const result = ok(run(root, process.execPath, [hook], input, env));
    assert.ok(!result.includes(synthetic));
    assert.ok(!result.includes(synthetic.slice(-4)));
  }
  const log = fs.readFileSync(path.join(dir, '.zack-ai-lab-safeguard', 'audit.jsonl'), 'utf8');
  assert.equal(log.trim().split('\n').length, 3);
  assert.ok(!log.includes(synthetic));
  assert.ok(!log.includes('broken'));
});

test('audit rotation, disabled logging and viewer redaction of old or corrupt entries', (t) => {
  const dir = fixture(t);
  const file = path.join(dir, '.zack-ai-lab-safeguard', 'audit.jsonl');
  const env = { SAFEGUARD_HOME_DIR: dir, SAFEGUARD_NO_AUDIT: '0' };
  const payload = { tool_name: 'Read', tool_input: { file_path: '.env' } };
  assert.equal(decision(payload, { env: { ...env, SAFEGUARD_AUDIT: '0' } }), 'deny');
  assert.ok(!fs.existsSync(file));
  fs.mkdirSync(path.dirname(file));
  fs.writeFileSync(file, ' '.repeat(1024 * 1024));
  assert.equal(decision(payload, { env }), 'deny');
  assert.equal(fs.statSync(file + '.1').size, 1024 * 1024);
  const old = { ts: new Date().toISOString(), protocol: 'standard', tool: 'read', reason: synthetic };
  fs.appendFileSync(file, JSON.stringify(old) + '\n' + synthetic + '\n');
  const out = ok(run(dir, process.execPath, [installer, '--audit', '--home-dir', dir]));
  assert.ok(out.includes('sensitive-file-or-command'));
  assert.ok(!out.includes(synthetic));
});
