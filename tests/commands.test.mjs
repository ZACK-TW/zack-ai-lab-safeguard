import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { decision, fixture, repo, shell, synthetic } from './fixtures.mjs';

// These are inert hook payloads. No shell string below is executed.
test('command paths, redirects with spaces and native write tools use the same file policy', (t) => {
  const dir = fixture(t);
  for (const command of [
    '/bin/cat .env', 'Get-Content -LiteralPath .git-credentials', 'cat ~/.aws/credentials',
    'echo value > "folder with spaces/.env"', 'echo ok | tee .codex/hooks.json',
    'Copy-Item sample .agents/hooks.json', 'cp file .git/hooks/pre-commit',
    'Remove-Item .env', 'git status & Get-Content .env', 'rg --glob=.env TOKEN',
    'rg --hidden --glob="*.js" TOKEN', 'docker compose --env-file .env up',
    'Set-Content -LiteralPath .git/config -Value "hooksPath = hooks"',
  ]) assert.equal(shell(dir, command), 'deny', command);
  for (const command of [
    'cat .env.sample', 'Get-Content "folder with spaces/README.md"', 'echo ok | tee report.txt',
    'Copy-Item .env.example docs/example.txt', 'rg --glob="*.ts" TOKEN', 'npm test 2>&1',
    'echo "a & b"', 'git check-ignore .env', 'Test-Path -LiteralPath .env',
  ]) assert.equal(shell(dir, command), 'allow', command);
});

test('search does not miss late entries, deeper secrets or unsafe alternatives in a code filter', (t) => {
  const dir = fixture(t);
  for (let i = 0; i < 75; i++) fs.writeFileSync(path.join(dir, 'a' + i), 'ok');
  fs.mkdirSync(path.join(dir, 'z', 'sub', 'config'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'z', 'sub', 'config', '.env'), 'value');
  const grep = (input) => decision({ cwd: dir, tool_name: 'Grep', tool_input: { pattern: 'TOKEN', ...input } });
  assert.equal(grep({}), 'deny');
  assert.equal(grep({ glob: '*.{ts,json}' }), 'deny');
  assert.equal(grep({ glob: '*.{ts,js}' }), 'allow');
  assert.equal(grep({ includes: ['*.js', '*.env'] }), 'deny');
  assert.equal(grep({ pattern: '.env' }), 'allow');
  assert.equal(grep({ flags: ['-n', '--hidden'] }), 'deny');
  assert.equal(shell(dir, 'grep -r text .'), 'deny');
  assert.equal(shell(dir, 'grep -r --exclude=".env*" text .'), 'allow');
  const alternatives = Array.from({ length: 25 }, (_, i) => 'a' + i);
  assert.equal(shell(dir, 'cat {' + alternatives.join(',') + ',.env}'), 'deny');
  assert.equal(shell(dir, 'cat {{docs,src}/file,{.env,README.md}}'), 'deny');
});

test('custom Codex home, mutations through links and alternate working directories are protected', (t) => {
  const dir = fixture(t);
  const home = path.join(dir, 'codex config');
  fs.mkdirSync(home);
  fs.symlinkSync(home, path.join(dir, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
  const env = { CODEX_HOME: home };
  const check = (command) => decision({ cwd: dir, tool_name: 'PowerShell', tool_input: { command } }, { env });
  assert.equal(check('Set-Content "codex config/hooks.json" "{}"'), 'deny');
  assert.equal(check('echo {} > link/hooks.json'), 'deny');
  assert.equal(check('Get-Content "codex config/hooks.json"'), 'allow');
  assert.equal(check('echo {} > link/README.md'), 'allow');
  assert.equal(shell(dir, 'Remove-Item ~/.zack-ai-lab-safeguard/audit.jsonl'), 'deny');
});

test('Git option parsing distinguishes messages, settings reads and changes', (t) => {
  const dir = repo(t);
  for (const command of [
    'git config core.hooksPath', 'git config get core.hooksPath', 'git config --get-all core.hooksPath',
    'git commit -mnotes', 'git commit -m "--no-verify"', 'git commit -m "check A & B"',
    'git -c color.ui=false commit -m clean',
  ]) assert.equal(shell(dir, command), 'allow', command);
  for (const command of [
    'git config set core.hooksPath hooks', 'git config --unset core.hooksPath',
    'git commit -nm notes', 'git commit -F .env', 'git commit -m "' + synthetic + '"',
    'git -c core.hooksPath=other commit -m clean',
    'git -c core.hooksPath=/dev/null status',
    'git --git-dir .git commit --no-verify -m x',
    'git --work-tree . commit --no-verify -m x',
    'git --config-env=core.hooksPath=X commit -m x',
    "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/dev/null'\" git commit -m x",
    'GIT_CONFIG_GLOBAL=/dev/null git commit -m x',
    'git commit --no-ver -m x',
    'git push --no-ver',
    'git commit -F missing-message-file.txt',
  ]) assert.equal(shell(dir, command), 'deny', command);
});

test('wrapper unwrapping, glob obfuscation, inline self-protection and search refinements', (t) => {
  const dir = fixture(t);
  fs.writeFileSync(path.join(dir, '.env'), 'KEY=1');
  for (const command of [
    'FOO=1 git commit --no-verify -m x',
    'env NODE_ENV=prod git push --no-verify',
    'env FOO=1',
    'env bash -c "cat .env"',
    'command rm ~/.claude/settings.json',
    'LANG=C grep -r TOKEN .',
    'grep -r --include="*.env" TOKEN .',
    'Clear-Content ~/.claude/settings.json',
    'ln -sf /dev/null ~/.claude/settings.json',
    'dd if=/dev/null of=.claude/settings.json',
    'rm -rf .claude/hooks',
    'rm -rf .git/hooks',
    'rm -rf ~/.zack-ai-lab-safeguard',
    'Set-Content -Path:~/.claude/settings.json "{}"',
    'node -e "require(\'fs\').writeFileSync(\'.claude/settings.json\', \'{}\')"',
    'Get-Content -LiteralPath:.env',
    'cat .?nv',
    'cat .??v',
    'cat .[a-z]nv',
    'cat [.-/]env',
    'cat id_rs?',
    'cat id_ed2551?',
    'Get-ChildItem -Force | Get-Content',
  ]) assert.equal(shell(dir, command), 'deny', command);

  for (const command of [
    'env NODE_ENV=production npm run build',
    'grep -r --include="*.ts" TOKEN .',
    'node -e "console.log(require(\'fs\').readFileSync(\'.claude/settings.json\', \'utf8\'))"',
    'cat .eslintrc*',
  ]) assert.equal(shell(dir, command), 'allow', command);

  const grep = (input) => decision({ cwd: dir, tool_name: 'Grep', tool_input: { pattern: 'TOKEN', ...input } });
  assert.equal(grep({ glob: '*.ps1' }), 'allow');
  assert.equal(grep({ type: 'ts' }), 'allow');
  assert.equal(grep({ type: 'json' }), 'deny');
});
