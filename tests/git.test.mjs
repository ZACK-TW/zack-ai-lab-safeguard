import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fixture, git, hook, ok, repo, run, shell, synthetic } from './fixtures.mjs';

const write = (dir, file, content) => {
  fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  fs.writeFileSync(path.join(dir, file), content);
};
const preCommit = (dir, env) => run(dir, process.execPath, [hook, '--git-pre-commit'], '', env);
const prePush = (dir, input) => run(dir, process.execPath, [hook, '--git-pre-push'], input);
const update = (oid, base = '0'.repeat(oid.length)) =>
  `refs/heads/main ${oid} refs/heads/main ${base}\n`;
const commit = (dir, message) => {
  git(dir, 'add', '-A');
  git(dir, 'commit', '-m', message);
  return git(dir, 'rev-parse', 'HEAD');
};

test('add scans all selected paths, including directories, ignored forced files and a late untracked file', (t) => {
  const dir = repo(t);
  for (let i = 0; i < 47; i++) write(dir, 'a' + i, 'ok');
  write(dir, 'z folder/bad.js', 'x'.repeat(530000) + '\n' + synthetic);
  assert.equal(shell(dir, 'git add .'), 'deny');
  assert.equal(shell(dir, 'git add "z folder"'), 'deny');
  assert.equal(shell(dir, 'git add -- "z folder/*.js"'), 'deny');
  assert.equal(shell(dir, 'git add a0'), 'allow');
  assert.equal(shell(dir, 'git add -u'), 'allow');
  write(dir, '.gitignore', 'z folder/\n');
  assert.equal(shell(dir, 'git add .'), 'allow');
  assert.equal(shell(dir, 'git add -f "z folder"'), 'deny');
});

test('git -C, explicit paths and subdirectory staging use the effective repository and selection', (t) => {
  const dir = repo(t);
  write(dir, 'docs/ok', 'ok');
  write(dir, 'docs/secret', 'clean');
  commit(dir, 'init');
  write(dir, 'docs/secret', synthetic);
  write(dir, 'unrelated/.env', 'value');
  assert.equal(shell(dir, 'git -C docs commit -m notes -- secret'), 'deny');
  assert.equal(shell(dir, 'git -C docs -C .. add docs'), 'deny');
  assert.equal(shell(dir, 'git -C docs add ok'), 'allow');
  assert.equal(shell(dir, 'git commit -am notes'), 'deny');
  assert.equal(shell(dir, 'git commit -m notes docs/ok'), 'allow');
  assert.equal(shell(dir, ['git', '-c', 'color.ui=always', 'add', 'docs']), 'deny');
  assert.equal(shell(dir, 'git add --pathspec-from-file=paths.txt'), 'deny');
  assert.equal(shell(dir, 'git add .', { workdir: path.join(dir, 'docs') }), 'deny');
  assert.equal(shell(dir, 'git add .', { workdir: path.join(dir, 'unrelated') }), 'deny');
  write(dir, 'docs/secret', 'safe instead');
  assert.equal(shell(dir, 'git -C docs add .'), 'allow');
  assert.equal(shell(dir, 'git -C docs add -A'), 'deny');
});

test('native pre-commit sees the index, even with binary attributes, forced colour and a different worktree', (t) => {
  const dir = repo(t);
  git(dir, 'config', 'color.ui', 'always');
  write(dir, '.gitattributes', '*.js -diff\n');
  write(dir, '中文 路徑/config.js', '++ ' + synthetic);
  git(dir, 'add', '.');
  write(dir, '中文 路徑/config.js', 'safe');
  const blocked = preCommit(dir);
  assert.equal(blocked.status, 1);
  assert.match(blocked.stderr, /GitHub Personal Access Token/);
  assert.ok(!blocked.stderr.includes(synthetic));
  git(dir, 'add', '.');
  write(dir, '中文 路徑/config.js', synthetic);
  ok(preCommit(dir));
  assert.equal(shell(dir, 'git commit -m clean'), 'allow');
  assert.equal(shell(dir, 'git commit -am all'), 'deny');
});

test('UTF-16, chunk boundaries, large text and alternate indexes receive the same inspection', (t) => {
  const dir = repo(t);
  const env = { GIT_INDEX_FILE: path.join(dir, '.git', 'other-index') };
  for (const body of [
    Buffer.from('\ufeff' + synthetic, 'utf16le'),
    Buffer.from(synthetic, 'utf16le').swap16(),
    'x'.repeat(65525) + '\n' + synthetic,
    'x'.repeat(2 * 1024 * 1024) + '\n' + synthetic,
  ]) {
    write(dir, 'config.txt', body);
    ok(run(dir, 'git', ['add', 'config.txt'], '', env));
    assert.equal(preCommit(dir, env).status, 1);
    ok(preCommit(dir));
  }
});

test('failed Git probes, bad update records and mixed valid/invalid stdin fail closed', (t) => {
  const empty = fixture(t);
  assert.equal(preCommit(empty).status, 1);
  assert.equal(prePush(empty, '').status, 1);
  assert.equal(shell(empty, 'git add .'), 'deny');
  const dir = repo(t);
  write(dir, 'ok', 'first');
  const oid = commit(dir, 'init');
  ok(prePush(dir, update(oid)));
  ok(prePush(dir, `(delete) ${'0'.repeat(oid.length)} refs/heads/old ${oid}\n`));
  for (const bad of [
    'bad line', update(oid) + 'truncated', update(oid).trim() + ' extra',
    update('not-an-oid'), update(oid, '0'), update('f'.repeat(oid.length)), '   \n',
  ]) assert.equal(prePush(dir, bad).status, 1);
});

test('a new destination must not be considered clean merely because another remote has the commit', (t) => {
  const dir = repo(t);
  write(dir, 'old', synthetic);
  const bad = commit(dir, 'initial state');
  git(dir, 'update-ref', 'refs/remotes/other/main', bad);
  write(dir, 'old', 'fixed');
  const clean = commit(dir, 'cleanup');
  assert.equal(prePush(dir, update(clean)).status, 1);
  ok(prePush(dir, update(clean, bad)));
  assert.equal(prePush(dir, update(clean, bad) + update(bad)).status, 1);
  assert.equal(shell(dir, 'git push origin main'), 'deny');
  write(dir, 'staged-only', synthetic);
  git(dir, 'add', 'staged-only');
  ok(prePush(dir, update(clean, bad)));
});

test('push checks merge resolutions and commit messages even if the final tree looks clean', (t) => {
  const dir = repo(t);
  write(dir, 'base', 'base');
  const base = commit(dir, 'base');
  git(dir, 'checkout', '-b', 'side');
  write(dir, 'side', 'side');
  commit(dir, 'side work');
  git(dir, 'checkout', 'main');
  write(dir, 'main', 'main');
  commit(dir, 'main work');
  git(dir, 'merge', '--no-commit', 'side');
  write(dir, 'merge.txt', synthetic);
  const merge = commit(dir, 'resolution');
  write(dir, 'merge.txt', 'clean');
  const final = commit(dir, 'sanitise');
  assert.equal(prePush(dir, update(final, base)).status, 1);
  ok(prePush(dir, update(final, merge)));
  write(dir, 'main', 'change');
  const message = commit(dir, 'note ' + synthetic);
  assert.equal(prePush(dir, update(message, final)).status, 1);
});

test('deletion-only changes and unrelated updates can proceed without uploading the removed file', (t) => {
  const dir = repo(t);
  write(dir, '私密/.env', 'old');
  const first = commit(dir, 'init');
  git(dir, 'rm', '私密/.env');
  ok(preCommit(dir));
  git(dir, 'commit', '-m', 'cleanup');
  ok(prePush(dir, update(git(dir, 'rev-parse', 'HEAD'), first)));
});

test('a staged symlink is inspected without opening its target or needing OS link permissions', (t) => {
  const dir = repo(t);
  for (const [target, expected] of [['../.env', 1], ['../README.md', 0]]) {
    const blob = ok(run(dir, 'git', ['hash-object', '-w', '--stdin'], target)).trim();
    git(dir, 'update-index', '--add', '--cacheinfo', `120000,${blob},alias`);
    assert.equal(preCommit(dir).status, expected);
  }
});

test('pre-push checks annotated tag messages, accepts no-op native input and supports SHA-256', (t) => {
  const dir = fixture(t);
  git(dir, 'init', '-b', 'main', '--object-format=sha256');
  git(dir, 'config', 'user.name', 'Test');
  git(dir, 'config', 'user.email', 'test@example.com');
  write(dir, 'clean', 'ok');
  const first = commit(dir, 'initial');
  assert.equal(first.length, 64);
  ok(prePush(dir, update(first)));
  git(dir, 'tag', '-a', 'local-tag', '-m', 'test ' + synthetic);
  const tagged = prePush(dir, update(git(dir, 'rev-parse', 'local-tag')));
  assert.equal(tagged.status, 1);
  assert.match(tagged.stderr, /annotated tag/);
  write(dir, 'secret', synthetic);
  const bad = commit(dir, 'changes');
  assert.equal(prePush(dir, update(bad, first)).status, 1);
  ok(run(dir, process.execPath, [hook, '--git-pre-push', '--from-git']));
});
