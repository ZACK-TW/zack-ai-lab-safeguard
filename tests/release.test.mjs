import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { hook, installer, ok, root, run } from './fixtures.mjs';

const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
const pkg = JSON.parse(read('package.json'));
const version = 'v' + pkg.version.replace(/\.0$/, '');

test('the package, CLIs, templates and bilingual release notes agree on one version', () => {
  for (const file of [hook, installer]) {
    assert.equal(ok(run(root, process.execPath, [file, '--version'])).trim(), pkg.name + ' ' + version);
  }
  for (const file of ['templates/git-pre-commit', 'templates/git-pre-push', 'templates/codex-hooks.json']) {
    const labels = read(file).match(/\bv\d+\.\d+(?:\.\d+)?\b/g);
    assert.ok(labels?.length && labels.every((value) => value === version), file);
  }
  for (const file of ['README.md', 'README.en.md', 'CHANGELOG.md']) {
    const text = read(file);
    assert.ok(text.includes(version), file);
    for (const [, link] of text.matchAll(/\]\((\.\/[^)#]+)(?:#[^)]+)?\)/g)) {
      assert.ok(fs.existsSync(path.join(root, link)), link);
    }
  }
  assert.ok(pkg.files.includes('templates/.gitignore'));
  assert.ok(pkg.files.includes('templates/.env.example'));
});

test('installed matchers cover the supported host tool names without matching unrelated tools', () => {
  const groups = [
    [JSON.parse(read('hooks.json'))[pkg.name], ['run_command', 'read_file', 'write_file', 'edit_file']],
    [JSON.parse(read('templates/claude-settings.json')).hooks, ['Bash', 'PowerShell', 'Read', 'Edit', 'NotebookEdit', 'Glob']],
    [JSON.parse(read('templates/codex-hooks.json')).hooks, ['Bash', 'apply_patch', 'exec_command']],
    [JSON.parse(read('templates/grok-hook.json')).hooks, ['run_terminal_cmd', 'search_replace', 'read_file']],
  ];
  for (const [config, names] of groups) {
    const group = config.PreToolUse[0];
    const matcher = new RegExp(group.matcher);
    for (const name of names) {
      assert.ok(matcher.test(name), name);
      assert.ok(!matcher.test('unrelated_' + name), name);
    }
    assert.equal(group.hooks[0].timeout, 15);
  }
});
