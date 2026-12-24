import './isolate.mjs';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const root = fileURLToPath(new URL('../', import.meta.url));
export const hook = path.join(root, 'hooks', 'zack-ai-lab-safeguard.mjs');
export const installer = path.join(root, 'scripts', 'install.mjs');
export const synthetic = 'ghp_' + '0123456789abcdefghijklmnopqrstuvwxyz';

export function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'safeguard fixture '));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

export function run(cwd, bin, args, input = '', env = {}) {
  const result = spawnSync(bin, args, {
    cwd, encoding: 'utf8', input, env: { ...process.env, ...env }, windowsHide: true,
    windowsVerbatimArguments: bin === 'cmd.exe',
    timeout: 30_000, maxBuffer: 8 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  return result;
}

export function ok(result) {
  assert.equal(result.status, 0, result.stderr);
  return result.stdout;
}

export function git(cwd, ...args) {
  return ok(run(cwd, 'git', args)).trim();
}

export function repo(t) {
  const dir = fixture(t);
  git(dir, 'init', '-b', 'main');
  git(dir, 'config', 'user.name', 'Safeguard Test');
  git(dir, 'config', 'user.email', 'test@example.com');
  return dir;
}

export function decision(payload, options = {}) {
  const { cwd = root, env, args = [] } = options;
  const input = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const out = JSON.parse(ok(run(cwd, process.execPath, [hook, ...args], input, env)));
  if (out.hookSpecificOutput) {
    assert.equal(out.hookSpecificOutput.hookEventName, 'PreToolUse');
    return out.hookSpecificOutput.permissionDecision;
  }
  if (out.decision) return out.decision;
  assert.deepEqual(out, {});
  return 'allow';
}

export function shell(cwd, command, args = {}) {
  return decision({ cwd, tool_name: 'Bash', tool_input: { command, ...args } });
}
