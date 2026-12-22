#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard 自動化驗證腳本（17 項安全案例）
 *
 * 用法：
 *   node tests/verify-safeguard.mjs
 *   node tests/verify-safeguard.mjs --config-dir C:\Users\<user>\.gemini\config
 */

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const defaultRoot = path.resolve(__dirname, '..');

function parseConfigDir() {
  const idx = process.argv.indexOf('--config-dir');
  if (idx !== -1 && process.argv[idx + 1]) {
    return path.resolve(process.argv[idx + 1]);
  }
  return defaultRoot;
}

const configDir = parseConfigDir();
const hooksJsonPath = path.join(configDir, 'hooks.json');
const hookScriptPath = path.join(configDir, 'hooks', 'zack-ai-lab-safeguard.mjs');

if (!fs.existsSync(hooksJsonPath)) {
  console.error(`找不到 hooks.json：${hooksJsonPath}`);
  process.exit(1);
}
if (!fs.existsSync(hookScriptPath)) {
  console.error(`找不到門禁腳本：${hookScriptPath}`);
  process.exit(1);
}

// 驗證 hooks.json 語法與結構
const hooksConfig = JSON.parse(fs.readFileSync(hooksJsonPath, 'utf8'));
if (!hooksConfig['zack-ai-lab-safeguard']) {
  console.error('hooks.json 缺少 "zack-ai-lab-safeguard" 設定區塊');
  process.exit(1);
}

const isWin = process.platform === 'win32';
const hookCommand = hooksConfig['zack-ai-lab-safeguard'].PreToolUse[0].hooks[0].command;

function runHook(payload) {
  const res = isWin
    ? spawnSync('cmd', ['/c', hookCommand], {
        cwd: configDir,
        input: JSON.stringify(payload),
        encoding: 'utf8',
      })
    : spawnSync('sh', ['-c', hookCommand], {
        cwd: configDir,
        input: JSON.stringify(payload),
        encoding: 'utf8',
      });

  if (res.status !== 0) {
    throw new Error(`Hook 非零結束碼 ${res.status}: ${res.stderr}`);
  }
  return JSON.parse(res.stdout);
}

// 動態拼裝合成測試 token（避免檔案本身含字面密鑰）
const fakeGoogleKey = 'AIza' + 'SyAbCdEfGhIjKlMnOpQrStUvWxYz1234567';
const fakeGithubPat = 'ghp_' + '1234567890abcdefghijklmnopqrstuvwxyz';
const fakeOpenAiKey = 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz1234567890';

const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-ai-lab-safeguard-test-'));

try {
  execFileSync('git', ['init'], { cwd: tmpRepo, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmpRepo });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: tmpRepo });

  const tests = [
    {
      name: 'read_file .env -> deny',
      expect: 'deny',
      payload: { toolCall: { name: 'read_file', args: { Path: 'C:\\proj\\.env' } } },
    },
    {
      name: 'read_file .env.production -> deny',
      expect: 'deny',
      payload: { toolCall: { name: 'read_file', args: { Path: 'C:\\proj\\.env.production' } } },
    },
    {
      name: 'read_file .env.example -> allow',
      expect: 'allow',
      payload: { toolCall: { name: 'read_file', args: { Path: 'C:\\proj\\.env.example' } } },
    },
    {
      name: 'read_file id_ed25519 -> deny',
      expect: 'deny',
      payload: { toolCall: { name: 'read_file', args: { Path: 'C:\\Users\\user\\.ssh\\id_ed25519' } } },
    },
    {
      name: 'write_file .env.local -> deny',
      expect: 'deny',
      payload: { toolCall: { name: 'write_file', args: { Path: 'C:\\proj\\.env.local', Content: 'FOO=bar' } } },
    },
    {
      name: 'write_file hardcoded Google key -> deny',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'C:\\proj\\app.js', Content: `const k = "${fakeGoogleKey}";` } },
      },
    },
    {
      name: 'write_file placeholder key -> allow',
      expect: 'allow',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: 'C:\\proj\\app.js', Content: 'const OPENAI_API_KEY = "your_api_key_placeholder_123456";' },
        },
      },
    },
    {
      name: 'run_command Get-Content .env -> deny',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'Get-Content .env' } }, cwd: tmpRepo },
    },
    {
      name: 'run_command Get-ChildItem Env: -> deny',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'Get-ChildItem Env:' } }, cwd: tmpRepo },
    },
    {
      name: 'run_command safe Test-Path .env; Get-Content CNAME -> allow',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'Test-Path .env; Get-Content CNAME' } },
        cwd: tmpRepo,
      },
    },
    {
      name: 'run_command git add .env -> deny',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'git add .env' } }, cwd: tmpRepo },
    },
    {
      name: 'run_command git commit --no-verify -> deny',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'git commit --no-verify -m test' } },
        cwd: tmpRepo,
      },
    },
  ];

  let passed = 0;
  for (const t of tests) {
    const out = runHook(t.payload);
    const ok = out.decision === t.expect;
    if (ok) passed++;
    console.log(`${ok ? 'PASS' : 'FAIL'} | ${t.name} | got=${out.decision}`);
    if (!ok) console.log('  DETAIL:', out);
  }

  // 1) 未追蹤 .env + git add . -> deny
  fs.writeFileSync(path.join(tmpRepo, '.env'), 'SECRET=123\n');
  const r1 = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git add .' } }, cwd: tmpRepo });
  console.log(`${r1.decision === 'deny' ? 'PASS' : 'FAIL'} | live git add . with untracked .env -> deny | got=${r1.decision}`);
  if (r1.decision === 'deny') passed++;
  fs.unlinkSync(path.join(tmpRepo, '.env'));

  // 2) 已暫存 GitHub PAT + git commit -> deny
  fs.writeFileSync(path.join(tmpRepo, 'config.js'), `export const gh = "${fakeGithubPat}";\n`);
  execFileSync('git', ['add', 'config.js'], { cwd: tmpRepo, stdio: 'ignore' });
  const r2 = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git commit -m "leak"' } }, cwd: tmpRepo });
  console.log(`${r2.decision === 'deny' ? 'PASS' : 'FAIL'} | live git commit with staged GitHub PAT -> deny | got=${r2.decision}`);
  if (r2.decision === 'deny') passed++;

  // 3) 複合指令 git add . ; git commit 含 OpenAI key -> deny
  execFileSync('git', ['rm', '--cached', 'config.js'], { cwd: tmpRepo, stdio: 'ignore' });
  fs.writeFileSync(path.join(tmpRepo, 'config.js'), `export const oai = "${fakeOpenAiKey}";\n`);
  const r3 = runHook({
    toolCall: { name: 'run_command', args: { CommandLine: 'git add . ; git commit -m "leak2"' } },
    cwd: tmpRepo,
  });
  console.log(`${r3.decision === 'deny' ? 'PASS' : 'FAIL'} | live compound git add + commit with OpenAI key -> deny | got=${r3.decision}`);
  if (r3.decision === 'deny') passed++;

  // 4) 乾淨檔案暫存 + git commit -> allow
  fs.writeFileSync(path.join(tmpRepo, 'config.js'), 'export const site = "lab.zandclass.org";\n');
  execFileSync('git', ['add', 'config.js'], { cwd: tmpRepo, stdio: 'ignore' });
  const r4 = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git commit -m "clean"' } }, cwd: tmpRepo });
  console.log(`${r4.decision === 'allow' ? 'PASS' : 'FAIL'} | live git commit clean file -> allow | got=${r4.decision}`);
  if (r4.decision === 'allow') passed++;

  // 5) 未推送 commit 夾帶 Google Key + git push -> deny
  execFileSync('git', ['commit', '-m', 'init'], { cwd: tmpRepo, stdio: 'ignore' });
  fs.writeFileSync(path.join(tmpRepo, 'leak.js'), `export const g = "${fakeGoogleKey}";\n`);
  execFileSync('git', ['add', 'leak.js'], { cwd: tmpRepo, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'oops'], { cwd: tmpRepo, stdio: 'ignore' });
  const r5 = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } }, cwd: tmpRepo });
  console.log(`${r5.decision === 'deny' ? 'PASS' : 'FAIL'} | live git push with unpushed secret commit -> deny | got=${r5.decision}`);
  if (r5.decision === 'deny') passed++;

  const total = tests.length + 5;
  console.log(`\nConfig Dir: ${configDir}`);
  console.log(`Summary: ${passed}/${total} passed`);
  if (passed !== total) process.exit(1);
} finally {
  fs.rmSync(tmpRepo, { recursive: true, force: true });
}
