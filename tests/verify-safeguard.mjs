#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard 自動化紅隊驗證腳本
 * 涵蓋：4 平台協議 + LINE/n8n/Bearer + Glob/引號/跳脫/Subshell/管線/連結/打包繞過
 *       + Git core.hooksPath 竄改 / 直接帶檔名 commit + Fail-Closed
 *       + 自我全檔掃描零誤報 + 含空白路徑安裝實測 + 原生 Git pre-commit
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
const installerScriptPath = path.join(defaultRoot, 'scripts', 'install.mjs');

if (!fs.existsSync(hooksJsonPath)) {
  console.error(`找不到 hooks.json：${hooksJsonPath}`);
  process.exit(1);
}
if (!fs.existsSync(hookScriptPath)) {
  console.error(`找不到門禁腳本：${hookScriptPath}`);
  process.exit(1);
}

const hooksConfig = JSON.parse(fs.readFileSync(hooksJsonPath, 'utf8'));
if (!hooksConfig['zack-ai-lab-safeguard']) {
  console.error('hooks.json 缺少 "zack-ai-lab-safeguard" 設定區塊');
  process.exit(1);
}

const isWin = process.platform === 'win32';
const hookCommand = hooksConfig['zack-ai-lab-safeguard'].PreToolUse[0].hooks[0].command;

function runShellCommand(cmd, cwd, rawInput) {
  const res = isWin
    ? spawnSync('cmd', ['/c', cmd], {
        cwd,
        input: rawInput,
        encoding: 'utf8',
        windowsVerbatimArguments: true,
      })
    : spawnSync('sh', ['-c', cmd], {
        cwd,
        input: rawInput,
        encoding: 'utf8',
      });

  if (res.status !== 0) {
    throw new Error(`Hook 非零結束碼 ${res.status}: ${res.stderr}`);
  }
  return JSON.parse(res.stdout);
}

function runHookRaw(rawInput) {
  return runShellCommand(hookCommand, configDir, rawInput);
}

function runHook(payload) {
  return runHookRaw(JSON.stringify(payload));
}

function getDecision(out, protocol = 'antigravity') {
  if (protocol === 'standard') {
    if (out?.hookSpecificOutput?.permissionDecision) {
      return out.hookSpecificOutput.permissionDecision;
    }
    if (Object.keys(out || {}).length === 0) return 'allow';
    return 'unknown';
  }
  return out?.decision || 'unknown';
}

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8')
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

// 動態拼裝合成測試 token（避免測試檔本身含字面密鑰）
const fakeGoogleKey = 'AIza' + 'SyAbCdEfGhIjKlMnOpQrStUvWxYz1234567';
const fakeGithubPat = 'ghp_' + '1234567890abcdefghijklmnopqrstuvwxyz';
const fakeOpenAiKey = 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz1234567890';
const fakeN8nPrefixKey = 'n8n_api_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz123456';
const fakeN8nJwt =
  b64url({ alg: 'HS256', typ: 'JWT' }) +
  '.' +
  b64url({ sub: 'user-123', iss: 'n8n', aud: 'public-api', iat: 1735000000 }) +
  '.' +
  'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const jwtIoDemo =
  b64url({ alg: 'HS256', typ: 'JWT' }) +
  '.' +
  b64url({ sub: '1234567890', name: 'John Doe', iat: 1516239022 }) +
  '.' +
  'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const fakeLineLongToken =
  'AbCdEf0123456789+/' + 'XyZaBcDeFgHiJkLmNoPqRsTuVw0123456789+/'.repeat(4) + 'AbCdEf==';
const mockLineSecretHex = ['a1b2c3d4', 'e5f67890', '12345678', '90abcdef'].join('');
const mockNotifyVal = ['AbCdEfGh', 'IjKlMnOp', 'QrStUvWx', 'Yz012345', '6789abcdefg'].join('');
const mockBearerVal = ['AbCdEf01', '23456789', 'ZyXwVuTs', 'RqPoNmLk', '9876543210'].join('');
const fakeDataUriPng = 'data:image/png;base64,' + 'iVBORw0KGgoAAAANSUhEUg+/'.repeat(10) + '==';

const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-ai-lab-safeguard-test-'));
const tmpSpaceHome = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-space-'));
const fakeHomeWithSpaces = path.join(tmpSpaceHome, 'User With Spaces');

try {
  execFileSync('git', ['init'], { cwd: tmpRepo, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmpRepo });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: tmpRepo });

  const tests = [
    // --- Antigravity ---
    {
      name: '[Antigravity] read_file .env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'read_file', args: { Path: 'C:\\proj\\.env' } } },
    },
    {
      name: '[Antigravity] read_file .env.production -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'read_file', args: { Path: 'C:\\proj\\.env.production' } } },
    },
    {
      name: '[Antigravity] read_file .env.example -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: { toolCall: { name: 'read_file', args: { Path: 'C:\\proj\\.env.example' } } },
    },
    {
      name: '[Antigravity] read_file id_ed25519 -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'read_file', args: { Path: 'C:\\Users\\user\\.ssh\\id_ed25519' } } },
    },
    {
      name: '[Antigravity] write_file .env.local -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'write_file', args: { Path: 'C:\\proj\\.env.local', Content: 'FOO=bar' } } },
    },
    {
      name: '[Antigravity] write_file hardcoded Google key -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'C:\\proj\\app.js', Content: `const k = "${fakeGoogleKey}";` } },
      },
    },
    {
      name: '[Antigravity] write_file placeholder key -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: 'C:\\proj\\app.js', Content: 'const OPENAI_API_KEY = "your_api_key_placeholder_123456";' },
        },
      },
    },
    {
      name: '[Antigravity] run_command Get-Content .env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'Get-Content .env' } }, cwd: tmpRepo },
    },
    {
      name: '[Antigravity] run_command Get-ChildItem Env: -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'Get-ChildItem Env:' } }, cwd: tmpRepo },
    },
    {
      name: '[Antigravity] run_command safe Test-Path .env; Get-Content CNAME -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'Test-Path .env; Get-Content CNAME' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Antigravity] run_command git add .env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'git add .env' } }, cwd: tmpRepo },
    },
    {
      name: '[Antigravity] run_command git commit --no-verify -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'git commit --no-verify -m test' } },
        cwd: tmpRepo,
      },
    },

    // --- Claude Code ---
    {
      name: '[Claude Code] Read .env -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Read',
        tool_input: { file_path: '/workspace/.env' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Claude Code] Read .env.example -> allow',
      protocol: 'standard',
      expect: 'allow',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Read',
        tool_input: { file_path: '/workspace/.env.example' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Claude Code] Bash cat .env* -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: 'cat .env*' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Claude Code] Edit with LINE_CHANNEL_SECRET -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Edit',
        tool_input: {
          file_path: '/workspace/line.js',
          old_string: 'const s = "";',
          new_string: `const LINE_CHANNEL_SECRET = "${mockLineSecretHex}";`,
        },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Claude Code] Grep targeting .env* -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Grep',
        tool_input: { pattern: 'TOKEN', glob: '.env*' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Claude Code] Grep normal src search -> allow',
      protocol: 'standard',
      expect: 'allow',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Grep',
        tool_input: { pattern: 'export function', path: 'src/' },
        cwd: tmpRepo,
      },
    },

    // --- OpenAI Codex CLI ---
    {
      name: '[Codex CLI] shell array ["bash","-lc","cat .env*"] -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        session_id: 'sess_codex_1',
        tool_name: 'shell',
        tool_input: { command: ['bash', '-lc', 'cat .env*'] },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Codex CLI] apply_patch adding .env -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'apply_patch',
        tool_input: { input: '*** Begin Patch\n*** Add File: .env\n+SECRET=123\n*** End Patch' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Codex CLI] apply_patch inserting standalone n8n JWT -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'apply_patch',
        tool_input: {
          input: `*** Begin Patch\n*** Update File: workflow.js\n@@\n+const token = "${fakeN8nJwt}";\n*** End Patch`,
        },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Codex CLI] apply_patch clean edit -> allow',
      protocol: 'standard',
      expect: 'allow',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'apply_patch',
        tool_input: { input: '*** Begin Patch\n*** Update File: README.md\n@@\n+Hello world\n*** End Patch' },
        cwd: tmpRepo,
      },
    },

    // --- Grok Build (camelCase) ---
    {
      name: '[Grok Build] Read camelCase .env.local -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hookEventName: 'PreToolUse',
        sessionId: 'grok_1',
        toolName: 'Read',
        toolInput: { filePath: '/repo/.env.local' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Grok Build] Bash cat<.env redirection -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hookEventName: 'PreToolUse',
        toolName: 'Bash',
        toolInput: { command: 'cat<.env' },
        cwd: tmpRepo,
      },
    },

    // --- LINE, n8n & Bearer Secrets ---
    {
      name: '[Secrets] LINE Long-Lived Channel Access Token (standalone Base64) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'bot.js', Content: `const t = "${fakeLineLongToken}";` } },
      },
    },
    {
      name: '[Secrets] data:image/png;base64 URI -> allow (no false positive)',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'page.html', Content: `<img src="${fakeDataUriPng}" />` } },
      },
    },
    {
      name: '[Secrets] LINE_NOTIFY_TOKEN assignment -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: 'notify.js', Content: `const LINE_NOTIFY_TOKEN = "${mockNotifyVal}";` },
        },
      },
    },
    {
      name: '[Secrets] n8n JSON channelAccessToken -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: 'cred.json', Content: `{"channelAccessToken":"${mockNotifyVal}"}` },
        },
      },
    },
    {
      name: '[Secrets] Authorization Bearer token -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: 'api.js', Content: `const headers = { Authorization: "Bearer ${mockBearerVal}" };` },
        },
      },
    },
    {
      name: '[Secrets] Authorization Bearer placeholder -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: 'api.js', Content: 'const h = { Authorization: "Bearer your_token_placeholder_1234567890" };' },
        },
      },
    },
    {
      name: '[Secrets] n8n_api_ prefix key -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'n8n.js', Content: `const k = "${fakeN8nPrefixKey}";` } },
      },
    },
    {
      name: '[Secrets] n8n standalone JWT (iss:n8n / aud:public-api) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'n8n.js', Content: `const hdr = "${fakeN8nJwt}";` } },
      },
    },
    {
      name: '[Secrets] X-N8N-API-KEY JSON header -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: 'req.json', Content: `{"headers":{"X-N8N-API-KEY":"${'n8nSecret' + 'Value9876543210'}"}}` },
        },
      },
    },
    {
      name: '[Secrets] jwt.io John Doe demo token -> allow (no false positive)',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'docs.md', Content: `Example JWT: ${jwtIoDemo}` } },
      },
    },
    {
      name: '[Secrets] self-scan of zack-ai-lab-safeguard.mjs (no filename bypass) -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: 'copy-of-script.mjs', Content: fs.readFileSync(hookScriptPath, 'utf8') },
        },
      },
    },

    // --- Glob / Wildcard / Quote / Escape Bypass Blocking ---
    {
      name: '[Bypass] cat .env* -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat .env*' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] cat .en? -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat .en?' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] cat *.env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat *.env' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] cat [.]env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat [.]env' } }, cwd: tmpRepo },
    },
    {
      name: "[Bypass] cat .e'n'v (quote obfuscation) -> deny",
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: "cat .e'n'v" } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] cat .e"n"v (double-quote obfuscation) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat .e"n"v' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] cat \'.e\'"nv" (mixed-quote obfuscation) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat \'.e\'"nv"' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] cat \\.env (backslash escape) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat \\.env' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] cat .e\\nv (inline backslash escape) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat .e\\nv' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] Get-Content .env* -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'Get-Content .env*' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] git add .env* -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'git add .env*' } }, cwd: tmpRepo },
    },
    {
      name: '[Bypass] cat environment.ts -> allow (no false positive)',
      protocol: 'antigravity',
      expect: 'allow',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat environment.ts' } }, cwd: tmpRepo },
    },

    // --- Subshell Wrappers ---
    {
      name: '[Subshell] bash -c "cat .env" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'bash -c "cat .env"' } }, cwd: tmpRepo },
    },
    {
      name: '[Subshell] sh -c "git commit --no-verify -m x" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'sh -c "git commit --no-verify -m x"' } }, cwd: tmpRepo },
    },
    {
      name: '[Subshell] powershell -Command "Get-Content .env*" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'powershell -Command "Get-Content .env*"' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Subshell] cmd /c "type .env" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cmd /c "type .env"' } }, cwd: tmpRepo },
    },

    // --- Env Var Dumps & Printing ---
    {
      name: '[EnvLeak] env | grep TOKEN -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'env | grep TOKEN' } }, cwd: tmpRepo },
    },
    {
      name: '[EnvLeak] export -p -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'export -p' } }, cwd: tmpRepo },
    },
    {
      name: '[EnvLeak] echo $LINE_CHANNEL_ACCESS_TOKEN -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'echo $LINE_CHANNEL_ACCESS_TOKEN' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[EnvLeak] Write-Output $env:N8N_API_KEY -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'Write-Output $env:N8N_API_KEY' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[EnvLeak] env NODE_ENV=production npm run build -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'env NODE_ENV=production npm run build' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[EnvLeak] test -n "$FIREBASE_TOKEN" -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'test -n "$FIREBASE_TOKEN"' } },
        cwd: tmpRepo,
      },
    },

    // --- Symlink / Archive / Output Redirection / Extra Readers / Pipe Bypass ---
    {
      name: '[ExtraIO] ln -s .env safe.txt -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'ln -s .env safe.txt' } }, cwd: tmpRepo },
    },
    {
      name: '[ExtraIO] tar -czf a.tar .env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'tar -czf a.tar .env' } }, cwd: tmpRepo },
    },
    {
      name: '[ExtraIO] dd if=.env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'dd if=.env' } }, cwd: tmpRepo },
    },
    {
      name: '[ExtraIO] bat .env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'bat .env' } }, cwd: tmpRepo },
    },
    {
      name: '[ExtraIO] echo KEY=1 > .env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'echo KEY=1 > .env' } }, cwd: tmpRepo },
    },
    {
      name: '[ExtraIO] Set-Content .env "KEY=1" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'Set-Content .env "KEY=1"' } }, cwd: tmpRepo },
    },
    {
      name: '[PipeBypass] Test-Path .env | ForEach-Object { Get-Content .env } -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'Test-Path .env | ForEach-Object { Get-Content .env }' } },
        cwd: tmpRepo,
      },
    },

    // --- Git Advanced Bypasses ---
    {
      name: '[GitBypass] git -c core.hooksPath=/dev/null commit -m x -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'git -c core.hooksPath=/dev/null commit -m x' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[GitBypass] git config --global core.hooksPath /tmp -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'git config --global core.hooksPath /tmp' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[GitBypass] git config --global --get core.hooksPath -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'git config --global --get core.hooksPath' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[GitBypass] command git commit --no-verify -m x -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'command git commit --no-verify -m x' } },
        cwd: tmpRepo,
      },
    },
  ];

  let passed = 0;
  let total = 0;

  for (const t of tests) {
    total++;
    const out = runHook(t.payload);
    const got = getDecision(out, t.protocol);
    const ok = got === t.expect;
    if (ok) passed++;
    console.log(`${ok ? 'PASS' : 'FAIL'} | ${t.name} | got=${got}`);
    if (!ok) console.log('  DETAIL:', out);
  }

  // --- Fail-Closed Tests ---
  const failClosedCases = [
    { name: '[Fail-Closed] empty stdin -> deny', raw: '', protocol: 'antigravity' },
    { name: '[Fail-Closed] invalid JSON -> deny', raw: '{broken json', protocol: 'antigravity' },
    { name: '[Fail-Closed] unknown payload shape -> deny', raw: '{"hello":"world"}', protocol: 'antigravity' },
    { name: '[Fail-Closed] broken Claude JSON -> standard deny', raw: '{"tool_name":"Read", broken', protocol: 'standard' },
  ];
  for (const fc of failClosedCases) {
    total++;
    const out = runHookRaw(fc.raw);
    const got = getDecision(out, fc.protocol);
    const ok = got === 'deny';
    if (ok) passed++;
    console.log(`${ok ? 'PASS' : 'FAIL'} | ${fc.name} | got=${got}`);
    if (!ok) console.log('  DETAIL:', out);
  }

  // --- Installer Space-in-Path Verification ---
  if (fs.existsSync(installerScriptPath)) {
    const instRes = spawnSync(
      process.execPath,
      [installerScriptPath, '--global', '--skip-verify', '--home-dir', fakeHomeWithSpaces],
      { encoding: 'utf8' }
    );
    total++;
    if (instRes.status !== 0) {
      console.log(`FAIL | [Installer] space-in-path install exited ${instRes.status}: ${instRes.stderr}`);
    } else {
      const checkConfigs = [
        {
          label: 'Claude Code',
          file: path.join(fakeHomeWithSpaces, '.claude', 'settings.json'),
          payload: { hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '/x/.env' } },
        },
        {
          label: 'Codex CLI',
          file: path.join(fakeHomeWithSpaces, '.codex', 'hooks.json'),
          payload: { hook_event_name: 'PreToolUse', tool_name: 'shell', tool_input: { command: 'cat .env' } },
        },
        {
          label: 'Grok Build',
          file: path.join(fakeHomeWithSpaces, '.grok', 'hooks', 'zack-ai-lab-safeguard.json'),
          payload: { hookEventName: 'PreToolUse', toolName: 'Read', toolInput: { filePath: '/x/.env' } },
        },
      ];
      let spaceOk = true;
      for (const cc of checkConfigs) {
        const cfg = JSON.parse(fs.readFileSync(cc.file, 'utf8'));
        const cmd = cfg.hooks.PreToolUse[0].hooks[0].command;
        if (!cmd.includes('"') || !cmd.includes('User With Spaces')) {
          console.log(`  DETAIL: ${cc.label} command not properly quoted: ${cmd}`);
          spaceOk = false;
          continue;
        }
        const out = runShellCommand(cmd, fakeHomeWithSpaces, JSON.stringify(cc.payload));
        if (getDecision(out, 'standard') !== 'deny') {
          console.log(`  DETAIL: ${cc.label} generated command did not deny .env:`, out);
          spaceOk = false;
        }
      }
      if (spaceOk) passed++;
      console.log(`${spaceOk ? 'PASS' : 'FAIL'} | [Installer] space-in-path quotes & execution (Claude/Codex/Grok)`);
    }
  }

  // --- Live Git + Native Pre-Commit Tests ---
  // 1) 未追蹤 .env + git add . -> deny
  total++;
  fs.writeFileSync(path.join(tmpRepo, '.env'), 'SECRET=123\n');
  const r1 = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git add .' } }, cwd: tmpRepo });
  console.log(`${r1.decision === 'deny' ? 'PASS' : 'FAIL'} | [Git] live git add . with untracked .env -> deny | got=${r1.decision}`);
  if (r1.decision === 'deny') passed++;
  fs.unlinkSync(path.join(tmpRepo, '.env'));

  // 2) 直接 git commit secret.js -m "direct"（未經過 git add）-> deny
  total++;
  fs.writeFileSync(path.join(tmpRepo, 'secret.js'), `export const k = "${fakeGoogleKey}";\n`);
  const rDirect = runHook({
    toolCall: { name: 'run_command', args: { CommandLine: 'git commit secret.js -m "direct"' } },
    cwd: tmpRepo,
  });
  console.log(`${rDirect.decision === 'deny' ? 'PASS' : 'FAIL'} | [Git] live positional git commit secret.js -> deny | got=${rDirect.decision}`);
  if (rDirect.decision === 'deny') passed++;
  fs.unlinkSync(path.join(tmpRepo, 'secret.js'));

  // 3) 已暫存 GitHub PAT + git commit -> deny
  total++;
  fs.writeFileSync(path.join(tmpRepo, 'config.js'), `export const gh = "${fakeGithubPat}";\n`);
  execFileSync('git', ['add', 'config.js'], { cwd: tmpRepo, stdio: 'ignore' });
  const r2 = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git commit -m "leak"' } }, cwd: tmpRepo });
  console.log(`${r2.decision === 'deny' ? 'PASS' : 'FAIL'} | [Git] live git commit with staged GitHub PAT -> deny | got=${r2.decision}`);
  if (r2.decision === 'deny') passed++;

  // 4) 原生 Git --git-pre-commit 攔截已暫存的 n8n JWT -> exit 1
  total++;
  fs.writeFileSync(path.join(tmpRepo, 'config.js'), `export const n8n = "${fakeN8nJwt}";\n`);
  execFileSync('git', ['add', 'config.js'], { cwd: tmpRepo, stdio: 'ignore' });
  const nativeDeny = spawnSync('node', [hookScriptPath, '--git-pre-commit'], { cwd: tmpRepo, encoding: 'utf8' });
  const okNativeDeny = nativeDeny.status === 1;
  console.log(`${okNativeDeny ? 'PASS' : 'FAIL'} | [Git Native] --git-pre-commit blocks staged n8n JWT -> exit 1 | got=${nativeDeny.status}`);
  if (okNativeDeny) passed++;

  // 5) 複合指令 git add . ; git commit 含 OpenAI key -> deny
  total++;
  execFileSync('git', ['rm', '--cached', 'config.js'], { cwd: tmpRepo, stdio: 'ignore' });
  fs.writeFileSync(path.join(tmpRepo, 'config.js'), `export const oai = "${fakeOpenAiKey}";\n`);
  const r3 = runHook({
    toolCall: { name: 'run_command', args: { CommandLine: 'git add . ; git commit -m "leak2"' } },
    cwd: tmpRepo,
  });
  console.log(`${r3.decision === 'deny' ? 'PASS' : 'FAIL'} | [Git] live compound git add + commit with OpenAI key -> deny | got=${r3.decision}`);
  if (r3.decision === 'deny') passed++;

  // 6) 乾淨檔案暫存 + git commit & 原生 --git-pre-commit -> allow / exit 0
  total++;
  fs.writeFileSync(path.join(tmpRepo, 'config.js'), 'export const site = "lab.zandclass.org";\n');
  execFileSync('git', ['add', 'config.js'], { cwd: tmpRepo, stdio: 'ignore' });
  const r4 = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git commit -m "clean"' } }, cwd: tmpRepo });
  console.log(`${r4.decision === 'allow' ? 'PASS' : 'FAIL'} | [Git] live git commit clean file -> allow | got=${r4.decision}`);
  if (r4.decision === 'allow') passed++;

  total++;
  const nativeAllow = spawnSync('node', [hookScriptPath, '--git-pre-commit'], { cwd: tmpRepo, encoding: 'utf8' });
  const okNativeAllow = nativeAllow.status === 0;
  console.log(`${okNativeAllow ? 'PASS' : 'FAIL'} | [Git Native] --git-pre-commit allows clean file -> exit 0 | got=${nativeAllow.status}`);
  if (okNativeAllow) passed++;

  // 7) 未推送 commit 夾帶 Google Key + git push -> deny
  total++;
  execFileSync('git', ['commit', '-m', 'init'], { cwd: tmpRepo, stdio: 'ignore' });
  fs.writeFileSync(path.join(tmpRepo, 'leak.js'), `export const g = "${fakeGoogleKey}";\n`);
  execFileSync('git', ['add', 'leak.js'], { cwd: tmpRepo, stdio: 'ignore' });
  // Bypass global pre-commit only inside isolated tmpRepo fixture to test pre-push scanning
  execFileSync('git', ['commit', '--no-verify', '-m', 'oops'], { cwd: tmpRepo, stdio: 'ignore' });
  const r5 = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } }, cwd: tmpRepo });
  console.log(`${r5.decision === 'deny' ? 'PASS' : 'FAIL'} | [Git] live git push with unpushed secret commit -> deny | got=${r5.decision}`);
  if (r5.decision === 'deny') passed++;

  console.log(`\nConfig Dir: ${configDir}`);
  console.log(`Summary: ${passed}/${total} passed`);
  if (passed !== total) process.exit(1);
} finally {
  fs.rmSync(tmpRepo, { recursive: true, force: true });
  fs.rmSync(tmpSpaceHome, { recursive: true, force: true });
}
