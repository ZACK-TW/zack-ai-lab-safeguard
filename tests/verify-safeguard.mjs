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
import './isolate.mjs';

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

function runShellCommand(cmd, cwd, rawInput, extraEnv = {}) {
  const env = { ...process.env };
  // Strip ambient AI host env vars so tests aren't skewed when run inside Claude Code / Codex / Grok
  delete env.CLAUDE_PROJECT_DIR;
  delete env.CLAUDE_CODE_ENTRYPOINT;
  delete env.CODEX_SESSION_ID;
  delete env.GROK_SESSION_ID;
  env.SAFEGUARD_NO_AUDIT = '1';
  Object.assign(env, extraEnv);
  const res = isWin
    ? spawnSync('cmd', ['/c', cmd], {
        cwd,
        input: rawInput,
        encoding: 'utf8',
        windowsVerbatimArguments: true,
        env,
      })
    : spawnSync('sh', ['-c', cmd], {
        cwd,
        input: rawInput,
        encoding: 'utf8',
        env,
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
const fakeGroqKey = ['gsk_', 'AbCdEfGhIjKlMnOpQrStUvWx', 'Yz0123456789AbCdEfGhIjKl', 'MnOp'].join('');
const fakePerplexityKey = ['pplx-', 'AbCdEfGhIjKlMnOpQrStUvWx', 'Yz0123456789AbCdEfGh'].join('');
const fakeNotionToken = ['ntn_', '1234567890AbCdEfGhIjKlMn', 'OpQrStUvWxYz0123456789'].join('');
const fakeSendGridKey = ['SG.', 'AbCdEfGhIjKlMnOpQrStUv', '.', '0123456789AbCdEfGhIjKlMnOpQrStUv'].join('');
const fakeNpmToken = ['npm_', '1234567890abcdefghij', 'klmnopqrstuvwxyz0123'].slice(0, 3).join('').slice(0, 40);
const fakeSupabaseToken = ['sbp_', '0123456789abcdef', '0123456789abcdef', '01234567'].join('');
const fakeXaiKey = ['xai-', 'AbCdEfGhIjKlMnOpQrStUvWx', 'Yz0123456789AbCdEfGhIjKl', 'MnOp'].join('');
const fakeGoogleOAuth = ['ya29.', 'a0AfH6SMBxYzAbCdEfGhIjKl', 'MnOpQrStUvWxYz0123456789'].join('');
const fakeGitLabPat = ['glpat-', 'AbCdEfGhIjKlMnOpQrSt'].join('');
const fakeDiscordToken = ['MTIzNDU2Nzg5MDEyMzQ1Njc4', 'AbCdEf', 'GhIjKlMnOpQrStUvWxYz01234567'].join('.');
const fakeLinearKey = ['lin_api_', 'AbCdEfGhIjKlMnOpQrStUvWx', 'Yz0123456789AbCd'].join('');
const fakeDigitalOcean = ['dop_v1_', '0123456789abcdef'.repeat(4)].join('');
const fakeDatabricks = ['dapi', '0123456789abcdef'.repeat(2)].join('');
const fakePostHog = ['phx_', 'AbCdEfGhIjKlMnOpQrStUvWx', 'Yz0123456789AbCd'].join('');
const lowEntropyDummy = 'a'.repeat(16) + '1111';
const fakeEncodedPsGetEnv = Buffer.from('Get-Content ' + String.fromCharCode(46, 101, 110, 118), 'utf16le').toString('base64');
const fakeEncodedPwshCatEnv = Buffer.from('cat ' + String.fromCharCode(46, 101, 110, 118), 'utf16le').toString('base64');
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

    // --- Claude Code PowerShell Tool (v3.1 Finding #1) ---
    {
      name: '[v3.1 #1] Claude Code PowerShell Get-Content .env -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'PowerShell',
        tool_input: { command: 'Get-Content .env' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[v3.1 #1] Claude Code PowerShell Get-ChildItem Env: -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'PowerShell',
        tool_input: { command: 'Get-ChildItem Env:' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[v3.1 #1] Claude Code PowerShell Get-Content README.md -> allow',
      protocol: 'standard',
      expect: 'allow',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'PowerShell',
        tool_input: { command: 'Get-Content README.md' },
        cwd: tmpRepo,
      },
    },

    // --- Indirect Secret Reads (v3.1 Finding #2) ---
    {
      name: '[v3.1 #2] grep -r TOKEN . -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'grep -r TOKEN .' } }, cwd: tmpRepo },
    },
    {
      name: '[v3.1 #2] grep -rn KEY . -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'grep -rn KEY .' } }, cwd: tmpRepo },
    },
    {
      name: "[v3.1 #2] grep -r --exclude='.env*' TOKEN . -> allow",
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: "grep -r --exclude='.env*' TOKEN ." } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[v3.1 #2] rg --hidden TOKEN . -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'rg --hidden TOKEN .' } }, cwd: tmpRepo },
    },
    {
      name: '[v3.1 #2] rg -u TOKEN . -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'rg -u TOKEN .' } }, cwd: tmpRepo },
    },
    {
      name: '[v3.1 #2] rg TOKEN src/ -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'rg TOKEN src/' } }, cwd: tmpRepo },
    },
    {
      name: '[v3.1 #2] findstr /s TOKEN * -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'findstr /s TOKEN *' } }, cwd: tmpRepo },
    },
    {
      name: '[v3.1 #2] docker compose config -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'docker compose config' } }, cwd: tmpRepo },
    },
    {
      name: '[v3.1 #2] docker-compose config -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'docker-compose config' } }, cwd: tmpRepo },
    },
    {
      name: '[v3.1 #2] docker compose config --no-interpolate -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'docker compose config --no-interpolate' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[v3.1 #2] docker compose ps -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'docker compose ps' } }, cwd: tmpRepo },
    },

    // --- Expanded Self-Protection (v3.1 Finding #3) ---
    {
      name: '[v3.1 #3] write_file ~/.claude/settings.json -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: path.join(os.homedir(), '.claude', 'settings.json'), Content: '{}' },
        },
      },
    },
    {
      name: '[v3.1 #3] write_file ~/.claude/settings.local.json -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: path.join(os.homedir(), '.claude', 'settings.local.json'), Content: '{}' },
        },
      },
    },
    {
      name: '[v3.1 #3] Edit project .claude/hooks/zack-ai-lab-safeguard.mjs -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Edit',
        tool_input: {
          file_path: path.join(tmpRepo, '.claude', 'hooks', 'zack-ai-lab-safeguard.mjs'),
          old_string: 'a',
          new_string: 'b',
        },
        cwd: tmpRepo,
      },
    },
    {
      name: '[v3.1 #3] write_file project .claude/settings.json -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: path.join(tmpRepo, '.claude', 'settings.json'), Content: '{}' },
        },
      },
    },
    {
      name: '[v3.1 #3] write_file project .agents/hooks.json -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: path.join(tmpRepo, '.agents', 'hooks.json'), Content: '{}' },
        },
      },
    },
    {
      name: '[v3.1 #3] write_file project .git/hooks/pre-commit -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: path.join(tmpRepo, '.git', 'hooks', 'pre-commit'), Content: '#!/bin/sh\nexit 0\n' },
        },
      },
    },
    {
      name: '[v3.1 #3] write_file ~/.gitconfig modifying hooksPath -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: path.join(os.homedir(), '.gitconfig'), Content: '[core]\n  hooksPath = /dev/null\n' },
        },
      },
    },

    // --- Grep Pattern False Positive Fix (v3.1 Finding #5) ---
    {
      name: '[v3.1 #5] Claude Code Grep { pattern: ".env" } -> allow (content search)',
      protocol: 'standard',
      expect: 'allow',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Grep',
        tool_input: { pattern: '.env' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[v3.1 #5] Claude Code Grep { pattern: "\\\\.env", path: "src/" } -> allow',
      protocol: 'standard',
      expect: 'allow',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Grep',
        tool_input: { pattern: '\\.env', path: 'src/' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[v3.1 #5] Claude Code Glob { pattern: "**/.env*" } -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Glob',
        tool_input: { pattern: '**/.env*' },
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
      name: '[Secrets] Groq API Key (gsk_...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'ai.js', Content: `const g = "${fakeGroqKey}";` } },
      },
    },
    {
      name: '[Secrets] Perplexity API Key (pplx-...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'ai.js', Content: `const p = "${fakePerplexityKey}";` } },
      },
    },
    {
      name: '[Secrets] Notion Token (ntn_...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'notion.js', Content: `const n = "${fakeNotionToken}";` } },
      },
    },
    {
      name: '[Secrets] SendGrid API Key (SG....) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'mail.js', Content: `const sg = "${fakeSendGridKey}";` } },
      },
    },
    {
      name: '[Secrets] npm Access Token (npm_...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'npmrc.txt', Content: `//registry.npmjs.org/:_authToken=${fakeNpmToken}` } },
      },
    },
    {
      name: '[Secrets] Supabase Access Token (sbp_...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'supa.js', Content: `const s = "${fakeSupabaseToken}";` } },
      },
    },
    {
      name: '[Secrets] xAI Grok API Key (xai-...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'grok.js', Content: `const k = "${fakeXaiKey}";` } },
      },
    },
    {
      name: '[Secrets] Google OAuth Token (ya29....) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'oauth.js', Content: `const t = "${fakeGoogleOAuth}";` } },
      },
    },
    {
      name: '[Secrets] GitLab PAT (glpat-...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'gl.js', Content: `const t = "${fakeGitLabPat}";` } },
      },
    },
    {
      name: '[Secrets] Discord Bot Token -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'bot.js', Content: `const d = "${fakeDiscordToken}";` } },
      },
    },
    {
      name: '[Secrets] Linear API Key (lin_api_...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'lin.js', Content: `const k = "${fakeLinearKey}";` } },
      },
    },
    {
      name: '[Secrets] DigitalOcean Token (dop_v1_...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'do.js', Content: `const k = "${fakeDigitalOcean}";` } },
      },
    },
    {
      name: '[Secrets] Databricks Token (dapi...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'dbx.js', Content: `const k = "${fakeDatabricks}";` } },
      },
    },
    {
      name: '[Secrets] PostHog API Key (phx_...) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'ph.js', Content: `const k = "${fakePostHog}";` } },
      },
    },
    {
      name: '[Secrets] Low-entropy repetitive dummy secret -> allow (Shannon entropy filter)',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'write_file', args: { Path: 'test.js', Content: `const SECRET_KEY = "${lowEntropyDummy}";` } },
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
    {
      name: '[QuoteSplit] git commit -m "docs: update; env | grep note" -> allow (no false positive)',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'git commit -m "docs: update; env | grep note"' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[QuoteSplit] bash -c "cd . ; cat .env" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'bash -c "cd . ; cat .env"' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[QuoteSplit] bash -c "cat \\".env\\"" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'bash -c "cat \\".env\\""' } },
        cwd: tmpRepo,
      },
    },
    {
      name: "[Round2] ANSI-C cat $'\\x2e\\x65\\x6e\\x76' -> deny",
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: "cat $'\\x2e\\x65\\x6e\\x76'" } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round2] brace expansion cat {.env,README.md} -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'cat {.env,README.md}' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round2] Grep glob "*.{env,json}" -> deny',
      protocol: 'standard',
      expect: 'deny',
      payload: {
        hook_event_name: 'PreToolUse',
        tool_name: 'Grep',
        tool_input: { pattern: 'KEY', glob: '*.{env,json}' },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round2] brace expansion cat src/{a,b}.ts -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'cat src/{a,b}.ts' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round2] node -e "console.log(process.env)" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'node -e "console.log(process.env)"' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round2] python -c "import os; print(dict(os.environ))" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'python -c "import os; print(dict(os.environ))"' } },
        cwd: tmpRepo,
      },
    },
    {
      name: "[Round2] node -e readFileSync('.e'+'nv') -> deny",
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'run_command',
          args: { CommandLine: `node -e "console.log(require('fs').readFileSync('.e'+'nv','utf8'))"` },
        },
        cwd: tmpRepo,
      },
    },
    {
      name: "[Round2] python -c open('.env' + '.local') -> deny",
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'run_command',
          args: { CommandLine: `python -c "print(open('.env' + '.local').read())"` },
        },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round2] node -e "console.log(process.env.NODE_ENV)" -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'node -e "console.log(process.env.NODE_ENV)"' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round2] shell write echo secret > config.js -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'run_command',
          args: { CommandLine: `echo "const k = '${fakeN8nPrefixKey}';" > config.js` },
        },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round2] shell write echo clean > config.js -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: {
          name: 'run_command',
          args: { CommandLine: `echo "export const site = 'lab.zandclass.org';" > config.js` },
        },
        cwd: tmpRepo,
      },
    },
    // --- Round-3 (95+ Goal): Pipe, Command Subst, EncodedCommand, Dotfile Glob, Multi-Brace, os.getenv, git read, Self-Protection ---
    {
      name: '[Round3] echo ok | env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'echo ok | env' } }, cwd: tmpRepo },
    },
    {
      name: '[Round3] echo $(env) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'echo $(env)' } }, cwd: tmpRepo },
    },
    {
      name: "[Round3] echo '$(env)' (single-quoted literal) -> allow",
      protocol: 'antigravity',
      expect: 'allow',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: "echo '$(env)'" } }, cwd: tmpRepo },
    },
    {
      name: '[Round3] echo y | git commit --no-verify -m x -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'echo y | git commit --no-verify -m x' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round3] echo $(git commit --no-verify -m x) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'echo $(git commit --no-verify -m x)' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round3] sh -c "true | git push --no-verify" -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'sh -c "true | git push --no-verify"' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round3] cat .* (dotfile glob) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'cat .*' } }, cwd: tmpRepo },
    },
    {
      name: '[Round3] ls -la .* (non-reading listing) -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: { toolCall: { name: 'run_command', args: { CommandLine: 'ls -la .*' } }, cwd: tmpRepo },
    },
    {
      name: '[Round3] multi-group brace cat {.,src}/{.env,a.js} -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'cat {.,src}/{.env,a.js}' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round3] python os.getenv(LINE_CHANNEL_ACCESS_TOKEN) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'run_command',
          args: { CommandLine: `python -c "import os; print(os.getenv('LINE_CHANNEL_ACCESS_TOKEN'))"` },
        },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round3] powershell -EncodedCommand (Get-Content .env) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: `powershell -EncodedCommand ${fakeEncodedPsGetEnv}` } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round3] pwsh -ec (cat .env) -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: `pwsh -ec ${fakeEncodedPwshCatEnv}` } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round3] git diff --no-index /dev/null .env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'git diff --no-index /dev/null .env' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[Round3] git show HEAD:.env -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'git show HEAD:.env' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[SelfProtect] write_file installed ~/.gemini/config/hooks.json -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: { Path: path.join(os.homedir(), '.gemini', 'config', 'hooks.json'), Content: '{}' },
        },
      },
    },
    {
      name: '[SelfProtect] write_file installed ~/.claude/hooks/zack-ai-lab-safeguard.mjs -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: {
          name: 'write_file',
          args: {
            Path: path.join(os.homedir(), '.claude', 'hooks', 'zack-ai-lab-safeguard.mjs'),
            Content: '// tamper',
          },
        },
      },
    },
    {
      name: '[SelfProtect] rm ~/.zack-ai-lab-safeguard/git-hooks/pre-commit -> deny',
      protocol: 'antigravity',
      expect: 'deny',
      payload: {
        toolCall: { name: 'run_command', args: { CommandLine: 'rm ~/.zack-ai-lab-safeguard/git-hooks/pre-commit' } },
        cwd: tmpRepo,
      },
    },
    {
      name: '[SelfProtect] write_file repo source hooks/zack-ai-lab-safeguard.mjs -> allow',
      protocol: 'antigravity',
      expect: 'allow',
      payload: {
        toolCall: {
          name: 'write_file',
          args: {
            Path: path.join(defaultRoot, 'hooks', 'zack-ai-lab-safeguard.mjs'),
            Content: '// safe dev edit',
          },
        },
      },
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
      [installerScriptPath, '--global', '--git-hook', '--skip-verify', '--home-dir', fakeHomeWithSpaces],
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

      // Lifecycle: --status
      total++;
      const statusRes = spawnSync(
        process.execPath,
        [installerScriptPath, '--status', '--home-dir', fakeHomeWithSpaces],
        { encoding: 'utf8' }
      );
      const statusOk =
        statusRes.status === 0 &&
        statusRes.stdout.includes('[INSTALLED]') &&
        !statusRes.stdout.includes('[NOT INSTALLED]');
      if (statusOk) passed++;
      console.log(`${statusOk ? 'PASS' : 'FAIL'} | [Installer] --status reports all platforms INSTALLED`);
      if (!statusOk) console.log('  DETAIL:', statusRes.stdout, statusRes.stderr);

      // Lifecycle: --uninstall preserves unrelated hook
      total++;
      const claudeCfgPath = path.join(fakeHomeWithSpaces, '.claude', 'settings.json');
      const claudeCfg = JSON.parse(fs.readFileSync(claudeCfgPath, 'utf8'));
      claudeCfg.hooks.PreToolUse.push({
        matcher: 'Bash',
        hooks: [{ type: 'command', command: 'echo keep-me' }],
      });
      fs.writeFileSync(claudeCfgPath, JSON.stringify(claudeCfg, null, 2) + '\n', 'utf8');

      const uninstRes = spawnSync(
        process.execPath,
        [installerScriptPath, '--global', '--uninstall', '--git-hook', '--skip-verify', '--home-dir', fakeHomeWithSpaces],
        { encoding: 'utf8' }
      );
      const afterCfg = JSON.parse(fs.readFileSync(claudeCfgPath, 'utf8'));
      const keptUnrelated = afterCfg.hooks.PreToolUse.some((g) =>
        (g.hooks || []).some((h) => h.command === 'echo keep-me')
      );
      const removedSafeguard = !afterCfg.hooks.PreToolUse.some((g) =>
        (g.hooks || []).some((h) => String(h.command || '').includes('zack-ai-lab-safeguard.mjs'))
      );
      const grokRemoved = !fs.existsSync(
        path.join(fakeHomeWithSpaces, '.grok', 'hooks', 'zack-ai-lab-safeguard.json')
      );
      const gitHookRemoved = !fs.existsSync(
        path.join(fakeHomeWithSpaces, '.zack-ai-lab-safeguard', 'git-hooks', 'pre-push')
      );
      const uninstOk = uninstRes.status === 0 && keptUnrelated && removedSafeguard && grokRemoved && gitHookRemoved;
      if (uninstOk) passed++;
      console.log(`${uninstOk ? 'PASS' : 'FAIL'} | [Installer] --uninstall removes safeguard & preserves unrelated hook`);
      if (!uninstOk) {
        console.log('  DETAIL:', { status: uninstRes.status, keptUnrelated, removedSafeguard, grokRemoved, gitHookRemoved });
      }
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

  // 8) 無 upstream 分支有 3 筆未推送 commit，第 1 筆含密鑰、第 2-3 筆乾淨 -> push & native pre-push 都必須攔截
  total++;
  const multiRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-multi-'));
  try {
    execFileSync('git', ['init'], { cwd: multiRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: multiRepo });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: multiRepo });
    fs.writeFileSync(path.join(multiRepo, 'first.js'), `export const k = "${fakeGroqKey}";\n`);
    execFileSync('git', ['add', 'first.js'], { cwd: multiRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '--no-verify', '-m', 'c1-leak'], { cwd: multiRepo, stdio: 'ignore' });
    fs.writeFileSync(path.join(multiRepo, 'second.txt'), 'clean 2\n');
    execFileSync('git', ['add', 'second.txt'], { cwd: multiRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '--no-verify', '-m', 'c2-clean'], { cwd: multiRepo, stdio: 'ignore' });
    fs.writeFileSync(path.join(multiRepo, 'third.txt'), 'clean 3\n');
    execFileSync('git', ['add', 'third.txt'], { cwd: multiRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '--no-verify', '-m', 'c3-clean'], { cwd: multiRepo, stdio: 'ignore' });

    const rMulti = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } }, cwd: multiRepo });
    const nativePrePush = spawnSync('node', [hookScriptPath, '--git-pre-push'], { cwd: multiRepo, encoding: 'utf8' });
    const multiOk = rMulti.decision === 'deny' && nativePrePush.status === 1;
    console.log(`${multiOk ? 'PASS' : 'FAIL'} | [Git] 3-commit first-push (secret in #1) & native --git-pre-push -> deny/exit 1 | got=${rMulti.decision}/${nativePrePush.status}`);
    if (multiOk) passed++;

    // 9) 非 ASCII / 中文路徑敏感檔 git add . -> deny (core.quotepath=false)
    total++;
    const zhDir = path.join(multiRepo, '測試目錄');
    fs.mkdirSync(zhDir, { recursive: true });
    fs.writeFileSync(path.join(zhDir, '.env.local'), 'FOO=1\n');
    const rZh = runHook({ toolCall: { name: 'run_command', args: { CommandLine: 'git add .' } }, cwd: multiRepo });
    console.log(`${rZh.decision === 'deny' ? 'PASS' : 'FAIL'} | [Git] Chinese path 測試目錄/.env.local + git add . -> deny | got=${rZh.decision}`);
    if (rZh.decision === 'deny') passed++;
  } finally {
    fs.rmSync(multiRepo, { recursive: true, force: true });
  }

  // 10) Spec-compliant pre-push stdin: non-HEAD branch with xAI Grok secret -> exit 1; deletion -> exit 0
  total++;
  const pushStdinRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-pushstdin-'));
  try {
    execFileSync('git', ['init', '-b', 'main'], { cwd: pushStdinRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: pushStdinRepo });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: pushStdinRepo });
    fs.writeFileSync(path.join(pushStdinRepo, 'README.md'), 'clean main\n');
    execFileSync('git', ['add', 'README.md'], { cwd: pushStdinRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '--no-verify', '-m', 'main-clean'], { cwd: pushStdinRepo, stdio: 'ignore' });
    const mainOid = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: pushStdinRepo, encoding: 'utf8' }).trim();

    execFileSync('git', ['checkout', '-b', 'leak-branch'], { cwd: pushStdinRepo, stdio: 'ignore' });
    fs.writeFileSync(path.join(pushStdinRepo, 'grok.js'), `export const k = "${fakeXaiKey}";\n`);
    execFileSync('git', ['add', 'grok.js'], { cwd: pushStdinRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '--no-verify', '-m', 'leak-on-branch'], { cwd: pushStdinRepo, stdio: 'ignore' });
    const leakOid = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: pushStdinRepo, encoding: 'utf8' }).trim();

    execFileSync('git', ['checkout', 'main'], { cwd: pushStdinRepo, stdio: 'ignore' });
    const zeroOid = '0'.repeat(40);
    const envNoAudit = { ...process.env, SAFEGUARD_NO_AUDIT: '1' };

    const pushLeak = spawnSync('node', [hookScriptPath, '--git-pre-push'], {
      cwd: pushStdinRepo,
      input: `refs/heads/leak-branch ${leakOid} refs/heads/leak-branch ${zeroOid}\n`,
      encoding: 'utf8',
      env: envNoAudit,
    });
    const pushDelete = spawnSync('node', [hookScriptPath, '--git-pre-push'], {
      cwd: pushStdinRepo,
      input: `(delete) ${zeroOid} refs/heads/old ${mainOid}\n`,
      encoding: 'utf8',
      env: envNoAudit,
    });
    const okStdin = pushLeak.status === 1 && pushDelete.status === 0;
    if (okStdin) passed++;
    console.log(`${okStdin ? 'PASS' : 'FAIL'} | [Git Native] pre-push stdin blocks non-HEAD leak branch (exit 1) & allows deletion (exit 0) | got=${pushLeak.status}/${pushDelete.status}`);
  } finally {
    fs.rmSync(pushStdinRepo, { recursive: true, force: true });
  }

  // 11) Symlink-to-.env realpath protection (runs where OS allows symlinks)
  const symDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-sym-'));
  try {
    const realEnv = path.join(symDir, '.env');
    const aliasPath = path.join(symDir, 'harmless.txt');
    fs.writeFileSync(realEnv, 'TOKEN=123\n');
    let created = false;
    try {
      fs.symlinkSync(realEnv, aliasPath);
      created = true;
    } catch {
      created = false;
    }
    if (created) {
      total++;
      const outSym = runHook({ toolCall: { name: 'read_file', args: { Path: aliasPath } }, cwd: symDir });
      const okSym = outSym.decision === 'deny';
      if (okSym) passed++;
      console.log(`${okSym ? 'PASS' : 'FAIL'} | [Symlink] read_file harmless.txt -> .env blocked via realpath | got=${outSym.decision}`);
    } else {
      console.log('SKIP | [Symlink] OS denied symlink creation (Windows Developer Mode/Admin required)');
    }
  } finally {
    fs.rmSync(symDir, { recursive: true, force: true });
  }

  // 12) Standalone --scan CLI mode (clean -> exit 0, leak -> exit 1)
  total++;
  const scanDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-scan-'));
  try {
    fs.writeFileSync(path.join(scanDir, 'clean.js'), 'export const site = "lab.zandclass.org";\n');
    const sClean = spawnSync('node', [hookScriptPath, '--scan', scanDir, '--json'], { encoding: 'utf8' });
    fs.writeFileSync(path.join(scanDir, 'leak.js'), `export const k = "${fakeXaiKey}";\n`);
    const sLeak = spawnSync('node', [hookScriptPath, '--scan', scanDir, '--json'], { encoding: 'utf8' });
    const scanOk = sClean.status === 0 && sLeak.status === 1;
    if (scanOk) passed++;
    console.log(`${scanOk ? 'PASS' : 'FAIL'} | [CLI --scan] clean exits 0, secret leak exits 1 | got=${sClean.status}/${sLeak.status}`);
  } finally {
    fs.rmSync(scanDir, { recursive: true, force: true });
  }

  // 13) Audit log write & --audit CLI read (isolated temp home)
  total++;
  const auditHome = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-audit-'));
  try {
    runShellCommand(hookCommand, configDir, JSON.stringify({
      toolCall: { name: 'read_file', args: { Path: '/x/.env' } },
    }), { SAFEGUARD_NO_AUDIT: '0', SAFEGUARD_HOME_DIR: auditHome });
    const auditRes = spawnSync(
      process.execPath,
      [installerScriptPath, '--audit', '5', '--home-dir', auditHome],
      { encoding: 'utf8' }
    );
    const auditOk = auditRes.status === 0 && auditRes.stdout.includes('read_file') && auditRes.stdout.includes('antigravity');
    if (auditOk) passed++;
    console.log(`${auditOk ? 'PASS' : 'FAIL'} | [Audit] blocked event written to audit.jsonl & readable via --audit`);
    if (!auditOk) console.log('  DETAIL:', auditRes.stdout, auditRes.stderr);
  } finally {
    fs.rmSync(auditHome, { recursive: true, force: true });
  }

  // 14) v3.1 Finding #2 live Grep folder with .env present + Finding #6 ambient CLAUDE_CODE_ENTRYPOINT test
  total++;
  const grepDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-grep-'));
  try {
    fs.writeFileSync(path.join(grepDir, '.env'), 'SECRET=1\n');
    const gDeny = runHook({
      hook_event_name: 'PreToolUse',
      tool_name: 'Grep',
      tool_input: { pattern: 'TOKEN', path: grepDir },
      cwd: grepDir,
    });
    const gAllowGlob = runHook({
      hook_event_name: 'PreToolUse',
      tool_name: 'Grep',
      tool_input: { pattern: 'TOKEN', glob: '*.ts', path: grepDir },
      cwd: grepDir,
    });
    const gAllowEnvWord = runHook({
      hook_event_name: 'PreToolUse',
      tool_name: 'Grep',
      tool_input: { pattern: '.env', path: grepDir },
      cwd: grepDir,
    });
    const gOk =
      getDecision(gDeny, 'standard') === 'deny' &&
      getDecision(gAllowGlob, 'standard') === 'allow' &&
      getDecision(gAllowEnvWord, 'standard') === 'allow';
    if (gOk) passed++;
    console.log(`${gOk ? 'PASS' : 'FAIL'} | [v3.1 #2/#5] live Grep folder w/ .env: TOKEN->deny, glob:*.ts->allow, pattern:.env->allow`);
    if (!gOk) console.log('  DETAIL:', { gDeny, gAllowGlob, gAllowEnvWord });
  } finally {
    fs.rmSync(grepDir, { recursive: true, force: true });
  }

  // Ambient CLAUDE_CODE_ENTRYPOINT must NOT break Antigravity payload protocol detection
  total++;
  const ambientOut = runShellCommand(
    hookCommand,
    configDir,
    JSON.stringify({ toolCall: { name: 'read_file', args: { Path: '/x/.env' } } }),
    { CLAUDE_CODE_ENTRYPOINT: 'cli' }
  );
  const ambientOk = ambientOut.decision === 'deny';
  if (ambientOk) passed++;
  console.log(`${ambientOk ? 'PASS' : 'FAIL'} | [v3.1 #6] Antigravity payload under CLAUDE_CODE_ENTRYPOINT=cli -> Antigravity deny`);

  // 15) v3.1 Finding #4 non-destructive Git hook backup, chaining, restore, and global-to-local chaining
  total++;
  const chainRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-chain-'));
  const globalHooksTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zack-safeguard-ghooks-'));
  try {
    execFileSync('git', ['init'], { cwd: chainRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: chainRepo });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: chainRepo });
    const localPreCommit = path.join(chainRepo, '.git', 'hooks', 'pre-commit');
    const markerFile = path.join(chainRepo, 'chained-ran.txt').replace(/\\/g, '/');
    const customHookContent = `#!/bin/sh\necho "ran" > "${markerFile}"\nexit 0\n`;
    fs.writeFileSync(localPreCommit, customHookContent, 'utf8');

    // A) Install project hook -> must back up original to .pre-safeguard
    const pInst = spawnSync(
      process.execPath,
      [installerScriptPath, '--project', chainRepo, '--platforms=claude', '--git-hook', '--skip-verify'],
      { encoding: 'utf8' }
    );
    const backupExists = fs.existsSync(`${localPreCommit}.pre-safeguard`);

    // B) Clean commit -> safeguard passes AND original hook runs (creates chained-ran.txt)
    fs.writeFileSync(path.join(chainRepo, 'ok.txt'), 'clean\n');
    execFileSync('git', ['add', 'ok.txt'], { cwd: chainRepo, stdio: 'ignore' });
    const cClean = spawnSync('git', ['-c', 'core.hooksPath=.git/hooks', 'commit', '-m', 'clean'], {
      cwd: chainRepo,
      encoding: 'utf8',
    });
    const chainedRan = fs.existsSync(path.join(chainRepo, 'chained-ran.txt'));

    // C) Secret commit -> safeguard blocks BEFORE original hook runs
    fs.rmSync(path.join(chainRepo, 'chained-ran.txt'), { force: true });
    fs.writeFileSync(path.join(chainRepo, 'bad.js'), `export const k = "${fakeXaiKey}";\n`);
    execFileSync('git', ['add', 'bad.js'], { cwd: chainRepo, stdio: 'ignore' });
    const cSecret = spawnSync('git', ['-c', 'core.hooksPath=.git/hooks', 'commit', '-m', 'bad'], {
      cwd: chainRepo,
      encoding: 'utf8',
    });
    const blockedBeforeChain = cSecret.status !== 0 && !fs.existsSync(path.join(chainRepo, 'chained-ran.txt'));
    execFileSync('git', ['rm', '--cached', 'bad.js'], { cwd: chainRepo, stdio: 'ignore' });
    fs.unlinkSync(path.join(chainRepo, 'bad.js'));

    // D) Uninstall project hook -> must restore original pre-commit & remove backup
    const pUninst = spawnSync(
      process.execPath,
      [installerScriptPath, '--project', chainRepo, '--platforms=claude', '--uninstall', '--git-hook', '--skip-verify'],
      { encoding: 'utf8' }
    );
    const restoredContent = fs.existsSync(localPreCommit) ? fs.readFileSync(localPreCommit, 'utf8') : '';
    const restoredOk = restoredContent.includes('chained-ran.txt') && !fs.existsSync(`${localPreCommit}.pre-safeguard`);

    // E) Global core.hooksPath chaining to repo-local .git/hooks/pre-commit
    spawnSync(
      process.execPath,
      [installerScriptPath, '--global', '--platforms=antigravity', '--git-hook', '--skip-verify', '--home-dir', globalHooksTmp],
      { encoding: 'utf8' }
    );
    const fakeGlobalHooksDir = path.join(globalHooksTmp, '.zack-ai-lab-safeguard', 'git-hooks').replace(/\\/g, '/');
    fs.rmSync(path.join(chainRepo, 'chained-ran.txt'), { force: true });
    fs.writeFileSync(path.join(chainRepo, 'ok2.txt'), 'clean2\n');
    execFileSync('git', ['add', 'ok2.txt'], { cwd: chainRepo, stdio: 'ignore' });
    const cGlobal = spawnSync('git', ['-c', `core.hooksPath=${fakeGlobalHooksDir}`, 'commit', '-m', 'clean2'], {
      cwd: chainRepo,
      encoding: 'utf8',
    });
    const globalChainedRan = cGlobal.status === 0 && fs.existsSync(path.join(chainRepo, 'chained-ran.txt'));

    const allChainOk =
      pInst.status === 0 &&
      backupExists &&
      cClean.status === 0 &&
      chainedRan &&
      blockedBeforeChain &&
      pUninst.status === 0 &&
      restoredOk &&
      globalChainedRan;
    if (allChainOk) passed++;
    console.log(`${allChainOk ? 'PASS' : 'FAIL'} | [v3.1 #4] Git hook backup, project chaining, block-before-chain, restore & global-to-local chaining`);
    if (!allChainOk) {
      console.log('  DETAIL:', { backupExists, cClean: cClean.status, chainedRan, blockedBeforeChain, restoredOk, globalChainedRan, cCleanErr: cClean.stderr, cGlobalErr: cGlobal.stderr });
    }
  } finally {
    fs.rmSync(chainRepo, { recursive: true, force: true });
    fs.rmSync(globalHooksTmp, { recursive: true, force: true });
  }

  // 16) Version CLI & deny banner branding check
  total++;
  const vHook = spawnSync(process.execPath, [hookScriptPath, '--version'], { encoding: 'utf8' });
  const vInst = spawnSync(process.execPath, [installerScriptPath, '--version'], { encoding: 'utf8' });
  const pkg = JSON.parse(fs.readFileSync(path.join(defaultRoot, 'package.json'), 'utf8'));
  const version = 'v' + pkg.version.replace(/\.0$/, '');
  const versionLabel = pkg.name + ' ' + version;
  const denySample = runHook({ toolCall: { name: 'read_file', args: { Path: '/x/.env' } } });
  const verOk =
    vHook.status === 0 &&
    vHook.stdout.trim() === versionLabel &&
    vInst.status === 0 &&
    vInst.stdout.trim() === versionLabel &&
    String(denySample.reason || '').includes(`[安全門禁 ${version}]`);
  if (verOk) passed++;
  console.log(`${verOk ? 'PASS' : 'FAIL'} | [Version] --version CLI & [安全門禁 ${version}] banner verified`);
  if (!verOk) console.log('  DETAIL:', { hook: vHook.stdout.trim(), inst: vInst.stdout.trim(), reason: denySample.reason });

  // 17) Performance latency benchmark (10 invocations, median < 250ms)
  total++;
  const latencies = [];
  const benchPayload = JSON.stringify({
    toolCall: { name: 'read_file', args: { Path: 'C:\\proj\\README.md' } },
  });
  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    spawnSync(process.execPath, [hookScriptPath], {
      input: benchPayload,
      encoding: 'utf8',
      env: { ...process.env, SAFEGUARD_NO_AUDIT: '1' },
    });
    latencies.push(performance.now() - t0);
  }
  latencies.sort((a, b) => a - b);
  const medianMs = Math.round((latencies[4] + latencies[5]) / 2);
  const perfOk = medianMs < 250;
  if (perfOk) passed++;
  console.log(`${perfOk ? 'PASS' : 'FAIL'} | [Perf] median hook latency < 250ms | median=${medianMs}ms`);

  console.log(`\nConfig Dir: ${configDir}`);
  console.log(`Summary: ${passed}/${total} passed`);
  if (passed !== total) process.exitCode = 1;
} finally {
  fs.rmSync(tmpRepo, { recursive: true, force: true });
  fs.rmSync(tmpSpaceHome, { recursive: true, force: true });
}
