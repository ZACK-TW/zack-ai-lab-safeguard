#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard (Antigravity + Claude Code + Codex CLI + Grok Build + Native Git / 安全門禁)
 * - 4-platform PreToolUse auto-detection: Antigravity, Claude Code, Codex CLI, Grok Build
 * - .env & sensitive key file / glob / brace / quote / escape / ANSI-C / EncodedCommand / symlink isolation
 * - Secret scanning: LINE, n8n (prefix + JWT payload), xAI Grok, OpenAI, Anthropic, Google/Gemini/OAuth,
 *   GitHub, GitLab, Discord, Linear, DigitalOcean, Databricks, PostHog, Bearer tokens, Private Keys, DB URIs
 * - Installed-hook self-protection & redacted local JSONL audit log (~/.zack-ai-lab-safeguard/audit.jsonl)
 * - Standalone repo scanner (`node zack-ai-lab-safeguard.mjs --scan [dir] [--json]`)
 * - Spec-compliant Native Git pre-commit & pre-push (`--git-pre-commit` / `--git-pre-push` w/ stdin parsing)
 * - Fail-closed error handling (parse error / exception / git failure -> deny)
 */

import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SAFEGUARD_VERSION = 'v3.2';
const BANNER = `🔒 [安全門禁 ${SAFEGUARD_VERSION}]`;

const SAFE_ENV_FILES = new Set(['.env.example', '.env.sample', '.env.template', '.env.dist']);
const TOOL_GROUPS = {
  command: ['run_command', 'run_terminal_cmd', 'bash', 'powershell', 'pwsh', 'terminal', 'cmd',
    'shell', 'shell_command', 'exec_command', 'exec', 'local_shell', 'run_shell_command'],
  patch: ['apply_patch', 'patch'],
  read: ['read_file', 'view_file', 'view_file_outline', 'view_code_item', 'read'],
  write: ['write_file', 'write_to_file', 'edit_file', 'replace_file_content', 'multi_replace_file_content',
    'write', 'edit', 'multiedit', 'notebookedit', 'search_replace'],
  search: ['grep', 'glob', 'grep_search', 'find_by_name'],
};
const TOOL_KINDS = new Map(Object.entries(TOOL_GROUPS).flatMap(([kind, tools]) =>
  tools.map((name) => [name, kind])
));

const SECRET_PATTERNS = [
  {
    name: 'Private Key Block',
    regex: /-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/g,
  },
  {
    name: 'n8n API Key',
    regex: /\bn8n_api_[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'Anthropic API Key',
    regex: /\bsk-ant-[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    name: 'OpenAI API Key',
    regex: /\bsk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{32,}\b/g,
  },
  {
    name: 'Google / Gemini / Firebase API Key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    name: 'GitHub Personal Access Token',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/g,
  },
  {
    name: 'GitHub Fine-Grained PAT',
    regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  },
  {
    name: 'AWS Access Key ID',
    regex: /\b(?:A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}\b/g,
  },
  {
    name: 'Slack Token',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  },
  {
    name: 'Stripe Live Key',
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g,
  },
  {
    name: 'HuggingFace Token',
    regex: /\bhf_[A-Za-z0-9]{30,}\b/g,
  },
  {
    name: 'Telegram Bot Token',
    regex: /\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b/g,
  },
  {
    name: 'Database URI with Embedded Password',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:\s/"'@]*:([^@\s/"']+)@[^\s/"'`]+/gi,
    valueGroup: 1,
    // Only the complete inline documentation template. Short passwords alone are still findings.
    isExample: (m) => m[0].endsWith('://user:pass@host') &&
      m.input[m.index - 1] === '`' && m.input[m.index + m[0].length] === '`',
  },
  {
    name: 'Authorization Bearer Token',
    regex: /["']?Authorization["']?\s*[:=]\s*["']?Bearer\s+([A-Za-z0-9_./+=-]{32,})["']?/gi,
    valueGroup: 1,
    requireEntropy: true,
    minLength: 32,
  },
  {
    name: 'LINE / n8n Header or Variable Secret',
    regex: /["']?(?:LINE_CHANNEL_ACCESS_TOKEN|LINE_CHANNEL_SECRET|LINE_NOTIFY_TOKEN|LINE_ACCESS_TOKEN|LINE_BOT_TOKEN|LINE_TOKEN|LINE_LOGIN_CHANNEL_SECRET|CHANNEL_ACCESS_TOKEN|CHANNEL_SECRET|lineChannelAccessToken|lineChannelSecret|channelAccessToken|channelSecret|notifyToken|N8N_API_KEY|X-N8N-API-KEY|X_N8N_API_KEY|n8nApiKey|N8N_ENCRYPTION_KEY|N8N_WEBHOOK_SECRET|N8N_BASIC_AUTH_PASSWORD|N8N_JWT_SECRET)["']?\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{16,})["']?/gi,
    valueGroup: 1,
    requireEntropy: true,
    minLength: 16,
  },
  {
    name: 'Groq API Key',
    regex: /\bgsk_[A-Za-z0-9]{48,56}\b/g,
  },
  {
    name: 'Perplexity API Key',
    regex: /\bpplx-[A-Za-z0-9]{40,}\b/g,
  },
  {
    name: 'Replicate API Token',
    regex: /\br8_[A-Za-z0-9]{35,}\b/g,
  },
  {
    name: 'Tavily API Key',
    regex: /\btvly-(?:dev-|prod-)?[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    name: 'Firecrawl API Key',
    regex: /\bfc-[0-9a-fA-F]{32}\b/g,
  },
  {
    name: 'Resend API Key',
    regex: /\bre_[A-Za-z0-9_]{24,}\b/g,
  },
  {
    name: 'SendGrid API Key',
    regex: /\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}\b/g,
  },
  {
    name: 'Notion Integration Token',
    regex: /\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b/g,
  },
  {
    name: 'Airtable Personal Access Token',
    regex: /\bpat[A-Za-z0-9]{14}\.[0-9a-f]{64}\b/g,
  },
  {
    name: 'Supabase Access Token',
    regex: /\bsbp_[0-9a-f]{40}\b/g,
  },
  {
    name: 'npm Access Token',
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    name: 'PyPI API Token',
    regex: /\bpypi-[A-Za-z0-9_-]{50,}\b/g,
  },
  {
    name: 'xAI Grok API Key',
    regex: /\bxai-[A-Za-z0-9]{40,}\b/g,
  },
  {
    name: 'Google OAuth Access Token',
    regex: /\bya29\.[0-9A-Za-z_-]{35,}\b/g,
  },
  {
    name: 'GitLab Personal Access Token',
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'Discord Bot Token',
    regex: /\b[MN][A-Za-z\d]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b/g,
  },
  {
    name: 'Linear API Key',
    regex: /\blin_api_[A-Za-z0-9]{35,}\b/g,
  },
  {
    name: 'DigitalOcean Token',
    regex: /\b(?:dop_v1_|doo_v1_|dor_v1_)[0-9a-f]{64}\b/g,
  },
  {
    name: 'Databricks Token',
    regex: /\bdapi[0-9a-f]{32}(?:-\d)?\b/g,
  },
  {
    name: 'PostHog API Key',
    regex: /\bph[cx]_[A-Za-z0-9]{32,}\b/g,
  },
  {
    name: 'Hardcoded Secret Assignment',
    regex: /["']?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|XAI_API_KEY|FIREBASE_TOKEN|TELA_REMOTE_TOKEN|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_ACCESS_TOKEN|STRIPE_SECRET_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|CLOUDFLARE_API_TOKEN|CF_API_TOKEN|CLOUDFLARE_API_KEY|VERCEL_TOKEN|DISCORD_BOT_TOKEN|NOTION_TOKEN|NOTION_API_KEY|RESEND_API_KEY|PRIVATE_KEY|API_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|API_KEY|CLIENT_SECRET|DATABASE_PASSWORD)["']?\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{20,})["']?/gi,
    valueGroup: 1,
    requireEntropy: true,
    minLength: 20,
  },
];

// Match explicit example values, not arbitrary substrings in provider tokens,
// database usernames or host names.
const PLACEHOLDER_REGEX =
  /^(?:(?:example|sample|placeholder|your|changeme|replace[_-]?me|dummy|fake|test[_-]?key)(?:[_-]|$)|x{4,}$|0{8,}$)/i;
const ENV_REF_REGEX = /^(?:process\.env\b|os\.environ\b|\$env:|<[^>]+>$|\$\{[^}]+\}$)/i;

let activeProtocol = 'antigravity';
let activeToolName = 'unknown';

// Never persist paths, command fragments, parser diagnostics, or caller-provided tool names.
function auditCategory(reason) {
  if (reason.includes('Fail-Closed')) return 'invalid-input-or-check-failed';
  if (reason.includes('自我保護') || reason.includes('hooksPath') || reason.includes('no-verify')) return 'hook-protection';
  if (reason.includes('疑似真實密鑰')) return 'secret-detected';
  if (reason.includes('環境變數')) return 'environment-access';
  return 'sensitive-file-or-command';
}

function appendAuditLog({ protocol, tool, reason }) {
  if (process.env.SAFEGUARD_AUDIT === '0' || process.env.SAFEGUARD_NO_AUDIT === '1') return;
  try {
    const home = process.env.SAFEGUARD_HOME_DIR || os.homedir();
    const auditDir = path.join(home, '.zack-ai-lab-safeguard');
    const auditFile = path.join(auditDir, 'audit.jsonl');
    fs.mkdirSync(auditDir, { recursive: true, mode: 0o700 });
    if (fs.lstatSync(auditDir).isSymbolicLink()) return;
    const stat = fs.lstatSync(auditFile, { throwIfNoEntry: false });
    if (stat && (!stat.isFile() || stat.nlink !== 1)) return;
    const entry = JSON.stringify({
      ts: new Date().toISOString(),
      version: SAFEGUARD_VERSION,
      protocol,
      tool: TOOL_KINDS.has(tool) || ['pre-commit', 'pre-push'].includes(tool) ? tool : 'unknown',
      reason: auditCategory(reason),
    }) + '\n';
    if (stat && stat.size + Buffer.byteLength(entry) > 1024 * 1024) {
      // If rotation fails, leave the previous log intact.
      fs.renameSync(auditFile, `${auditFile}.1`);
    }
    fs.appendFileSync(auditFile, entry, { mode: 0o600 });
  } catch {
    // Audit logging is best-effort and must never break blocking.
  }
}

function guessProtocolFromRaw(raw) {
  const platArg = process.argv.find((a) => a.startsWith('--platform='));
  if (platArg) {
    const p = platArg.slice('--platform='.length).toLowerCase();
    if (p === 'antigravity') return 'antigravity';
    if (p === 'claude' || p === 'codex' || p === 'grok') return 'standard';
  }
  if (typeof raw === 'string' && /"toolCall"\s*:/.test(raw)) {
    return 'antigravity';
  }
  if (
    typeof raw === 'string' &&
    /"(?:tool_name|tool_input|hook_event_name|session_id|toolName|toolInput|hookEventName|sessionId)"/.test(raw)
  ) {
    return 'standard';
  }
  if (
    process.env.CLAUDE_PROJECT_DIR ||
    process.env.CLAUDE_CODE_ENTRYPOINT ||
    process.env.CODEX_SESSION_ID ||
    process.env.GROK_SESSION_ID
  ) {
    return 'standard';
  }
  return 'antigravity';
}

function respondAllow() {
  process.stdout.write(activeProtocol === 'standard' ? '{}' : '{"decision":"allow"}');
}

function safeReason(reason) {
  // Error messages may include a caller-supplied path or Git ref as well as the finding.
  if (scanSecretsInText(reason).length) {
    return BANNER + ' 偵測到疑似真實密鑰，已遮蔽相關內容。';
  }
  return reason.replace(/[\u0000-\u0009\u000b-\u001f\u007f]/g, '?').slice(0, 4096);
}

function respondDeny(reason) {
  appendAuditLog({ protocol: activeProtocol, tool: activeToolName, reason });
  const message = safeReason(reason);
  const response = activeProtocol === 'standard'
    ? { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: message } }
    : { decision: 'deny', reason: message };
  process.stdout.write(JSON.stringify(response));
}

function invalidInput() {
  return respondDeny(BANNER + ' Fail-Closed：工具輸入缺少必要欄位、格式錯誤或已截斷。');
}

function hasWildcard(str) {
  return /[*?\[{]/.test(str);
}

function globMatchesName(glob, literal) {
  if (!glob || glob.length > 128) return false;
  const collapsed = glob.replace(/\*+/g, '*');
  let pattern = '^';
  for (let i = 0; i < collapsed.length; i++) {
    const ch = collapsed[i];
    if (ch === '*') {
      pattern += '.*';
    } else if (ch === '?') {
      pattern += '.';
    } else if (ch === '[') {
      const close = collapsed.indexOf(']', i + 1);
      if (close > i + 1) {
        let body = collapsed.slice(i + 1, close);
        if (body.startsWith('!')) body = '^' + body.slice(1);
        body = body.replace(/\\/g, '\\\\');
        pattern += `[${body}]`;
        i = close;
      } else {
        pattern += '\\[';
      }
    } else {
      pattern += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  pattern += '$';
  try {
    return new RegExp(pattern, 'i').test(literal);
  } catch {
    return false;
  }
}

function isSecretBasename(lower, allowGlobs) {
  if (!lower) return false;

  // Wildcard / glob / bracket obfuscation bypass checks (e.g. .env*, .en?, *.env, .*, [.]env, .e[n]v)
  if (allowGlobs && hasWildcard(lower)) {
    // Dotfile wildcard globs (e.g. `.*`, `.?*`, `.???`, `.[a-z]*`)
    if (/^\.(?:[*?]+|\[\^?[^\]]+\][*?]*)$/.test(lower)) return true;
    // Globs that can expand to .env or .env.*
    if (/^\.e(?:n(?:v)?)?(?:[*?\[{].*|\..*)$/i.test(lower)) return true;
    if (/^(?:\[\.\]|\.)(?:\[e\]|e)(?:\[n\]|n)(?:\[v\]|v)/i.test(lower)) return true;
    if (/^[*?\[][^/]*\.env/i.test(lower)) return true;
    if (/^\.\*.*env/i.test(lower)) return true;
    if (/^\*\.(?:pem|key|p12|pfx|jks|keystore)$/i.test(lower)) return true;
    if (/^id_(?:rsa|dsa|ecdsa|ed25519)[*?\[].*$/i.test(lower)) return true;
    if (/firebase-adminsdk.*\.json$/i.test(lower)) return true;
    if (/^[.\[?]/.test(lower) &&
        ['.env', '.env.local', '.env.production'].some((sample) => globMatchesName(lower, sample))) {
      return true;
    }
    if (lower.startsWith('id_') &&
        ['id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519'].some((sample) => globMatchesName(lower, sample))) {
      return true;
    }
  }

  // Keep the allowlist identical to the .gitignore template.
  if (lower === '.env' || lower.startsWith('.env.') || lower.endsWith('.env')) {
    return !SAFE_ENV_FILES.has(lower);
  }

  if (/\.(pem|key|p12|pfx|jks|keystore)$/i.test(lower)) return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)(?:\..+)?$/i.test(lower) && !lower.endsWith('.pub')) return true;

  // Cloud / OAuth / Credential JSONs
  if (/firebase-adminsdk.*\.json$/i.test(lower)) return true;
  if (/^service[-_]?account.*\.json$/i.test(lower)) return true;
  if (/^client_secret.*\.json$/i.test(lower)) return true;
  if (lower === 'mcp_oauth_tokens.json' || lower === 'credentials.json') return true;
  if (['.netrc', '.pypirc', '.git-credentials'].includes(lower)) return true;

  return false;
}

function expandSimpleBraces(str) {
  const queue = [str];
  const results = [];
  let expanded = 0;
  while (queue.length) {
    const item = queue.pop();
    const match = /\{([^{}]*,[^{}]*)\}/.exec(item);
    if (!match) {
      results.push(item);
      continue;
    }
    const alternatives = match[1].split(',', 129);
    expanded += alternatives.length;
    if (expanded > 128) return null; // reject excessive expansion instead of truncating it
    for (const part of alternatives) {
      queue.push(item.slice(0, match.index) + part + item.slice(match.index + match[0].length));
    }
  }
  return results;
}

function isSecretFilePath(rawPath, { allowGlobs = true } = {}) {
  if (!rawPath || typeof rawPath !== 'string') return false;

  // Check brace expansion alternatives BEFORE stripping trailing `}` (e.g. {.,src}/{.env,a.js}, *.{env,json})
  if (allowGlobs) {
    const rawTrimmed = rawPath.trim().replace(/^[<>]+/, '').replace(/[;|)]+$/, '');
    if (rawTrimmed.includes('{') && rawTrimmed.includes('}')) {
      const expanded = expandSimpleBraces(rawTrimmed);
      if (!expanded) return true;
      if (expanded.length > 1) {
        return expanded.some((alt) => isSecretFilePath(alt, { allowGlobs: true }));
      }
    }
  }

  const trimmed = rawPath
    .trim()
    .replace(/^[<>]+/, '')
    .replace(/[;|)}]+$/, '');
  if (!trimmed) return false;

  // Variant 1: standard path normalization (handles Windows paths like C:\proj\.env)
  const norm1 = trimmed.replace(/^["'`]+|["'`]+$/g, '').replace(/\\/g, '/');
  if (/(?:^|\/)\.aws\/credentials$/i.test(norm1)) return true;
  if (isSecretBasename(path.posix.basename(norm1).toLowerCase(), allowGlobs)) {
    return true;
  }
  if (allowGlobs && hasWildcard(norm1) && norm1.includes('[')) {
    const globBase = norm1.split(/\/(?![^\[]*\])/).pop().toLowerCase();
    if (isSecretBasename(globBase, true)) return true;
  }

  // Variant 2: POSIX backslash-escape de-obfuscation (catches \.env, .e\nv, .en\v, ./\.env)
  if (trimmed.includes('\\') && !/^[A-Za-z]:\\/.test(trimmed)) {
    const deEscaped = trimmed.replace(/\\(.)/g, '$1').replace(/^["'`]+|["'`]+$/g, '');
    if (isSecretBasename(path.posix.basename(deEscaped).toLowerCase(), allowGlobs)) {
      return true;
    }
  }

  return false;
}

function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const c of counts.values()) {
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function hasLikelySecretEntropy(val, minLength = 16) {
  if (!val || val.length < minLength) return false;
  const hasLower = /[a-z]/.test(val);
  const hasUpper = /[A-Z]/.test(val);
  const hasDigit = /\d/.test(val);
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
  if (classes < 2) return false;
  return shannonEntropy(val) >= 3.0;
}

function expandHomeTilde(rawPath) {
  if (!rawPath || typeof rawPath !== 'string') return rawPath;
  const home = os.homedir();
  if (rawPath === '~') return home;
  if (rawPath.startsWith('~/') || rawPath.startsWith('~\\')) {
    return path.join(home, rawPath.slice(2));
  }
  return rawPath
    .replace(/^\$env:USERPROFILE(?=[\\/]|$)/i, home)
    .replace(/^\$HOME(?=[\\/]|$)/, home)
    .replace(/^%USERPROFILE%(?=[\\/]|$)/i, home);
}

function canonicalTarget(filePath, baseDir) {
  const expanded = expandHomeTilde(filePath.trim().replace(/^["']|["']$/g, ''));
  const fullPath = path.resolve(baseDir || process.cwd(), expanded);
  // New files may not exist yet. Resolve the nearest existing parent (including junctions).
  let parent = fullPath;
  while (true) {
    try {
      const real = fs.realpathSync.native(parent);
      return path.join(real, path.relative(parent, fullPath));
    } catch (err) {
      if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') throw err;
      const next = path.dirname(parent);
      if (next === parent) return fullPath;
      parent = next;
    }
  }
}

function resolveSymlinkSecretTarget(filePath, baseDir) {
  if (!filePath || typeof filePath !== 'string') return null;
  const target = canonicalTarget(filePath, baseDir);
  return isSecretFilePath(target, { allowGlobs: false }) ? target : null;
}

const SECRET_QUERY_REGEX =
  /(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|CHANNEL_ACCESS_TOKEN|CHANNEL_SECRET|N8N_API_KEY|PRIVATE_KEY|PASSWORD|PASSWD|AUTH_TOKEN|BEARER|CREDENTIAL|TOKEN|SECRET|LINE_|N8N_|OPENAI|ANTHROPIC|GEMINI|DATABASE_URL|sk-|AIza|ghp_|xai-|\bKEY\b)/i;

const CODE_EXTENSIONS = new Set('ts tsx js jsx mjs cjs py go rs rb java kt swift c cpp h hpp cs php md html css scss vue svelte sql sh ps1'.split(' '));
const SAFE_GREP_TYPES = new Set([
  ...CODE_EXTENSIONS,
  'typescript', 'javascript', 'python', 'rust', 'ruby', 'kotlin', 'csharp', 'markdown', 'shell', 'powershell',
]);

function isCodeGlob(pattern) {
  const match = /^(?:\*\*\/)?\*\.(?:\{([a-z0-9,]+)\}|([a-z0-9]+))$/i.exec(pattern.trim());
  return Boolean(match && (match[1] || match[2]).toLowerCase().split(',').every((ext) => CODE_EXTENSIONS.has(ext)));
}

function dirContainsSecretFile(dirPath) {
  const root = path.resolve(dirPath);
  const queue = [root];
  const deadline = performance.now() + 500;
  try {
    if (!fs.statSync(root, { throwIfNoEntry: false })?.isDirectory()) return false;
    while (queue.length) {
      const dir = queue.pop();
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        // An inconclusive search needs a narrower user-supplied file filter.
        if (performance.now() > deadline) return true;
        if (ent.name === '.git' || ent.name === 'node_modules') continue;
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) queue.push(full);
        else if (isSecretFilePath(full, { allowGlobs: false }) ||
                 (ent.isSymbolicLink() && resolveSymlinkSecretTarget(full, dir))) return true;
      }
    }
  } catch {
    return true;
  }
  return false;
}

function isProtectedSafeguardInstallPath(rawPath, baseDir) {
  if (!rawPath || typeof rawPath !== 'string') return false;
  const expanded = expandHomeTilde(rawPath.trim().replace(/^["'`]+|["'`]+$/g, ''));
  if (!expanded) return false;
  const resolved = path.resolve(baseDir || process.cwd(), expanded);
  const protectedPath = (file) => {
    const norm = file.replace(/\\/g, '/').toLowerCase().replace(/\/+$/, '');
    const home = os.homedir().replace(/\\/g, '/').toLowerCase().replace(/\/+$/, '');
    const codex = path.resolve(process.env.CODEX_HOME || path.join(os.homedir(), '.codex')).replace(/\\/g, '/').toLowerCase().replace(/\/+$/, '');
    return norm === `${codex}/hooks.json` ||
      norm === `${codex}/hooks` ||
      norm === `${codex}/hooks/zack-ai-lab-safeguard.mjs` ||
      norm === `${home}/.zack-ai-lab-safeguard` ||
      norm === `${home}/.zack-ai-lab-safeguard/audit.jsonl` ||
      norm === `${home}/.zack-ai-lab-safeguard/audit.jsonl.1` ||
      norm === `${home}/.gemini/config/hooks.json` ||
      norm === `${home}/.gemini/config/hooks` ||
      norm === `${home}/.gemini/config/hooks/zack-ai-lab-safeguard.mjs` ||
      norm === `${home}/.zack-ai-lab-safeguard/git-hooks` ||
      norm.startsWith(`${home}/.zack-ai-lab-safeguard/git-hooks/`) ||
      /\/\.claude\/settings(?:\.local)?\.json$/.test(norm) ||
      /\/\.(?:agents|codex)\/hooks\.json$/.test(norm) ||
      /\/\.(?:agents|codex|claude|grok)\/hooks$/.test(norm) ||
      /\/\.(?:agents|codex|claude|grok)\/hooks\/zack-ai-lab-safeguard\.mjs$/.test(norm) ||
      /\/\.grok\/hooks\/zack-ai-lab-safeguard\.json$/.test(norm) ||
      /\/\.git\/hooks$/.test(norm) ||
      /\/\.git\/hooks\/(?:pre-commit|pre-push|zack-ai-lab-safeguard\.mjs)(?:\.pre-safeguard)?$/.test(norm);
  };
  if (protectedPath(resolved)) return true;
  if (hasWildcard(expanded) || expanded.length > 4096 || /[\r\n]/.test(expanded)) return false;
  return protectedPath(canonicalTarget(expanded, baseDir));
}

function isGitConfigFile(target, baseDir) {
  const isConfig = (file) => /(?:^|\/)(?:\.gitconfig|\.git\/config(?:\.worktree)?|\.config\/git\/config)$/i.test(file.replace(/\\/g, '/'));
  return isConfig(target) || isConfig(canonicalTarget(target, baseDir));
}

function decodeBase64UrlJson(seg) {
  try {
    const normalized = seg.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const jsonStr = Buffer.from(normalized + pad, 'base64').toString('utf8');
    const parsed = JSON.parse(jsonStr);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function countLines(text, end) {
  let count = 0;
  for (let i = 0; i < end; i++) if (text.charCodeAt(i) === 10) count++;
  return count;
}

function scanJwtAndBase64Secrets(text, fileLabel, findings, seen, skipFragment) {
  // 1. JWT detection with payload classification (n8n, LINE, Supabase, generic JWT)
  const jwtRegex = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/g;
  let m;
  while ((m = jwtRegex.exec(text)) !== null) {
    if (skipFragment?.(m)) continue;
    const token = m[0];
    if (PLACEHOLDER_REGEX.test(token)) continue;
    const parts = token.split('.');
    const header = decodeBase64UrlJson(parts[0]);
    const payload = decodeBase64UrlJson(parts[1]);
    if (!header || !payload) continue;

    // Ignore the canonical jwt.io documentation example
    if (payload.sub === '1234567890' && payload.name === 'John Doe' && payload.iat === 1516239022 &&
        Object.keys(payload).length === 3 && parts[2] === 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c') continue;

    let ruleName = null;
    const iss = String(payload.iss || '').toLowerCase();
    const aud = String(payload.aud || '').toLowerCase();

    if (iss === 'n8n' || iss.includes('n8n') || aud === 'public-api') {
      ruleName = 'n8n API Key (JWT)';
    } else if (iss.includes('line.me') || aud.includes('line.me') || (header.kid && iss.includes('line'))) {
      ruleName = 'LINE Channel Access Token (JWT)';
    } else if (iss === 'supabase' && String(payload.role || '') === 'service_role') {
      ruleName = 'Supabase Service Role JWT';
    } else if (
      parts[2].length >= 24 &&
      ('exp' in payload || 'iat' in payload || 'sub' in payload || 'aud' in payload || 'iss' in payload)
    ) {
      ruleName = 'Hardcoded JWT Token';
    }

    if (ruleName) {
      const key = ruleName;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({ rule: ruleName, preview: '[REDACTED]', file: fileLabel || '(inline)', line: 1 + countLines(text, m.index) });
      }
      if (findings.length >= 6) return;
    }
  }

  // 2. Standalone LINE Long-Lived Channel Access Token (~172 chars Base64 with + or /)
  // Preserve match positions and word boundaries on both sides of inline images/fonts.
  const withoutDataUris = text.replace(/data:[a-z0-9/+.-]+;base64,[A-Za-z0-9+/=]+/gi, (uri) => ' '.repeat(uri.length));
  const lineLongTokenRegex = /(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{155,215}={0,2})(?![A-Za-z0-9+/=])/g;
  while ((m = lineLongTokenRegex.exec(withoutDataUris)) !== null) {
    if (skipFragment?.(m)) continue;
    const candidate = m[1];
    if (PLACEHOLDER_REGEX.test(candidate)) continue;
    const hasMixed =
      /[a-z]/.test(candidate) &&
      /[A-Z]/.test(candidate) &&
      /\d/.test(candidate) &&
      /[+/]/.test(candidate);
    if (!hasMixed) continue;

    const ruleName = 'LINE Channel Access Token (Long-Lived Base64)';
    const key = ruleName;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push({ rule: ruleName, preview: '[REDACTED]', file: fileLabel || '(inline)', line: 1 + countLines(withoutDataUris, m.index) });
    }
    if (findings.length >= 6) return;
  }
}

function scanSecretsInText(text, fileLabel = '', skipFragment) {
  if (!text || typeof text !== 'string') return [];

  const findings = [];
  const seen = new Set();

  for (const rule of SECRET_PATTERNS) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      if (skipFragment?.(match)) continue;
      const fullMatch = match[0];
      const candidate = rule.valueGroup ? match[rule.valueGroup] : fullMatch;
      if (!candidate || rule.isExample?.(match)) continue;
      if (PLACEHOLDER_REGEX.test(candidate) || ENV_REF_REGEX.test(candidate)) continue;
      if (rule.requireEntropy && !hasLikelySecretEntropy(candidate, rule.minLength || 20)) continue;

      const key = rule.name;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          rule: rule.name,
          preview: '[REDACTED]',
          file: fileLabel || '(inline)',
          line: 1 + countLines(text, match.index),
        });
      }
      if (findings.length >= 6) return findings;
    }
  }

  scanJwtAndBase64Secrets(text, fileLabel, findings, seen, skipFragment);
  return findings;
}

/**
 * Decode Bash ANSI-C quoting literals like $'\x2e\x65\x6e\x76' or $'\056env'.
 */
function decodeAnsiCQuotes(str) {
  return String(str || '').replace(/\$'((?:\\.|[^'\\])*)'/g, (_, body) =>
    body
      .replace(/\\x([0-9a-fA-F]{2})/g, (__, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\([0-7]{1,3})/g, (__, oct) => String.fromCharCode(parseInt(oct, 8)))
      .replace(/\\(['"\\])/g, '$1')
  );
}

/**
 * Quote-aware command segment splitter:
 * - Only splits on &&, ||, ;, \r?\n when outside single/double quotes.
 * - Inside "...", treats \" and \\ as escaped so quotes don't close early.
 * - Inside '...', follows POSIX rules (no backslash escaping).
 */
function splitCommandSegments(cmd) {
  const s = String(cmd || '');
  const segments = [];
  let current = '';
  let quote = null;

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const next = s[i + 1];

    if (quote === '"') {
      if (ch === '\\' && (next === '"' || next === '\\')) {
        current += ch + next;
        i++;
        continue;
      }
      if (ch === '"') {
        quote = null;
      }
      current += ch;
      continue;
    }

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      }
      current += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }

    if (ch === '\r' && next === '\n') {
      const t = current.trim();
      if (t) segments.push(t);
      current = '';
      i++;
      continue;
    }
    if (ch === ';' || ch === '\n' || ch === '\r') {
      const t = current.trim();
      if (t) segments.push(t);
      current = '';
      continue;
    }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      const t = current.trim();
      if (t) segments.push(t);
      current = '';
      i++;
      continue;
    }

    if (ch === '&' && s[i - 1] !== '>' && next !== '>') {
      if (current.trim()) segments.push(current.trim());
      current = '';
      continue;
    }

    current += ch;
  }

  const tail = current.trim();
  if (tail) segments.push(tail);
  return segments;
}

/**
 * Shell-aware tokenizer that:
 * - Decodes ANSI-C $'...' literals (\xHH, \ooo)
 * - Honors \" and \\ inside double quotes
 * - Concatenates adjacent quoted/unquoted fragments within one token (e.g. `.e'n'v` -> `.env`)
 */
function tokenizeSegment(seg) {
  const decoded = decodeAnsiCQuotes(seg);
  const tokens = [];
  let current = '';
  let quote = null;
  let hasContent = false;

  for (let i = 0; i < decoded.length; i++) {
    const ch = decoded[i];
    const next = decoded[i + 1];

    if (quote === '"') {
      if (ch === '\\' && (next === '"' || next === '\\')) {
        current += next;
        hasContent = true;
        i++;
      } else if (ch === '"') {
        quote = null;
      } else {
        current += ch;
        hasContent = true;
      }
      continue;
    }
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
        hasContent = true;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      hasContent = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasContent) {
        tokens.push(current);
        current = '';
        hasContent = false;
      }
      continue;
    }
    current += ch;
    hasContent = true;
  }
  if (hasContent) {
    tokens.push(current);
  }
  return tokens;
}

function commandName(token) {
  return path.posix.basename((token || '').replace(/\\/g, '/')).toLowerCase().replace(/\.exe$/, '');
}

function unwrapCommandTokens(tokens) {
  const envAssignments = [];
  let sawEnv = false;
  let i = 0;
  while (i < tokens.length) {
    while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=.*$/.test(tokens[i])) {
      envAssignments.push(tokens[i++]);
    }
    if (i >= tokens.length) break;
    const head = commandName(tokens[i]);
    if (head === '&') {
      i++;
      continue;
    }
    if (['command', 'exec', 'time', 'nohup', 'builtin'].includes(head)) {
      i++;
      while (i < tokens.length) {
        const t = tokens[i];
        if (head === 'exec' && t === '-a' && i + 1 < tokens.length) {
          i += 2;
          continue;
        }
        if (t === '--') {
          i++;
          break;
        }
        if (t === '-p' || t === '-v' || t === '-V' || (head === 'exec' && t === '-l')) {
          i++;
          continue;
        }
        break;
      }
      continue;
    }
    if (head === 'env') {
      sawEnv = true;
      i++;
      while (i < tokens.length) {
        const t = tokens[i];
        if (t === '--') {
          i++;
          break;
        }
        if (t === '-u' || t === '--unset' || t === '-C' || t === '--chdir') {
          i += 2;
          continue;
        }
        if (
          t === '-i' || t === '-0' || t === '--ignore-environment' || t === '--null' ||
          t === '-S' || t === '--split-string' ||
          /^--(?:unset|chdir)=/.test(t)
        ) {
          i++;
          continue;
        }
        break;
      }
      continue;
    }
    if (head === 'sudo') {
      i++;
      while (i < tokens.length) {
        const t = tokens[i];
        if (t === '--') {
          i++;
          break;
        }
        if (/^-[ugChprt]$/.test(t) && i + 1 < tokens.length) {
          i += 2;
          continue;
        }
        if (t.startsWith('-')) {
          i++;
          continue;
        }
        break;
      }
      continue;
    }
    if (head === 'nice') {
      i++;
      while (i < tokens.length) {
        const t = tokens[i];
        if (t === '-n' && i + 1 < tokens.length) {
          i += 2;
          continue;
        }
        if (/^-[0-9]+$|^--adjustment=/.test(t)) {
          i++;
          continue;
        }
        break;
      }
      continue;
    }
    if (head === 'timeout') {
      i++;
      while (i < tokens.length) {
        const t = tokens[i];
        if (t === '--') {
          i++;
          break;
        }
        if ((t === '-k' || t === '-s' || t === '--kill-after' || t === '--signal') && i + 1 < tokens.length) {
          i += 2;
          continue;
        }
        if (t.startsWith('-')) {
          i++;
          continue;
        }
        break;
      }
      if (i < tokens.length) i++; // skip duration operand
      continue;
    }
    break;
  }
  return { tokens: tokens.slice(i), envAssignments, sawEnv };
}

function pathCandidates(tokens) {
  const candidates = new Set();
  let excluded = false;
  for (const token of tokens) {
    if (excluded) {
      excluded = false;
      continue;
    }
    if (/^--exclude(?:-dir)?$/.test(token)) {
      excluded = true;
      continue;
    }
    if (/^--(?:exclude|exclude-dir)=|^(?:--glob=|-g)?!/i.test(token)) continue;
    candidates.add(token);
    for (const word of token.split(/\s+/)) {
      candidates.add(word);
      const psParam = /^-[a-zA-Z][a-zA-Z0-9_-]*:(.+)$/.exec(word);
      if (psParam) candidates.add(psParam[1]);
      const parts = word.includes('{') && word.includes('}')
        ? word.split(/[=<>|`()]/) : word.split(/[=<>|`(),{}]/);
      for (const part of parts) if (part) candidates.add(part);
    }
  }
  return candidates;
}

function isSecretShellTarget(target, baseDir) {
  if (isSecretFilePath(target)) return true;
  if (!target || target.startsWith('-') || hasWildcard(target) || target.length > 4096) return false;
  const file = path.resolve(baseDir, expandHomeTilde(target));
  return fs.existsSync(file) && Boolean(resolveSymlinkSecretTarget(file, baseDir));
}

function resolveDir(baseDir, target) {
  if (!target) return baseDir;
  const cleaned = expandHomeTilde(target.replace(/^["']|["']$/g, ''));
  if (path.isAbsolute(cleaned)) return cleaned;
  return path.resolve(baseDir || process.cwd(), cleaned);
}

const GIT_ARGS = ['--no-pager', '--no-replace-objects', '-c', 'core.quotepath=false',
  '-c', 'color.ui=false', '-c', 'log.showSignature=false'];
const GIT_ENV = { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_NO_LAZY_FETCH: '1' };
const RAW_CHANGES = ['--raw', '-z', '--no-abbrev', '--no-renames', '--no-ext-diff', '--no-textconv', '--no-color'];

// The installed PreToolUse handlers have a 15s timeout. Leave time to emit an
// explicit decision instead of relying on the host's timeout behaviour.
let agentDeadline = 0;
function timeLeft() {
  if (!agentDeadline) return 0; // native Git and standalone scans have no host timeout
  const ms = Math.floor(agentDeadline - performance.now());
  if (ms <= 0) throw new Error('Inspection deadline reached');
  return ms;
}

function runGit(repoDir, gitArgs, extraGitArgs = []) {
  try {
    return execFileSync('git', [...GIT_ARGS, ...extraGitArgs, ...gitArgs], {
      cwd: repoDir, encoding: 'utf8', env: GIT_ENV, windowsHide: true, timeout: timeLeft(),
      stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 32 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

function workTreeRoot(dir, extraGitArgs = []) {
  return runGit(dir, ['rev-parse', '--show-toplevel'], extraGitArgs)?.replace(/\r?\n$/, '');
}

function gitFailure(action) {
  return `${BANNER} Fail-Closed：無法完整檢查 Git ${action}，已中止操作。`;
}

function blockedFile(file, action) {
  return `${BANNER} Git ${action} 含有敏感檔案：${file}。請先移除該檔案並檢查 .gitignore。`;
}

function blockedFindings(findings, action) {
  return `${BANNER} Git ${action} 偵測到疑似真實密鑰：\n${formatFindings(findings)}\n請移除硬編碼密鑰。`;
}

function textEncoding(buf) {
  if (buf[0] === 0xff && buf[1] === 0xfe) return 'utf-16le';
  if (buf[0] === 0xfe && buf[1] === 0xff) return 'utf-16be';
  const head = buf.subarray(0, 4096);
  if (!head.includes(0)) return 'utf-8';
  // PowerShell can produce UTF-16 without a BOM. Look for alternating NULs.
  let even = 0;
  let odd = 0;
  for (let i = 0; i < head.length; i++) {
    if (head[i] !== 0) continue;
    if (i % 2) odd++;
    else even++;
  }
  if (odd >= 4 && odd > even * 4) return 'utf-16le';
  if (even >= 4 && even > odd * 4) return 'utf-16be';
  return null;
}

// The worktree, Git object stream and standalone scanner share decoding and rule
// boundaries. Keep a small overlap for tokens straddling a read, never the full file.
const SCAN_OVERLAP = 8192;
class ContentScanner {
  constructor(file) {
    this.file = file;
    this.head = Buffer.alloc(0);
    this.tail = '';
    this.hasPreviousText = false;
    this.findings = [];
    this.lineOffset = 0;
    this.binary = false;
  }

  push(chunk, end = false) {
    if (this.binary || this.findings.length >= 6) return;
    if (!this.decoder) {
      if (this.head.length) chunk = Buffer.concat([this.head, chunk]);
      if (chunk.length < 4096 && !end) {
        this.head = Buffer.from(chunk);
        return;
      }
      const encoding = textEncoding(chunk);
      if (!encoding) {
        this.binary = true;
        return;
      }
      this.decoder = new TextDecoder(encoding);
      this.head = null;
    }
    const text = this.tail + this.decoder.decode(chunk, { stream: !end });
    // A chunk edge is not a word boundary. Recheck trailing matches with their
    // next character, and ignore a clipped start already seen with its prefix.
    const skipFragment = (m) => m[0].length < SCAN_OVERLAP && (
      (this.hasPreviousText && m.index === 0) || (!end && m.index + m[0].length === text.length)
    );
    for (const hit of scanSecretsInText(text, this.file, skipFragment)) {
      hit.line += this.lineOffset;
      if (!this.findings.some((f) => f.rule === hit.rule)) this.findings.push(hit);
      if (this.findings.length >= 6) break;
    }
    this.hasPreviousText ||= text.length > SCAN_OVERLAP;
    this.tail = text.slice(-SCAN_OVERLAP);
    this.lineOffset += countLines(text, text.length - this.tail.length);
  }

  finish() {
    this.push(Buffer.alloc(0), true);
    return this.findings;
  }
}

function scanRegularFile(full, label) {
  const scanner = new ContentScanner(label);
  const fd = fs.openSync(full, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const before = fs.fstatSync(fd);
    if (!before.isFile()) throw new Error('Not a regular file');
    const buf = Buffer.allocUnsafe(128 * 1024);
    let size;
    while ((size = fs.readSync(fd, buf)) > 0) {
      timeLeft();
      scanner.push(buf.subarray(0, size));
      if (scanner.binary || scanner.findings.length >= 6) break;
    }
    scanner.finish();
    const after = fs.fstatSync(fd);
    if (after.size !== before.size || after.mtimeMs !== before.mtimeMs) throw new Error('File changed during scan');
    return scanner;
  } finally {
    fs.closeSync(fd);
  }
}

// Read the exact staged / committed blobs. Git diff text can be suppressed by
// attributes and excludes some merge changes. --batch frames blobs by byte count.
async function inspectBlobs(dir, objects, action, extraGitArgs = []) {
  const entries = [...objects.entries()];
  if (!entries.length) return null;
  const child = spawn('git', [...GIT_ARGS, ...extraGitArgs, 'cat-file', '--batch'], {
    cwd: dir, env: GIT_ENV, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'], timeout: timeLeft(),
  });
  let failed = false;
  const closed = new Promise((resolve) => child.once('close', resolve));
  child.on('error', () => { failed = true; });
  child.stdin.on('error', () => { failed = true; });
  child.stdin.end(entries.map(([id]) => id + '\n').join(''));

  let index = 0;
  let header = '';
  let remaining = null;
  let scanner;
  let linkTarget;
  try {
    for await (const chunk of child.stdout) {
      timeLeft();
      let pos = 0;
      while (pos < chunk.length) {
        if (remaining === null) {
          const end = chunk.indexOf(10, pos);
          header += chunk.toString('ascii', pos, end < 0 ? chunk.length : end);
          if (header.length > 100) return gitFailure(action);
          if (end < 0) break;
          const [id, type, count] = header.split(' ');
          if (id !== entries[index]?.[0] || type !== 'blob' || !/^\d+$/.test(count)) return gitFailure(action);
          remaining = Number(count);
          if (!Number.isSafeInteger(remaining)) return gitFailure(action);
          const entry = entries[index][1];
          if (entry.link && remaining > 16384) return gitFailure(action);
          linkTarget = entry.link ? '' : null;
          scanner = new ContentScanner(entry.file);
          header = '';
          pos = end + 1;
        } else if (remaining > 0) {
          const size = Math.min(remaining, chunk.length - pos);
          if (linkTarget !== null) linkTarget += chunk.toString('utf8', pos, pos + size);
          scanner.push(chunk.subarray(pos, pos + size));
          if (scanner.findings.length) return blockedFindings(scanner.findings, action);
          pos += size;
          remaining -= size;
        } else {
          if (chunk[pos++] !== 10) return gitFailure(action);
          if (linkTarget && isSecretFilePath(linkTarget, { allowGlobs: false })) return blockedFile(scanner.file, action);
          const findings = scanner.finish();
          if (findings.length) return blockedFindings(findings, action);
          remaining = null;
          index++;
        }
      }
    }
    const status = await closed;
    if (failed || status !== 0 || index !== entries.length || header || remaining !== null) return gitFailure(action);
    return null;
  } catch {
    return gitFailure(action);
  } finally {
    if (child.exitCode === null) child.kill();
    await closed;
  }
}

async function inspectChangeSet(dir, gitArgs, action, extraGitArgs = []) {
  const raw = runGit(dir, gitArgs, extraGitArgs);
  if (raw === null) return gitFailure(action);
  const records = raw.split('\0');
  const objects = new Map();
  for (let i = 0; i < records.length; i++) {
    timeLeft();
    const record = records[i];
    if (!record) continue;
    if (record.startsWith('M')) {
      const hits = scanSecretsInText(record.slice(1), '(commit message)');
      if (hits.length) return blockedFindings(hits, action);
      continue;
    }
    const meta = record.match(/^\n?:\d{6} (\d{6}) [0-9a-f]+ ([0-9a-f]{40}|[0-9a-f]{64}) ([ADMT])$/);
    const file = records[++i];
    if (!meta || !file) return gitFailure(action);
    const [, mode, id, status] = meta;
    if (status === 'D') continue;
    if (isSecretFilePath(file, { allowGlobs: false })) return blockedFile(file, action);
    if (mode === '160000') continue; // gitlink: a submodule commit, not a file in this repository
    const link = mode === '120000';
    if (link || !objects.has(id)) objects.set(id, { file, link });
  }
  return inspectBlobs(dir, objects, action, extraGitArgs);
}

function formatFindings(findings) {
  return findings.map((f) => `- ${f.file}:${f.line}: ${f.rule} (${f.preview})`).join('\n');
}

function splitPipeParts(seg) {
  const parts = [];
  let current = '';
  let quote = null;

  for (let i = 0; i < seg.length; i++) {
    const ch = seg[i];
    const next = seg[i + 1];

    if (quote === '"') {
      if (ch === '\\' && (next === '"' || next === '\\')) {
        current += ch + next;
        i++;
        continue;
      }
      if (ch === '"') quote = null;
      current += ch;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") quote = null;
      current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === '|' && next === '|') {
      current += '||';
      i++;
      continue;
    }
    if (ch === '|') {
      const t = current.trim();
      if (t) parts.push(t);
      current = '';
      continue;
    }
    current += ch;
  }
  const tail = current.trim();
  if (tail) parts.push(tail);
  return parts;
}

function extractCommandSubstitutions(seg) {
  const subs = [];
  let quote = null;

  for (let i = 0; i < seg.length; i++) {
    const ch = seg[i];
    const next = seg[i + 1];

    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && (next === '"' || next === '\\' || next === '$' || next === '`')) {
        i++;
        continue;
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
    } else if (ch === "'") {
      quote = "'";
      continue;
    } else if (ch === '"') {
      quote = '"';
      continue;
    } else if (ch === '\\' && next) {
      i++;
      continue;
    }

    if (ch === '$' && next === '(') {
      let depth = 1;
      let innerQuote = null;
      let j = i + 2;
      for (; j < seg.length; j++) {
        const c = seg[j];
        const n = seg[j + 1];
        if (innerQuote === "'") {
          if (c === "'") innerQuote = null;
          continue;
        }
        if (innerQuote === '"') {
          if (c === '\\' && n) {
            j++;
            continue;
          }
          if (c === '"') innerQuote = null;
          continue;
        }
        if (c === "'" || c === '"') {
          innerQuote = c;
          continue;
        }
        if (c === '(') depth++;
        else if (c === ')') {
          depth--;
          if (depth === 0) break;
        }
      }
      if (depth === 0) {
        const inner = seg.slice(i + 2, j).trim();
        if (inner) subs.push(inner);
        i = j;
      }
      continue;
    }

    if (ch === '`') {
      let j = i + 1;
      while (j < seg.length) {
        if (seg[j] === '\\' && seg[j + 1]) {
          j += 2;
          continue;
        }
        if (seg[j] === '`') break;
        j++;
      }
      if (j < seg.length) {
        const inner = seg.slice(i + 1, j).trim();
        if (inner) subs.push(inner);
        i = j;
      }
    }
  }

  return subs;
}

function checkShellSecretAccess(segment, baseDir) {
  const trimmed = segment.trim();
  const segTokens = tokenizeSegment(trimmed);
  const { tokens: effTokens, sawEnv } = unwrapCommandTokens(segTokens);
  const cmdHead = commandName(effTokens[0]);

  // 1. Block full environment variable dumps (`printenv`, `env`, `env FOO=1`, `env | ...`, `export -p`, `declare -p`, `Get-ChildItem Env:`)
  if (
    /(?:^|\s|\|)(?:printenv(?=$|\s|\|)|export\s+-p\b|declare\s+-[a-zA-Z]*p[a-zA-Z]*\b|(?:Get-ChildItem|gci|dir|ls|Get-Item)\s+(?:-Path\s+)?Env:(?=$|\s|\\|\/|\*|["'])|\[(?:System\.)?Environment\]::GetEnvironmentVariables)/i.test(
      trimmed
    ) ||
    /^env(?:\s+(?:-[0u]|--null)|\s*[|>]|$)/i.test(trimmed) ||
    (sawEnv && effTokens.length === 0)
  ) {
    return BANNER + ' 禁止傾印系統環境變數清單（可能暴露密鑰）。請改用具體的非敏感變數檢查。';
  }

  // 2. Block direct printing/exfiltration of sensitive environment variables (e.g. `echo $LINE_TOKEN`, `Write-Output $env:N8N_API_KEY`)
  if (
    /(?:^|\||\s)(?:echo|printf|write-output|write-host|out-file|set-content|add-content|clip|set-clipboard|curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b/i.test(
      trimmed
    ) &&
    /(?:\$\{?(?:env:)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*\}?|%[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z0-9_]*%)/i.test(
      trimmed
    )
  ) {
    return BANNER + ' 禁止透過終端機輸出或傳送敏感密鑰環境變數。';
  }

  // 3. Block runtime script environment dumps & secret key lookups (node/python/ruby/perl/php)
  if (/(?:^|\||\s)(?:node|bun|deno|tsx|ts-node|python|python3|py|ruby|perl|php)(?=$|\s)/i.test(trimmed)) {
    if (
      /Object\.(?:entries|values|assign)\s*\(\s*process\.env\b/i.test(trimmed) ||
      /\bprocess\.env(?![.\[\w])/.test(trimmed) ||
      /\bdict\s*\(\s*os\.environ\b/i.test(trimmed) ||
      /\bos\.environ\.(?:copy|items|values)\s*\(/i.test(trimmed) ||
      /\bos\.environ(?![.\[\w])/.test(trimmed)
    ) {
      return BANNER + ' 禁止透過腳本傾印完整環境變數（process.env / os.environ）。請僅讀取單一非敏感設定鍵。';
    }
    if (
      /(?:process\.env|os\.environ(?:\.get)?|os\.getenv)\s*(?:\.\s*|[\[(]\s*["'])[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*/i.test(
        trimmed
      )
    ) {
      return BANNER + ' 禁止透過腳本讀取或輸出敏感密鑰環境變數。';
    }
  }

  // 4. Keep quoted target paths intact when a redirection contains spaces.
  const redirections = trimmed.matchAll(/([<>])\1?\s*("[^"]*"|'[^']*'|[^\s;|&)>]+)/g);
  for (const [, direction, raw] of redirections) {
    const target = tokenizeSegment(raw)[0];
    if (!target) continue;
    if (isSecretShellTarget(target, baseDir)) {
      return BANNER + ' 禁止透過重導向讀寫敏感檔案。';
    }
    if (direction === '>' && (isProtectedSafeguardInstallPath(target, baseDir) || isGitConfigFile(target, baseDir))) {
      return BANNER + ' 自我保護：禁止透過重導向覆寫已安裝的安全門禁或 Git 設定。';
    }
  }

  const MUTATE_CMD_REGEX = /^(?:rm|del|erase|rmdir|rd|remove-item|ri|mv|move|move-item|mi|rename-item|rni|cp|copy|copy-item|cpi|tee|tee-object|new-item|ni|sed|truncate|set-content|sc|add-content|ac|clear-content|clc|out-file|chmod|chown|unlink|ln|mklink|dd|install|sponge)$/;
  const isInPlaceScript = (cmdHead === 'perl' || cmdHead === 'ruby') && effTokens.some((t) => /^-[a-zA-Z]*i/.test(t));
  if (MUTATE_CMD_REGEX.test(cmdHead) || isInPlaceScript) {
    for (const rawTarget of effTokens.slice(1)) {
      if (!rawTarget) continue;
      let target = rawTarget;
      const attached = /^(?:--?[a-zA-Z][a-zA-Z0-9_-]*[=:]|of=)(.+)$/i.exec(rawTarget);
      if (attached) {
        target = attached[1];
      } else if (rawTarget.startsWith('-')) {
        continue;
      }
      if (!target) continue;
      if (isSecretShellTarget(target, baseDir)) return BANNER + ' 禁止透過終端機異動敏感檔案。';
      if (isProtectedSafeguardInstallPath(target, baseDir) ||
          (/hookspath/i.test(trimmed) && isGitConfigFile(target, baseDir))) {
        return BANNER + ' 自我保護：禁止透過終端機異動已安裝的安全門禁或 Git 設定。';
      }
    }
  }

  // 5. Scan shell file-write commands for hardcoded secret literals (e.g. `echo "k=n8n_api_..." > config.js`)
  if (/(?:[>]{1,2}|<<|\b(?:tee|set-content|sc|add-content|ac|out-file)\b)/i.test(trimmed)) {
    const writeFindings = scanSecretsInText(trimmed, '(shell-write)');
    if (writeFindings.length > 0) {
      return (
        BANNER + ' 禁止透過終端機將疑似真實密鑰寫入檔案：\n' +
        `${formatFindings(writeFindings)}\n` +
        '請改用環境變數讀取，切勿將真實密鑰寫入程式碼或設定檔。'
      );
    }
  }

  // 5b. Indirect secret reads: Docker compose interpolation & env dumps
  if (/\bdocker(?:\s+compose|-compose)\b/i.test(trimmed)) {
    if (/\bconfig\b/i.test(trimmed) && !/--no-interpolate\b/i.test(trimmed)) {
      return BANNER + ' docker compose config 會展開並印出 .env 密鑰內容，請改加 --no-interpolate。';
    }
    const envFile = segTokens.findIndex((t) => /^--env-file(?:=|$)/i.test(t));
    if (envFile !== -1) {
      const target = segTokens[envFile].split('=', 2)[1] || segTokens[envFile + 1];
      if (isSecretShellTarget(target, baseDir)) return BANNER + ' 禁止直接帶入敏感環境檔。';
    }
  }
  if (/\bdocker\s+inspect\b/i.test(trimmed) && /\bEnv\b/i.test(trimmed)) {
    return BANNER + ' 禁止透過 docker inspect 傾印容器環境變數（Env）。';
  }

  // 5c. Indirect secret reads: recursive grep / findstr /S, ripgrep hidden/no-ignore & PowerShell -Force | reader
  {
    const hasEnvExclude = effTokens.some((t, idx) =>
      /^--exclude=(?:\*\.env|\.env\*)$/i.test(t) ||
      (t === '--exclude' && /^\.env\*$/.test(effTokens[idx + 1])) ||
      /^(?:--glob=|-g)?!\.env\*$/i.test(t)
    );

    if (
      (cmdHead === 'grep' || cmdHead === 'egrep' || cmdHead === 'fgrep') &&
      effTokens.some((t) => t === '--recursive' || /^-[a-zA-Z]*[rR][a-zA-Z]*$/.test(t)) &&
      !hasEnvExclude
    ) {
      const positionals = [];
      const includeGlobs = [];
      for (let i = 1; i < effTokens.length; i++) {
        const t = effTokens[i];
        if (t === '-e' || t === '--regexp' || t === '-m' || t === '-A' || t === '-B' || t === '-C') {
          if (t === '-e' || t === '--regexp') positionals.push(effTokens[++i] || '');
          else i++;
          continue;
        }
        if (t === '--include' || t === '--exclude' || t === '--exclude-dir') {
          const val = effTokens[++i] || '';
          if (t === '--include') includeGlobs.push(val);
          continue;
        }
        if (/^--include=/i.test(t)) {
          includeGlobs.push(t.slice('--include='.length));
          continue;
        }
        if (t.startsWith('-')) continue;
        positionals.push(t);
      }
      const hasSafeInclude = includeGlobs.length > 0 && includeGlobs.every(isCodeGlob);
      if (!hasSafeInclude) {
        const patternArg = positionals[0] || '';
        const targetArgs = positionals.slice(1);
        const effectiveDirs = targetArgs.length > 0 ? targetArgs : ['.'];
        const hasSecretQuery = SECRET_QUERY_REGEX.test(patternArg) || /^(?:\.\*|\.\+|\\\.+|=|\.)$/.test(patternArg);
        const targetHasSecret = effectiveDirs.some((d) => dirContainsSecretFile(resolveDir(baseDir, d)));
        if (hasSecretQuery || targetHasSecret) {
          return BANNER + ' grep -r 不遵守 .gitignore，可能間接印出 .env 內容。請改用 git grep、指定子目錄（如 src/），或加上 --exclude=\'.env*\'。';
        }
      }
    }

    if (
      cmdHead === 'findstr' &&
      effTokens.some((t) => /^\/[a-zA-Z]*s[a-zA-Z]*$/i.test(t))
    ) {
      return BANNER + ' findstr /s 不遵守 .gitignore，可能間接印出 .env 內容。請改用 git grep 或指定不含 .env 的子目錄。';
    }

    if (
      (cmdHead === 'rg' || cmdHead === 'ripgrep' || cmdHead === 'ag') &&
      effTokens.some((t) =>
        /^--(?:hidden|unrestricted|no-ignore(?:-dot|-vcs)?)$/.test(t) ||
        t === '-.' ||
        /^-[u]+$/.test(t)
      ) &&
      !hasEnvExclude
    ) {
      return `${BANNER} ${cmdHead} 加上 --hidden / -u / --no-ignore 會搜尋 .env 等隱藏與忽略檔案，已攔截。`;
    }

    if (
      /(?:^|\s)(?:get-childitem|gci|dir|ls)\b[^|]*\s-(?:force|hidden)\b/i.test(trimmed) &&
      /\|\s*(?:get-content|gc|cat|type|select-string|sls|foreach-object|%)\b/i.test(trimmed) &&
      dirContainsSecretFile(baseDir)
    ) {
      return BANNER + ' 禁止列出隱藏檔（-Force / -Hidden）並管線讀取內容，避免間接暴露 .env 等敏感檔案。';
    }
  }

  // 6. Allow strictly pure, non-piped safe checks like `Test-Path .env` or `git check-ignore .env`
  if (
    /^(?:test-path|git\s+check-ignore)\b/i.test(trimmed) &&
    !/[|<>`$]/.test(trimmed)
  ) {
    return null;
  }

  // 7. Verbs that read, write, link, archive, search, copy, source, or exfiltrate file contents
  const READ_WRITE_EXFIL_VERB =
    /(?:^|\||\s|\$\(|`)(?:cat|tac|rev|bat|batcat|type|more|less|head|tail|nl|od|xxd|hexdump|strings|cut|tr|sort|uniq|jq|yq|dd|get-content|gc|set-content|sc|add-content|ac|out-file|select-string|sls|grep|egrep|fgrep|rg|ag|findstr|awk|sed|clip|set-clipboard|base64|certutil|curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|scp|rsync|cp|copy|copy-item|move-item|mv|ln|mklink|tar|zip|7z|compress-archive|find|xargs|node|bun|deno|tsx|ts-node|python|python3|py|ruby|perl|php|pwsh|powershell|source|\.)(?=$|\s|<|>|\|)/i;

  const hasPipeToReader =
    /\|\s*(?:cat|bat|gc|get-content|type|more|less|head|tail|grep|sls|select-string|base64|clip|set-clipboard|curl|iwr|irm|xargs|foreach-object|%)\b/i.test(
      trimmed
    );

  if (!READ_WRITE_EXFIL_VERB.test(cmdHead) && !READ_WRITE_EXFIL_VERB.test(trimmed) && !hasPipeToReader) return null;
  for (const candidate of pathCandidates(segTokens)) {
    if (isSecretShellTarget(candidate, baseDir)) {
      return BANNER + ' 禁止透過終端機讀寫、連結、打包或傳送敏感檔案。請改讀 .env.example。';
    }
  }

  // 8. Inline script file-read reference with string-concatenation de-obfuscation
  // Catches fs.readFileSync('.e' + 'nv'), open(".env" + ".local"), open('.e' 'nv')
  // Strip safe exclusion flags like --exclude='.env*' first to avoid false positives.
  const collapsed = decodeAnsiCQuotes(trimmed)
    .replace(/--(?:exclude|exclude-dir|glob)=(?:"[^"]*"|'[^']*'|\S+)/gi, '')
    .replace(/['"]\s*\+\s*['"]/g, '')
    .replace(/(\([^)]*?)['"]\s+['"]([^)]*?\))/g, '$1$2');
  const inlineEnvMatch = collapsed.match(
    /["']([^"']*?(?:\.env(?:\.[A-Za-z0-9_.*?-]+|[*?\[][^"']*)?|id_rsa|id_ed25519|mcp_oauth_tokens\.json|firebase-adminsdk[^"']*\.json))["']/i
  );
  if (inlineEnvMatch && isSecretFilePath(inlineEnvMatch[1], { allowGlobs: true })) {
    return `${BANNER} 禁止透過腳本讀取敏感密鑰檔案「${inlineEnvMatch[1]}」。`;
  }

  // 8b. Inline script self-protection: block mutating installed safeguard paths or git hooksPath
  if (
    /(?:^|\||\s)(?:node|bun|deno|tsx|ts-node|python|python3|py|ruby|perl|php)(?=$|\s)/i.test(trimmed) &&
    /(?:writeFile|appendFile|unlink|rmSync|rmdir|rename|truncate|copyFile|chmod|os\.remove|os\.unlink|os\.rename|shutil\.|write_text|write_bytes|File\.write|File\.delete|file_put_contents|\bopen\s*\([^)]*,\s*['"][wax+])/i.test(collapsed)
  ) {
    for (const quoteRe of [/'([^']+)'/g, /"([^"]+)"/g, /`([^`]+)`/g]) {
      for (const litMatch of collapsed.matchAll(quoteRe)) {
        const lit = litMatch[1];
        if (
          isProtectedSafeguardInstallPath(lit, baseDir) ||
          (isGitConfigFile(lit, baseDir) && /hookspath/i.test(collapsed))
        ) {
          return BANNER + ' 自我保護：禁止透過腳本修改或刪除已安裝的安全門禁或 Git 設定。';
        }
      }
    }
  }

  return null;
}

function parseGitCommand(segment, currentDir) {
  const { tokens, envAssignments } = unwrapCommandTokens(tokenizeSegment(segment));
  if (tokens.length < 2) return null;

  if (commandName(tokens[0]) !== 'git') return null;

  let repoOverride = null;
  let gitDirOverride = null;
  let workTreeOverride = null;
  let subcommand = null;
  const subArgs = [];
  const configOverrides = [];

  for (let i = 1; i < tokens.length; i++) {
    const t = tokens[i];
    if (!subcommand) {
      if (t === '-C' && i + 1 < tokens.length) {
        repoOverride = resolveDir(repoOverride || currentDir, tokens[++i]);
        continue;
      }
      if (t.startsWith('-C') && t.length > 2) {
        repoOverride = resolveDir(repoOverride || currentDir, t.slice(2).replace(/^=/, ''));
        continue;
      }
      if (t === '-c' && i + 1 < tokens.length) {
        configOverrides.push(tokens[++i]);
        continue;
      }
      if (t.startsWith('-c') && t.length > 2) {
        configOverrides.push(t.slice(2).replace(/^=/, ''));
        continue;
      }
      if (t === '--config-env' && i + 1 < tokens.length) {
        configOverrides.push(tokens[++i]);
        continue;
      }
      if (t.startsWith('--config-env=')) {
        configOverrides.push(t.slice('--config-env='.length));
        continue;
      }
      if (t === '--git-dir' && i + 1 < tokens.length) {
        gitDirOverride = resolveDir(repoOverride || currentDir, tokens[++i]);
        continue;
      }
      if (t.startsWith('--git-dir=')) {
        gitDirOverride = resolveDir(repoOverride || currentDir, t.slice('--git-dir='.length));
        continue;
      }
      if (t === '--work-tree' && i + 1 < tokens.length) {
        workTreeOverride = resolveDir(repoOverride || currentDir, tokens[++i]);
        continue;
      }
      if (t.startsWith('--work-tree=')) {
        workTreeOverride = resolveDir(repoOverride || currentDir, t.slice('--work-tree='.length));
        continue;
      }
      if (['--namespace', '--super-prefix', '--exec-path', '--list-cmds'].includes(t) && i + 1 < tokens.length) {
        i++;
        continue;
      }
      if (t.startsWith('-')) continue;
      subcommand = t.toLowerCase();
    } else {
      subArgs.push(t);
    }
  }

  if (!subcommand) return null;
  return { repoOverride, gitDirOverride, workTreeOverride, subcommand, subArgs, configOverrides, envAssignments };
}

function worktreeChanges(repoDir, paths, { trackedOnly = false, force = false, action = 'add', extraGitArgs = [] } = {}) {
  const root = workTreeRoot(repoDir, extraGitArgs);
  if (!root) return gitFailure(action);
  const args = ['ls-files', '-z', '--full-name', '--modified'];
  if (!trackedOnly) args.push('--others');
  if (!force) args.push('--exclude-standard');
  // Without paths, -A and -u operate on the full repository even in a subdirectory.
  const names = runGit(paths.length ? repoDir : root, [...args, '--', ...paths], extraGitArgs);
  if (names === null) return gitFailure(action);
  for (const file of new Set(names.split('\0'))) {
    timeLeft();
    if (!file) continue;
    const full = path.resolve(root, file);
    try {
      const stat = fs.lstatSync(full, { throwIfNoEntry: false });
      if (!stat) continue; // Allow staging a deletion.
      if (isSecretFilePath(file, { allowGlobs: false })) return blockedFile(file, action);
      if (stat.isSymbolicLink()) {
        if (isSecretFilePath(fs.readlinkSync(full)) || resolveSymlinkSecretTarget(full, root)) {
          return blockedFile(file, action);
        }
        continue;
      }
      if (stat.isDirectory()) continue; // submodule or nested repository
      if (!stat.isFile()) return gitFailure(action);
      const { findings } = scanRegularFile(full, file);
      if (findings.length) return blockedFindings(findings, action);
    } catch {
      return gitFailure(action);
    }
  }
  return null;
}

function inspectGitAdd(repoDir, subArgs, extraGitArgs = []) {
  const paths = [];
  let afterDash = false;
  let force = false;
  let trackedOnly = false;
  for (const arg of subArgs) {
    if (!afterDash && arg === '--') {
      afterDash = true;
    } else if (!afterDash && arg.startsWith('-')) {
      if (/^--pathspec-from-file(?:=|$)/.test(arg)) return gitFailure('add --pathspec-from-file');
      if (arg === '--force' || /^-[^-]*f/.test(arg)) force = true;
      if (arg === '--update' || /^-[^-]*u/.test(arg)) trackedOnly = true;
    } else {
      if (isSecretFilePath(arg) && hasWildcard(arg)) return blockedFile(arg, 'add');
      paths.push(arg);
    }
  }
  // An explicitly named sensitive file is not a safe target even when ignored.
  for (const file of paths) {
    if (isSecretFilePath(file) && (fs.existsSync(path.resolve(repoDir, file)) || !trackedOnly)) {
      return blockedFile(file, 'add');
    }
  }
  return worktreeChanges(repoDir, paths, { trackedOnly, force, extraGitArgs });
}

function parseCommitOptions(args) {
  const flags = new Set();
  const files = [];
  const messageFiles = [];
  const messages = [];
  const valueFlags = new Set([
    '--message', '--file', '--reuse-message', '--reedit-message', '--fixup', '--squash',
    '--author', '--date', '--cleanup', '--template', '--trailer', '--pathspec-from-file',
  ]);
  function value(flag, text) {
    if (['-F', '--file', '-t', '--template'].includes(flag)) messageFiles.push(text);
    if (['-m', '--message', '--trailer'].includes(flag)) messages.push(text);
  }
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      files.push(...args.slice(i + 1));
      break;
    }
    if (arg.startsWith('--')) {
      const flag = arg.split('=', 1)[0];
      flags.add(flag);
      if (valueFlags.has(flag)) value(flag, arg.includes('=') ? arg.slice(flag.length + 1) : args[++i]);
    } else if (arg.startsWith('-')) {
      for (let j = 1; j < arg.length; j++) {
        const letter = arg[j];
        const flag = '-' + letter;
        flags.add(flag);
        if ('mFCct'.includes(letter)) {
          value(flag, arg.slice(j + 1) || args[++i]);
          break;
        }
        if ('Su'.includes(letter)) break; // optional attached value
      }
    } else files.push(arg);
  }
  return { flags, files, messageFiles, messages };
}

function commitId(repoDir, ref, extraGitArgs = []) {
  const id = runGit(repoDir, ['rev-parse', '--verify', '--end-of-options', ref + '^{commit}'], extraGitArgs)?.trim();
  return /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(id) ? id : null;
}

function inspectGitLogRange(dir, range, extraGitArgs = []) {
  return inspectChangeSet(dir, [
    'log', ...RAW_CHANGES, '--root', '--diff-merges=first-parent', '--no-notes',
    '--format=M%B', ...range, '--',
  ], 'push', extraGitArgs);
}

// PreToolUse is a preview. Only the native hook receives the final ref updates.
async function inspectPushCommand(dir, args, extraGitArgs = []) {
  const values = [];
  let all = false;
  let remote;
  let afterDash = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!afterDash && arg === '--') {
      afterDash = true;
    } else if (!afterDash && arg.startsWith('-')) {
      if (['--all', '--branches', '--mirror', '--tags', '--follow-tags'].includes(arg)) all = true;
      if (arg === '--delete' || arg === '-d') return null;
      if (arg.startsWith('--repo=')) remote = arg.slice(7);
      if (arg === '--repo') remote = args[++i];
      if (['--push-option', '-o', '--receive-pack', '--exec'].includes(arg)) i++;
    } else {
      values.push(arg);
    }
  }
  remote ??= values.shift();
  if (all) return inspectGitLogRange(dir, ['--branches', '--tags'], extraGitArgs);
  const refs = values.length ? values : ['HEAD'];
  const ranges = new Set();
  for (const refspec of refs) {
    const [src, dst] = refspec.replace(/^\+/, '').split(':');
    if (!src && dst) continue; // deletion
    if (!src || src.includes('*')) return inspectGitLogRange(dir, ['--branches', '--tags'], extraGitArgs);
    const id = commitId(dir, src, extraGitArgs);
    if (!id) return gitFailure('push');
    let base = null;
    if (!remote && !values.length) {
      base = commitId(dir, '@{u}', extraGitArgs);
    } else if (remote && /^[\w.-]+$/.test(remote)) {
      const branch = (dst || (src === 'HEAD' ? runGit(dir, ['symbolic-ref', '--short', 'HEAD'], extraGitArgs)?.trim() : src))
        ?.replace(/^refs\/heads\//, '');
      if (branch) base = commitId(dir, `refs/remotes/${remote}/${branch}`, extraGitArgs);
    }
    ranges.add(base ? `${base}..${id}` : id);
  }
  for (const range of ranges) {
    const blocked = await inspectGitLogRange(dir, [range], extraGitArgs);
    if (blocked) return blocked;
  }
  return null;
}

async function inspectGitCommitOrPush(repoDir, subcommand, subArgs, configOverrides = [], extraGitArgs = []) {
  if (configOverrides.some((ov) => /^core\.hookspath(?:=|$)/i.test(ov))) {
    return BANNER + ' 禁止透過 git -c / --config-env core.hooksPath 停用安全檢查。';
  }
  const noVerify = BANNER + ' 禁止使用 --no-verify / -n 繞過安全檢查。';
  if (subcommand === 'push') {
    for (const arg of subArgs) {
      if (arg === '--') break;
      if (/^--no-ver(?:i(?:f(?:y)?)?)?$/.test(arg)) return noVerify;
    }
    return inspectPushCommand(repoDir, subArgs, extraGitArgs);
  }
  const { flags, files, messageFiles, messages } = parseCommitOptions(subArgs);
  if ([...flags].some((f) => /^--no-ver(?:i(?:f(?:y)?)?)?$/.test(f)) || flags.has('-n')) return noVerify;
  if (flags.has('--pathspec-from-file')) return gitFailure('commit --pathspec-from-file');
  for (const file of messageFiles) {
    if (!file || file === '-') return gitFailure('commit message');
    if (isSecretShellTarget(file, repoDir)) return blockedFile(file, 'commit');
    let scanResult;
    try {
      scanResult = scanRegularFile(resolveDir(repoDir, file), file);
    } catch {
      return gitFailure('commit message');
    }
    if (scanResult.findings.length) return blockedFindings(scanResult.findings, 'commit');
  }
  const messageHits = scanSecretsInText(messages.join('\n'), '(commit message)');
  if (messageHits.length) return blockedFindings(messageHits, 'commit');
  for (const file of files) {
    if (isSecretFilePath(file)) return blockedFile(file, 'commit');
  }
  const all = flags.has('--all') || flags.has('-a');
  const include = flags.has('--include') || flags.has('-i');
  if (all || files.length) {
    const blocked = worktreeChanges(repoDir, files, { action: 'commit', trackedOnly: all, extraGitArgs });
    if (blocked) return blocked;
  }
  return inspectChangeSet(repoDir, [
    'diff', '--cached', ...RAW_CHANGES, '--', ...(include ? [] : files),
  ], 'commit', extraGitArgs);
}

function normalizeShellCommand(args) {
  const raw = args?.CommandLine ?? args?.command ?? args?.cmd ?? args?.script;
  if (typeof raw === 'string') return raw.trim();
  if (!Array.isArray(raw) || !raw.length || raw.some((value) => typeof value !== 'string')) return '';
  // Preserve argument boundaries. In particular, git -c and python -c are not shell wrappers.
  return raw.map((arg) => /[\s'"]/.test(arg) ? "'" + arg.replaceAll("'", "'\"'\"'") + "'" : arg).join(' ').trim();
}

function extractWrappedSubcommand(seg) {
  const { tokens } = unwrapCommandTokens(tokenizeSegment(seg));
  if (tokens.length < 3) return null;

  const first = commandName(tokens[0]);
  if (['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish'].includes(first)) {
    for (let i = 1; i < tokens.length - 1; i++) {
      const t = tokens[i];
      if (/^-[a-zA-Z]*c$/.test(t)) {
        return tokens[i + 1];
      }
    }
    return null;
  }
  if (['pwsh', 'pwsh.exe', 'powershell', 'powershell.exe'].includes(first)) {
    for (let i = 1; i < tokens.length - 1; i++) {
      if (/^-(?:c|command)$/i.test(tokens[i])) {
        return tokens.slice(i + 1).join(' ');
      }
      if (/^-(?:e|ec|enc|encodedcommand)$/i.test(tokens[i])) {
        const b64 = tokens[i + 1];
        if (/^[A-Za-z0-9+/=]{8,}$/.test(b64)) {
          try {
            const decoded = Buffer.from(b64, 'base64').toString('utf16le').replace(/\0/g, '').trim();
            if (decoded) return decoded;
          } catch {
            return null;
          }
        }
      }
    }
    return null;
  }
  if (first === 'cmd' || first === 'cmd.exe') {
    for (let i = 1; i < tokens.length - 1; i++) {
      if (/^\/[ck]$/i.test(tokens[i])) {
        return tokens.slice(i + 1).join(' ');
      }
    }
    return null;
  }
  return null;
}

const GIT_READ_SUBCOMMANDS = new Set([
  'diff',
  'show',
  'cat-file',
  'grep',
  'archive',
  'bundle',
  'format-patch',
]);

async function inspectSingleCommandUnit(unit, currentDir, depth) {
  const shellBlock = checkShellSecretAccess(unit, currentDir);
  if (shellBlock) return shellBlock;

  const wrapped = extractWrappedSubcommand(unit);
  if (wrapped) {
    const innerBlock = await inspectCommandString(wrapped, currentDir, depth + 1);
    if (innerBlock) return innerBlock;
  }

  const gitCmd = parseGitCommand(unit, currentDir);
  if (gitCmd) {
    if (gitCmd.configOverrides.some((ov) => /^core\.hookspath(?:=|$)/i.test(ov))) {
      return BANNER + ' 禁止透過 git -c / --config-env core.hooksPath 停用安全檢查。';
    }
    for (const assignment of gitCmd.envAssignments) {
      if (/^(?:GIT_CONFIG_PARAMETERS|GIT_CONFIG_KEY_\d+)=/i.test(assignment) && /core\.hookspath/i.test(assignment)) {
        return BANNER + ' 禁止透過 Git 環境變數竄改 core.hooksPath。';
      }
      if ((gitCmd.subcommand === 'commit' || gitCmd.subcommand === 'push') && /^GIT_CONFIG_GLOBAL=/i.test(assignment)) {
        return BANNER + ' 禁止透過 GIT_CONFIG_GLOBAL 繞過全域安全檢查。';
      }
    }

    if (gitCmd.subcommand === 'config' && gitCmd.subArgs.some((a) => /^core\.hookspath$/i.test(a))) {
      const operands = gitCmd.subArgs.filter((a) => !a.startsWith('-'));
      const readFlag = gitCmd.subArgs.some((a) => /^--(?:get(?:-all|-regexp|-urlmatch)?|list)$|^-l$/.test(a));
      const mutate = gitCmd.subArgs.some((a) => /^(?:--)?(?:unset(?:-all)?|add|replace-all|set)$/.test(a));
      const readOnly = !mutate && (readFlag || operands[0] === 'get' || operands.length === 1);
      if (!readOnly) return BANNER + ' 禁止修改或停用 git core.hooksPath。';
    }

    if (GIT_READ_SUBCOMMANDS.has(gitCmd.subcommand)) {
      for (const arg of gitCmd.subArgs) {
        if (arg.startsWith('-')) continue;
        const colonParts = arg.includes(':') ? arg.split(':').filter(Boolean) : [arg];
        for (const cp of colonParts) {
          if (isSecretFilePath(cp, { allowGlobs: true })) {
            return `${BANNER} 禁止透過 git ${gitCmd.subcommand} 讀取或匯出敏感密鑰檔案「${arg}」。`;
          }
        }
      }
    }

    const repoDir = gitCmd.repoOverride ? resolveDir(currentDir, gitCmd.repoOverride) : currentDir;
    const extraGitArgs = [];
    if (gitCmd.gitDirOverride) extraGitArgs.push('--git-dir=' + gitCmd.gitDirOverride);
    if (gitCmd.workTreeOverride) extraGitArgs.push('--work-tree=' + gitCmd.workTreeOverride);

    if (gitCmd.subcommand === 'add') {
      const blockReason = inspectGitAdd(repoDir, gitCmd.subArgs, extraGitArgs);
      if (blockReason) return blockReason;
    } else if (gitCmd.subcommand === 'commit' || gitCmd.subcommand === 'push') {
      const blockReason = await inspectGitCommitOrPush(
        repoDir,
        gitCmd.subcommand,
        gitCmd.subArgs,
        gitCmd.configOverrides,
        extraGitArgs
      );
      if (blockReason) return blockReason;
    }
  }

  return null;
}

async function inspectCommandString(cmd, initialCwd, depth = 0) {
  if (depth > 8) return BANNER + ' Fail-Closed：巢狀命令層數過多，無法完成檢查。';
  let currentDir = initialCwd || process.cwd();
  const stack = [];
  for (const seg of splitCommandSegments(cmd)) {
    timeLeft();
    for (const sub of extractCommandSubstitutions(seg)) {
      const blocked = await inspectCommandString(sub, currentDir, depth + 1);
      if (blocked) return blocked;
    }
    const parts = splitPipeParts(seg);
    if (parts.length > 1) {
      // Inspect cross-pipe writes once, then check each command in its own right.
      const blocked = checkShellSecretAccess(seg, currentDir);
      if (blocked) return blocked;
    }
    for (const part of parts) {
      const blocked = await inspectSingleCommandUnit(part, currentDir, depth);
      if (blocked) return blocked;
    }
    if (parts.length !== 1) continue;
    const cd = seg.match(/^(cd|chdir|set-location|sl|push-location|pushd)\s+(?:(?:-LiteralPath|-Path|\/d|--)\s+)?(.+)$/i);
    if (cd) {
      if (/^push/i.test(cd[1])) stack.push(currentDir);
      currentDir = resolveDir(currentDir, cd[2].trim());
    } else if (/^(?:pop-location|popd)$/i.test(seg) && stack.length) {
      currentDir = stack.pop();
    } else if (/^cd$/i.test(seg)) {
      currentDir = os.homedir();
    }
  }
  return null;
}

async function handleRunCommand(args, initialCwd) {
  agentDeadline = performance.now() + 12000;
  const cmd = normalizeShellCommand(args);
  if (!cmd) return invalidInput();
  const blockReason = await inspectCommandString(cmd, initialCwd);
  return blockReason ? respondDeny(blockReason) : respondAllow();
}

function fileArgument(args) {
  return args.Path ?? args.AbsolutePath ?? args.TargetFile ?? args.file_path ?? args.filePath ??
    args.target_file ?? args.targetFile ?? args.notebook_path ?? args.notebookPath ?? args.path;
}

function validString(value) {
  return typeof value === 'string' && value.trim().length > 0 && !value.includes('\0');
}

function handleFileRead(args, baseDir) {
  const target = fileArgument(args);
  if (!validString(target)) return invalidInput();
  if (isSecretFilePath(target) || resolveSymlinkSecretTarget(target, baseDir)) {
    return respondDeny(BANNER + ' .env 密鑰隔離已攔截敏感檔案或其連結。請改讀 .env.example。');
  }
  return respondAllow();
}

function handleSearchTool(args, toolName, baseDir) {
  const isFileGlobTool = toolName === 'glob' || toolName === 'find_by_name';
  const targetPath = fileArgument(args) ?? args.SearchPath ?? args.SearchDirectory ?? '';
  const targetGlob = args.glob ?? '';
  const filePattern = isFileGlobTool ? (args.pattern ?? args.Pattern ?? '') : '';
  const contentQuery = !isFileGlobTool ? (args.pattern ?? args.Pattern ?? args.Query ?? args.query ?? '') : '';
  const includes = args.Includes ?? args.includes ?? [];
  const fileType = args.type ?? '';
  if (!validString(isFileGlobTool ? filePattern : contentQuery) ||
      typeof targetPath !== 'string' || typeof targetGlob !== 'string' ||
      typeof fileType !== 'string' ||
      !Array.isArray(includes) || !includes.every(validString)) return invalidInput();

  if (targetPath && isSecretFilePath(targetPath, { allowGlobs: true })) {
    return respondDeny(
      `${BANNER} 禁止搜尋敏感密鑰檔案「${targetPath}」。請改查 .env.example。`
    );
  }
  if (targetPath) {
    const symTarget = resolveSymlinkSecretTarget(targetPath, baseDir);
    if (symTarget) {
      return respondDeny(
        `${BANNER} 禁止透過符號連結搜尋敏感密鑰檔案「${targetPath}」→「${path.basename(symTarget)}」。`
      );
    }
  }
  if (targetGlob && isSecretFilePath(targetGlob, { allowGlobs: true })) {
    return respondDeny(
      `${BANNER} 禁止以萬用字元「${targetGlob}」搜尋敏感密鑰檔案。`
    );
  }
  if (filePattern && isSecretFilePath(filePattern, { allowGlobs: true })) {
    return respondDeny(
      `${BANNER} 禁止以檔名樣式「${filePattern}」搜尋敏感密鑰檔案。`
    );
  }
  for (const inc of includes) {
    if (isSecretFilePath(inc, { allowGlobs: true })) {
      return respondDeny(`${BANNER} 禁止將敏感密鑰檔案「${inc}」納入搜尋範圍。`);
    }
  }

  // Indirect Grep folder protection: block hidden/no-ignore flags or secret queries in directories containing .env
  if (!isFileGlobTool) {
    const flags = args.flags ?? args.options ?? '';
    const flagsStr = Array.isArray(flags) ? flags.join(' ') : String(flags);
    if (
      args?.hidden === true ||
      args?.no_ignore === true ||
      args?.noIgnore === true ||
      args?.unrestricted === true ||
      /(?:^|\s)(?:--hidden|--no-ignore(?:-dot|-vcs)?|--unrestricted|-u+)(?=$|\s)/.test(flagsStr)
    ) {
      return respondDeny(
        BANNER + ' 禁止以 hidden / no-ignore 模式搜尋資料夾，避免間接讀取 .env 等敏感檔案。'
      );
    }

    const hasSafeCodeGlob = Boolean(targetGlob && isCodeGlob(targetGlob));
    const hasOnlySafeIncludes = includes.length > 0 && includes.every(isCodeGlob);
    const hasSafeCodeType = Boolean(fileType && SAFE_GREP_TYPES.has(fileType.trim().toLowerCase()));
    const searchDir = targetPath ? resolveDir(baseDir, targetPath) : baseDir;
    const looksLikeSecretQuery =
      Boolean(contentQuery) &&
      (SECRET_QUERY_REGEX.test(contentQuery) || /^(?:\.\*|\.\+|\\\.+|=|\.)$/.test(contentQuery.trim()));

    if (
      looksLikeSecretQuery &&
      !hasSafeCodeGlob &&
      !hasOnlySafeIncludes &&
      !hasSafeCodeType &&
      dirContainsSecretFile(searchDir)
    ) {
      return respondDeny(
        BANNER + ' 偵測到搜尋目錄含有敏感密鑰檔（如 .env）且查詢內容涉及密鑰關鍵字。請指定子目錄（如 path: "src/"）或加上安全副檔名過濾（如 glob: "*.ts"）。'
      );
    }
  }

  return respondAllow();
}

function extractWriteContent(args) {
  const chunks = [];
  const fields = ['Content', 'CodeContent', 'Replacement', 'ReplacementContent', 'content',
    'new_string', 'newString', 'new_source', 'newSource', 'new_text', 'newText'];
  function collect(item) {
    if (!item || typeof item !== 'object') return false;
    const start = chunks.length;
    for (const key of fields) {
      if (!Object.hasOwn(item, key)) continue;
      if (typeof item[key] !== 'string') return false;
      chunks.push(item[key]);
    }
    return chunks.length !== start;
  }
  if (fields.some((key) => Object.hasOwn(args, key)) && !collect(args)) return null;
  for (const key of ['Edits', 'edits', 'ReplacementChunks']) {
    if (Object.hasOwn(args, key) && (!Array.isArray(args[key]) || !args[key].every(collect))) return null;
  }
  if (!chunks.length && args.edit_mode !== 'delete') return null;
  return chunks.join('\n');
}

function checkWriteTarget(target, baseDir) {
  if (isProtectedSafeguardInstallPath(target, baseDir)) {
    return BANNER + ' 自我保護：禁止 Agent 修改已安裝的安全門禁檔案。請由使用者執行 install.mjs 更新。';
  }
  if (isSecretFilePath(target) || resolveSymlinkSecretTarget(target, baseDir)) {
    return BANNER + ' .env 密鑰隔離已攔截敏感檔案或其連結。請改編輯 .env.example。';
  }
  return null;
}

function handleFileWrite(args, baseDir) {
  const targetPath = fileArgument(args);
  if (!validString(targetPath)) return invalidInput();
  const blocked = checkWriteTarget(targetPath, baseDir);
  if (blocked) return respondDeny(blocked);
  const content = extractWriteContent(args);
  if (content === null) return invalidInput();
  if (isGitConfigFile(targetPath, baseDir) && /hookspath/i.test(JSON.stringify(args))) {
    return respondDeny(BANNER + ' 自我保護：禁止竄改 Git core.hooksPath。');
  }
  const findings = scanSecretsInText(content, targetPath);
  if (findings.length) {
    return respondDeny(
      BANNER + ' 禁止寫入疑似真實密鑰：\n' + formatFindings(findings) +
      '\n請改用環境變數讀取，切勿將真實密鑰寫進程式碼或設定檔。'
    );
  }
  return respondAllow();
}

function handleApplyPatch(args, baseDir) {
  const patchText = typeof args === 'string' ? args
    : args.command ?? args.input ?? args.patch ?? args.patchText ?? args.diff ?? args.content;
  if (!validString(patchText)) return invalidInput();

  let currentFile;
  let gitConfig = false;
  const lines = patchText.split(/\r?\n/);
  const findings = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^GIT binary patch$/.test(line)) {
      return respondDeny(BANNER + ' Fail-Closed：不允許透過 binary patch 繞過內容密鑰掃描。');
    }
    const header = line.match(/^\*\*\*\s+(?:(?:Add|Update|Delete)\s+File|Move to(?: File)?):\s*(.+)$/i);
    const rename = line.match(/^(?:rename|copy) (?:from|to) (.+)$/);
    const diffGit = line.match(/^diff --git (?:"a\/([^"]+)"|a\/(\S+)) (?:"b\/([^"]+)"|b\/(\S+))$/);
    const paths = [];
    let plusHunkLine = null;
    if (header || rename) {
      paths.push((header || rename)[1].trim());
    } else if (diffGit) {
      paths.push(diffGit[1] || diffGit[2], diffGit[3] || diffGit[4]);
    } else if (line.startsWith('--- ') && lines[i + 1]?.startsWith('+++ ')) {
      // A unified header is a pair, but inside a hunk a removed line starting with
      // "--- " can immediately precede an added line starting with "+++ ".
      const plusLine = lines[++i];
      plusHunkLine = plusLine;
      for (const entry of [line, plusLine]) {
        const name = entry.slice(4).split('\t', 1)[0].trim().replace(/^"|"$/g, '');
        if (name !== '/dev/null') paths.push(name.replace(/^[ab]\//, ''));
      }
    }
    if (paths.length) {
      gitConfig = false;
      for (const target of paths) {
        if (!validString(target)) return invalidInput();
        const blocked = checkWriteTarget(target, baseDir);
        if (blocked) return respondDeny(blocked);
        currentFile = target;
        gitConfig ||= isGitConfigFile(target, baseDir);
      }
      if (plusHunkLine !== null) {
        if (gitConfig && /hookspath/i.test(plusHunkLine)) {
          return respondDeny(BANNER + ' 自我保護：禁止 patch 竄改 Git core.hooksPath。');
        }
        findings.push(...scanSecretsInText(plusHunkLine.slice(1), currentFile || '(patch)'));
        if (findings.length >= 6) break;
      }
      continue;
    }
    if (gitConfig && /^[+-].*hookspath/i.test(line)) {
      return respondDeny(BANNER + ' 自我保護：禁止 patch 竄改 Git core.hooksPath。');
    }
    if (line.startsWith('+')) {
      if (!currentFile) return invalidInput();
      findings.push(...scanSecretsInText(line.slice(1), currentFile));
      if (findings.length >= 6) break;
    }
  }

  if (!currentFile) return invalidInput();
  if (findings.length) {
    return respondDeny(
      BANNER + ' 攔截 patch 寫入疑似真實密鑰／憑證：\n' +
      formatFindings(findings.slice(0, 6)) + '\n請改用環境變數讀取。'
    );
  }
  return respondAllow();
}

async function inspectPushUpdates(repoDir, input) {
  const format = runGit(repoDir, ['rev-parse', '--show-object-format'])?.trim();
  if (!['sha1', 'sha256'].includes(format)) return gitFailure('pre-push');
  if (input === '') {
    // An actual no-op push has no updates. Keep the standalone HEAD check for manual use.
    return process.argv.includes('--from-git') ? null : inspectPushCommand(repoDir, []);
  }
  const length = format === 'sha256' ? 64 : 40;
  const oid = new RegExp(`^[a-fA-F0-9]{${length}}$`);
  const zero = '0'.repeat(length);
  const ranges = new Set();
  for (const line of input.replace(/\r?\n$/, '').split(/\r?\n/)) {
    const columns = line.split(' ');
    if (columns.length !== 4 || columns.some((s) => !s || /\s/.test(s))) return gitFailure('pre-push stdin');
    const [localRef, local, , remote] = columns;
    if (!oid.test(local) || !oid.test(remote)) return gitFailure('pre-push OID');
    if (local === zero) {
      if (remote === zero || localRef !== '(delete)') return gitFailure('pre-push delete');
      continue;
    }
    if (localRef === '(delete)') return gitFailure('pre-push delete');
    // A different remote's tracking ref does not prove the destination has this history.
    ranges.add(remote === zero ? local : `${remote}..${local}`);
  }
  for (const range of ranges) {
    const tip = range.split('..').at(-1);
    const commit = commitId(repoDir, tip);
    if (!commit) return gitFailure('pre-push commit');
    let tag = tip.toLowerCase();
    while (tag !== commit) {
      const text = runGit(repoDir, ['cat-file', 'tag', tag]);
      const next = text?.match(/^object ([0-9a-f]{40}|[0-9a-f]{64})\n/)?.[1];
      if (!next) return gitFailure('pre-push tag');
      const hits = scanSecretsInText(text, '(annotated tag)');
      if (hits.length) return blockedFindings(hits, 'push');
      tag = next;
    }
    const blocked = await inspectGitLogRange(repoDir, [range]);
    if (blocked) return blocked;
  }
  return null;
}

async function runNativeGit(tool) {
  activeProtocol = 'git-native';
  activeToolName = tool;
  let reason;
  try {
    reason = tool === 'pre-commit'
      ? await inspectGitCommitOrPush(process.cwd(), 'commit', [])
      : await inspectPushUpdates(process.cwd(), fs.readFileSync(0, 'utf8'));
  } catch {
    reason = gitFailure(tool);
  }
  if (reason) {
    appendAuditLog({ protocol: activeProtocol, tool, reason });
    process.stderr.write(safeReason(reason) + '\n');
    process.exitCode = 1;
  }
}

function displayPath(file) {
  if (scanSecretsInText(file).length) return '[REDACTED PATH]';
  return file.replace(/[\x00-\x1f\x7f]/g, '?');
}

function runStandaloneScan() {
  const args = process.argv.slice(2);
  const jsonMode = args.includes('--json');
  const respectIgnore = args.includes('--respect-gitignore');
  const targets = args.filter((arg) => !arg.startsWith('--'));
  const rootDir = path.resolve(targets[0] || '.');
  const result = {
    version: SAFEGUARD_VERSION, rootDir: displayPath(rootDir), complete: true, filesScanned: 0,
    sensitiveFiles: [], findings: [], errors: [],
    skipped: { binary: 0, symlinks: 0, ignored: 0, directories: 0, special: 0 },
  };
  function error(file, code) {
    result.errors.push({ file: displayPath(file), code: code || 'READ_FAILED' });
    result.complete = false;
  }

  function scan() {
    if (targets.length > 1 || args.some((arg) => arg.startsWith('--') &&
        !['--scan', '--json', '--respect-gitignore'].includes(arg))) return error('.', 'INVALID_ARGUMENT');
    if (!fs.lstatSync(rootDir).isDirectory()) return error('.', 'NOT_DIRECTORY');
    const inGit = Boolean(workTreeRoot(rootDir));
    if (!inGit && (respectIgnore || fs.existsSync(path.join(rootDir, '.git')))) return error('.', 'GIT_UNAVAILABLE');

    // ls-files keeps tracked files even if a later ignore rule matches them.
    let selected;
    const selectedDirs = new Set();
    if (respectIgnore) {
      const names = runGit(rootDir, ['ls-files', '--cached', '--others', '--exclude-standard', '-z', '--', '.']);
      if (names === null) return error('.', 'GIT_LIST_FAILED');
      selected = new Set(names.split('\0').map((file) => path.normalize(file)));
      for (const file of selected) {
        let parent = path.dirname(file);
        while (parent !== '.' && !selectedDirs.has(parent)) {
          selectedDirs.add(parent);
          parent = path.dirname(parent);
        }
      }
    }

    const sensitive = [];
    const queue = [rootDir];
    while (queue.length) {
      const dir = queue.pop();
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch (err) {
        error(path.relative(rootDir, dir) || '.', err.code);
        continue;
      }
      for (const ent of entries) {
        if (ent.name === '.git' || ent.name === 'node_modules') {
          result.skipped.directories++;
          continue;
        }
        const full = path.join(dir, ent.name);
        const rel = path.relative(rootDir, full);
        if (ent.isDirectory()) {
          if (selected && !selectedDirs.has(rel)) result.skipped.directories++;
          else queue.push(full);
          continue;
        }
        if (selected && !selected.has(rel)) {
          result.skipped.ignored++;
          continue;
        }
        if (isSecretFilePath(rel, { allowGlobs: false })) sensitive.push(rel);
        if (ent.isSymbolicLink()) {
          result.skipped.symlinks++;
          continue;
        }
        if (!ent.isFile()) {
          result.skipped.special++;
          continue;
        }
        try {
          const scanner = scanRegularFile(full, rel);
          if (scanner.binary) {
            result.skipped.binary++;
            continue;
          }
          result.filesScanned++;
          for (const finding of scanner.findings) {
            result.findings.push({ ...finding, file: displayPath(rel) });
          }
        } catch (err) {
          error(rel, err.code);
        }
      }
    }
    // Check candidate names in one Git process. Default scans still inspect
    // ignored file contents, as in v3.1, without flagging an ignored name alone.
    const ignored = new Set();
    if (inGit && !respectIgnore && sensitive.length) {
      const input = sensitive.join('\0') + '\0';
      const check = spawnSync('git', [...GIT_ARGS, 'check-ignore', '--stdin', '-z'], {
        cwd: rootDir, env: GIT_ENV, input, encoding: 'utf8', windowsHide: true,
        maxBuffer: Math.max(1024 * 1024, Buffer.byteLength(input) + 1),
      });
      if (check.status === 0) {
        for (const file of check.stdout.split('\0')) ignored.add(path.normalize(file));
      } else if (check.status !== 1) error('.', 'GIT_IGNORE_FAILED');
    }
    result.sensitiveFiles = sensitive.filter((file) => !ignored.has(file)).map(displayPath);
  }

  try {
    scan();
  } catch (err) {
    error('.', err.code);
  }
  const detected = result.sensitiveFiles.length || result.findings.length;
  process.exitCode = !result.complete ? 2 : detected ? 1 : 0;
  if (jsonMode) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    return;
  }
  console.log(`zack-ai-lab-safeguard ${SAFEGUARD_VERSION} 掃描${result.complete ? '完成' : '未完成'}：${result.rootDir}`);
  const { binary, symlinks, ignored, directories, special } = result.skipped;
  console.log(`已掃描 ${result.filesScanned} 個文字檔，略過 ${binary} 個二進位檔、${symlinks} 個連結、${ignored} 個忽略檔、${directories} 個排除目錄和 ${special} 個特殊檔。`);
  if (!process.exitCode) console.log('[OK] 掃描範圍內未發現敏感檔名或疑似硬編碼密鑰。');
  for (const file of result.sensitiveFiles) console.log(`[SENSITIVE FILE] ${file}`);
  if (result.findings.length) console.log(formatFindings(result.findings));
  for (const { file, code } of result.errors) console.error(`[ERROR] ${file} (${code})`);
}

async function main() {
  if (process.argv.includes('--scan')) return runStandaloneScan();
  if (process.argv.includes('--version') || process.argv.includes('-v')) {
    console.log(`zack-ai-lab-safeguard ${SAFEGUARD_VERSION}`);
    process.exit(0);
  }
  if (process.argv.includes('--git-pre-commit')) {
    return runNativeGit('pre-commit');
  }
  if (process.argv.includes('--git-pre-push')) {
    return runNativeGit('pre-push');
  }

  let raw;
  try {
    raw = fs.readFileSync(0, 'utf8');
  } catch {
    activeProtocol = guessProtocolFromRaw('');
    return respondDeny(BANNER + ' Fail-Closed：無法讀取 Hook 輸入。');
  }

  activeProtocol = guessProtocolFromRaw(raw);
  if (!raw.trim()) return invalidInput();

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    // SyntaxError.message can embed fragments of the original input.
    return respondDeny(BANNER + ' Fail-Closed：Hook JSON 解析失敗，拒絕放行。');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return invalidInput();

  let toolName = '';
  let args = {};
  let cwd = process.cwd();

  if (payload.toolCall && typeof payload.toolCall === 'object') {
    activeProtocol = 'antigravity';
    toolName = String(payload.toolCall.name || '').toLowerCase();
    args = payload.toolCall.args || {};
    cwd =
      payload.cwd ||
      (Array.isArray(payload.workspacePaths) ? payload.workspacePaths[0] : '') ||
      process.cwd();
  } else if (typeof payload.tool_name === 'string' || typeof payload.toolName === 'string') {
    activeProtocol = 'standard';
    toolName = String(payload.tool_name || payload.toolName || '').toLowerCase();
    args = payload.tool_input ?? payload.toolInput ?? {};
    cwd = payload.cwd || process.env.CLAUDE_PROJECT_DIR || process.cwd();
  } else {
    return respondDeny(
      BANNER + ' Fail-Closed：無法識別的 Hook 請求格式（非 Antigravity / Claude Code / Codex / Grok Build），拒絕放行。'
    );
  }

  const kind = TOOL_KINDS.get(toolName);
  if (!kind || payload.toolInputTruncated || payload.tool_input_truncated) return invalidInput();
  activeToolName = toolName;
  if (!validString(cwd)) return invalidInput();
  if (kind === 'patch' && typeof args === 'string') return handleApplyPatch(args, cwd);
  if (!args || typeof args !== 'object' || Array.isArray(args)) return invalidInput();
  const workdir = args.workdir ?? args.Cwd ?? args.cwd ?? args.working_directory;
  if (workdir !== undefined) {
    if (!validString(workdir)) return invalidInput();
    cwd = resolveDir(cwd, workdir);
  }
  switch (kind) {
    case 'command': return handleRunCommand(args, cwd);
    case 'patch': return handleApplyPatch(args, cwd);
    case 'read': return handleFileRead(args, cwd);
    case 'write': return handleFileWrite(args, cwd);
    case 'search': return handleSearchTool(args, toolName, cwd);
    default: return invalidInput();
  }
}

main().catch(() => {
  const message = BANNER + ' Fail-Closed：安全門禁執行發生未預期錯誤，拒絕放行。';
  if (process.argv.slice(2).some((a) => ['--scan', '--git-pre-commit', '--git-pre-push'].includes(a))) {
    process.stderr.write(message + '\n');
    process.exitCode = 2;
  } else {
    respondDeny(message);
  }
});
