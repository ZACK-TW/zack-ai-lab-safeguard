#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard v3.1 (Antigravity + Claude Code + Codex CLI + Grok Build + Native Git / 安全門禁)
 * - 4-platform PreToolUse auto-detection: Antigravity, Claude Code, Codex CLI, Grok Build
 * - .env & sensitive key file / glob / brace / quote / escape / ANSI-C / EncodedCommand / symlink isolation
 * - Secret scanning: LINE, n8n (prefix + JWT payload), xAI Grok, OpenAI, Anthropic, Google/Gemini/OAuth,
 *   GitHub, GitLab, Discord, Linear, DigitalOcean, Databricks, PostHog, Bearer tokens, Private Keys, DB URIs
 * - Installed-hook self-protection & redacted local JSONL audit log (~/.zack-ai-lab-safeguard/audit.jsonl)
 * - Standalone repo scanner (`node zack-ai-lab-safeguard.mjs --scan [dir] [--json]`)
 * - Spec-compliant Native Git pre-commit & pre-push (`--git-pre-commit` / `--git-pre-push` w/ stdin parsing)
 * - Fail-closed error handling (parse error / exception / git failure -> deny)
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SAFEGUARD_VERSION = 'v3.1';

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
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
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
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/"']+:[^@\s/"']{8,}@[^\s/"']+/gi,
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
    regex: /["']?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|XAI_API_KEY|FIREBASE_TOKEN|TELA_REMOTE_TOKEN|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_ACCESS_TOKEN|STRIPE_SECRET_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|CLOUDFLARE_API_TOKEN|CF_API_TOKEN|CLOUDFLARE_API_KEY|VERCEL_TOKEN|DISCORD_BOT_TOKEN|NOTION_TOKEN|NOTION_API_KEY|RESEND_API_KEY|PRIVATE_KEY|API_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN)["']?\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{20,})["']?/g,
    valueGroup: 1,
    requireEntropy: true,
    minLength: 20,
  },
];

const PLACEHOLDER_REGEX =
  /(example|sample|placeholder|your[_-]|changeme|replace[_-]?me|dummy|fake|test[_-]?key|xxxx|00000000|process\.env|os\.environ|\$env:|<[^>]+>|\$\{[^}]+\})/i;

const ENV_REF_REGEX = /(?:process\.env|os\.environ|\$env:|<[^>]+>|\$\{[^}]+\})/i;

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
    return '🔒 [安全門禁 v3.1] 偵測到疑似真實密鑰，已遮蔽相關內容。';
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
  return respondDeny('🔒 [安全門禁 v3.1] Fail-Closed：工具輸入缺少必要欄位、格式錯誤或已截斷。');
}

function hasWildcard(str) {
  return /[*?\[{]/.test(str);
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
  if (lower === '.netrc' || lower === '.pypirc') return true;

  return false;
}

function expandSimpleBraces(str) {
  let results = [str];
  for (let pass = 0; pass < 2; pass++) {
    const next = [];
    let changed = false;
    for (const s of results) {
      const m = s.match(/^([^{}]*)\{([^{}]+)\}(.*)$/);
      if (!m || !m[2].includes(',')) {
        next.push(s);
        continue;
      }
      changed = true;
      const [, prefix, inner, suffix] = m;
      for (const alt of inner.split(',')) {
        next.push(`${prefix}${alt}${suffix}`);
        if (next.length >= 16) break;
      }
      if (next.length >= 16) break;
    }
    results = next.slice(0, 16);
    if (!changed) break;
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
  if (isSecretBasename(path.posix.basename(norm1).toLowerCase(), allowGlobs)) {
    return true;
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

const SAFE_CODE_GLOB_REGEX =
  /^\*?\.\{?(?:ts|tsx|js|jsx|mjs|cjs|py|go|rs|rb|java|kt|swift|c|cpp|h|hpp|cs|php|md|html|css|scss|vue|svelte|sql|sh|ps1)(?:,[a-z0-9]+)*\}?$/i;

function dirContainsSecretFile(dirPath, maxDepth = 2) {
  if (!dirPath || typeof dirPath !== 'string') return false;
  try {
    const root = path.resolve(dirPath);
    if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) return false;
    let inspected = 0;
    const queue = [{ dir: root, depth: 0 }];
    while (queue.length > 0 && inspected < 60) {
      const { dir, depth } = queue.shift();
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const ent of entries) {
        inspected++;
        if (inspected > 60) break;
        if (ent.name === '.git' || ent.name === 'node_modules') continue;
        if (ent.isFile() && isSecretFilePath(ent.name, { allowGlobs: false })) {
          return true;
        }
        if (ent.isDirectory() && depth < maxDepth) {
          queue.push({ dir: path.join(dir, ent.name), depth: depth + 1 });
        }
      }
    }
  } catch {
    return false;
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
    return norm === `${home}/.gemini/config/hooks.json` ||
      norm === `${home}/.gemini/config/hooks/zack-ai-lab-safeguard.mjs` ||
      norm === `${home}/.zack-ai-lab-safeguard/git-hooks` ||
      norm.startsWith(`${home}/.zack-ai-lab-safeguard/git-hooks/`) ||
      /\/\.claude\/settings(?:\.local)?\.json$/.test(norm) ||
      /\/\.(?:agents|codex)\/hooks\.json$/.test(norm) ||
      /\/\.(?:agents|codex|claude|grok)\/hooks\/zack-ai-lab-safeguard\.mjs$/.test(norm) ||
      /\/\.grok\/hooks\/zack-ai-lab-safeguard\.json$/.test(norm) ||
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

function scanJwtAndBase64Secrets(text, fileLabel, findings, seen) {
  // 1. JWT detection with payload classification (n8n, LINE, Supabase, generic JWT)
  const jwtRegex = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/g;
  let m;
  while ((m = jwtRegex.exec(text)) !== null) {
    const token = m[0];
    if (PLACEHOLDER_REGEX.test(token)) continue;
    const parts = token.split('.');
    const header = decodeBase64UrlJson(parts[0]);
    const payload = decodeBase64UrlJson(parts[1]);
    if (!header || !payload) continue;

    // Ignore the canonical jwt.io documentation example
    if (payload.sub === '1234567890' && payload.name === 'John Doe') continue;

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
        findings.push({ rule: ruleName, preview: '[REDACTED]', file: fileLabel || '(inline)' });
      }
      if (findings.length >= 6) return;
    }
  }

  // 2. Standalone LINE Long-Lived Channel Access Token (~172 chars Base64 with + or /)
  // Strip data:...;base64,... URIs first to avoid false positives on inline images/fonts
  const withoutDataUris = text.replace(/data:[a-z0-9/+.-]+;base64,[A-Za-z0-9+/=]+/gi, '');
  const lineLongTokenRegex = /(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{155,215}={0,2})(?![A-Za-z0-9+/=])/g;
  while ((m = lineLongTokenRegex.exec(withoutDataUris)) !== null) {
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
      findings.push({ rule: ruleName, preview: '[REDACTED]', file: fileLabel || '(inline)' });
    }
    if (findings.length >= 6) return;
  }
}

function scanSecretsInText(text, fileLabel = '') {
  if (!text || typeof text !== 'string') return [];

  const findings = [];
  const seen = new Set();

  for (const rule of SECRET_PATTERNS) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      const fullMatch = match[0];
      const candidate = rule.valueGroup ? match[rule.valueGroup] : fullMatch;
      if (!candidate) continue;
      if (PLACEHOLDER_REGEX.test(candidate) || ENV_REF_REGEX.test(fullMatch)) continue;
      if (rule.requireEntropy && !hasLikelySecretEntropy(candidate, rule.minLength || 20)) continue;

      const key = rule.name;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          rule: rule.name,
          preview: '[REDACTED]',
          file: fileLabel || '(inline)',
        });
      }
      if (findings.length >= 6) return findings;
    }
  }

  scanJwtAndBase64Secrets(text, fileLabel, findings, seen);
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

function extractPathCandidatesFromShell(seg) {
  const rawTokens = tokenizeSegment(seg);
  const candidates = [];
  for (const rawTok of rawTokens) {
    candidates.push(rawTok);
    const spaceParts = /\s/.test(rawTok) ? rawTok.split(/\s+/).filter(Boolean) : [rawTok];
    for (const sp of spaceParts) {
      if (sp !== rawTok) candidates.push(sp);
      // Keep brace expressions intact for expandSimpleBraces, then also split on redirections/assignments
      const subParts = sp.includes('{') && sp.includes('}')
        ? sp.split(/[=<>|`()]/).filter(Boolean)
        : sp.split(/[=<>|`(),{}]/).filter(Boolean);
      for (const part of subParts) {
        if (part !== sp) candidates.push(part);
      }
    }
  }
  return candidates;
}

function resolveDir(baseDir, target) {
  if (!target) return baseDir;
  const cleaned = target.replace(/^["']|["']$/g, '');
  if (path.isAbsolute(cleaned)) return cleaned;
  return path.resolve(baseDir || process.cwd(), cleaned);
}

function runGit(repoDir, gitArgs) {
  try {
    return execFileSync('git', ['-c', 'core.quotepath=false', ...gitArgs], {
      cwd: repoDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 10 * 1024 * 1024,
      windowsHide: true,
    });
  } catch {
    return null;
  }
}

function isGitRepo(dir) {
  if (!dir || !fs.existsSync(dir)) return false;
  const out = runGit(dir, ['rev-parse', '--is-inside-work-tree']);
  return out !== null && out.trim() === 'true';
}

function scanDiffForSecrets(diffText) {
  if (!diffText) return [];
  const findings = [];
  let currentFile = '(staged)';

  for (const line of diffText.split(/\r?\n/)) {
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    const addedContent = line.slice(1);
    const hits = scanSecretsInText(addedContent, currentFile);
    for (const hit of hits) {
      findings.push(hit);
      if (findings.length >= 6) return findings;
    }
  }
  return findings;
}

function formatFindings(findings) {
  return findings.map((f) => `- ${f.file}: ${f.rule} (${f.preview})`).join('\n');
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

  // 1. Block full environment variable dumps (`printenv`, `env`, `env | ...`, `export -p`, `declare -p`, `Get-ChildItem Env:`)
  if (
    /(?:^|\s|\|)(?:printenv(?=$|\s|\|)|export\s+-p\b|declare\s+-[a-zA-Z]*p[a-zA-Z]*\b|(?:Get-ChildItem|gci|dir|ls|Get-Item)\s+(?:-Path\s+)?Env:(?=$|\s|\\|\/|\*|["'])|\[(?:System\.)?Environment\]::GetEnvironmentVariables)/i.test(
      trimmed
    ) ||
    /^env(?:\s+(?:-[0u]|--null)|\s*[|>]|$)/i.test(trimmed)
  ) {
    return '🔒 [安全門禁 v3.1] 禁止傾印系統環境變數清單（可能暴露密鑰）。請改用具體的非敏感變數檢查。';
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
    return '🔒 [安全門禁 v3.1] 禁止透過終端機輸出或傳送敏感密鑰環境變數。';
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
      return '🔒 [安全門禁 v3.1] 禁止透過腳本傾印完整環境變數（process.env / os.environ）。請僅讀取單一非敏感設定鍵。';
    }
    if (
      /(?:process\.env|os\.environ(?:\.get)?|os\.getenv)\s*(?:\.\s*|[\[(]\s*["'])[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*/i.test(
        trimmed
      )
    ) {
      return '🔒 [安全門禁 v3.1] 禁止透過腳本讀取或輸出敏感密鑰環境變數。';
    }
  }

  // 4. Block input OR output redirections targeting secret files, globs, or installed safeguard paths
  const redirMatches = trimmed.matchAll(/[<>]{1,2}\s*([^\s;|&)>]+)/g);
  for (const rm of redirMatches) {
    const target = tokenizeSegment(rm[1])[0] || rm[1];
    if (isSecretFilePath(target, { allowGlobs: true })) {
      return `🔒 [安全門禁 v3.1] 禁止透過重導向讀寫敏感密鑰檔案「${target}」。`;
    }
    if (isProtectedSafeguardInstallPath(target, baseDir)) {
      return `🔒 [安全門禁 v3.1] 自我保護：禁止透過終端機覆寫已安裝的安全門禁檔案「${target}」。`;
    }
  }

  // 4b. Self-protection: block destructive or mutating shell commands targeting live installed safeguard files
  if (
    /(?:^|\||\s)(?:rm|del|erase|rmdir|remove-item|ri|mv|move|move-item|sed|truncate|set-content|sc|add-content|ac|out-file|chmod|chown|unlink)\b/i.test(
      trimmed
    )
  ) {
    for (const tok of tokenizeSegment(trimmed)) {
      if (isProtectedSafeguardInstallPath(tok, baseDir)) {
        return `🔒 [安全門禁 v3.1] 自我保護：禁止透過終端機刪除或竄改已安裝的安全門禁檔案「${tok}」。`;
      }
    }
  }

  // 5. Scan shell file-write commands for hardcoded secret literals (e.g. `echo "k=n8n_api_..." > config.js`)
  if (/(?:[>]{1,2}|<<|\b(?:tee|set-content|sc|add-content|ac|out-file)\b)/i.test(trimmed)) {
    const writeFindings = scanSecretsInText(trimmed, '(shell-write)');
    if (writeFindings.length > 0) {
      return (
        '🔒 [安全門禁 v3.1] 禁止透過終端機將疑似真實密鑰寫入檔案：\n' +
        `${formatFindings(writeFindings)}\n` +
        '請改用環境變數讀取，切勿將真實密鑰寫入程式碼或設定檔。'
      );
    }
  }

  // 5b. Indirect secret reads: Docker compose interpolation & env dumps
  if (/\bdocker(?:\s+compose|-compose)\b/i.test(trimmed)) {
    if (/\bconfig\b/i.test(trimmed) && !/--no-interpolate\b/i.test(trimmed)) {
      return '🔒 [安全門禁 v3.1] docker compose config 會展開並印出 .env 密鑰內容，請改加 --no-interpolate。';
    }
    if (/\b--env-file(?:=|\s+)(\S+)/i.test(trimmed)) {
      const m = trimmed.match(/\b--env-file(?:=|\s+)(\S+)/i);
      if (m && isSecretFilePath(m[1], { allowGlobs: true })) {
        return `🔒 [安全門禁 v3.1] 禁止透過 docker --env-file 直接帶入敏感環境檔「${m[1]}」。`;
      }
    }
  }
  if (/\bdocker\s+inspect\b/i.test(trimmed) && /\bEnv\b/i.test(trimmed)) {
    return '🔒 [安全門禁 v3.1] 禁止透過 docker inspect 傾印容器環境變數（Env）。';
  }

  // 5c. Indirect secret reads: recursive grep / findstr /S & ripgrep hidden/no-ignore
  {
    const segTokens = tokenizeSegment(trimmed);
    const cmdHead = segTokens[0] ? path.basename(segTokens[0]).toLowerCase() : '';
    const hasEnvExclude = segTokens.some((t) =>
      /^--exclude(?:=.*env.*|-from=.*\.gitignore)?$/i.test(t) ||
      /^!(?:\*\.env|\.env\*)$/i.test(t)
    );

    if (
      (cmdHead === 'grep' || cmdHead === 'egrep' || cmdHead === 'fgrep') &&
      segTokens.some((t) => t === '--recursive' || /^-[a-zA-Z]*[rR][a-zA-Z]*$/.test(t)) &&
      !hasEnvExclude
    ) {
      const positionals = [];
      for (let i = 1; i < segTokens.length; i++) {
        const t = segTokens[i];
        if (t === '-e' || t === '--regexp' || t === '-m' || t === '-A' || t === '-B' || t === '-C') {
          if (t === '-e' || t === '--regexp') positionals.push(segTokens[++i] || '');
          else i++;
          continue;
        }
        if (t.startsWith('-')) continue;
        positionals.push(t);
      }
      const patternArg = positionals[0] || '';
      const targetArgs = positionals.slice(1);
      const effectiveDirs = targetArgs.length > 0 ? targetArgs : ['.'];
      const hasSecretQuery = SECRET_QUERY_REGEX.test(patternArg) || /^(?:\.\*|\.\+|\\\.+|=|\.)$/.test(patternArg);
      const targetHasSecret = effectiveDirs.some((d) => dirContainsSecretFile(resolveDir(baseDir, d), 2));
      if (hasSecretQuery || targetHasSecret) {
        return '🔒 [安全門禁 v3.1] grep -r 不遵守 .gitignore，可能間接印出 .env 內容。請改用 git grep、指定子目錄（如 src/），或加上 --exclude=\'.env*\'。';
      }
    }

    if (
      cmdHead === 'findstr' &&
      segTokens.some((t) => /^\/[a-zA-Z]*s[a-zA-Z]*$/i.test(t))
    ) {
      return '🔒 [安全門禁 v3.1] findstr /s 不遵守 .gitignore，可能間接印出 .env 內容。請改用 git grep 或指定不含 .env 的子目錄。';
    }

    if (
      (cmdHead === 'rg' || cmdHead === 'ripgrep' || cmdHead === 'ag') &&
      segTokens.some((t) =>
        /^--(?:hidden|unrestricted|no-ignore(?:-dot|-vcs)?)$/.test(t) ||
        t === '-.' ||
        /^-[u]+$/.test(t)
      ) &&
      !hasEnvExclude
    ) {
      return `🔒 [安全門禁 v3.1] ${cmdHead} 加上 --hidden / -u / --no-ignore 會搜尋 .env 等隱藏與忽略檔案，已攔截。`;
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

  if (!READ_WRITE_EXFIL_VERB.test(trimmed) && !hasPipeToReader) {
    return null;
  }

  const rawTokensForPaths = tokenizeSegment(trimmed);
  for (const rawTok of rawTokensForPaths) {
    // Skip exclusion flags like `--exclude=.env*` or `--glob=!.env*` so safe exclusions aren't misread as file reads
    if (/^--(?:exclude|exclude-dir|glob)=/i.test(rawTok)) continue;
    const spaceParts = /\s/.test(rawTok) ? rawTok.split(/\s+/).filter(Boolean) : [rawTok];
    const tokCandidates = [rawTok];
    for (const sp of spaceParts) {
      if (/^--(?:exclude|exclude-dir|glob)=/i.test(sp)) continue;
      if (sp !== rawTok) tokCandidates.push(sp);
      const subParts = sp.includes('{') && sp.includes('}')
        ? sp.split(/[=<>|`()]/).filter(Boolean)
        : sp.split(/[=<>|`(),{}]/).filter(Boolean);
      for (const part of subParts) {
        if (part !== sp) tokCandidates.push(part);
      }
    }
    for (const cand of tokCandidates) {
      if (isSecretFilePath(cand, { allowGlobs: true })) {
        return `🔒 [安全門禁 v3.1] 禁止透過終端機讀寫、連結、打包或傳送敏感密鑰檔案／萬用字元「${cand}」。請改讀 .env.example 或由使用者自行處理密鑰。`;
      }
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
    return `🔒 [安全門禁 v3.1] 禁止透過腳本讀取敏感密鑰檔案「${inlineEnvMatch[1]}」。`;
  }

  return null;
}

function parseGitCommand(segment) {
  const tokens = tokenizeSegment(segment);
  if (tokens.length < 2) return null;

  const WRAPPERS = new Set(['command', 'sudo', 'exec', 'time']);
  let startIdx = 0;
  while (startIdx < tokens.length && WRAPPERS.has(path.basename(tokens[startIdx]).toLowerCase())) {
    startIdx++;
  }
  if (startIdx >= tokens.length) return null;

  const first = path.basename(tokens[startIdx]).toLowerCase();
  if (first !== 'git' && first !== 'git.exe') return null;

  let repoOverride = null;
  let subcommand = null;
  const subArgs = [];
  const configOverrides = [];

  for (let i = startIdx + 1; i < tokens.length; i++) {
    const t = tokens[i];
    if (!subcommand) {
      if (t === '-C' && i + 1 < tokens.length) {
        repoOverride = tokens[++i];
        continue;
      }
      if (t.startsWith('-C') && t.length > 2) {
        repoOverride = t.slice(2).replace(/^=/, '');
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
      if (t.startsWith('-')) continue;
      subcommand = t.toLowerCase();
    } else {
      subArgs.push(t);
    }
  }

  if (!subcommand) return null;
  return { repoOverride, subcommand, subArgs, configOverrides };
}

function scanFileOnDiskForSecrets(repoDir, relOrAbsPath) {
  try {
    const fullPath = path.isAbsolute(relOrAbsPath)
      ? relOrAbsPath
      : path.resolve(repoDir, relOrAbsPath);
    if (!fs.existsSync(fullPath)) return [];
    const stat = fs.statSync(fullPath);
    if (!stat.isFile() || stat.size === 0 || stat.size > 512 * 1024) return [];
    const buf = fs.readFileSync(fullPath);
    if (buf.subarray(0, Math.min(buf.length, 4096)).includes(0)) return [];
    return scanSecretsInText(buf.toString('utf8'), relOrAbsPath);
  } catch {
    return [];
  }
}

function inspectGitAdd(repoDir, subArgs) {
  const explicitPaths = [];
  for (const arg of subArgs) {
    if (arg.startsWith('-')) continue;
    if (isSecretFilePath(arg, { allowGlobs: true })) {
      return `🔒 [安全門禁 v3.1] 禁止將敏感密鑰檔案／萬用字元「${arg}」加入 Git 暫存區（git add）。請將其加入 .gitignore 並使用 .env.example。`;
    }
    explicitPaths.push(arg);
  }

  if (!isGitRepo(repoDir)) return null;

  for (const p of explicitPaths) {
    if (['.', '*', './', '.\\'].includes(p)) continue;
    const symTarget = resolveSymlinkSecretTarget(p, repoDir);
    if (symTarget) {
      return `🔒 [安全門禁 v3.1] 禁止透過符號連結暫存敏感密鑰檔案「${p}」→「${path.basename(symTarget)}」。`;
    }
    const hits = scanFileOnDiskForSecrets(repoDir, p);
    if (hits.length > 0) {
      return (
        `🔒 [安全門禁 v3.1] 攔截 git add：檔案「${p}」包含疑似真實密鑰／憑證：\n` +
        `${formatFindings(hits)}\n` +
        `請先移除硬編碼密鑰再暫存。`
      );
    }
  }

  const isWildcard = subArgs.some((a) =>
    ['.', '-A', '--all', '-u', '--update', '*', './', '.\\'].includes(a)
  );
  if (isWildcard) {
    const statusOut = runGit(repoDir, ['status', '--porcelain', '-uall']);
    if (statusOut === null) {
      return '🔒 [安全門禁 v3.1] Fail-Closed：無法檢查 Git 工作區狀態，已中止 git add 全域暫存。';
    }
    const dangerous = [];
    const untrackedToScan = [];
    for (const line of statusOut.split(/\r?\n/)) {
      if (line.length < 4) continue;
      const xy = line.slice(0, 2);
      const filePath = line.slice(3).trim().replace(/^"(.*)"$/, '$1');
      if (isSecretFilePath(filePath, { allowGlobs: false })) {
        dangerous.push(filePath);
      } else if (xy === '??') {
        untrackedToScan.push(filePath);
      }
    }
    if (dangerous.length > 0) {
      return (
        `🔒 [安全門禁 v3.1] 攔截 git add 全域暫存：工作區偵測到未忽略的敏感檔案：\n` +
        dangerous.map((f) => `- ${f}`).join('\n') +
        `\n請先將這些檔案加入 .gitignore 再執行暫存。`
      );
    }

    const unstagedDiff = runGit(repoDir, ['diff', '-U0', '--diff-filter=ACMR']);
    if (unstagedDiff === null) {
      return '🔒 [安全門禁 v3.1] Fail-Closed：無法讀取未暫存 diff，已中止 git add 全域暫存。';
    }
    const findings = scanDiffForSecrets(unstagedDiff);
    for (const uf of untrackedToScan.slice(0, 40)) {
      if (findings.length >= 6) break;
      findings.push(...scanFileOnDiskForSecrets(repoDir, uf));
    }
    if (findings.length > 0) {
      return (
        `🔒 [安全門禁 v3.1] 攔截 git add 全域暫存：待暫存變更中偵測到疑似真實密鑰／憑證：\n` +
        `${formatFindings(findings.slice(0, 6))}\n` +
        `請先移除硬編碼密鑰再暫存。`
      );
    }
  }

  return null;
}

function extractCommitPositionalFiles(subArgs) {
  const FLAGS_WITH_VALUE = new Set([
    '-m',
    '--message',
    '-F',
    '--file',
    '-C',
    '--reuse-message',
    '-c',
    '--reedit-message',
    '--fixup',
    '--squash',
    '--author',
    '--date',
    '--cleanup',
    '-u',
    '--untracked-files',
    '-t',
    '--template',
    '--trailer',
    '--pathspec-from-file',
  ]);
  const files = [];
  let afterDoubleDash = false;

  for (let i = 0; i < subArgs.length; i++) {
    const a = subArgs[i];
    if (a === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash) {
      if (FLAGS_WITH_VALUE.has(a)) {
        i++;
        continue;
      }
      // Combined short flags ending with value-taking flag (e.g. -am "msg")
      if (/^-[a-zA-Z]*[mFCc]$/.test(a)) {
        i++;
        continue;
      }
      if (a.startsWith('-')) continue;
    }
    files.push(a);
  }
  return files;
}

function inspectGitLogRange(repoDir, logArgsBase, label = 'push') {
  const unpushedNames = runGit(repoDir, [...logArgsBase, '--name-only', '--pretty=format:']);
  if (unpushedNames === null) {
    return `🔒 [安全門禁 v3.1] Fail-Closed：無法檢查待推送 commit 檔案清單，已中止 git ${label}。`;
  }

  const forbiddenUnpushed = [
    ...new Set(
      unpushedNames
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)
    ),
  ].filter((f) => isSecretFilePath(f, { allowGlobs: false }));

  if (forbiddenUnpushed.length > 0) {
    return (
      `🔒 [安全門禁 v3.1] 推送前硬攔截（git ${label}）：待推送的 commit 包含敏感密鑰檔案：\n` +
      forbiddenUnpushed.map((f) => `- ${f}`).join('\n') +
      `\n請先從提交紀錄中移除這些檔案再推送。`
    );
  }

  const unpushedDiff = runGit(repoDir, [...logArgsBase, '-p', '-U0', '--pretty=format:']);
  if (unpushedDiff === null) {
    return `🔒 [安全門禁 v3.1] Fail-Closed：無法檢查待推送 commit 內容，已中止 git ${label}。`;
  }

  const unpushedSecrets = scanDiffForSecrets(unpushedDiff);
  if (unpushedSecrets.length > 0) {
    return (
      `🔒 [安全門禁 v3.1] 推送前硬攔截（git ${label}）：待推送的 commit 內容含疑似真實密鑰：\n` +
      `${formatFindings(unpushedSecrets)}\n` +
      `請清理提交內容並輪換相關密鑰後再推送。`
    );
  }

  return null;
}

function inspectGitCommitOrPush(repoDir, subcommand, subArgs, configOverrides = []) {
  // Block tampering with core.hooksPath via `-c core.hooksPath=...`
  if (configOverrides.some((ov) => /^core\.hookspath=/i.test(ov))) {
    return `🔒 [安全門禁 v3.1] 禁止透過 git -c core.hooksPath 繞過原生 Git pre-commit 檢查（git ${subcommand}）。`;
  }

  const hasNoVerify = subArgs.some(
    (a) => a === '--no-verify' || (subcommand === 'commit' && /^-[a-zA-Z]*n[a-zA-Z]*$/.test(a))
  );
  if (hasNoVerify) {
    return `🔒 [安全門禁 v3.1] 禁止使用 --no-verify / -n 繞過提交前安全檢查（git ${subcommand}）。`;
  }

  if (!isGitRepo(repoDir)) {
    return null;
  }

  // Inspect explicit positional files passed directly to `git commit file.js -m "msg"`
  if (subcommand === 'commit') {
    const positionalFiles = extractCommitPositionalFiles(subArgs);
    for (const pf of positionalFiles) {
      if (isSecretFilePath(pf, { allowGlobs: true })) {
        return `🔒 [安全門禁 v3.1] 提交前硬攔截：禁止直接提交敏感檔案「${pf}」。`;
      }
      const hits = scanFileOnDiskForSecrets(repoDir, pf);
      if (hits.length > 0) {
        return (
          `🔒 [安全門禁 v3.1] 提交前硬攔截（git commit ${pf}）：偵測到疑似真實密鑰／憑證：\n` +
          `${formatFindings(hits)}\n` +
          `請移除硬編碼密鑰後再提交。`
        );
      }
    }
  }

  const stagedNamesRaw = runGit(repoDir, ['diff', '--cached', '--name-only', '--diff-filter=ACMR']);
  if (stagedNamesRaw === null) {
    return `🔒 [安全門禁 v3.1] Fail-Closed：無法讀取 Git 暫存清單，已中止 git ${subcommand}。`;
  }

  const stagedNames = stagedNamesRaw
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);

  const commitAllFlag =
    subcommand === 'commit' &&
    subArgs.some((a) => a === '--all' || /^-[a-zA-Z]*a[a-zA-Z]*$/.test(a));

  let unstagedTrackedNames = [];
  if (commitAllFlag) {
    const unstagedRaw = runGit(repoDir, ['diff', '--name-only', '--diff-filter=ACMR']);
    if (unstagedRaw === null) {
      return '🔒 [安全門禁 v3.1] Fail-Closed：無法讀取未暫存檔案清單，已中止 git commit -a。';
    }
    unstagedTrackedNames = unstagedRaw
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  const forbiddenStaged = [...new Set([...stagedNames, ...unstagedTrackedNames])].filter((f) =>
    isSecretFilePath(f, { allowGlobs: false })
  );
  if (forbiddenStaged.length > 0) {
    return (
      `🔒 [安全門禁 v3.1] 提交前硬攔截（git ${subcommand}）：偵測到敏感密鑰檔案已被暫存：\n` +
      forbiddenStaged.map((f) => `- ${f}`).join('\n') +
      `\n請先執行 git reset HEAD <檔案> 並將其加入 .gitignore。`
    );
  }

  const stagedDiff = runGit(repoDir, ['diff', '--cached', '-U0', '--diff-filter=ACMR']);
  if (stagedDiff === null) {
    return `🔒 [安全門禁 v3.1] Fail-Closed：無法讀取 Git 暫存差異，已中止 git ${subcommand}。`;
  }
  const diffFindings = scanDiffForSecrets(stagedDiff);

  if (commitAllFlag) {
    const unstagedDiff = runGit(repoDir, ['diff', '-U0', '--diff-filter=ACMR']);
    if (unstagedDiff === null) {
      return '🔒 [安全門禁 v3.1] Fail-Closed：無法讀取未暫存差異，已中止 git commit -a。';
    }
    diffFindings.push(...scanDiffForSecrets(unstagedDiff));
  }

  if (diffFindings.length > 0) {
    return (
      `🔒 [安全門禁 v3.1] 提交前硬攔截（git ${subcommand}）：在變更內容中偵測到疑似真實密鑰／憑證：\n` +
      `${formatFindings(diffFindings)}\n` +
      `請移除硬編碼密鑰，改用 .env 環境變數（且勿提交 .env）。`
    );
  }

  if (subcommand === 'push') {
    const upstream = runGit(repoDir, ['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}']);
    let logArgsBase = null;
    if (upstream && upstream.trim()) {
      logArgsBase = ['log', `${upstream.trim()}..HEAD`];
    } else {
      const hasHead = runGit(repoDir, ['rev-parse', '--verify', 'HEAD']);
      if (hasHead && hasHead.trim()) {
        // Inspect EVERY commit not yet present on any remote ref (fixes 2-4 and >5 commit blind spot)
        logArgsBase = ['log', 'HEAD', '--not', '--remotes'];
      }
    }

    if (logArgsBase) {
      const rangeBlock = inspectGitLogRange(repoDir, logArgsBase, 'push');
      if (rangeBlock) return rangeBlock;
    }
  }

  return null;
}

function normalizeShellCommand(args) {
  const raw = args?.CommandLine ?? args?.command ?? args?.cmd ?? args?.script;
  if (typeof raw === 'string') return raw.trim();
  if (!Array.isArray(raw) || !raw.length || raw.some((value) => typeof value !== 'string')) return '';
  // Preserve argument boundaries. In particular, git -c and python -c are not shell wrappers.
  return raw.map((arg) => /[\s'"]/.test(arg) ? "'" + arg.replaceAll("'", "'\"'\"'") + "'" : arg).join(' ').trim();
}

function extractWrappedSubcommand(seg) {
  const tokens = tokenizeSegment(seg);
  if (tokens.length < 3) return null;

  const first = path.basename(tokens[0]).toLowerCase();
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

function inspectSingleCommandUnit(unit, currentDir, depth) {
  const shellBlock = checkShellSecretAccess(unit, currentDir);
  if (shellBlock) return shellBlock;

  const wrapped = extractWrappedSubcommand(unit);
  if (wrapped) {
    const innerBlock = inspectCommandString(wrapped, currentDir, depth + 1);
    if (innerBlock) return innerBlock;
  }

  const gitCmd = parseGitCommand(unit);
  if (gitCmd) {
    if (
      gitCmd.subcommand === 'config' &&
      gitCmd.subArgs.some((a) => /^core\.hookspath$/i.test(a)) &&
      !gitCmd.subArgs.some((a) => a === '--get' || a === '--list' || a === '-l' || a === '--show-origin')
    ) {
      return '🔒 [安全門禁 v3.1] 禁止修改或停用 git core.hooksPath，以防繞過原生 Git pre-commit 安全檢查。';
    }

    if (GIT_READ_SUBCOMMANDS.has(gitCmd.subcommand)) {
      for (const arg of gitCmd.subArgs) {
        if (arg.startsWith('-')) continue;
        const colonParts = arg.includes(':') ? arg.split(':').filter(Boolean) : [arg];
        for (const cp of colonParts) {
          if (isSecretFilePath(cp, { allowGlobs: true })) {
            return `🔒 [安全門禁 v3.1] 禁止透過 git ${gitCmd.subcommand} 讀取或匯出敏感密鑰檔案「${arg}」。`;
          }
        }
      }
    }

    const repoDir = gitCmd.repoOverride ? resolveDir(currentDir, gitCmd.repoOverride) : currentDir;

    if (gitCmd.subcommand === 'add') {
      const blockReason = inspectGitAdd(repoDir, gitCmd.subArgs);
      if (blockReason) return blockReason;
    } else if (gitCmd.subcommand === 'commit' || gitCmd.subcommand === 'push') {
      const blockReason = inspectGitCommitOrPush(
        repoDir,
        gitCmd.subcommand,
        gitCmd.subArgs,
        gitCmd.configOverrides
      );
      if (blockReason) return blockReason;
    }
  }

  return null;
}

function inspectCommandString(cmd, initialCwd, depth = 0) {
  if (!cmd || depth > 4) return null;

  let currentDir = initialCwd || process.cwd();
  const segments = splitCommandSegments(cmd);

  for (const seg of segments) {
    const cdMatch = seg.match(/^(?:cd|chdir|set-location|sl|push-location|pushd)\s+(?:-Path\s+)?(.+)$/i);
    if (cdMatch) {
      const target = cdMatch[1].trim().replace(/^["']|["']$/g, '');
      currentDir = resolveDir(currentDir, target);
      continue;
    }

    const segBlock = checkShellSecretAccess(seg, currentDir);
    if (segBlock) return segBlock;

    const subs = extractCommandSubstitutions(seg);
    for (const sub of subs) {
      const subBlock = inspectCommandString(sub, currentDir, depth + 1);
      if (subBlock) return subBlock;
    }

    const pipeParts = splitPipeParts(seg);
    if (pipeParts.length > 1) {
      for (const part of pipeParts) {
        const partBlock = inspectSingleCommandUnit(part, currentDir, depth);
        if (partBlock) return partBlock;
      }
      const wrappedFull = extractWrappedSubcommand(seg);
      if (wrappedFull) {
        const innerBlock = inspectCommandString(wrappedFull, currentDir, depth + 1);
        if (innerBlock) return innerBlock;
      }
    } else {
      const unitBlock = inspectSingleCommandUnit(seg, currentDir, depth);
      if (unitBlock) return unitBlock;
    }
  }

  return null;
}

function handleRunCommand(args, initialCwd) {
  const cmd = normalizeShellCommand(args);
  if (!cmd) return invalidInput();
  const blockReason = inspectCommandString(cmd, initialCwd);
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
    return respondDeny('🔒 [安全門禁 v3.1] .env 密鑰隔離已攔截敏感檔案或其連結。請改讀 .env.example。');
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
  if (!validString(isFileGlobTool ? filePattern : contentQuery) ||
      typeof targetPath !== 'string' || typeof targetGlob !== 'string' ||
      !Array.isArray(includes) || !includes.every(validString)) return invalidInput();

  if (targetPath && isSecretFilePath(targetPath, { allowGlobs: true })) {
    return respondDeny(
      `🔒 [安全門禁 v3.1] 禁止搜尋敏感密鑰檔案「${targetPath}」。請改查 .env.example。`
    );
  }
  if (targetPath) {
    const symTarget = resolveSymlinkSecretTarget(targetPath, baseDir);
    if (symTarget) {
      return respondDeny(
        `🔒 [安全門禁 v3.1] 禁止透過符號連結搜尋敏感密鑰檔案「${targetPath}」→「${path.basename(symTarget)}」。`
      );
    }
  }
  if (targetGlob && isSecretFilePath(targetGlob, { allowGlobs: true })) {
    return respondDeny(
      `🔒 [安全門禁 v3.1] 禁止以萬用字元「${targetGlob}」搜尋敏感密鑰檔案。`
    );
  }
  if (filePattern && isSecretFilePath(filePattern, { allowGlobs: true })) {
    return respondDeny(
      `🔒 [安全門禁 v3.1] 禁止以檔名樣式「${filePattern}」搜尋敏感密鑰檔案。`
    );
  }
  for (const inc of includes) {
    if (isSecretFilePath(inc, { allowGlobs: true })) {
      return respondDeny(`🔒 [安全門禁 v3.1] 禁止將敏感密鑰檔案「${inc}」納入搜尋範圍。`);
    }
  }

  // Indirect Grep folder protection: block hidden/no-ignore flags or secret queries in directories containing .env
  if (!isFileGlobTool) {
    const flagsStr = String(args?.flags || args?.options || '');
    if (
      args?.hidden === true ||
      args?.no_ignore === true ||
      args?.noIgnore === true ||
      args?.unrestricted === true ||
      /(?:^|\s)(?:--hidden|--no-ignore(?:-dot|-vcs)?|--unrestricted|-u+)(?=$|\s)/.test(flagsStr)
    ) {
      return respondDeny(
        '🔒 [安全門禁 v3.1] 禁止以 hidden / no-ignore 模式搜尋資料夾，避免間接讀取 .env 等敏感檔案。'
      );
    }

    const hasSafeCodeGlob = Boolean(targetGlob && SAFE_CODE_GLOB_REGEX.test(targetGlob.trim()));
    const hasOnlySafeIncludes =
      includes.length > 0 && includes.every((inc) => SAFE_CODE_GLOB_REGEX.test(String(inc).trim()));
    const searchDir = targetPath ? resolveDir(baseDir, targetPath) : baseDir;
    const looksLikeSecretQuery =
      Boolean(contentQuery) &&
      (SECRET_QUERY_REGEX.test(contentQuery) || /^(?:\.\*|\.\+|\\\.+|=|\.)$/.test(contentQuery.trim()));

    if (
      looksLikeSecretQuery &&
      !hasSafeCodeGlob &&
      !hasOnlySafeIncludes &&
      dirContainsSecretFile(searchDir, 1)
    ) {
      return respondDeny(
        '🔒 [安全門禁 v3.1] 偵測到搜尋目錄含有敏感密鑰檔（如 .env）且查詢內容涉及密鑰關鍵字。請指定子目錄（如 path: "src/"）或加上安全副檔名過濾（如 glob: "*.ts"）。'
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
    return '🔒 [安全門禁 v3.1] 自我保護：禁止 Agent 修改已安裝的安全門禁檔案。請由使用者執行 install.mjs 更新。';
  }
  if (isSecretFilePath(target) || resolveSymlinkSecretTarget(target, baseDir)) {
    return '🔒 [安全門禁 v3.1] .env 密鑰隔離已攔截敏感檔案或其連結。請改編輯 .env.example。';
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
  if (isGitConfigFile(targetPath, baseDir) &&
      /hookspath/i.test([content, args.old_string, args.Target, args.TargetContent].join('\n'))) {
    return respondDeny('🔒 [安全門禁 v3.1] 自我保護：禁止竄改 Git core.hooksPath。');
  }
  const findings = scanSecretsInText(content, targetPath);
  if (findings.length) {
    return respondDeny(
      '🔒 [安全門禁 v3.1] 禁止寫入疑似真實密鑰：\n' + formatFindings(findings) +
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
    const header = line.match(/^\*\*\*\s+(?:(?:Add|Update|Delete)\s+File|Move to(?: File)?):\s*(.+)$/i);
    const rename = line.match(/^(?:rename|copy) (?:from|to) (.+)$/);
    const paths = [];
    if (header || rename) {
      paths.push((header || rename)[1].trim());
    } else if (line.startsWith('--- ') && lines[i + 1]?.startsWith('+++ ')) {
      // A unified header is a pair. An added line beginning with "++" is still content.
      for (const entry of [line, lines[++i]]) {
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
      continue;
    }
    if (gitConfig && /^[+-].*hookspath/i.test(line)) {
      return respondDeny('🔒 [安全門禁 v3.1] 自我保護：禁止 patch 竄改 Git core.hooksPath。');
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
      '🔒 [安全門禁 v3.1] 攔截 patch 寫入疑似真實密鑰／憑證：\n' +
      formatFindings(findings.slice(0, 6)) + '\n請改用環境變數讀取。'
    );
  }
  return respondAllow();
}

function runNativeGitPreCommit() {
  activeProtocol = 'git-native';
  activeToolName = 'git-pre-commit';
  try {
    const blockReason = inspectGitCommitOrPush(process.cwd(), 'commit', []);
    if (blockReason) {
      appendAuditLog({ protocol: 'git-native', tool: 'pre-commit', reason: blockReason });
      process.stderr.write(blockReason + '\n');
      process.exit(1);
    }
    process.exit(0);
  } catch (err) {
    const msg = `🔒 [安全門禁 v3.1] Fail-Closed：Git pre-commit 檢查發生異常：${err?.message || err}`;
    appendAuditLog({ protocol: 'git-native', tool: 'pre-commit', reason: msg });
    process.stderr.write(msg + '\n');
    process.exit(1);
  }
}

function runNativeGitPrePush() {
  activeProtocol = 'git-native';
  activeToolName = 'git-pre-push';
  try {
    const repoDir = process.cwd();
    let stdinText = '';
    try {
      stdinText = fs.readFileSync(0, 'utf8');
    } catch {
      stdinText = '';
    }

    const lines = stdinText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    if (lines.length > 0 && isGitRepo(repoDir)) {
      for (const line of lines) {
        const parts = line.split(/\s+/);
        if (parts.length < 4) continue;
        const [localRef, localOid, remoteRef, remoteOid] = parts;
        if (/^0+$/.test(localOid)) continue;

        const isNewRemoteRef = /^0+$/.test(remoteOid);
        const logArgsBase = isNewRemoteRef
          ? ['log', localOid, '--not', '--remotes']
          : ['log', `${remoteOid}..${localOid}`];
        const blockReason = inspectGitLogRange(repoDir, logArgsBase, `pre-push ${localRef}→${remoteRef}`);
        if (blockReason) {
          appendAuditLog({ protocol: 'git-native', tool: 'pre-push', reason: blockReason });
          process.stderr.write(blockReason + '\n');
          process.exit(1);
        }
      }
      process.exit(0);
    }

    const blockReason = inspectGitCommitOrPush(repoDir, 'push', []);
    if (blockReason) {
      appendAuditLog({ protocol: 'git-native', tool: 'pre-push', reason: blockReason });
      process.stderr.write(blockReason + '\n');
      process.exit(1);
    }
    process.exit(0);
  } catch (err) {
    const msg = `🔒 [安全門禁 v3.1] Fail-Closed：Git pre-push 檢查發生異常：${err?.message || err}`;
    appendAuditLog({ protocol: 'git-native', tool: 'pre-push', reason: msg });
    process.stderr.write(msg + '\n');
    process.exit(1);
  }
}

function runStandaloneScan() {
  const args = process.argv.slice(2);
  const jsonMode = args.includes('--json');
  const scanIdx = args.indexOf('--scan');
  const targetArg = args[scanIdx + 1] && !args[scanIdx + 1].startsWith('--') ? args[scanIdx + 1] : '.';
  const rootDir = path.resolve(targetArg);

  if (!fs.existsSync(rootDir)) {
    process.stderr.write(`[ERROR] 掃描路徑不存在：${rootDir}\n`);
    process.exit(1);
  }

  let filesScanned = 0;
  const sensitiveFiles = [];
  const findings = [];
  const inGit = isGitRepo(rootDir);

  function isGitIgnored(relPath) {
    if (!inGit) return false;
    try {
      execFileSync('git', ['check-ignore', '-q', '--', relPath], {
        cwd: rootDir,
        stdio: 'ignore',
        windowsHide: true,
      });
      return true;
    } catch {
      return false;
    }
  }

  function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === '.git' || ent.name === 'node_modules') continue;
      const full = path.join(dir, ent.name);
      const rel = path.relative(rootDir, full);
      if (ent.isDirectory()) {
        walk(full);
        continue;
      }
      if (!ent.isFile()) continue;
      if (isSecretFilePath(rel, { allowGlobs: false }) && !isGitIgnored(rel)) {
        sensitiveFiles.push(rel);
      }
      let stat;
      try {
        stat = fs.statSync(full);
      } catch {
        continue;
      }
      if (stat.size === 0 || stat.size > 2 * 1024 * 1024) continue;
      let buf;
      try {
        buf = fs.readFileSync(full);
      } catch {
        continue;
      }
      if (buf.subarray(0, Math.min(buf.length, 4096)).includes(0)) continue;
      filesScanned++;
      const hits = scanSecretsInText(buf.toString('utf8'), rel);
      findings.push(...hits);
    }
  }

  walk(rootDir);

  const clean = sensitiveFiles.length === 0 && findings.length === 0;
  if (jsonMode) {
    process.stdout.write(
      JSON.stringify({ version: SAFEGUARD_VERSION, rootDir, filesScanned, sensitiveFiles, findings }, null, 2) + '\n'
    );
  } else {
    console.log(`zack-ai-lab-safeguard ${SAFEGUARD_VERSION} 掃描完成：${rootDir}`);
    console.log(`已掃描文字檔案：${filesScanned}`);
    if (clean) {
      console.log('[OK] 未發現未忽略的敏感檔案或硬編碼密鑰。');
    } else {
      if (sensitiveFiles.length > 0) {
        console.log('\n[SENSITIVE FILES]（未受 .gitignore 忽略）：');
        for (const sf of sensitiveFiles) console.log(`  - ${sf}`);
      }
      if (findings.length > 0) {
        console.log('\n[SECRET FINDINGS]：');
        console.log(formatFindings(findings));
      }
    }
  }
  process.exit(clean ? 0 : 1);
}

function main() {
  if (process.argv.includes('--version') || process.argv.includes('-v')) {
    console.log(`zack-ai-lab-safeguard ${SAFEGUARD_VERSION}`);
    process.exit(0);
  }
  if (process.argv.includes('--git-pre-commit')) {
    return runNativeGitPreCommit();
  }
  if (process.argv.includes('--git-pre-push')) {
    return runNativeGitPrePush();
  }
  if (process.argv.includes('--scan')) {
    return runStandaloneScan();
  }

  let raw;
  try {
    raw = fs.readFileSync(0, 'utf8');
  } catch {
    activeProtocol = guessProtocolFromRaw('');
    return respondDeny('🔒 [安全門禁 v3.1] Fail-Closed：無法讀取 Hook 輸入。');
  }

  activeProtocol = guessProtocolFromRaw(raw);
  if (!raw.trim()) return invalidInput();

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    // SyntaxError.message can embed fragments of the original input.
    return respondDeny('🔒 [安全門禁 v3.1] Fail-Closed：Hook JSON 解析失敗，拒絕放行。');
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
      '🔒 [安全門禁 v3.1] Fail-Closed：無法識別的 Hook 請求格式（非 Antigravity / Claude Code / Codex / Grok Build），拒絕放行。'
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

try {
  main();
} catch {
  const message = '🔒 [安全門禁 v3.1] Fail-Closed：安全門禁執行發生未預期錯誤，拒絕放行。';
  if (process.argv.slice(2).some((a) => ['--scan', '--git-pre-commit', '--git-pre-push'].includes(a))) {
    process.stderr.write(message + '\n');
    process.exitCode = 2;
  } else {
    respondDeny(message);
  }
}
