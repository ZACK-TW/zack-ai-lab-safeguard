#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard (Antigravity + Claude Code + Codex CLI + Grok Build + Native Git / 安全門禁)
 * - 4-platform PreToolUse auto-detection: Antigravity, Claude Code, Codex CLI, Grok Build
 * - .env & sensitive key file / glob / quote-obfuscation / redirection / symlink / archive isolation
 * - Secret scanning: LINE tokens, n8n API keys (prefix + JWT payload), Bearer tokens,
 *   OpenAI, Anthropic, Google/Firebase, GitHub, AWS, Slack, Stripe, Private Keys, DB URIs
 * - Codex `apply_patch` unified patch inspection
 * - Recursive subshell unwrapping & Git add / commit (incl. positional files & -a) / push / core.hooksPath protection
 * - Fail-closed error handling (parse error / exception / git failure -> deny)
 * - Native Git pre-commit mode (`node zack-ai-lab-safeguard.mjs --git-pre-commit`)
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const SAFE_ENV_SUFFIXES = new Set([
  'example',
  'sample',
  'template',
  'dist',
  'schema',
  'defaults',
  'types',
]);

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
    name: 'Hardcoded Secret Assignment',
    regex: /["']?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|FIREBASE_TOKEN|TELA_REMOTE_TOKEN|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_ACCESS_TOKEN|STRIPE_SECRET_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|CLOUDFLARE_API_TOKEN|CF_API_TOKEN|CLOUDFLARE_API_KEY|VERCEL_TOKEN|DISCORD_BOT_TOKEN|NOTION_TOKEN|NOTION_API_KEY|RESEND_API_KEY|PRIVATE_KEY|API_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN)["']?\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{20,})["']?/g,
    valueGroup: 1,
    requireEntropy: true,
    minLength: 20,
  },
];

const PLACEHOLDER_REGEX =
  /(example|sample|placeholder|your[_-]|changeme|replace[_-]?me|dummy|fake|test[_-]?key|xxxx|00000000|process\.env|os\.environ|\$env:|<[^>]+>|\$\{[^}]+\})/i;

let activeProtocol = 'antigravity';

function guessProtocolFromRaw(raw) {
  const platArg = process.argv.find((a) => a.startsWith('--platform='));
  if (platArg) {
    const p = platArg.slice('--platform='.length).toLowerCase();
    if (p === 'antigravity') return 'antigravity';
    if (p === 'claude' || p === 'codex' || p === 'grok') return 'standard';
  }
  if (
    process.env.CLAUDE_PROJECT_DIR ||
    process.env.CLAUDE_CODE_ENTRYPOINT ||
    process.env.CODEX_SESSION_ID ||
    process.env.GROK_SESSION_ID ||
    (typeof raw === 'string' &&
      /"(?:tool_name|tool_input|hook_event_name|session_id|toolName|toolInput|hookEventName|sessionId)"/.test(raw))
  ) {
    return 'standard';
  }
  return 'antigravity';
}

function respondAllow() {
  if (activeProtocol === 'standard') {
    process.stdout.write('{}');
  } else {
    process.stdout.write(JSON.stringify({ decision: 'allow' }));
  }
  process.exit(0);
}

function respondDeny(reason) {
  if (activeProtocol === 'standard') {
    process.stdout.write(
      JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: reason,
        },
      })
    );
  } else {
    process.stdout.write(JSON.stringify({ decision: 'deny', reason }));
  }
  process.exit(0);
}

function redactSecret(val) {
  const s = String(val || '');
  if (s.length <= 10) return '[REDACTED]';
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

function hasWildcard(str) {
  return /[*?\[{]/.test(str);
}

function isSecretBasename(lower, allowGlobs) {
  if (!lower) return false;

  // Wildcard / glob / bracket obfuscation bypass checks (e.g. .env*, .en?, *.env, [.]env, .e[n]v)
  if (allowGlobs && hasWildcard(lower)) {
    // Globs that can expand to .env or .env.*
    if (/^\.e(?:n(?:v)?)?(?:[*?\[{].*|\..*)$/i.test(lower)) return true;
    if (/^(?:\[\.\]|\.)(?:\[e\]|e)(?:\[n\]|n)(?:\[v\]|v)/i.test(lower)) return true;
    if (/^[*?\[][^/]*\.env/i.test(lower)) return true;
    if (/^\.\*.*env/i.test(lower)) return true;
    if (/^\*\.(?:pem|key|p12|pfx|jks|keystore)$/i.test(lower)) return true;
    if (/^id_(?:rsa|dsa|ecdsa|ed25519)[*?\[].*$/i.test(lower)) return true;
    if (/firebase-adminsdk.*\.json$/i.test(lower)) return true;
  }

  // Exact .env family
  if (lower === '.env') return true;
  if (lower.startsWith('.env.')) {
    if (hasWildcard(lower)) return true;
    const rest = lower.slice(5);
    const parts = rest.split('.');
    const isSafeTemplate = parts.some((p) => SAFE_ENV_SUFFIXES.has(p));
    return !isSafeTemplate;
  }
  if (lower.endsWith('.env')) {
    if (hasWildcard(lower)) return true;
    const stem = lower.slice(0, -4);
    const isSafeTemplate = [...SAFE_ENV_SUFFIXES].some(
      (s) => stem.endsWith(`.${s}`) || stem.endsWith(`-${s}`) || stem.endsWith(`_${s}`) || stem === s
    );
    return !isSafeTemplate;
  }

  // Private keys & certificates
  if (/\.(pem|p12|pfx|jks|keystore)$/i.test(lower)) return true;
  if (/\.key$/i.test(lower) && !/(pub|public|example|sample|template)/i.test(lower)) return true;
  if (/^(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\.[^.]+)?$/i.test(lower) && !lower.endsWith('.pub')) {
    return true;
  }

  // Cloud / OAuth / Credential JSONs
  if (/firebase-adminsdk.*\.json$/i.test(lower)) return true;
  if (/^service[-_]?account.*\.json$/i.test(lower)) return true;
  if (/^client_secret.*\.json$/i.test(lower)) return true;
  if (lower === 'mcp_oauth_tokens.json' || lower === 'credentials.json') return true;
  if (lower === '.netrc' || lower === '.pypirc') return true;

  return false;
}

function expandSimpleBraces(str) {
  const m = str.match(/^([^{}]*)\{([^{}]+)\}([^{}]*)$/);
  if (!m) return [str];
  const [, prefix, inner, suffix] = m;
  if (!inner.includes(',')) return [str];
  const parts = inner.split(',').slice(0, 16);
  return parts.map((p) => `${prefix}${p}${suffix}`);
}

function isSecretFilePath(rawPath, { allowGlobs = true } = {}) {
  if (!rawPath || typeof rawPath !== 'string') return false;
  const trimmed = rawPath
    .trim()
    .replace(/^[<>]+/, '')
    .replace(/[;|)}]+$/, '');
  if (!trimmed) return false;

  // Check brace expansion alternatives (e.g. {.env,README.md}, *.{env,json}, .env{,.local})
  if (allowGlobs && trimmed.includes('{') && trimmed.includes('}')) {
    const expanded = expandSimpleBraces(trimmed);
    if (expanded.length > 1) {
      return expanded.some((alt) => isSecretFilePath(alt, { allowGlobs: true }));
    }
  }
  // Also handle trailing } stripped earlier (e.g. `cat {.env,README.md}` -> `{.env,README.md`)
  if (allowGlobs && rawPath.trim().includes('{') && rawPath.trim().includes('}')) {
    const rawTrimmed = rawPath.trim().replace(/^[<>]+/, '').replace(/[;|)]+$/, '');
    const expanded = expandSimpleBraces(rawTrimmed);
    if (expanded.length > 1) {
      return expanded.some((alt) => isSecretFilePath(alt, { allowGlobs: true }));
    }
  }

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

function hasLikelySecretEntropy(val, minLength = 16) {
  if (!val || val.length < minLength) return false;
  const hasLower = /[a-z]/.test(val);
  const hasUpper = /[A-Z]/.test(val);
  const hasDigit = /\d/.test(val);
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
  return classes >= 2;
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
      const key = `${ruleName}:${redactSecret(token)}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({ rule: ruleName, preview: redactSecret(token), file: fileLabel || '(inline)' });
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
    const key = `${ruleName}:${redactSecret(candidate)}`;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push({ rule: ruleName, preview: redactSecret(candidate), file: fileLabel || '(inline)' });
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
      if (PLACEHOLDER_REGEX.test(fullMatch) || PLACEHOLDER_REGEX.test(candidate)) continue;
      if (rule.requireEntropy && !hasLikelySecretEntropy(candidate, rule.minLength || 20)) continue;

      const key = `${rule.name}:${redactSecret(candidate)}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          rule: rule.name,
          preview: redactSecret(candidate),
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

function checkShellSecretAccess(segment) {
  const trimmed = segment.trim();

  // 1. Block full environment variable dumps (`printenv`, `env`, `env | ...`, `export -p`, `declare -p`, `Get-ChildItem Env:`)
  if (
    /(?:^|\s|\|)(?:printenv(?=$|\s|\|)|export\s+-p\b|declare\s+-[a-zA-Z]*p[a-zA-Z]*\b|(?:Get-ChildItem|gci|dir|ls|Get-Item)\s+(?:-Path\s+)?Env:(?=$|\s|\\|\/|\*|["'])|\[(?:System\.)?Environment\]::GetEnvironmentVariables)/i.test(
      trimmed
    ) ||
    /^env(?:\s+(?:-[0u]|--null)|\s*[|>]|$)/i.test(trimmed)
  ) {
    return '🔒 [安全門禁] 禁止傾印系統環境變數清單（可能暴露密鑰）。請改用具體的非敏感變數檢查。';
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
    return '🔒 [安全門禁] 禁止透過終端機輸出或傳送敏感密鑰環境變數。';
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
      return '🔒 [安全門禁] 禁止透過腳本傾印完整環境變數（process.env / os.environ）。請僅讀取單一非敏感設定鍵。';
    }
    if (
      /(?:process\.env|os\.environ(?:\.get)?)\s*(?:\.\s*|[\[(]\s*["'])[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*/i.test(
        trimmed
      )
    ) {
      return '🔒 [安全門禁] 禁止透過腳本讀取或輸出敏感密鑰環境變數。';
    }
  }

  // 4. Block input OR output redirections targeting secret files or globs (e.g. `cat<.env`, `echo X > .env`, `while read < .env*`)
  const redirMatches = trimmed.matchAll(/[<>]{1,2}\s*([^\s;|&)>]+)/g);
  for (const rm of redirMatches) {
    const target = tokenizeSegment(rm[1])[0] || rm[1];
    if (isSecretFilePath(target, { allowGlobs: true })) {
      return `🔒 [安全門禁] 禁止透過重導向讀寫敏感密鑰檔案「${target}」。`;
    }
  }

  // 5. Scan shell file-write commands for hardcoded secret literals (e.g. `echo "k=n8n_api_..." > config.js`)
  if (/(?:[>]{1,2}|<<|\b(?:tee|set-content|sc|add-content|ac|out-file)\b)/i.test(trimmed)) {
    const writeFindings = scanSecretsInText(trimmed, '(shell-write)');
    if (writeFindings.length > 0) {
      return (
        '🔒 [安全門禁] 禁止透過終端機將疑似真實密鑰寫入檔案：\n' +
        `${formatFindings(writeFindings)}\n` +
        '請改用環境變數讀取，切勿將真實密鑰寫入程式碼或設定檔。'
      );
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

  const candidates = extractPathCandidatesFromShell(trimmed);
  for (const cand of candidates) {
    if (isSecretFilePath(cand, { allowGlobs: true })) {
      return `🔒 [安全門禁] 禁止透過終端機讀寫、連結、打包或傳送敏感密鑰檔案／萬用字元「${cand}」。請改讀 .env.example 或由使用者自行處理密鑰。`;
    }
  }

  // 8. Inline script file-read reference with string-concatenation de-obfuscation
  // Catches fs.readFileSync('.e' + 'nv'), open(".env" + ".local"), open('.e' 'nv')
  const collapsed = decodeAnsiCQuotes(trimmed)
    .replace(/['"]\s*\+\s*['"]/g, '')
    .replace(/(\([^)]*?)['"]\s+['"]([^)]*?\))/g, '$1$2');
  const inlineEnvMatch = collapsed.match(
    /["']([^"']*?(?:\.env(?:\.[A-Za-z0-9_.*?-]+|[*?\[][^"']*)?|id_rsa|id_ed25519|mcp_oauth_tokens\.json|firebase-adminsdk[^"']*\.json))["']/i
  );
  if (inlineEnvMatch && isSecretFilePath(inlineEnvMatch[1], { allowGlobs: true })) {
    return `🔒 [安全門禁] 禁止透過腳本讀取敏感密鑰檔案「${inlineEnvMatch[1]}」。`;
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
      return `🔒 [安全門禁] 禁止將敏感密鑰檔案／萬用字元「${arg}」加入 Git 暫存區（git add）。請將其加入 .gitignore 並使用 .env.example。`;
    }
    explicitPaths.push(arg);
  }

  if (!isGitRepo(repoDir)) return null;

  for (const p of explicitPaths) {
    if (['.', '*', './', '.\\'].includes(p)) continue;
    const hits = scanFileOnDiskForSecrets(repoDir, p);
    if (hits.length > 0) {
      return (
        `🔒 [安全門禁] 攔截 git add：檔案「${p}」包含疑似真實密鑰／憑證：\n` +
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
      return '🔒 [安全門禁] Fail-Closed：無法檢查 Git 工作區狀態，已中止 git add 全域暫存。';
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
        `🔒 [安全門禁] 攔截 git add 全域暫存：工作區偵測到未忽略的敏感檔案：\n` +
        dangerous.map((f) => `- ${f}`).join('\n') +
        `\n請先將這些檔案加入 .gitignore 再執行暫存。`
      );
    }

    const unstagedDiff = runGit(repoDir, ['diff', '-U0', '--diff-filter=ACMR']);
    if (unstagedDiff === null) {
      return '🔒 [安全門禁] Fail-Closed：無法讀取未暫存 diff，已中止 git add 全域暫存。';
    }
    const findings = scanDiffForSecrets(unstagedDiff);
    for (const uf of untrackedToScan.slice(0, 40)) {
      if (findings.length >= 6) break;
      findings.push(...scanFileOnDiskForSecrets(repoDir, uf));
    }
    if (findings.length > 0) {
      return (
        `🔒 [安全門禁] 攔截 git add 全域暫存：待暫存變更中偵測到疑似真實密鑰／憑證：\n` +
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

function inspectGitCommitOrPush(repoDir, subcommand, subArgs, configOverrides = []) {
  // Block tampering with core.hooksPath via `-c core.hooksPath=...`
  if (configOverrides.some((ov) => /^core\.hookspath=/i.test(ov))) {
    return `🔒 [安全門禁] 禁止透過 git -c core.hooksPath 繞過原生 Git pre-commit 檢查（git ${subcommand}）。`;
  }

  const hasNoVerify = subArgs.some(
    (a) => a === '--no-verify' || (subcommand === 'commit' && /^-[a-zA-Z]*n[a-zA-Z]*$/.test(a))
  );
  if (hasNoVerify) {
    return `🔒 [安全門禁] 禁止使用 --no-verify / -n 繞過提交前安全檢查（git ${subcommand}）。`;
  }

  if (!isGitRepo(repoDir)) {
    return null;
  }

  // Inspect explicit positional files passed directly to `git commit file.js -m "msg"`
  if (subcommand === 'commit') {
    const positionalFiles = extractCommitPositionalFiles(subArgs);
    for (const pf of positionalFiles) {
      if (isSecretFilePath(pf, { allowGlobs: true })) {
        return `🔒 [安全門禁] 提交前硬攔截：禁止直接提交敏感檔案「${pf}」。`;
      }
      const hits = scanFileOnDiskForSecrets(repoDir, pf);
      if (hits.length > 0) {
        return (
          `🔒 [安全門禁] 提交前硬攔截（git commit ${pf}）：偵測到疑似真實密鑰／憑證：\n` +
          `${formatFindings(hits)}\n` +
          `請移除硬編碼密鑰後再提交。`
        );
      }
    }
  }

  const stagedNamesRaw = runGit(repoDir, ['diff', '--cached', '--name-only', '--diff-filter=ACMR']);
  if (stagedNamesRaw === null) {
    return `🔒 [安全門禁] Fail-Closed：無法讀取 Git 暫存清單，已中止 git ${subcommand}。`;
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
      return '🔒 [安全門禁] Fail-Closed：無法讀取未暫存檔案清單，已中止 git commit -a。';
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
      `🔒 [安全門禁] 提交前硬攔截（git ${subcommand}）：偵測到敏感密鑰檔案已被暫存：\n` +
      forbiddenStaged.map((f) => `- ${f}`).join('\n') +
      `\n請先執行 git reset HEAD <檔案> 並將其加入 .gitignore。`
    );
  }

  const stagedDiff = runGit(repoDir, ['diff', '--cached', '-U0', '--diff-filter=ACMR']);
  if (stagedDiff === null) {
    return `🔒 [安全門禁] Fail-Closed：無法讀取 Git 暫存差異，已中止 git ${subcommand}。`;
  }
  const diffFindings = scanDiffForSecrets(stagedDiff);

  if (commitAllFlag) {
    const unstagedDiff = runGit(repoDir, ['diff', '-U0', '--diff-filter=ACMR']);
    if (unstagedDiff === null) {
      return '🔒 [安全門禁] Fail-Closed：無法讀取未暫存差異，已中止 git commit -a。';
    }
    diffFindings.push(...scanDiffForSecrets(unstagedDiff));
  }

  if (diffFindings.length > 0) {
    return (
      `🔒 [安全門禁] 提交前硬攔截（git ${subcommand}）：在變更內容中偵測到疑似真實密鑰／憑證：\n` +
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
      const unpushedNames = runGit(repoDir, [...logArgsBase, '--name-only', '--pretty=format:']);
      if (unpushedNames === null) {
        return '🔒 [安全門禁] Fail-Closed：無法檢查待推送 commit 檔案清單，已中止 git push。';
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
          `🔒 [安全門禁] 推送前硬攔截（git push）：待推送的 commit 包含敏感密鑰檔案：\n` +
          forbiddenUnpushed.map((f) => `- ${f}`).join('\n') +
          `\n請先從提交紀錄中移除這些檔案再推送。`
        );
      }

      const unpushedDiff = runGit(repoDir, [...logArgsBase, '-p', '-U0', '--pretty=format:']);
      if (unpushedDiff === null) {
        return '🔒 [安全門禁] Fail-Closed：無法檢查待推送 commit 內容，已中止 git push。';
      }

      const unpushedSecrets = scanDiffForSecrets(unpushedDiff);
      if (unpushedSecrets.length > 0) {
        return (
          `🔒 [安全門禁] 推送前硬攔截（git push）：待推送的 commit 內容含疑似真實密鑰：\n` +
          `${formatFindings(unpushedSecrets)}\n` +
          `請清理提交內容並輪換相關密鑰後再推送。`
        );
      }
    }
  }

  return null;
}

function normalizeShellCommand(args) {
  const raw = args?.CommandLine ?? args?.command ?? args?.cmd ?? '';
  if (Array.isArray(raw)) {
    // Handle Codex array form like ["bash", "-lc", "cat .env*"]
    const joined = raw.map((x) => String(x || '')).join(' ');
    const dashCIdx = raw.findIndex((x) => /^-l?c$/i.test(String(x)));
    if (dashCIdx !== -1 && raw[dashCIdx + 1]) {
      return String(raw[dashCIdx + 1]);
    }
    return joined;
  }
  return typeof raw === 'string' ? raw : '';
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

    const shellBlock = checkShellSecretAccess(seg);
    if (shellBlock) return shellBlock;

    const wrapped = extractWrappedSubcommand(seg);
    if (wrapped) {
      const innerBlock = inspectCommandString(wrapped, currentDir, depth + 1);
      if (innerBlock) return innerBlock;
    }

    const gitCmd = parseGitCommand(seg);
    if (gitCmd) {
      // Block tampering with git core.hooksPath via `git config`
      if (
        gitCmd.subcommand === 'config' &&
        gitCmd.subArgs.some((a) => /^core\.hookspath$/i.test(a)) &&
        !gitCmd.subArgs.some((a) => a === '--get' || a === '--list' || a === '-l' || a === '--show-origin')
      ) {
        return '🔒 [安全門禁] 禁止修改或停用 git core.hooksPath，以防繞過原生 Git pre-commit 安全檢查。';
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
  }

  return null;
}

function handleRunCommand(args, initialCwd) {
  const cmd = normalizeShellCommand(args);
  if (!cmd) return respondAllow();

  const blockReason = inspectCommandString(cmd, initialCwd, 0);
  if (blockReason) return respondDeny(blockReason);

  return respondAllow();
}

function handleFileRead(args) {
  const targetPath =
    args?.Path || args?.AbsolutePath || args?.file_path || args?.filePath || args?.path || '';
  if (isSecretFilePath(targetPath, { allowGlobs: true })) {
    return respondDeny(
      `🔒 [安全門禁] .env 密鑰隔離已攔截讀取「${path.basename(targetPath)}」。Agent 禁止直接讀取敏感密鑰檔案，請改讀 .env.example 或由使用者自行檢查。`
    );
  }
  return respondAllow();
}

function handleSearchTool(args) {
  const targetPath =
    args?.path || args?.file_path || args?.filePath || args?.SearchPath || args?.SearchDirectory || '';
  const targetGlob = args?.glob || args?.pattern || args?.Pattern || '';
  const includes = Array.isArray(args?.Includes) ? args.Includes : [];

  if (targetPath && isSecretFilePath(targetPath, { allowGlobs: true })) {
    return respondDeny(
      `🔒 [安全門禁] 禁止搜尋敏感密鑰檔案「${targetPath}」。請改查 .env.example。`
    );
  }
  if (targetGlob && isSecretFilePath(targetGlob, { allowGlobs: true })) {
    return respondDeny(
      `🔒 [安全門禁] 禁止以萬用字元「${targetGlob}」搜尋敏感密鑰檔案。`
    );
  }
  for (const inc of includes) {
    if (isSecretFilePath(inc, { allowGlobs: true })) {
      return respondDeny(`🔒 [安全門禁] 禁止將敏感密鑰檔案「${inc}」納入搜尋範圍。`);
    }
  }
  return respondAllow();
}

function extractWriteContent(args) {
  const chunks = [];
  for (const key of [
    'Content',
    'CodeContent',
    'Replacement',
    'content',
    'new_string',
    'newString',
    'new_source',
    'newSource',
  ]) {
    if (typeof args?.[key] === 'string') chunks.push(args[key]);
  }
  if (Array.isArray(args?.Edits)) {
    for (const e of args.Edits) {
      if (typeof e?.Replacement === 'string') chunks.push(e.Replacement);
    }
  }
  if (Array.isArray(args?.edits)) {
    for (const e of args.edits) {
      if (typeof e?.new_string === 'string') chunks.push(e.new_string);
      if (typeof e?.newString === 'string') chunks.push(e.newString);
    }
  }
  if (Array.isArray(args?.ReplacementChunks)) {
    for (const c of args.ReplacementChunks) {
      if (typeof c?.ReplacementContent === 'string') chunks.push(c.ReplacementContent);
    }
  }
  return chunks.join('\n');
}

function handleFileWrite(args) {
  const targetPath =
    args?.Path ||
    args?.TargetFile ||
    args?.file_path ||
    args?.filePath ||
    args?.notebook_path ||
    args?.notebookPath ||
    args?.path ||
    '';
  if (isSecretFilePath(targetPath, { allowGlobs: true })) {
    return respondDeny(
      `🔒 [安全門禁] .env 密鑰隔離已攔截寫入「${path.basename(targetPath)}」。請改編輯 .env.example 範本，真實密鑰請由使用者在本機手動維護。`
    );
  }

  const content = extractWriteContent(args);
  const findings = scanSecretsInText(content, targetPath);
  if (findings.length > 0) {
    return respondDeny(
      `🔒 [安全門禁] 禁止將疑似真實密鑰硬編碼寫入「${path.basename(targetPath || 'file')}」：\n` +
        `${formatFindings(findings)}\n` +
        `請改用環境變數讀取（如 process.env.XXX），切勿將真實密鑰寫進程式碼或設定檔。`
    );
  }

  return respondAllow();
}

function handleApplyPatch(args) {
  const patchText =
    typeof args === 'string'
      ? args
      : args?.input || args?.patch || args?.patchText || args?.diff || args?.content || '';
  if (!patchText || typeof patchText !== 'string') return respondAllow();

  let currentFile = '(patch)';
  const findings = [];

  for (const line of patchText.split(/\r?\n/)) {
    const fileHeader = line.match(/^\*\*\*\s+(?:Add|Update|Delete|Move to)\s+File:\s*(.+)$/i);
    if (fileHeader) {
      const target = fileHeader[1].trim();
      currentFile = target;
      if (isSecretFilePath(target, { allowGlobs: true })) {
        return respondDeny(
          `🔒 [安全門禁] .env 密鑰隔離已攔截 patch 異動敏感檔案「${target}」。請改編輯 .env.example。`
        );
      }
      continue;
    }
    const unifiedHeader = line.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
    if (unifiedHeader) {
      const target = unifiedHeader[1].trim();
      currentFile = target;
      if (isSecretFilePath(target, { allowGlobs: true })) {
        return respondDeny(
          `🔒 [安全門禁] .env 密鑰隔離已攔截 patch 異動敏感檔案「${target}」。`
        );
      }
      continue;
    }
    if (line.startsWith('+') && !line.startsWith('+++')) {
      const hits = scanSecretsInText(line.slice(1), currentFile);
      findings.push(...hits);
      if (findings.length >= 6) break;
    }
  }

  if (findings.length > 0) {
    return respondDeny(
      `🔒 [安全門禁] 攔截 patch 寫入疑似真實密鑰／憑證：\n` +
        `${formatFindings(findings.slice(0, 6))}\n` +
        `請改用環境變數讀取，切勿將真實密鑰寫入程式碼。`
    );
  }

  return respondAllow();
}

function runNativeGitPreCommit() {
  try {
    const blockReason = inspectGitCommitOrPush(process.cwd(), 'commit', []);
    if (blockReason) {
      process.stderr.write(blockReason + '\n');
      process.exit(1);
    }
    process.exit(0);
  } catch (err) {
    process.stderr.write(`🔒 [安全門禁] Fail-Closed：Git pre-commit 檢查發生異常：${err?.message || err}\n`);
    process.exit(1);
  }
}

function runNativeGitPrePush() {
  try {
    const blockReason = inspectGitCommitOrPush(process.cwd(), 'push', []);
    if (blockReason) {
      process.stderr.write(blockReason + '\n');
      process.exit(1);
    }
    process.exit(0);
  } catch (err) {
    process.stderr.write(`🔒 [安全門禁] Fail-Closed：Git pre-push 檢查發生異常：${err?.message || err}\n`);
    process.exit(1);
  }
}

function main() {
  if (process.argv.includes('--git-pre-commit')) {
    return runNativeGitPreCommit();
  }
  if (process.argv.includes('--git-pre-push')) {
    return runNativeGitPrePush();
  }

  let raw = '';
  try {
    raw = fs.readFileSync(0, 'utf8');
  } catch (err) {
    activeProtocol = guessProtocolFromRaw('');
    return respondDeny(`🔒 [安全門禁] Fail-Closed：無法讀取 Hook 輸入（${err?.message || 'stdin error'}）。`);
  }

  activeProtocol = guessProtocolFromRaw(raw);

  if (!raw || !raw.trim()) {
    return respondDeny('🔒 [安全門禁] Fail-Closed：收到空的 Hook payload，依安全原則拒絕放行。');
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch (err) {
    return respondDeny(`🔒 [安全門禁] Fail-Closed：Hook JSON 解析失敗（${err?.message || 'invalid JSON'}），拒絕放行。`);
  }

  if (!payload || typeof payload !== 'object') {
    return respondDeny('🔒 [安全門禁] Fail-Closed：無效的 Hook payload 結構，拒絕放行。');
  }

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
      '🔒 [安全門禁] Fail-Closed：無法識別的 Hook 請求格式（非 Antigravity / Claude Code / Codex / Grok Build），拒絕放行。'
    );
  }

  if (
    toolName === 'run_command' ||
    toolName === 'bash' ||
    toolName === 'shell' ||
    toolName === 'shell_command' ||
    toolName === 'exec_command' ||
    toolName === 'exec' ||
    toolName === 'local_shell' ||
    toolName === 'run_shell_command'
  ) {
    return handleRunCommand(args, cwd);
  }
  if (toolName === 'apply_patch' || toolName === 'patch') {
    return handleApplyPatch(args);
  }
  if (
    toolName === 'read_file' ||
    toolName === 'view_file' ||
    toolName === 'view_file_outline' ||
    toolName === 'view_code_item' ||
    toolName === 'read'
  ) {
    return handleFileRead(args);
  }
  if (
    toolName === 'write_file' ||
    toolName === 'write_to_file' ||
    toolName === 'edit_file' ||
    toolName === 'replace_file_content' ||
    toolName === 'multi_replace_file_content' ||
    toolName === 'write' ||
    toolName === 'edit' ||
    toolName === 'multiedit' ||
    toolName === 'notebookedit'
  ) {
    return handleFileWrite(args);
  }
  if (toolName === 'grep' || toolName === 'glob' || toolName === 'grep_search' || toolName === 'find_by_name') {
    return handleSearchTool(args);
  }

  return respondAllow();
}

try {
  main();
} catch (err) {
  respondDeny(`🔒 [安全門禁] Fail-Closed：安全門禁執行發生未預期錯誤（${err?.message || err}），拒絕放行。`);
}
