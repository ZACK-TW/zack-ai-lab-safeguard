#!/usr/bin/env node
/**
 * zack-ai-lab-safeguard (Antigravity Global Security Gate / 04 安全門禁)
 * - .env & sensitive key file isolation (read/write/shell)
 * - Hard pre-commit / pre-push / git-add secret & .env interception
 *
 * Contract: Reads PreToolUse JSON from stdin, prints strict protojson to stdout, exits 0.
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
    name: 'Hardcoded Secret Assignment',
    regex: /\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|FIREBASE_TOKEN|TELA_REMOTE_TOKEN|SUPABASE_SERVICE_ROLE_KEY|STRIPE_SECRET_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|PRIVATE_KEY|API_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN)\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{20,})["']?/g,
    valueGroup: 1,
    requireEntropy: true,
  },
];

const PLACEHOLDER_REGEX =
  /(example|sample|placeholder|your[_-]|changeme|replace[_-]?me|dummy|fake|test[_-]?key|xxxx|00000000|process\.env|os\.environ|\$env:|<[^>]+>|\$\{[^}]+\})/i;

function respond(obj) {
  process.stdout.write(JSON.stringify(obj));
  process.exit(0);
}

function allow() {
  respond({ decision: 'allow' });
}

function deny(reason) {
  respond({ decision: 'deny', reason });
}

function redactSecret(val) {
  const s = String(val || '');
  if (s.length <= 10) return '[REDACTED]';
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

function isSecretFilePath(rawPath) {
  if (!rawPath || typeof rawPath !== 'string') return false;
  const cleaned = rawPath.trim().replace(/^["']|["']$/g, '').replace(/\\/g, '/');
  if (!cleaned) return false;

  const base = path.posix.basename(cleaned);
  const lower = base.toLowerCase();

  // .env family
  if (lower === '.env') return true;
  if (lower.startsWith('.env.')) {
    const rest = lower.slice(5);
    const parts = rest.split('.');
    const isSafeTemplate = parts.some((p) => SAFE_ENV_SUFFIXES.has(p));
    return !isSafeTemplate;
  }
  if (lower.endsWith('.env')) {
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

function hasLikelySecretEntropy(val) {
  if (!val || val.length < 20) return false;
  const hasLower = /[a-z]/.test(val);
  const hasUpper = /[A-Z]/.test(val);
  const hasDigit = /\d/.test(val);
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
  return classes >= 2;
}

function scanSecretsInText(text, fileLabel = '') {
  if (!text || typeof text !== 'string') return [];
  const normLabel = String(fileLabel || '').replace(/\\/g, '/').toLowerCase();
  if (
    normLabel.endsWith('/hooks/zack-ai-lab-safeguard.mjs') ||
    normLabel.endsWith('zack-ai-lab-safeguard.mjs')
  ) {
    return [];
  }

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
      if (rule.requireEntropy && !hasLikelySecretEntropy(candidate)) continue;

      const key = `${rule.name}:${redactSecret(candidate)}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          rule: rule.name,
          preview: redactSecret(candidate),
          file: fileLabel || '(inline)',
        });
      }
      if (findings.length >= 5) return findings;
    }
  }
  return findings;
}

function splitCommandSegments(cmd) {
  // Split shell command into rough logical segments on ; && || newlines
  return String(cmd || '')
    .split(/(?:&&|\|\||;|\r?\n)+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function tokenizeSegment(seg) {
  const tokens = [];
  const regex = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = regex.exec(seg)) !== null) {
    tokens.push(m[1] ?? m[2] ?? m[3]);
  }
  return tokens;
}

function resolveDir(baseDir, target) {
  if (!target) return baseDir;
  const cleaned = target.replace(/^["']|["']$/g, '');
  if (path.isAbsolute(cleaned)) return cleaned;
  return path.resolve(baseDir || process.cwd(), cleaned);
}

function runGit(repoDir, gitArgs) {
  try {
    return execFileSync('git', gitArgs, {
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
  return findings
    .map((f) => `- ${f.file}: ${f.rule} (${f.preview})`)
    .join('\n');
}

function checkShellSecretAccess(segment) {
  // Block full environment variable dumps
  if (
    /(?:^|\s)(?:printenv(?=$|\s)|(?:Get-ChildItem|gci|dir|ls|Get-Item)\s+(?:-Path\s+)?Env:(?=$|\s|\\|\/|["'])|\[(?:System\.)?Environment\]::GetEnvironmentVariables)/i.test(
      segment
    ) ||
    /^env\s*$/i.test(segment)
  ) {
    return '🔒 [安全門禁] 禁止傾印系統環境變數清單（可能暴露密鑰）。請改用具體的非敏感變數檢查。';
  }

  // Verbs that read, search, copy, or exfiltrate file contents
  const READ_OR_EXFIL_VERB =
    /(?:^|\||\s)(?:cat|type|more|less|head|tail|get-content|gc|select-string|sls|grep|rg|findstr|awk|sed|clip|set-clipboard|base64|certutil|curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|scp|cp|copy|copy-item|move-item|mv|python|python3|py|node)\b/i;

  if (!READ_OR_EXFIL_VERB.test(segment)) {
    return null;
  }

  const tokens = tokenizeSegment(segment);
  for (const rawTok of tokens) {
    // Strip redirections or flag prefixes like -Path=.env or --env-file=.env
    const parts = rawTok.split('=');
    for (const part of parts) {
      const cleaned = part.replace(/^[<>]+/, '').trim();
      if (!cleaned) continue;
      if (isSecretFilePath(cleaned)) {
        return `🔒 [安全門禁] 禁止透過終端機讀取或傳送敏感密鑰檔案「${path.basename(cleaned)}」。請改讀 .env.example 或由使用者自行處理密鑰。`;
      }
    }
  }

  // Also check PowerShell direct inline file read like [IO.File]::ReadAllText(".env")
  const inlineEnvMatch = segment.match(
    /["']([^"']*?(?:\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|id_ed25519|mcp_oauth_tokens\.json|firebase-adminsdk[^"']*\.json))["']/i
  );
  if (inlineEnvMatch && isSecretFilePath(inlineEnvMatch[1])) {
    return `🔒 [安全門禁] 禁止透過腳本讀取敏感密鑰檔案「${path.basename(inlineEnvMatch[1])}」。`;
  }

  return null;
}

function parseGitCommand(segment) {
  const tokens = tokenizeSegment(segment);
  if (tokens.length < 2) return null;

  const first = path.basename(tokens[0]).toLowerCase();
  if (first !== 'git' && first !== 'git.exe') return null;

  let repoOverride = null;
  let subcommand = null;
  let subArgs = [];

  for (let i = 1; i < tokens.length; i++) {
    const t = tokens[i];
    if (!subcommand) {
      if (t === '-C' && i + 1 < tokens.length) {
        repoOverride = tokens[++i];
        continue;
      }
      if (t === '-c' && i + 1 < tokens.length) {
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
  return { repoOverride, subcommand, subArgs };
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
    // Skip binary files (null byte heuristic)
    if (buf.subarray(0, Math.min(buf.length, 4096)).includes(0)) return [];
    return scanSecretsInText(buf.toString('utf8'), relOrAbsPath);
  } catch {
    return [];
  }
}

function inspectGitAdd(repoDir, subArgs) {
  // 1. Direct staging of secret files
  const explicitPaths = [];
  for (const arg of subArgs) {
    if (arg.startsWith('-')) continue;
    if (isSecretFilePath(arg)) {
      return `🔒 [安全門禁] 禁止將敏感密鑰檔案「${arg}」加入 Git 暫存區（git add）。請將其加入 .gitignore 並使用 .env.example。`;
    }
    explicitPaths.push(arg);
  }

  if (!isGitRepo(repoDir)) return null;

  // 2. Scan explicitly added files for hardcoded secrets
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

  // 3. Wildcard staging (git add . / -A / --all / -u / *)
  const isWildcard = subArgs.some((a) =>
    ['.', '-A', '--all', '-u', '--update', '*', './', '.\\'].includes(a)
  );
  if (isWildcard) {
    const statusOut = runGit(repoDir, ['status', '--porcelain', '-uall']);
    if (statusOut) {
      const dangerous = [];
      const untrackedToScan = [];
      for (const line of statusOut.split(/\r?\n/)) {
        if (line.length < 4) continue;
        const xy = line.slice(0, 2);
        const filePath = line.slice(3).trim().replace(/^"(.*)"$/, '$1');
        if (isSecretFilePath(filePath)) {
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

      // Scan unstaged tracked diff + new untracked files (catches `git add . && git commit` in one call)
      const unstagedDiff = runGit(repoDir, ['diff', '-U0', '--diff-filter=ACMR']) || '';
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
  }

  return null;
}

function inspectGitCommitOrPush(repoDir, subcommand, subArgs) {
  // Block --no-verify bypass
  const hasNoVerify = subArgs.some(
    (a) => a === '--no-verify' || (subcommand === 'commit' && /^-[a-zA-Z]*n[a-zA-Z]*$/.test(a))
  );
  if (hasNoVerify) {
    return `🔒 [安全門禁] 禁止使用 --no-verify / -n 繞過提交前安全檢查（git ${subcommand}）。`;
  }

  if (!isGitRepo(repoDir)) {
    return null;
  }

  // 1. Check staged files
  const stagedNames = (runGit(repoDir, ['diff', '--cached', '--name-only', '--diff-filter=ACMR']) || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);

  const commitAllFlag =
    subcommand === 'commit' &&
    subArgs.some((a) => a === '--all' || /^-[a-zA-Z]*a[a-zA-Z]*$/.test(a));

  const unstagedTrackedNames = commitAllFlag
    ? (runGit(repoDir, ['diff', '--name-only', '--diff-filter=ACMR']) || '')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)
    : [];

  const forbiddenStaged = [...new Set([...stagedNames, ...unstagedTrackedNames])].filter((f) =>
    isSecretFilePath(f)
  );
  if (forbiddenStaged.length > 0) {
    return (
      `🔒 [安全門禁] 提交前硬攔截（git ${subcommand}）：偵測到敏感密鑰檔案已被暫存：\n` +
      forbiddenStaged.map((f) => `- ${f}`).join('\n') +
      `\n請先執行 git reset HEAD <檔案> 並將其加入 .gitignore。`
    );
  }

  // 2. Scan staged diff (and unstaged diff if commit -a)
  const stagedDiff = runGit(repoDir, ['diff', '--cached', '-U0', '--diff-filter=ACMR']) || '';
  const diffFindings = scanDiffForSecrets(stagedDiff);

  if (commitAllFlag) {
    const unstagedDiff = runGit(repoDir, ['diff', '-U0', '--diff-filter=ACMR']) || '';
    diffFindings.push(...scanDiffForSecrets(unstagedDiff));
  }

  if (diffFindings.length > 0) {
    return (
      `🔒 [安全門禁] 提交前硬攔截（git ${subcommand}）：在變更內容中偵測到疑似真實密鑰／憑證：\n` +
      `${formatFindings(diffFindings)}\n` +
      `請移除硬編碼密鑰，改用 .env 環境變數（且勿提交 .env）。`
    );
  }

  // 3. For git push, also inspect unpushed commits
  if (subcommand === 'push') {
    const upstream = runGit(repoDir, ['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}']);
    let range = null;
    if (upstream && upstream.trim()) {
      range = `${upstream.trim()}..HEAD`;
    } else {
      const hasHead = runGit(repoDir, ['rev-parse', '--verify', 'HEAD']);
      if (hasHead && hasHead.trim()) {
        const hasParent = runGit(repoDir, ['rev-parse', '--verify', 'HEAD~5']);
        range = hasParent ? 'HEAD~5..HEAD' : 'HEAD';
      }
    }

    if (range) {
      const unpushedNames =
        range === 'HEAD'
          ? runGit(repoDir, ['show', '--name-only', '--pretty=format:', 'HEAD']) || ''
          : runGit(repoDir, ['log', range, '--name-only', '--pretty=format:']) || '';

      const forbiddenUnpushed = [
        ...new Set(
          unpushedNames
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean)
        ),
      ].filter((f) => isSecretFilePath(f));

      if (forbiddenUnpushed.length > 0) {
        return (
          `🔒 [安全門禁] 推送前硬攔截（git push）：待推送的 commit 包含敏感密鑰檔案：\n` +
          forbiddenUnpushed.map((f) => `- ${f}`).join('\n') +
          `\n請先從提交紀錄中移除這些檔案再推送。`
        );
      }

      const unpushedDiff =
        range === 'HEAD'
          ? runGit(repoDir, ['show', '-U0', '--pretty=format:', 'HEAD']) || ''
          : runGit(repoDir, ['log', range, '-p', '-U0', '--pretty=format:']) || '';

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

function handleRunCommand(args, payload) {
  const cmd = args?.CommandLine || args?.command || '';
  if (!cmd || typeof cmd !== 'string') return allow();

  let currentDir = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || process.cwd();
  const segments = splitCommandSegments(cmd);

  for (const seg of segments) {
    // Track directory changes across chained commands (cd / Set-Location / Push-Location)
    const cdMatch = seg.match(/^(?:cd|chdir|set-location|sl|push-location|pushd)\s+(?:-Path\s+)?(.+)$/i);
    if (cdMatch) {
      const target = cdMatch[1].trim().replace(/^["']|["']$/g, '');
      currentDir = resolveDir(currentDir, target);
      continue;
    }

    // 1. Check direct shell reading / dumping of .env or secrets
    const shellBlock = checkShellSecretAccess(seg);
    if (shellBlock) return deny(shellBlock);

    // 2. Check git add / commit / push
    const gitCmd = parseGitCommand(seg);
    if (gitCmd) {
      const repoDir = gitCmd.repoOverride ? resolveDir(currentDir, gitCmd.repoOverride) : currentDir;

      if (gitCmd.subcommand === 'add') {
        const blockReason = inspectGitAdd(repoDir, gitCmd.subArgs);
        if (blockReason) return deny(blockReason);
      } else if (gitCmd.subcommand === 'commit' || gitCmd.subcommand === 'push') {
        const blockReason = inspectGitCommitOrPush(repoDir, gitCmd.subcommand, gitCmd.subArgs);
        if (blockReason) return deny(blockReason);
      }
    }
  }

  return allow();
}

function handleFileRead(args) {
  const targetPath = args?.Path || args?.AbsolutePath || args?.path || '';
  if (isSecretFilePath(targetPath)) {
    return deny(
      `🔒 [安全門禁] .env 密鑰隔離已攔截讀取「${path.basename(targetPath)}」。Agent 禁止直接讀取敏感密鑰檔案，請改讀 .env.example 或由使用者自行檢查。`
    );
  }
  return allow();
}

function extractWriteContent(args) {
  const chunks = [];
  if (typeof args?.Content === 'string') chunks.push(args.Content);
  if (typeof args?.CodeContent === 'string') chunks.push(args.CodeContent);
  if (typeof args?.Replacement === 'string') chunks.push(args.Replacement);
  if (Array.isArray(args?.Edits)) {
    for (const e of args.Edits) {
      if (typeof e?.Replacement === 'string') chunks.push(e.Replacement);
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
  const targetPath = args?.Path || args?.TargetFile || args?.path || '';
  if (isSecretFilePath(targetPath)) {
    return deny(
      `🔒 [安全門禁] .env 密鑰隔離已攔截寫入「${path.basename(targetPath)}」。請改編輯 .env.example 範本，真實密鑰請由使用者在本機手動維護。`
    );
  }

  const content = extractWriteContent(args);
  const findings = scanSecretsInText(content, targetPath);
  if (findings.length > 0) {
    return deny(
      `🔒 [安全門禁] 禁止將疑似真實密鑰硬編碼寫入「${path.basename(targetPath || 'file')}」：\n` +
        `${formatFindings(findings)}\n` +
        `請改用環境變數讀取（如 process.env.XXX），切勿將真實密鑰寫進程式碼或設定檔。`
    );
  }

  return allow();
}

function main() {
  let raw = '';
  try {
    raw = fs.readFileSync(0, 'utf8');
  } catch {
    return allow();
  }

  if (!raw || !raw.trim()) return allow();

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return allow();
  }

  const toolName = String(payload?.toolCall?.name || '').toLowerCase();
  const args = payload?.toolCall?.args || {};

  if (toolName === 'run_command') {
    return handleRunCommand(args, payload);
  }
  if (toolName === 'read_file' || toolName === 'view_file') {
    return handleFileRead(args);
  }
  if (
    toolName === 'write_file' ||
    toolName === 'write_to_file' ||
    toolName === 'edit_file' ||
    toolName === 'replace_file_content' ||
    toolName === 'multi_replace_file_content'
  ) {
    return handleFileWrite(args);
  }

  return allow();
}

try {
  main();
} catch {
  allow();
}
