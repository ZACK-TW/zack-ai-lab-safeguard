import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fixture, git, hook, repo, root, run, synthetic } from './fixtures.mjs';

function scan(dir, code, ...options) {
  const result = run(root, process.execPath, [hook, '--scan', dir, '--json', ...options]);
  assert.equal(result.status, code, result.stderr);
  assert.ok(!result.stdout.includes(synthetic));
  assert.ok(!result.stderr.includes(synthetic));
  const out = JSON.parse(result.stdout);
  assert.equal(out.complete, code !== 2);
  return out;
}

test('large and UTF-16 text, line numbers and rule deduplication work across buffer boundaries', (t) => {
  const dir = fixture(t);
  const large = 'x'.repeat(2 * 1024 * 1024 - 10) + '\n' + synthetic + '\n' + synthetic;
  fs.writeFileSync(path.join(dir, 'large.txt'), large);
  fs.writeFileSync(path.join(dir, 'windows.txt'), Buffer.from('\ufeffhello\r\nworld\r\n' + synthetic, 'utf16le'));
  fs.writeFileSync(path.join(dir, 'wide.txt'), Buffer.from('hello\n' + synthetic, 'utf16le').swap16());
  fs.writeFileSync(path.join(dir, 'binary'), Buffer.alloc(4096));
  const result = scan(dir, 1);
  assert.equal(result.filesScanned, 3);
  assert.equal(result.skipped.binary, 1);
  assert.equal(result.findings.length, 3);
  for (const hit of result.findings) {
    assert.equal(hit.preview, '[REDACTED]');
    assert.equal(hit.line, hit.file === 'windows.txt' ? 3 : 2);
  }
});

test('a read boundary does not turn a longer identifier or partial example into a credential', (t) => {
  const dir = fixture(t);
  const sample = '`postgres://' + 'user:pass@host`';
  const atBoundary = (value, cut) => ' '.repeat(128 * 1024 - cut) + value + '\n';
  fs.writeFileSync(path.join(dir, 'long.txt'), atBoundary(synthetic + 'suffix', synthetic.length));
  fs.writeFileSync(path.join(dir, 'example.md'), atBoundary(sample, sample.length - 1));
  fs.writeFileSync(path.join(dir, 'overlap.md'), atBoundary(sample, 8193) + ' '.repeat(8193));
  assert.equal(scan(dir, 0).findings.length, 0);

  fs.writeFileSync(path.join(dir, 'end.txt'), atBoundary(synthetic, synthetic.length).trimEnd());
  fs.writeFileSync(path.join(dir, 'next.txt'), atBoundary(synthetic, synthetic.length));
  const out = scan(dir, 1);
  assert.deepEqual(out.findings.map((f) => f.file).sort(), ['end.txt', 'next.txt']);
});

test('partial or invalid scans have distinct exit status and structured diagnostics', (t) => {
  const dir = fixture(t);
  const file = path.join(dir, 'file');
  fs.writeFileSync(file, 'ok');
  for (const invalid of [file, path.join(dir, 'missing')]) {
    const out = scan(invalid, 2);
    assert.equal(out.errors.length, 1);
    assert.equal(out.filesScanned, 0);
  }
  assert.equal(scan(dir, 2, '--typo').errors.length, 1);
});

test('scan skips directory links, never reads their targets and reports sensitive filenames', (t) => {
  const dir = fixture(t);
  const outside = fixture(t);
  fs.writeFileSync(path.join(outside, 'secret.txt'), synthetic);
  fs.symlinkSync(outside, path.join(dir, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
  fs.mkdirSync(path.join(dir, '.aws'));
  for (const file of ['.git-credentials', '.env.example.local', '.aws/credentials']) {
    fs.writeFileSync(path.join(dir, file), 'value');
  }
  const out = scan(dir, 1);
  assert.equal(out.skipped.symlinks, 1);
  assert.equal(out.findings.length, 0);
  assert.equal(out.sensitiveFiles.length, 3);
});

test('ignored names are distinguished from ignored content and tracked sensitive files', (t) => {
  const dir = repo(t);
  fs.writeFileSync(path.join(dir, '.gitignore'), '.env\n');
  fs.writeFileSync(path.join(dir, '.env'), synthetic);
  const full = scan(dir, 1);
  assert.equal(full.sensitiveFiles.length, 0);
  assert.equal(full.findings.length, 1);
  assert.equal(scan(dir, 0, '--respect-gitignore').skipped.ignored, 1);
  git(dir, 'add', '-f', '.env');
  const tracked = scan(dir, 1, '--respect-gitignore');
  assert.deepEqual(tracked.sensitiveFiles, ['.env']);
  assert.equal(tracked.findings.length, 1);
});

test('piped JSON output stays complete for hundreds of results and redacts sensitive path components', (t) => {
  const dir = fixture(t);
  for (let i = 0; i < 500; i++) fs.writeFileSync(path.join(dir, 'item' + i + '.txt'), synthetic);
  fs.writeFileSync(path.join(dir, '.env.' + synthetic), synthetic);
  const out = scan(dir, 1);
  assert.equal(out.findings.length, 501);
  assert.equal(out.sensitiveFiles.length, 1);
});

test('vendor fixtures, private keys and password URIs use the intended classification', (t) => {
  const dir = fixture(t);
  const chars = 'aB3dE8gH2kL0'.repeat(6);
  const cases = [
    ['Anthropic API Key', 'sk-ant-' + chars],
    ['OpenAI API Key', 'sk-proj-' + chars],
    ['GitHub Fine-Grained PAT', 'github_pat_' + chars],
    ['GitHub Personal Access Token', 'ghp_' + ('abcde' + 'example' + chars).slice(0, 36)],
    ['AWS Access Key ID', 'ASIA' + 'AB12'.repeat(4)],
    ['Slack Token', 'xoxb-' + chars],
    ['Stripe Live Key', 'rk_live_' + chars],
    ['HuggingFace Token', 'hf_' + chars],
    ['Telegram Bot Token', '987654321:' + 'AA' + chars.slice(0, 33)],
    ['Replicate API Token', 'r8_' + chars],
    ['Tavily API Key', 'tvly-dev-' + chars],
    ['Firecrawl API Key', 'fc-' + '10af'.repeat(8)],
    ['Resend API Key', 're_' + chars],
    ['Airtable Personal Access Token', 'pat' + chars.slice(0, 14) + '.' + '1a'.repeat(32)],
    ['PyPI API Token', 'pypi-' + chars],
    ['Private Key Block', '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----'],
    ['Private Key Block', '-----BEGIN ' + 'PGP PRIVATE KEY BLOCK-----'],
    ['Database URI with Embedded Password', 'postgresql://dev:' + chars + '@db.example.com/dev'],
    ['Database URI with Embedded Password', 'redis://:' + chars + '@localhost'],
    ['Hardcoded Secret Assignment', 'API_KEY=' + chars],
  ];
  cases.forEach(([, value], i) => fs.writeFileSync(path.join(dir, i + '.txt'), value));
  const out = scan(dir, 1);
  cases.forEach(([rule], i) => {
    assert.ok(out.findings.some((f) => f.file === i + '.txt' && f.rule === rule), rule);
  });
  assert.ok(!JSON.stringify(out).includes(chars));
});

test('only the inline database URI template is exempt, including next to another URI', (t) => {
  const dir = fixture(t);
  const sample = 'postgres://' + 'user:pass@host';
  const inline = (uri) => '`' + uri + '`';
  fs.writeFileSync(path.join(dir, 'guide.md'), inline(sample) + '、`redis://...`');
  assert.equal(scan(dir, 0).findings.length, 0);

  const cases = [
    sample,
    inline(sample + '.example.com'),
    inline(sample.replace('pass', 'other')),
    inline(sample.replace('user', 'admin')),
    inline(sample) + '、' + inline(sample + ':5432/db'),
  ];
  cases.forEach((value, i) => fs.writeFileSync(path.join(dir, i + '.md'), value));
  const out = scan(dir, 1);
  assert.deepEqual(out.findings.map((f) => f.file).sort(), cases.map((_, i) => i + '.md'));
  assert.ok(out.findings.every((f) => f.rule === 'Database URI with Embedded Password'));
});

test('explicit placeholders, public keys, runtime references and examples are safe', (t) => {
  const dir = fixture(t);
  fs.copyFileSync(path.join(root, 'templates', '.env.example'), path.join(dir, '.env.example'));
  fs.writeFileSync(path.join(dir, 'id_rsa.pub'), [
    'OPENAI_API_KEY=process.env.OPENAI_API_KEY',
    '-----BEGIN PUBLIC KEY-----',
    'API_KEY=your_long_placeholder_23456',
    'redis://:${REDIS_PASSWORD}@localhost',
  ].join('\n'));
  assert.equal(scan(dir, 0).findings.length, 0);
});
