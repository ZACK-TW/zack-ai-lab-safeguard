import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

// v3.0 and v3.1 had no ownership marker. Accept only their exact LF-normalised
// release contents, with the two installer substitutions reverted for Git shims.
const LEGACY_FILES = new Set([
  '79b6e827df628551952b189daf3ccf824781c2de8f7a85c78ff417d95b72d91b',
  '254a1e1e83cd177c79472a3f7344e104294b052889037c30a1007aca99bc1e53',
  'e4171f694cad0e93282abca4482eee9b897bf1ebf504fba8a0f996cf8475b5eb',
  '5916127a9e4d40b9e0593974df31140e2b909cb835845ebbccbb33e929956cbf',
  '9f34a260e32a0a434ec8936fdc6542bda56fcc7589321830a1cc798eeec23095',
  '899f4454614c090a91bafa7c3cfe674554340b7e30523acc9d4af9fbf8b29a0b',
]);

const digest = (data) => createHash('sha256').update(data).digest('hex');
const lf = (data) => data.toString('utf8').replace(/\r\n/g, '\n');

export function managedContent(source, comment = '//') {
  const body = lf(source).trimEnd() + '\n';
  return `${body}${comment} zack-ai-lab-safeguard managed ${digest(body)}\n`;
}

// An edit detector for safe upgrades, not a signature or a trust decision.
export function isManaged(data) {
  const text = lf(data);
  const marker = /^(?:\/\/|#) zack-ai-lab-safeguard managed ([0-9a-f]{64})\n$/m.exec(text);
  if (marker) {
    return marker.index + marker[0].length === text.length && digest(text.slice(0, marker.index)) === marker[1];
  }
  const legacy = text
    .replace(/^SCRIPT_PATH="[^"\n]*\/zack-ai-lab-safeguard\.mjs"$/m, 'SCRIPT_PATH="__SAFEGUARD_SCRIPT_PATH__"')
    .replace(/^HOOK_SCOPE="(?:project|global)"$/m, 'HOOK_SCOPE="__SAFEGUARD_HOOK_SCOPE__"');
  return LEGACY_FILES.has(digest(legacy));
}

function snapshot(base, file) {
  const rel = path.relative(base, file);
  if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
    throw new Error('安裝檔案超出指定目錄。');
  }
  let current = base;
  for (const part of rel.split(path.sep)) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current, { throwIfNoEntry: false });
    if (!stat) return null;
    if (stat.isSymbolicLink()) throw new Error(`保留連結，拒絕穿越安裝路徑：${current}`);
    if (current === file) {
      if (!stat.isFile() || stat.nlink !== 1) throw new Error(`保留特殊檔案：${file}`);
      return { data: fs.readFileSync(file), mode: stat.mode & 0o777 };
    }
    if (!stat.isDirectory()) throw new Error(`路徑不是目錄：${current}`);
  }
}

function sameFile(a, b) {
  return a === b || (a && b && a.data.equals(b.data) && (process.platform === 'win32' || a.mode === b.mode));
}

function replaceFile(file, value) {
  if (!value) {
    fs.unlinkSync(file);
    return;
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${randomUUID()}.tmp`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    try {
      fs.writeFileSync(fd, value.data);
      if (process.platform !== 'win32') fs.fchmodSync(fd, value.mode);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, file);
  } finally {
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
  }
}

// Prepare every change before writing. A late error rolls back only files that
// still contain our own writes, so another process's changes are never reverted.
export class InstallPlan {
  #files = new Map();

  read(base, file) {
    if (!this.#files.has(file)) {
      const before = snapshot(base, file);
      this.#files.set(file, { base, file, before, after: before });
    }
    return this.#files.get(file).before;
  }

  set(base, file, data, mode) {
    const before = this.read(base, file);
    const after = data === null ? null : {
      data: Buffer.from(data), mode: mode ?? before?.mode ?? 0o600,
    };
    // Apply in set order, regardless of which path was inspected first.
    this.#files.delete(file);
    this.#files.set(file, { base, file, before, after });
  }

  apply(finalize) {
    const written = [];
    try {
      for (const item of this.#files.values()) {
        const { base, file, before, after } = item;
        if (!sameFile(snapshot(base, file), before)) throw new Error(`安裝期間檔案已變更：${file}`);
        if (sameFile(before, after)) continue;
        replaceFile(file, after);
        written.push(item);
      }
      finalize?.();
    } catch (err) {
      const retained = [];
      for (const { base, file, before, after } of written.reverse()) {
        try {
          if (sameFile(snapshot(base, file), after)) replaceFile(file, before);
          else retained.push(file);
        } catch {
          retained.push(file);
        }
      }
      if (retained.length) console.error('[WARN] 以下檔案無法自動還原：', retained.join(', '));
      throw err;
    }
  }
}
