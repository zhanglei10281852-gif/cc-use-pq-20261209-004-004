import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, opendir, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { canonical, demand, key, sha256, shape, validHex, VisitFault, wrap } from '../lib/contract.js';

const registerPattern = /^(disc-[a-f0-9]{32})\.json$/;
// Internal-only record of every external release. The directory is created
// lazily on first disclosure, inside the cabinet, with owner-only permissions;
// existing case archives are never touched.
export class DisclosureRegister {
  constructor(cabinetPath) {
    demand(typeof cabinetPath === 'string' && cabinetPath.trim(), 'STORE', 'Cabinet path is required');
    this.cabinetPath = cabinetPath;
    this.path = join(cabinetPath, 'disclosures');
  }

  async #ensure() {
    await mkdir(this.path, { recursive: true, mode: 0o700 });
    const location = await lstat(this.path);
    demand(location.isDirectory() && !location.isSymbolicLink(), 'STORE', 'Disclosure register must be a directory');
    return realpath(this.path);
  }

  async record(entry) {
    shape(entry, ['caseId', 'visit', 'issuedAt', 'tapeSha256', 'merkleRoot',
      'result', 'frameCount', 'credentialDigest'], 'disclosure entry');
    key(entry.caseId);
    validHex(entry.tapeSha256, 64, 'tape anchor');
    validHex(entry.merkleRoot, 64, 'commitment root');
    validHex(entry.credentialDigest, 64, 'credential digest');
    const credentialId = 'disc-' + randomUUID().replace(/-/g, '');
    const body = { ...entry, credentialId };
    const text = canonical({ digest: sha256(canonical(body)), body }) + '\n';
    try {
      const path = await this.#ensure();
      const handle = await open(join(path, credentialId + '.json'), 'wx', 0o600);
      try {
        await handle.writeFile(text, { encoding: 'utf8' });
        await handle.sync();
      } finally {
        await handle.close();
      }
      return body;
    } catch (error) {
      throw wrap('STORE', 'Unable to register disclosure', error);
    }
  }

  async list() {
    let path;
    try {
      const location = await lstat(this.path);
      demand(location.isDirectory() && !location.isSymbolicLink(), 'STORE', 'Disclosure register must be a directory');
      path = await realpath(this.path);
    } catch (error) {
      if (error.code === 'ENOENT') return { items: [] };
      throw wrap('STORE', 'Unable to open disclosure register', error);
    }
    const items = [];
    const directory = await opendir(path);
    for await (const entry of directory) {
      const match = registerPattern.exec(entry.name);
      if (!match) continue;
      const handle = await open(join(path, entry.name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      try {
        const text = await handle.readFile('utf8');
        let envelope;
        try {
          envelope = JSON.parse(text);
        } catch (error) {
          throw new VisitFault('STORE', 'Disclosure entry is not complete JSON', { cause: error });
        }
        shape(envelope, ['digest', 'body'], 'disclosure envelope');
        validHex(envelope.digest, 64, 'disclosure digest', 'STORE');
        demand(envelope.digest === sha256(canonical(envelope.body)), 'STORE', 'Disclosure digest mismatch');
        items.push(envelope.body);
      } finally {
        await handle.close();
      }
    }
    items.sort((a, b) => a.credentialId.localeCompare(b.credentialId));
    return { items };
  }
}
