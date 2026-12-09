import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, open, opendir, realpath, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { demand, int, key, VisitFault, wrap } from '../lib/contract.js';
import { encodeEvidence, readEvidence } from './envelope.js';

const recordPattern = /^([a-z0-9][a-z0-9_-]{0,63})\.json$/;
const MAX_INDEX_SCAN = 16_384;

async function writableLocation(path) {
  await mkdir(path, { recursive: true, mode: 0o700 });
  return checkLocation(path);
}

async function checkLocation(path) {
  const location = await lstat(path);
  demand(location.isDirectory() && !location.isSymbolicLink(), 'STORE', 'Evidence cabinet must be a directory');
  return realpath(path);
}

async function syncDirectory(path) {
  const dir = await open(path, constants.O_DIRECTORY | constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    await dir.sync();
  } finally {
    await dir.close();
  }
}

async function publish(path, id, text) {
  const pending = join(path, '.pending-' + randomUUID());
  const handle = await open(pending, 'wx', 0o600);
  let closed = false;
  try {
    await handle.writeFile(text, { encoding: 'utf8' });
    await handle.sync();
    await handle.close();
    closed = true;
    try {
      await link(pending, join(path, id + '.json'));
    } catch (error) {
      if (error.code === 'EEXIST') throw new VisitFault('CONFLICT', 'Evidence ID is already occupied: ' + id);
      throw error;
    }
    await syncDirectory(path);
  } finally {
    try {
      if (!closed) await handle.close();
    } finally {
      await unlink(pending);
    }
  }
}

async function sortedIds(path, after) {
  const directory = await opendir(path);
  const ids = [];
  let scans = 0;
  for await (const entry of directory) {
    demand(++scans <= MAX_INDEX_SCAN, 'STORE', 'Evidence index exceeds scan limit');
    const match = recordPattern.exec(entry.name);
    if (match && match[1] > after) ids.push(match[1]);
  }
  return ids.sort();
}

export class Cabinet {
  constructor(path) {
    demand(typeof path === 'string' && path.trim(), 'INPUT', 'Evidence cabinet path is required');
    this.path = resolve(path);
  }

  async put(body) {
    const id = key(body.id);
    const encoded = encodeEvidence(body);
    try {
      const location = await writableLocation(this.path);
      await publish(location, id, encoded);
      return body;
    } catch (error) {
      throw wrap('STORE', 'Unable to lodge evidence', error);
    }
  }

  async get(id) {
    key(id);
    try {
      const location = await checkLocation(this.path);
      return await readEvidence(join(location, id + '.json'), id);
    } catch (error) {
      if (error.code === 'ENOENT') throw new VisitFault('NOT_FOUND', 'No evidence for ' + id);
      throw wrap('STORE', 'Unable to open evidence ' + id, error);
    }
  }

  async list({ limit = 40, after = '' } = {}) {
    int(limit, 1, 100, 'page size');
    if (after) key(after);
    let ids;
    try {
      const location = await checkLocation(this.path);
      ids = await sortedIds(location, after);
    } catch (error) {
      if (error.code === 'ENOENT') return { items: [], next: null };
      throw wrap('STORE', 'Unable to enumerate evidence', error);
    }
    const page = ids.slice(0, limit);
    const items = [];
    for (const id of page) {
      try {
        const { body } = await this.get(id);
        items.push({ id, situation: body.situation, recordedAt: body.recordedAt, status: body.review.status,
          buildId: body.origin.buildId, counts: body.review.counts });
      } catch (error) {
        items.push({ id, unreadable: error.code ?? 'STORE' });
      }
    }
    return { items, next: ids.length > limit ? page.at(-1) : null };
  }
}
