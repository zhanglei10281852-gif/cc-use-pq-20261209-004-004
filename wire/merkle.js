import { createHash } from 'node:crypto';
import { demand, validHex } from '../lib/contract.js';
import { MAX_FRAMES, RECORD_SIZE } from './record.js';

// Fixed-depth commitment over every physical frame slot of the native tape.
// The depth follows the wire frame budget (4096), so a per-frame proof never
// reveals how many frames the complete tape actually held.
export const TREE_DEPTH = 12;
export const TREE_LEAVES = MAX_FRAMES; // 2 ** TREE_DEPTH
const EMPTY = Buffer.from('visit-witness/empty-leaf/v1', 'utf8');
const LEAF_PREFIX = Buffer.from('visit-witness/leaf/v1/', 'utf8');
const NODE_PREFIX = Buffer.from('visit-witness/node/v1/', 'utf8');

function digest(prefix, ...parts) {
  const hash = createHash('sha256');
  hash.update(prefix);
  for (const part of parts) hash.update(part);
  return hash.digest('hex');
}

const u32 = (index) => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(index);
  return bytes;
};

export function emptyLeafHash() {
  return createHash('sha256').update(EMPTY).digest('hex');
}

// Physical frame numbers are 1-based; tree slots are 0-based.
export function leafHash(frameNumber, bytes) {
  demand(Number.isSafeInteger(frameNumber) && frameNumber >= 1 && frameNumber <= TREE_LEAVES,
    'MERKLE', 'Frame number is outside the commitment tree');
  demand(Buffer.isBuffer(bytes) && bytes.length === RECORD_SIZE, 'MERKLE', 'Leaf needs one native frame');
  return digest(LEAF_PREFIX, u32(frameNumber - 1), bytes);
}

function pairHash(left, right) {
  return digest(NODE_PREFIX, Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}

// Build all level hashes. Level 0 holds the leaves, the last level the root.
// Empty slots carry a domain-separated empty marker, never an uncommitted zero.
export function buildLevels(frameHashes) {
  demand(Array.isArray(frameHashes) && frameHashes.length <= TREE_LEAVES, 'MERKLE', 'Commitment input exceeds tree');
  const blank = emptyLeafHash();
  let level = Array.from({ length: TREE_LEAVES }, (_, index) => frameHashes[index] ?? blank);
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let index = 0; index < level.length; index += 2) next.push(pairHash(level[index], level[index + 1]));
    levels.push(next);
    level = next;
  }
  return levels;
}

export function frameTreeRoot(frameHashes) {
  return buildLevels(frameHashes).at(-1)[0];
}

// Authentication path from a leaf to the root, ordered bottom-up.
export function frameProof(levels, frameNumber) {
  demand(Number.isSafeInteger(frameNumber) && frameNumber >= 1 && frameNumber <= TREE_LEAVES,
    'MERKLE', 'Frame number is outside the commitment tree');
  const path = [];
  let index = frameNumber - 1;
  for (let depth = 0; depth < TREE_DEPTH; depth++) {
    const level = levels[depth];
    const sibling = index ^ 1;
    path.push({ side: (index & 1) === 0 ? 'right' : 'left', hash: level[sibling] });
    index = index >>> 1;
  }
  return path;
}

export function verifyFrameProof({ root, frameNumber, leaf, path }) {
  validHex(root, 64, 'commitment root', 'MERKLE');
  let current = leaf;
  demand(Array.isArray(path) && path.length === TREE_DEPTH, 'MERKLE', 'Commitment path has the wrong depth');
  for (const entry of path) {
    validHex(entry?.hash, 64, 'commitment path hash', 'MERKLE');
    if (entry.side === 'right') current = pairHash(current, entry.hash);
    else if (entry.side === 'left') current = pairHash(entry.hash, current);
    else demand(false, 'MERKLE', 'Commitment path has an unknown side');
  }
  return current === root;
}
