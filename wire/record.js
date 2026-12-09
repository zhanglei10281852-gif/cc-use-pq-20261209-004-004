import { demand } from '../lib/contract.js';

export const RECORD_SIZE = 32;
export const MAX_FRAMES = 4096;
export const MAX_TICK = 120_000;
export const End = 'end';
export const Office = 'office';
const magic = Buffer.from('VLOG');
const actors = new Map([[1, Office], [2, 'terminal'], [3, 'witness']]);
const rules = new Map([
  [1, { name: 'open', actor: Office, ticket: false, detail: 'later' }],
  [2, { name: 'grant', actor: Office, ticket: true, detail: 'later' }],
  [3, { name: 'revoke', actor: Office, ticket: true }],
  [4, { name: 'arrive', actor: 'terminal', ticket: true }],
  [5, { name: 'verify', actor: 'witness', ticket: true }],
  [6, { name: 'depart', actor: 'terminal', ticket: true }],
  [7, { name: 'close', actor: Office, ticket: false }],
  [8, { name: End, actor: Office, ticket: false, detail: 'count' }],
]);

const crcTable = new Uint32Array(256);
for (let n = 0; n < crcTable.length; n++) {
  let crc = n;
  for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  crcTable[n] = crc;
}

export function crc32(value) {
  let crc = 0xffffffff;
  for (const byte of value) crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 255];
  return (crc ^ 0xffffffff) >>> 0;
}

export function decodeRecord(bytes, number) {
  const label = ' at frame ' + number;
  demand(Buffer.isBuffer(bytes) && bytes.length === RECORD_SIZE, 'WIRE', 'Bad frame size' + label);
  demand(bytes.subarray(0, 4).equals(magic) && bytes[4] === 1 && bytes[7] === 0,
    'WIRE', 'Unknown envelope or flags' + label);
  demand(bytes.readUInt32LE(28) === crc32(bytes.subarray(0, 28)), 'CHECKSUM', 'Frame checksum mismatch' + label);
  const kind = rules.get(bytes[5]);
  const actor = actors.get(bytes[6]);
  demand(kind && kind.actor === actor, 'WIRE', 'Unexpected source for record type' + label);
  const sequence = bytes.readUInt32LE(8);
  const visit = bytes.readUInt32LE(12);
  const ticket = bytes.readUInt32LE(16);
  const tick = bytes.readUInt32LE(20);
  const detail = bytes.readUInt32LE(24);
  demand(sequence > 0 && sequence <= MAX_FRAMES && tick <= MAX_TICK, 'WIRE', 'Invalid source sequence or time' + label);
  demand((kind.name === End) === (visit === 0) && kind.ticket === (ticket > 0),
    'WIRE', 'Invalid visit or ticket identity' + label);
  if (kind.detail === 'later') {
    demand(detail > tick && detail <= MAX_TICK, 'WIRE', 'Invalid expiration' + label);
  } else if (kind.detail === 'count') {
    demand(detail > 0 && detail <= MAX_FRAMES, 'WIRE', 'Invalid visit count' + label);
  } else {
    demand(detail === 0, 'WIRE', 'Unexpected detail for record type' + label);
  }
  return { frame: number, kind: kind.name, actor, sequence, visit, ticket, tick, detail };
}
