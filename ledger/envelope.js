import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { canonical, demand, key, sha256, shape, validHex, VisitFault } from '../lib/contract.js';
import { validateSituation } from '../native/collection.js';
import { auditTape } from '../review/findings.js';
import { BYTE_LIMIT, readTape } from '../wire/reader.js';

export const VERSION = 'visit-witness/evidence-1';
const BASE64_LIMIT = Math.ceil(BYTE_LIMIT / 3) * 4;
const MAX_ARCHIVE = 3_145_728;
const DateSpec = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function settledTime(value) {
  demand(typeof value === 'string' && DateSpec.test(value), 'ARCHIVE', 'Invalid evidence clock');
  const parsed = new Date(value);
  demand(Number.isFinite(parsed.getTime()) && parsed.toISOString() === value, 'ARCHIVE', 'Invalid evidence clock');
  return value;
}

function readRaw(raw) {
  demand(typeof raw === 'string' && raw.length <= BASE64_LIMIT && raw.length > 0 && raw.length % 4 === 0 &&
    /^[A-Za-z0-9+/]*={0,2}$/.test(raw), 'ARCHIVE', 'Invalid binary tape encoding');
  const decoded = Buffer.from(raw, 'base64');
  demand(decoded.length <= BYTE_LIMIT && decoded.toString('base64') === raw, 'ARCHIVE', 'Non-canonical binary tape');
  return decoded;
}

function originOf(artifact) {
  return { kind: 'commissioned-elf', elfSha256: artifact.sha256, buildId: artifact.buildId };
}

function validateOrigin(origin) {
  shape(origin, ['kind', 'elfSha256', 'buildId'], 'executable origin');
  demand(origin.kind === 'commissioned-elf', 'ARCHIVE', 'Unknown tape origin');
  validHex(origin.elfSha256, 64, 'executable digest');
  validHex(origin.buildId, 40, 'executable build ID');
}

function validateCapture(capture, raw) {
  shape(capture, ['exitCode', 'wallMs', 'size'], 'collection receipt');
  demand(capture.exitCode === 0 && capture.size === raw.length && Number.isFinite(capture.wallMs) &&
    capture.wallMs >= 0, 'ARCHIVE', 'Invalid collection receipt');
}

export function prepareEvidence(options) {
  const { id, situation, artifact, run, recordedAt = new Date().toISOString() } = options;
  key(id);
  validateSituation(situation);
  settledTime(recordedAt);
  const origin = originOf(artifact);
  validateOrigin(origin);
  const tape = readTape(run.raw);
  validateCapture(run.capture, run.raw);
  return {
    format: VERSION,
    id, situation, recordedAt, origin,
    capture: run.capture,
    tapeBase64: run.raw.toString('base64'),
    tapeSha256: sha256(run.raw),
    review: auditTape(tape),
  };
}

export function verifyEvidence(body, expectedId) {
  shape(body, ['format', 'id', 'situation', 'recordedAt', 'origin', 'capture', 'tapeBase64',
    'tapeSha256', 'review'], 'evidence body');
  demand(body.format === VERSION && body.id === key(expectedId), 'ARCHIVE', 'Evidence identity mismatch');
  validateSituation(body.situation);
  settledTime(body.recordedAt);
  validateOrigin(body.origin);
  const raw = readRaw(body.tapeBase64);
  validHex(body.tapeSha256, 64, 'binary tape digest');
  demand(body.tapeSha256 === sha256(raw), 'ARCHIVE', 'Binary tape digest mismatch');
  validateCapture(body.capture, raw);
  const tape = readTape(raw);
  const review = auditTape(tape);
  demand(canonical(body.review) === canonical(review), 'ARCHIVE', 'Recorded findings disagree with raw tape');
  return { body, tape };
}

export function encodeEvidence(body) {
  verifyEvidence(body, body.id);
  const text = canonical({ digest: sha256(canonical(body)), body }) + '\n';
  demand(Buffer.byteLength(text) <= MAX_ARCHIVE, 'ARCHIVE', 'Evidence exceeds storage budget');
  return text;
}

export function decodeEvidence(text, id) {
  demand(typeof text === 'string' && Buffer.byteLength(text) <= MAX_ARCHIVE,
    'ARCHIVE', 'Evidence exceeds storage budget');
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch (error) {
    throw new VisitFault('ARCHIVE', 'Evidence is not complete JSON', { cause: error });
  }
  shape(envelope, ['body', 'digest'], 'evidence envelope');
  validHex(envelope.digest, 64, 'archive digest');
  demand(envelope.digest === sha256(canonical(envelope.body)), 'ARCHIVE', 'Archive digest mismatch');
  return verifyEvidence(envelope.body, id);
}

export async function readEvidence(path, id) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await handle.stat();
    demand(before.isFile() && before.size > 0 && before.size <= MAX_ARCHIVE,
      'ARCHIVE', 'Evidence is not a bounded file');
    const bytes = Buffer.alloc(before.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const { bytesRead } = await handle.read(bytes, length, bytes.length - length, length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    const after = await handle.stat();
    demand(length === before.size && before.size === after.size && before.mtimeMs === after.mtimeMs &&
      before.ctimeMs === after.ctimeMs, 'ARCHIVE', 'Evidence changed while being read');
    let text;
    try {
      text = new TextDecoder('utf8', { fatal: true }).decode(bytes.subarray(0, length));
    } catch (error) {
      throw new VisitFault('ARCHIVE', 'Evidence is not UTF-8', { cause: error });
    }
    return decodeEvidence(text, id);
  } finally {
    await handle.close();
  }
}
