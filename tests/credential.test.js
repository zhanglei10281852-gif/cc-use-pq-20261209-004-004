import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Cabinet } from '../ledger/cabinet.js';
import { encodeCredential, issueCredential, sealCredential, verifyCredential } from '../ledger/credential.js';
import { DisclosureRegister } from '../ledger/disclosure.js';
import { sha256 } from '../lib/contract.js';
import { auditTape } from '../review/findings.js';
import { crc32 } from '../wire/record.js';
import { frameTreeRoot, leafHash, TREE_DEPTH, verifyFrameProof } from '../wire/merkle.js';
import { TapeReader } from '../wire/reader.js';

function packet(kind, actor, sequence, visit, ticket, tick, detail = 0) {
  const bytes = Buffer.alloc(32);
  Buffer.from('VLOG').copy(bytes);
  bytes.writeUInt8(1, 4);
  bytes.writeUInt8(kind, 5);
  bytes.writeUInt8(actor, 6);
  for (const [index, value] of [sequence, visit, ticket, tick, detail].entries()) {
    bytes.writeUInt32LE(value, 8 + index * 4);
  }
  bytes.writeUInt32LE(crc32(bytes.subarray(0, 28)), 28);
  return bytes;
}

function parallelTape() {
  const frames = [
    packet(1, 1, 1, 41, 0, 100, 2000),   // open 41
    packet(2, 1, 2, 41, 91, 200, 1100),  // grant 41
    packet(1, 1, 3, 42, 0, 210, 2200),   // open 42
    packet(2, 1, 4, 42, 92, 260, 1800),  // grant 42
    packet(7, 1, 5, 41, 0, 2000, 0),     // close 41
    packet(7, 1, 6, 42, 0, 2200, 0),     // close 42
    packet(4, 2, 1, 41, 91, 400, 0),     // arrive 41
    packet(4, 2, 2, 42, 92, 520, 0),     // arrive 42
    packet(6, 2, 3, 42, 92, 825, 0),     // depart 42
    packet(6, 2, 4, 41, 91, 600, 0),     // depart 41
    packet(5, 3, 1, 41, 91, 440, 0),     // verify 41
    packet(8, 1, 7, 0, 0, 2300, 2),      // end
  ];
  const raw = Buffer.concat(frames);
  return { raw, tape: readAll(raw) };
}

function readAll(raw) {
  const reader = new TapeReader();
  reader.push(raw);
  return reader.finish();
}

function archiveBody(raw, tape, id = 'batch') {
  return {
    format: 'visit-witness/evidence-1',
    id,
    situation: 'parallel',
    recordedAt: '2026-12-09T00:00:00.000Z',
    origin: { kind: 'commissioned-elf', elfSha256: 'ab'.repeat(32), buildId: 'cd'.repeat(20) },
    capture: { exitCode: 0, wallMs: 1.5, size: raw.length },
    tapeBase64: raw.toString('base64'),
    tapeSha256: sha256(raw),
    review: auditTape(tape),
  };
}

const { raw, tape } = parallelTape();
const body = archiveBody(raw, tape);
const envelope41 = issueCredential(body, tape, 41, { issuedAt: '2026-12-09T01:00:00.000Z' });
const envelope42 = issueCredential(body, tape, 42, { issuedAt: '2026-12-09T01:00:00.000Z' });

test('a one-visit credential verifies from the material alone and recomputes the native conclusion', () => {
  const report = verifyCredential(encodeCredential(envelope41));
  assert.equal(report.status, 'verified');
  assert.equal(report.subject.visit, 41);
  assert.equal(report.claim.result, 'confirmed');
  assert.equal(report.claim.window.ticket, 91);
  assert.deepEqual(report.claim.observed, { arrival: 400, confirmation: 440, departure: 600 });
  const honestGap = verifyCredential(encodeCredential(envelope42));
  assert.equal(honestGap.claim.result, 'needs-evidence');
  assert.equal(honestGap.claim.issues[0].code, 'no-verify');
});

test('every disclosed frame carries a fixed-depth proof against one shared commitment root', () => {
  const root = envelope41.credential.anchors.merkleRoot;
  assert.equal(envelope42.credential.anchors.merkleRoot, root);
  const hashes = [];
  for (let frame = 1; frame <= tape.physicalFrames; frame++) {
    hashes.push(leafHash(frame, raw.subarray((frame - 1) * 32, frame * 32)));
  }
  assert.equal(frameTreeRoot(hashes), root);
  for (const entry of envelope41.credential.frames) {
    assert.equal(entry.proof.length, TREE_DEPTH);
    assert.equal(verifyFrameProof({
      root, frameNumber: entry.frame,
      leaf: leafHash(entry.frame, Buffer.from(entry.bytes, 'hex')), path: entry.proof,
    }), true);
  }
});

test('credential material never carries the other family identifiers, ticket or full raw tape', () => {
  const text = encodeCredential(envelope41);
  assert.ok(!text.includes('tapeBase64'));
  // No field (terminal/witness) frame from visit 42 may appear.
  const foreignField = envelope41.credential.frames
    .filter((frame) => frame.actor !== 'office' && frame.kind !== 'end')
    .filter((frame) => {
      const decoded = Buffer.from(frame.bytes, 'hex');
      return decoded.readUInt32LE(12) === 42;
    });
  assert.equal(foreignField.length, 0);
  assert.equal(envelope41.credential.claim.visit, 41);
  const claimText = JSON.stringify(envelope41.credential.claim) +
    JSON.stringify(envelope41.credential.subject) + JSON.stringify(envelope41.credential.coverage);
  assert.ok(!claimText.includes('42'));
  // Ticket 92 may only occur inside raw office grant bytes (dispatch premise),
  // never inside a field frame or the claim projection.
  assert.ok(!JSON.stringify(envelope41.credential.claim).includes('92'));
  for (const frame of envelope41.credential.frames) {
    if (frame.actor !== 'office') {
      assert.notEqual(Buffer.from(frame.bytes, 'hex').readUInt32LE(16), 92);
    }
  }
});

test('swapping the claim result is caught even when the envelope is resealed', () => {
  const altered = structuredClone(envelope41.credential);
  altered.claim.result = 'outside-authority';
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(altered))),
    { code: 'CREDENTIAL', message: /native conclusion/ });
});

test('a stale envelope digest is rejected before any native re-adjudication', () => {
  const altered = structuredClone(envelope41.credential);
  altered.claim.result = 'outside-authority';
  // Serialize directly: encodeCredential would itself reject the bad digest.
  const stale = JSON.stringify({ digest: envelope41.digest, credential: altered });
  assert.throws(() => verifyCredential(stale),
    { code: 'CREDENTIAL', message: /digest mismatch/ });
});

test('a frame from the sibling visit spliced into the credential cannot verify', () => {
  const altered = structuredClone(envelope41.credential);
  const foreign = envelope42.credential.frames.find((frame) => frame.frame === 9); // depart 42
  const slot = altered.frames.findIndex((frame) => frame.frame === 10);
  altered.frames[slot] = { ...foreign, frame: 10 };
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(altered))),
    { code: 'CREDENTIAL', message: /another visit|commitment root/ });
});

test('removing a necessary source frame leaves the claim unverifiable', () => {
  const altered = structuredClone(envelope41.credential);
  altered.frames = altered.frames.filter((frame) => frame.kind !== 'verify');
  altered.coverage.frameCount = altered.frames.length;
  altered.coverage.frames = altered.frames.map((frame) => frame.frame);
  altered.coverage.distinctSourceSequences = new Set(
    altered.frames.map((frame) => frame.actor + ':' + frame.sequence)).size;
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(altered))),
    { code: 'CREDENTIAL', message: /native conclusion|coverage|visit/ });
});

test('flipping a native byte (with a repaired CRC) breaks the commitment proof', () => {
  const altered = structuredClone(envelope41.credential);
  const frame = altered.frames.find((entry) => entry.kind === 'arrive');
  const bytes = Buffer.from(frame.bytes, 'hex');
  bytes.writeUInt32LE(bytes.readUInt32LE(20) + 1, 20);
  bytes.writeUInt32LE(crc32(bytes.subarray(0, 28)), 28);
  frame.bytes = bytes.toString('hex');
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(altered))),
    { code: 'CREDENTIAL', message: /not committed/ });
});

test('relabelling the sibling credential as the selected visit is rejected', () => {
  const altered = structuredClone(envelope42.credential);
  altered.subject.visit = 41;
  altered.claim.visit = 41;
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(altered))),
    { code: 'CREDENTIAL', message: /another visit/ });
});

test('an unknown visit cannot be issued and credential text has a hard size bound', () => {
  assert.throws(() => issueCredential(body, tape, 99), { code: 'NOT_FOUND' });
  assert.ok(Buffer.byteLength(encodeCredential(envelope41)) < 6_291_456);
});

test('a literal redelivery stays in the material but is collapsed before re-adjudication', () => {
  const base = [
    packet(1, 1, 1, 41, 0, 100, 2000),
    packet(2, 1, 2, 41, 91, 200, 1100),
    packet(7, 1, 3, 41, 0, 2000, 0),
    packet(4, 2, 1, 41, 91, 400, 0),
    packet(5, 3, 1, 41, 91, 440, 0),
    packet(6, 2, 2, 41, 91, 600, 0),
  ];
  const redelivered = Buffer.concat([
    ...base.slice(0, -1), base[3], base.at(-1), packet(8, 1, 4, 0, 0, 2300, 1),
  ]);
  const reader = new TapeReader();
  reader.push(redelivered);
  const reTape = reader.finish();
  assert.equal(reTape.duplicates.length, 1);
  const reBody = archiveBody(redelivered, reTape, 'redelivery');
  const reEnvelope = issueCredential(reBody, reTape, 41, { issuedAt: '2026-12-09T02:00:00.000Z' });
  assert.ok(reEnvelope.credential.coverage.frames.includes(reTape.duplicates[0].frame));
  assert.equal(reEnvelope.credential.coverage.distinctSourceSequences, 6);
  const report = verifyCredential(encodeCredential(reEnvelope));
  assert.equal(report.status, 'verified');
  assert.equal(report.claim.result, 'confirmed');
  assert.equal(report.framesChecked, 7);
});

test('a same-sequence frame with different bytes is refused even under a valid proof shape', () => {
  const altered = structuredClone(envelope41.credential);
  const target = altered.frames.find((frame) => frame.kind === 'arrive');
  const rival = altered.frames.find((frame) => frame.kind === 'depart');
  target.bytes = rival.bytes; // same physical slot, foreign sequence content
  target.actor = rival.actor;
  target.sequence = rival.sequence;
  target.kind = rival.kind;
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(altered))),
    { code: 'CREDENTIAL' });
});

test('disclosure register is internal, append-only and keeps the original archive untouched', async () => {
  const root = await mkdtemp(join(tmpdir(), 'visit-credential-tests-'));
  try {
    const cabinet = new Cabinet(join(root, 'cabinet'));
    await cabinet.put(body);
    const before = await readFile(join(cabinet.path, 'batch.json'), 'utf8');
    const register = new DisclosureRegister(cabinet.path);
    assert.deepEqual((await register.list()).items, []);
    const entry = await register.record({
      caseId: body.id, visit: 41, issuedAt: envelope41.credential.subject.issuedAt,
      tapeSha256: envelope41.credential.anchors.tapeSha256,
      merkleRoot: envelope41.credential.anchors.merkleRoot,
      result: 'confirmed', frameCount: envelope41.credential.coverage.frameCount,
      credentialDigest: envelope41.digest,
    });
    assert.match(entry.credentialId, /^disc-[a-f0-9]{32}$/);
    const listed = await register.list();
    assert.equal(listed.items.length, 1);
    assert.equal(listed.items[0].caseId, 'batch');
    // Original archive bytes are unchanged.
    assert.equal(await readFile(join(cabinet.path, 'batch.json'), 'utf8'), before);
    const filtered = await new DisclosureRegister(cabinet.path).list();
    assert.equal(filtered.items[0].visit, 41);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
