import { canonical, demand, int, sha256, shape, validHex, VisitFault } from '../lib/contract.js';
import { adjudicateVisit, POLICY, projectVisit } from '../review/findings.js';
import { decodeRecord, MAX_FRAMES, RECORD_SIZE } from '../wire/record.js';
import { buildLevels, frameProof, leafHash, TREE_DEPTH, verifyFrameProof } from '../wire/merkle.js';

export const CREDENTIAL_FORMAT = 'visit-witness/visit-credential-1';
const MAX_CREDENTIAL = 6_291_456; // 6 MiB, bounded before parsing
const hexFrame = /^[0-9a-f]{64}$/;
const results = new Set(['confirmed', 'outside-authority', 'needs-evidence']);

// --- Organization side: derive a one-visit credential from a full archive ---

function physicalFrameAt(raw, frame) {
  return raw.subarray((frame - 1) * RECORD_SIZE, frame * RECORD_SIZE);
}

// Map every physical frame (including literal redeliveries) to the logical
// record it carries. Duplicates point back at their original frame's record.
function physicalRecords(tape) {
  const byFrame = new Map();
  for (const record of tape.records) byFrame.set(record.frame, record);
  byFrame.set(tape.end.frame, tape.end);
  for (const duplicate of tape.duplicates) {
    byFrame.set(duplicate.frame, byFrame.get(duplicate.originalFrame));
  }
  return byFrame;
}

export function issueCredential(body, tape, visit, { issuedAt = new Date().toISOString() } = {}) {
  int(visit, 1, 0xffffffff, 'visit number');
  const finding = body.review.visits.find((entry) => entry.visit === visit);
  demand(finding, 'NOT_FOUND', 'The selected visit has no finding in this case');
  demand(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(issuedAt), 'CREDENTIAL', 'Invalid issuance clock');
  const raw = Buffer.from(body.tapeBase64, 'base64');

  // Commitment over the whole native tape, including frames outside the
  // disclosed visit, so foreign frames stay hidden yet cannot be substituted.
  const frameHashes = [];
  for (let frame = 1; frame <= tape.physicalFrames; frame++) frameHashes.push(leafHash(frame, physicalFrameAt(raw, frame)));
  const levels = buildLevels(frameHashes);
  const root = levels.at(-1)[0];

  const byFrame = physicalRecords(tape);
  const belongsToVisit = (frame) => {
    const record = byFrame.get(frame);
    if (record.kind === 'end') return false;
    return record.visit === visit || record.actor === 'office';
  };
  const selected = [...byFrame.keys()].filter(belongsToVisit).sort((a, b) => a - b);
  demand(selected.length > 0, 'CREDENTIAL', 'The selected visit has no native frames');
  const frames = selected.map((frame) => {
    const record = byFrame.get(frame);
    return {
      frame,
      bytes: physicalFrameAt(raw, frame).toString('hex'),
      proof: frameProof(levels, frame),
      actor: record.actor,
      sequence: record.sequence,
      kind: record.kind,
    };
  });

  // Exhaustive coverage assertion of what the organization is authorizing for
  // release: every office frame and every ticket-bearing frame for the visit
  // in the full tape must appear, including literal redeliveries.
  const expectedFrames = tape.records
    .filter((event) => event.visit === visit || (event.actor === 'office' && event.visit !== visit))
    .map((event) => event.frame)
    .concat(tape.duplicates.filter((entry) => byFrame.get(entry.frame).visit === visit).map((entry) => entry.frame))
    .sort((a, b) => a - b);
  demand(canonical(expectedFrames) === canonical(frames.map(({ frame }) => frame).sort((a, b) => a - b)),
    'CREDENTIAL', 'Credential coverage is not exhaustive for the selected visit');

  const credential = {
    format: CREDENTIAL_FORMAT,
    subject: {
      caseId: body.id,
      visit,
      issuedAt,
      policy: POLICY,
    },
    origin: {
      kind: body.origin.kind,
      buildId: body.origin.buildId,
      elfSha256: body.origin.elfSha256,
    },
    anchors: {
      tapeSha256: body.tapeSha256,
      merkleRoot: root,
      treeDepth: TREE_DEPTH,
    },
    claim: projectVisit(finding),
    coverage: {
      frameCount: frames.length,
      frames: frames.map(({ frame }) => frame),
      distinctSourceSequences: new Set(frames.map(({ actor, sequence }) => actor + ':' + sequence)).size,
    },
    frames,
  };
  return sealCredential(credential);
}

export function sealCredential(credential) {
  shape(credential, ['format', 'subject', 'origin', 'anchors', 'claim', 'coverage', 'frames'], 'visit credential');
  demand(credential.format === CREDENTIAL_FORMAT, 'CREDENTIAL', 'Unknown credential format');
  return { digest: sha256(canonical(credential)), credential };
}

export function encodeCredential(envelope) {
  shape(envelope, ['digest', 'credential'], 'credential envelope');
  validHex(envelope.digest, 64, 'credential digest');
  demand(envelope.digest === sha256(canonical(envelope.credential)), 'CREDENTIAL', 'Credential digest mismatch');
  const text = canonical(envelope) + '\n';
  demand(Buffer.byteLength(text) <= MAX_CREDENTIAL, 'CREDENTIAL', 'Credential exceeds size budget');
  return text;
}

// --- Reviewer side: verify with the credential alone -----------------------
// This function deliberately imports nothing from ledger/, native/ or the
// file system: the reviewer receives one material file and nothing else.

function fail(message) {
  throw new VisitFault('CREDENTIAL', message);
}

// Structural checks on reviewer-side material always surface as CREDENTIAL
// faults, never as the cabinet's internal ARCHIVE code.
function credShape(value, fields, label) {
  try {
    shape(value, fields, label);
  } catch (error) {
    if (error.code === 'ARCHIVE') fail(error.message);
    throw error;
  }
}

export function decodeCredential(text) {
  demand(typeof text === 'string' && Buffer.byteLength(text) <= MAX_CREDENTIAL,
    'CREDENTIAL', 'Credential is missing or exceeds the size budget');
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch {
    fail('Credential is not complete JSON');
  }
  credShape(envelope, ['digest', 'credential'], 'credential envelope');
  validHex(envelope.digest, 64, 'credential digest', 'CREDENTIAL');
  if (envelope.digest !== sha256(canonical(envelope.credential))) fail('Credential digest mismatch');
  return envelope.credential;
}

function checkPathShape(path) {
  demand(Array.isArray(path) && path.length === TREE_DEPTH, 'CREDENTIAL', 'A frame is missing its commitment path');
  for (const entry of path) {
    credShape(entry, ['side', 'hash'], 'commitment path entry');
    demand(entry.side === 'left' || entry.side === 'right', 'CREDENTIAL', 'Commitment path has an unknown side');
    validHex(entry.hash, 64, 'commitment path hash', 'CREDENTIAL');
  }
}

export function verifyCredential(text) {
  const credential = decodeCredential(text);
  if (credential.format !== CREDENTIAL_FORMAT) fail('Unknown credential format');
  credShape(credential, ['format', 'subject', 'origin', 'anchors', 'claim', 'coverage', 'frames'], 'visit credential');
  credShape(credential.subject, ['caseId', 'visit', 'issuedAt', 'policy'], 'credential subject');
  credShape(credential.origin, ['kind', 'buildId', 'elfSha256'], 'credential origin');
  credShape(credential.anchors, ['tapeSha256', 'merkleRoot', 'treeDepth'], 'credential anchors');
  credShape(credential.coverage, ['frameCount', 'frames', 'distinctSourceSequences'], 'credential coverage');
  const { subject, origin, anchors, claim, coverage } = credential;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(subject.issuedAt)) fail('Invalid issuance clock');
  if (!Number.isSafeInteger(subject.visit) || subject.visit <= 0 || subject.visit > 0xffffffff) fail('Invalid declared visit');
  if (subject.policy !== POLICY) fail('Unknown adjudication policy');
  if (origin.kind !== 'commissioned-elf') fail('Unknown executable origin');
  validHex(origin.buildId, 40, 'executable build ID', 'CREDENTIAL');
  validHex(origin.elfSha256, 64, 'executable digest', 'CREDENTIAL');
  validHex(anchors.tapeSha256, 64, 'native tape digest', 'CREDENTIAL');
  validHex(anchors.merkleRoot, 64, 'commitment root', 'CREDENTIAL');
  if (anchors.treeDepth !== TREE_DEPTH) fail('Commitment depth does not match the native frame budget');
  if (!results.has(claim.result)) fail('Claim carries an unknown result');
  if (claim.visit !== subject.visit) fail('Claim visit disagrees with the credential subject');

  if (!Array.isArray(credential.frames) || credential.frames.length === 0
    || credential.frames.length > MAX_FRAMES) fail('Credential carries no usable native frames');
  if (coverage.frameCount !== credential.frames.length) fail('Coverage count disagrees with the disclosed frames');

  const positions = new Set();
  const records = [];
  const sequenceSeen = new Map();
  for (const entry of credential.frames) {
    credShape(entry, ['frame', 'bytes', 'proof', 'actor', 'sequence', 'kind'], 'disclosed frame');
    if (!Number.isSafeInteger(entry.frame) || entry.frame < 1 || entry.frame > MAX_FRAMES) {
      fail('Disclosed frame position is out of range');
    }
    if (positions.has(entry.frame)) fail('Two frames share one physical position');
    positions.add(entry.frame);
    if (typeof entry.bytes !== 'string' || !hexFrame.test(entry.bytes)) fail('A disclosed frame is not 32 native bytes');
    checkPathShape(entry.proof);
    const bytes = Buffer.from(entry.bytes, 'hex');
    let record;
    try {
      record = decodeRecord(bytes, entry.frame);
    } catch (error) {
      fail('A disclosed frame fails the native wire protocol: ' + error.message);
    }
    if (record.kind === 'end') fail('A batch end marker cannot stand in for visit evidence');
    if (record.actor !== entry.actor || record.sequence !== entry.sequence || record.kind !== entry.kind) {
      fail('A frame label disagrees with its native bytes');
    }
    // Office frames carry dispatch authority for every visit in the round;
    // only field (terminal/witness) frames must name the selected visit.
    if (record.actor !== 'office' && record.visit !== subject.visit) {
      fail('A disclosed field frame belongs to another visit');
    }
    if (record.actor !== 'office' && record.ticket !== claim.window.ticket) {
      fail('A field frame carries a dispatch ticket outside this visit');
    }
    const sequenceKey = record.actor + ':' + record.sequence;
    const prior = sequenceSeen.get(sequenceKey);
    if (prior !== undefined) {
      // Literal redelivery: identical bytes under the same source sequence.
      // Collapse it exactly like the full-tape TapeReader does before review.
      if (prior !== entry.bytes) fail('One source sequence was reused with different bytes');
    } else {
      sequenceSeen.set(sequenceKey, entry.bytes);
      records.push(record);
    }
    if (!verifyFrameProof({
      root: anchors.merkleRoot, frameNumber: entry.frame,
      leaf: leafHash(entry.frame, bytes), path: entry.proof,
    })) {
      fail('Frame ' + entry.frame + ' is not committed by the credential root');
    }
  }

  const covered = [...positions].sort((a, b) => a - b);
  if (canonical(covered) !== canonical([...coverage.frames].sort((a, b) => a - b))) {
    fail('Coverage list disagrees with the committed frames');
  }
  if (coverage.distinctSourceSequences !== sequenceSeen.size) {
    fail('Coverage sequence count disagrees with the frames');
  }

  let finding;
  try {
    finding = adjudicateVisit(subject.visit, records);
  } catch (error) {
    fail('Native frames cannot be adjudicated as one visit: ' + error.message);
  }
  const recomputed = projectVisit(finding);
  if (canonical(recomputed) !== canonical(claim)) {
    fail('Declared claim disagrees with the native conclusion (' +
      ['result', 'window', 'elapsed', 'observed', 'issues']
        .filter((field) => canonical(recomputed[field]) !== canonical(claim[field])).join(',') + ')');
  }

  return {
    status: 'verified',
    subject: { caseId: subject.caseId, visit: subject.visit, issuedAt: subject.issuedAt, policy: subject.policy },
    origin: { kind: origin.kind, buildId: origin.buildId, elfSha256: origin.elfSha256 },
    anchors: { tapeSha256: anchors.tapeSha256, merkleRoot: anchors.merkleRoot },
    claim: recomputed,
    framesChecked: covered.length,
    positions: covered,
  };
}
