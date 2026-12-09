import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { dispatch } from './visit.js';
import { reviewMaterial } from './reviewer.js';
import { sealCredential, encodeCredential, verifyCredential } from '../ledger/credential.js';
import { sha256 } from '../lib/contract.js';

const exec = promisify(execFile);
const directory = await mkdtemp(join(tmpdir(), 'visit-witness-accept-'));
const handover = await mkdtemp(join(tmpdir(), 'visit-witness-handover-'));
const run = (command, ...args) => dispatch([command, '--cabinet', directory, ...args]);

function synopsis(report) {
  return {
    id: report.id,
    digest: report.origin.elfSha256,
    receipt: report.capture,
    status: report.review.status,
    visits: report.review.visits.map(({ visit, result, window, issues, witnesses }) => ({
      visit, result, cutoff: window?.deadline, arrived: witnesses.arrival?.tick,
      confirmed: witnesses.confirmation?.tick, issues: issues.map(({ code }) => code),
    })),
  };
}

try {
  const reports = [];
  for (const situation of ['routine', 'revoked', 'unconfirmed', 'late', 'parallel']) {
    const evidence = await run('collect', '--id', situation, '--situation', situation);
    assert.equal(evidence.capture.exitCode, 0);
    assert.ok(evidence.capture.size > 0 && evidence.capture.size % 32 === 0);
    reports.push(evidence);
  }
  const [routine, revoked, unconfirmed, late, parallel] = reports;
  assert.equal(routine.review.status, 'confirmed');
  assert.equal(revoked.review.status, 'outside-authority');
  assert.equal(unconfirmed.review.status, 'needs-evidence');
  assert.equal(late.review.visits[0].issues[0].code, 'after-cutoff-arrive');
  assert.deepEqual(parallel.review.visits.map(({ result }) => result), ['confirmed', 'needs-evidence']);
  assert.equal(new Set(reports.map(({ origin }) => origin.elfSha256)).size, 1);
  assert.equal(routine.review.visits[0].witnesses.arrival.tick, revoked.review.visits[0].witnesses.arrival.tick);
  const reopened = await run('review', '--id', 'revoked');
  assert.deepEqual(reopened.review, revoked.review);
  const record = await run('tape', '--id', 'parallel', '--visit', '42');
  assert.equal(record.selectedVisitFound, true);
  assert.ok(record.physical.items.find(({ kind }) => kind === 'arrive'));
  assert.ok(record.reconstructed[0].outOfArrivalOrder.some(({ kind }) => kind === 'close') ||
    record.reconstructed[0].sorted.at(-1).kind === 'close');
  const comparison = await run('compare', '--a', 'routine', '--b', 'revoked');
  assert.equal(comparison.comparison, 'different-findings');
  const rerun = await run('reproduce', '--id', 'routine');
  assert.equal(rerun.result, 'same-findings');
  await assert.rejects(run('collect', '--id', 'routine', '--situation', 'late'), { code: 'CONFLICT' });
  const physicalFiles = await readdir(directory);
  assert.ok(physicalFiles.every((path) => path.endsWith('.json')));
  const arrivedFrame = revoked.review.visits[0].witnesses.arrival.frame;
  const proof = await run('frame', '--id', 'revoked', '--number', String(arrivedFrame));
  assert.equal(proof.decision.assessment, 'expired');
  assert.ok(proof.decision.affected.includes('after-revocation-arrive'));
  const source = await run('sources', '--id', 'parallel');
  assert.equal(source.sources.find(({ actor }) => actor === 'terminal').clockOrderMatchesReceipt, false);
  const qualified = await run('qualify', '--anchor', 'routine');
  assert.equal(qualified.result, 'qualified-for-fixture');

  // Selective disclosure on a real two-visit native round: one material per
  // visit, each independently reviewable without the cabinet or the sibling
  // family's evidence.
  const material41 = join(handover, 'visit-41.json');
  const material42 = join(handover, 'visit-42.json');
  const issued41 = await run('disclose', '--id', 'parallel', '--visit', '41', '--out', material41);
  const issued42 = await run('disclose', '--id', 'parallel', '--visit', '42', '--out', material42);
  assert.equal(issued41.result, 'confirmed');
  assert.equal(issued42.result, 'needs-evidence');
  assert.equal(issued41.merkleRoot, issued42.merkleRoot);
  const review41 = await reviewMaterial(['--material', material41]);
  const review42 = await reviewMaterial(['--material', material42]);
  assert.equal(review41.status, 'verified');
  assert.equal(review42.status, 'verified');
  assert.equal(review41.claim.result, 'confirmed');
  assert.equal(review42.claim.issues[0].code, 'no-verify');

  // The handover never carries the full native tape, the situation label or
  // the sibling family's field identity.
  const text41 = await readFile(material41, 'utf8');
  assert.ok(!text41.includes('tapeBase64') && !text41.includes('"situation"'));
  const parsed41 = JSON.parse(text41).credential;
  for (const frame of parsed41.frames) {
    if (frame.actor !== 'office') assert.notEqual(Buffer.from(frame.bytes, 'hex').readUInt32LE(12), 42);
  }

  // Counter-examples must all fail verification: swapped conclusion, a frame
  // spliced from the sibling visit, and a missing necessary source.
  const swapped = structuredClone(parsed41);
  swapped.claim.result = 'outside-authority';
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(swapped))), { code: 'CREDENTIAL' });
  const spliced = structuredClone(parsed41);
  const foreign = JSON.parse(await readFile(material42, 'utf8')).credential.frames
    .find((frame) => frame.kind === 'arrive');
  const slot = spliced.frames.findIndex((frame) => frame.frame === 7);
  spliced.frames[slot] = { ...foreign, frame: 7 };
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(spliced))),
    (error) => error.code === 'CREDENTIAL' || error.code === 'ARCHIVE');
  const truncated = structuredClone(parsed41);
  truncated.frames = truncated.frames.filter((frame) => frame.kind !== 'verify');
  truncated.coverage.frameCount = truncated.frames.length;
  truncated.coverage.frames = truncated.frames.map((frame) => frame.frame);
  truncated.coverage.distinctSourceSequences = new Set(
    truncated.frames.map((frame) => frame.actor + ':' + frame.sequence)).size;
  assert.throws(() => verifyCredential(encodeCredential(sealCredential(truncated))), { code: 'CREDENTIAL' });

  // The reviewer CLI also refuses tampered material with exit code 65.
  const tampered = join(handover, 'tampered.json');
  await writeFile(tampered, JSON.stringify({ digest: sha256('x'), credential: swapped }));
  await assert.rejects(exec(process.execPath, ['bin/reviewer.js', '--material', tampered]),
    (error) => error.code === 65 && JSON.parse(error.stderr).code === 'CREDENTIAL');

  // The organization retains the internal register and the full original
  // evidence; historical re-investigation still replays the complete archive.
  const register = await run('disclosures');
  assert.equal(register.items.length, 2);
  assert.deepEqual(register.items.map(({ visit }) => visit).sort((a, b) => a - b), [41, 42]);
  const reopenedParallel = await run('review', '--id', 'parallel');
  assert.deepEqual(reopenedParallel.review, parallel.review);
  const reproduceOld = await run('reproduce', '--id', 'routine');
  assert.equal(reproduceOld.result, 'same-findings');

  console.log(JSON.stringify({ proof, source, qualified, compiledArtifacts: await dispatch(['artifact']), reports: reports.map(synopsis),
    contrast: comparison.reports.map(({ visit, changed }) => ({ visit, changed })),
    reconstruction: record, reproduced: { sameFindings: rerun.result, samePhysicalBytes: rerun.rawMatch },
    disclosure: {
      issued: [{ id: issued41.credentialId, visit: 41, frames: issued41.frames },
        { id: issued42.credentialId, visit: 42, frames: issued42.frames }],
      independentReview: [{ visit: review41.subject.visit, status: review41.status, result: review41.claim.result },
        { visit: review42.subject.visit, status: review42.status, result: review42.claim.result }],
      registerEntries: register.items.length,
    },
  }));
} finally {
  await rm(directory, { recursive: true, force: true });
  await rm(handover, { recursive: true, force: true });
}
