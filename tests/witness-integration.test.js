import assert from 'node:assert/strict';
import { chmod, mkdtemp, mkdir, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { confirmArtifact, fingerprint, withTerminal } from '../native/artifact.js';
import { runTerminal } from '../native/collection.js';
import { auditTape } from '../review/findings.js';
import { deliveryBreakdown, explainFrame } from '../review/proofs.js';
import { Cabinet } from '../ledger/cabinet.js';
import { contrastEvidence } from '../ledger/contrast.js';
import { decodeEvidence, encodeEvidence, prepareEvidence } from '../ledger/envelope.js';
import { encodeCredential, issueCredential, sealCredential, verifyCredential } from '../ledger/credential.js';
import { qualify } from '../ledger/qualification.js';
import { sha256 } from '../lib/contract.js';
import { extractFrames } from '../wire/extract.js';
import { reviewMaterial } from '../bin/reviewer.js';

const fixtures = new Map();
const conditions = ['routine', 'revoked', 'unconfirmed', 'late', 'parallel'];
const stamp = '2026-12-09T00:00:00.000Z';
let term;
let release;
let lifetime;

before(async () => {
  const ready = Promise.withResolvers();
  const closed = Promise.withResolvers();
  release = closed.resolve;
  lifetime = withTerminal(async (workspace) => {
    term = workspace;
    await Promise.all(conditions.map(async (condition) => {
      const run = await runTerminal(term, condition);
      fixtures.set(condition, run);
    }));
    ready.resolve();
    await closed.promise;
  });
  lifetime.catch(ready.reject);
  await ready.promise;
});

after(async () => {
  release?.();
  await lifetime;
});

function provisional(condition, id = condition) {
  return prepareEvidence({ id, situation: condition, artifact: term.artifact, run: fixtures.get(condition), recordedAt: stamp });
}

async function isolated(callback) {
  const root = await mkdtemp(join(tmpdir(), 'visit-evidence-tests-'));
  try {
    await callback(new Cabinet(join(root, 'cabinet')), root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('controlled native children emit different evidence in the same compiled executable', () => {
  for (const condition of conditions) {
    const run = fixtures.get(condition);
    assert.equal(run.capture.exitCode, 0);
    assert.equal(run.capture.size, run.raw.length);
    assert.equal(run.capture.size, run.tape.physicalFrames * 32);
    assert.ok(run.capture.wallMs >= 0 && run.capture.wallMs < 2000);
    assert.equal(run.tape.end.kind, 'end');
    assert.equal(run.tape.records[0].actor, 'office');
  }
  const totals = conditions.map((condition) => auditTape(fixtures.get(condition).tape).counts);
  assert.deepEqual(totals, [
    { confirmed: 1, outsideAuthority: 0, needsEvidence: 0 },
    { confirmed: 0, outsideAuthority: 1, needsEvidence: 0 },
    { confirmed: 0, outsideAuthority: 0, needsEvidence: 1 },
    { confirmed: 0, outsideAuthority: 1, needsEvidence: 0 },
    { confirmed: 1, outsideAuthority: 0, needsEvidence: 1 },
  ]);
  const normal = fixtures.get('routine').tape;
  const revoked = fixtures.get('revoked').tape;
  assert.equal(normal.records.find(({ kind }) => kind === 'arrive').tick, revoked.records.find(({ kind }) => kind === 'arrive').tick);
  assert.equal(revoked.records.find(({ kind }) => kind === 'revoke').tick, 300);
});

test('reproducible build matches the independent GNU note implementation, including across paths', async () => {
  const verified = await confirmArtifact(term.artifact);
  assert.equal(verified.gnuBuildId, term.artifact.buildId);
  assert.equal(verified.digest, term.artifact.sha256);
  const raw = await readFile(term.artifact.path);
  assert.equal(raw.subarray(0, 4).toString('hex'), '7f454c46');
  await withTerminal(({ artifact }) => {
    assert.notEqual(artifact.stat.ino, term.artifact.stat.ino);
    assert.equal(artifact.buildId, term.artifact.buildId);
    assert.equal(artifact.sha256, term.artifact.sha256);
  });
});

test('rejects replacement executables, unsupported query mode and excessive capture deadlines', async () => {
  await assert.rejects(runTerminal(term, 'arbitrary'), { code: 'INPUT' });
  await assert.rejects(runTerminal(term, 'routine', { timeoutMs: 20_000 }), { code: 'INPUT' });
  await withTerminal(async (isolatedWorkspace) => {
    const path = isolatedWorkspace.artifact.path;
    await chmod(path, 0o700);
    await writeFile(path, Buffer.alloc(64));
    await assert.rejects(fingerprint(path), { code: 'BUILD', message: /ELF/ });
    await assert.rejects(runTerminal(isolatedWorkspace, 'routine'), { code: 'CAPTURE', message: /changed/ });
  });
  const recovered = await runTerminal(term, 'routine');
  assert.equal(auditTape(recovered.tape).status, 'confirmed');
});

test('archive check validates outer integrity, logical evidence and lossless fragment extraction', () => {
  const body = provisional('routine');
  const encoded = encodeEvidence(body);
  const restored = decodeEvidence(encoded, 'routine');
  assert.deepEqual(restored.body, body);
  assert.equal(sha256(fixtures.get('routine').raw), restored.body.tapeSha256);
  const exportResult = extractFrames(restored.body, restored.tape, { first: 2, last: 4 });
  const exact = fixtures.get('routine').raw.subarray(32, 128);
  assert.equal(exportResult.view, 'fragment');
  assert.equal(exportResult.extent.length, 96);
  assert.equal(exportResult.sha256, sha256(exact));
  assert.deepEqual(Buffer.from(exportResult.base64, 'base64'), exact);
  const whole = extractFrames(body, restored.tape, { first: 1, last: restored.tape.physicalFrames });
  assert.equal(whole.view, 'entire-tape');
  assert.equal(whole.sha256, body.tapeSha256);
  assert.equal(whole.records.at(-1).kind, 'end');
  assert.throws(() => extractFrames(body, restored.tape, { first: 1, last: 500 }), { code: 'INPUT' });
  const changed = JSON.parse(encoded);
  changed.body.recordedAt = '2026-12-09T00:00:01.000Z';
  assert.throws(() => decodeEvidence(JSON.stringify(changed), 'routine'), { code: 'ARCHIVE', message: /digest/ });
  assert.throws(() => decodeEvidence(encoded, 'other'), { code: 'ARCHIVE', message: /identity/ });
  const claimed = structuredClone(body);
  claimed.review.status = 'outside-authority';
  assert.throws(() => encodeEvidence(claimed), { code: 'ARCHIVE', message: /Recorded findings/ });
  assert.throws(() => encodeEvidence({ ...body, tapeBase64: 'AB==' }), { code: 'ARCHIVE', message: /canonical/ });
});

test('a revocation cite is recovered from combined archived evidence, not from the arrival alone', () => {
  const body = provisional('revoked');
  const restored = decodeEvidence(encodeEvidence(body), 'revoked');
  const position = body.review.visits[0].witnesses.arrival.frame;
  const report = explainFrame(body, restored.tape, position);
  assert.equal(report.executed.kind, 'arrive');
  assert.equal(report.executed.bytes.length, 64);
  assert.equal(report.scopeAtEvent.authority, 'expired');
  assert.equal(report.scopeAtEvent.cutoff, 300);
  assert.ok(report.scopeAtEvent.available.some(({ kind, tick }) => kind === 'revoked' && tick === 300));
  assert.deepEqual(report.decision.affected, ['after-revocation-arrive']);
  assert.equal(report.decision.role, 'arrival');
  assert.ok(report.related.some(({ actor, tick }) => actor === 'office' && tick === 300));
  const end = explainFrame(body, restored.tape, restored.tape.end.frame);
  assert.equal(end.declaredVisits, 1);
  assert.deepEqual(explainFrame(body, restored.tape, 100), { found: false, frame: 100 });
  const parallel = provisional('parallel');
  const breakdown = deliveryBreakdown(parallel, fixtures.get('parallel').tape, { visit: 42 });
  assert.equal(breakdown.result, 'needs-evidence');
  assert.equal(breakdown.sources.some(({ actor }) => actor === 'witness'), false);
  assert.equal(breakdown.sources.find(({ actor }) => actor === 'terminal').records, 2);
});

test('cabinet uses one durable winner for same ID, keeps malformed entries visible and sticks to its directory', async () => {
  await isolated(async (cabinet, root) => {
    assert.deepEqual(await cabinet.list(), { items: [], next: null });
    await assert.rejects(cabinet.get('missing'), { code: 'NOT_FOUND' });
    const candidates = await Promise.allSettled([cabinet.put(provisional('routine', 'one')),
      cabinet.put(provisional('revoked', 'one'))]);
    assert.equal(candidates.filter(({ status }) => status === 'fulfilled').length, 1);
    const conflict = candidates.find(({ status }) => status === 'rejected');
    assert.equal(conflict.reason.code, 'CONFLICT');
    const kept = await cabinet.get('one');
    assert.deepEqual(kept.body, candidates.find(({ status }) => status === 'fulfilled').value);
    assert.deepEqual(await readdir(cabinet.path), ['one.json']);
    await writeFile(join(cabinet.path, 'bad.json'), '{');
    await symlink(join(cabinet.path, 'one.json'), join(cabinet.path, 'alias.json'));
    await writeFile(join(cabinet.path, '.pending-test'), 'incomplete');
    const first = await cabinet.list({ limit: 2 });
    assert.deepEqual(first.items, [{ id: 'alias', unreadable: 'STORE' }, { id: 'bad', unreadable: 'ARCHIVE' }]);
    assert.equal(first.next, 'bad');
    const second = await cabinet.list({ limit: 2, after: first.next });
    assert.equal(second.next, null);
    assert.deepEqual(second.items.map(({ id }) => id), ['one']);
    await mkdir(join(root, 'other'));
    const link = join(root, 'linked');
    await symlink(join(root, 'other'), link);
    await assert.rejects(new Cabinet(link).put(provisional('routine')), { code: 'STORE' });
  });
});

test('qualification separates exact replays from evidence, wrong verdicts and incomplete scans', async () => {
  await isolated(async (cabinet) => {
    for (const situation of conditions) await cabinet.put(provisional(situation));
    await cabinet.put(provisional('routine', 'zz-repeat'));
    const results = await qualify(cabinet, 'routine');
    assert.equal(results.result, 'qualified-for-fixture');
    assert.equal(results.collection.scanned, 6);
    assert.deepEqual(results.controls[0].identicalTapes, [{ id: 'zz-repeat', sameAs: 'routine' }]);
    assert.deepEqual(results.controls.find(({ situation }) => situation === 'parallel').supporting[0].outcomes,
      ['confirmed', 'needs-evidence']);
    const limited = await qualify(cabinet, 'routine', { maxRecords: 2 });
    assert.equal(limited.result, 'undetermined');
    assert.equal(limited.collection.complete, false);
    const contradiction = { ...provisional('routine', 'new-case'), situation: 'revoked' };
    await cabinet.put(contradiction);
    const reconsidered = await qualify(cabinet, 'routine');
    assert.equal(reconsidered.result, 'needs-review');
    assert.deepEqual(reconsidered.controls.find(({ situation }) => situation === 'revoked').contradicted[0].outcomes,
      ['confirmed']);
    await writeFile(join(cabinet.path, 'damaged.json'), 'broken');
    const incomplete = await qualify(cabinet, 'routine');
    assert.equal(incomplete.result, 'undetermined');
    assert.deepEqual(incomplete.unreadable, [{ id: 'damaged', reason: 'ARCHIVE' }]);
  });
});

test('different build observations can be read but cannot be reported as equivalent', () => {
  const one = provisional('routine');
  const two = provisional('revoked');
  const delta = contrastEvidence(one, two);
  assert.equal(delta.comparison, 'different-findings');
  assert.deepEqual(delta.reports[0].changed, ['result', 'window', 'issues']);
  assert.equal(delta.reports[0].current.observed.arrival, delta.reports[0].previous.observed.arrival);
  two.origin.buildId = 'a0'.repeat(20);
  assert.deepEqual(contrastEvidence(one, two).mismatches, ['executable']);
});

test('a real two-visit native round yields one-visit credentials that an isolated reviewer can verify', async () => {
  await isolated(async (cabinet) => {
    const body = provisional('parallel', 'dual');
    await cabinet.put(body);
    const stored = await cabinet.get('dual');
    assert.equal(stored.body.tapeSha256, sha256(fixtures.get('parallel').raw));

    // Each visit gets its own material derived from the same native tape.
    const first = issueCredential(stored.body, stored.tape, 41);
    const second = issueCredential(stored.body, stored.tape, 42);
    assert.equal(first.credential.anchors.tapeSha256, stored.body.tapeSha256);
    assert.equal(first.credential.anchors.merkleRoot, second.credential.anchors.merkleRoot);

    // The reviewer only receives one file. It must verify without the cabinet.
    const material = encodeCredential(first);
    const report = verifyCredential(material);
    assert.equal(report.status, 'verified');
    assert.equal(report.claim.result, 'confirmed');
    assert.deepEqual(report.positions, first.credential.coverage.frames);

    // The sibling visit's field evidence must never appear in the handover.
    for (const frame of first.credential.frames) {
      if (frame.actor !== 'office') {
        assert.notEqual(Buffer.from(frame.bytes, 'hex').readUInt32LE(12), 42);
      }
    }
    assert.ok(!material.includes('tapeBase64'));
    assert.ok(!material.includes('"situation"'));

    // Tampering with the material after handover is visible to the reviewer:
    // splice the sibling family's arrival into this visit's arrival slot.
    const spliced = structuredClone(first.credential);
    const foreign = second.credential.frames.find((entry) => entry.kind === 'arrive' && entry.frame === 8);
    const slot = spliced.frames.findIndex((entry) => entry.frame === 7);
    spliced.frames[slot] = { ...foreign, frame: 7 };
    // Keep the handover label consistent with the foreign native bytes; the
    // visit identity inside those bytes and the Merkle proof still expose it.
    spliced.coverage.frames = spliced.frames.map((entry) => entry.frame);
    assert.throws(() => verifyCredential(encodeCredential(sealCredential(spliced))),
      (error) => error.code === 'CREDENTIAL' || error.code === 'ARCHIVE');

    // The standalone reviewer entry point works from a file path alone and
    // shares no cabinet/native import surface.
    const handover = join(await mkdtemp(join(tmpdir(), 'visit-handover-')), 'visit-41.json');
    await writeFile(handover, material, { mode: 0o600 });
    const reviewed = await reviewMaterial(['--material', handover]);
    assert.equal(reviewed.status, 'verified');
    assert.equal(reviewed.subject.visit, 41);
    await assert.rejects(reviewMaterial([]), { code: 'INPUT' });
    await assert.rejects(reviewMaterial(['--material', handover, '--material', handover]),
      (error) => error.code === 'INPUT' || String(error.code).startsWith('ERR_PARSE_ARGS'));
  });
});

test('reviewer module graph is independent of the cabinet and the native terminal', async () => {
  const source = await readFile(new URL('../ledger/credential.js', import.meta.url), 'utf8');
  const imports = [...source.matchAll(/^import .* from '([^']+)'/gm)].map((match) => match[1]);
  assert.ok(imports.every((specifier) => !specifier.includes('cabinet') && !specifier.includes('disclosure')));
  assert.ok(imports.every((specifier) => !specifier.startsWith('../native')));
  assert.ok(imports.every((specifier) => !specifier.startsWith('node:')));
  const reviewer = await readFile(new URL('../bin/reviewer.js', import.meta.url), 'utf8');
  const reviewerImports = [...reviewer.matchAll(/^import .* from '([^']+)'/gm)].map((match) => match[1]);
  assert.deepEqual(reviewerImports, ['node:fs/promises', 'node:path', 'node:url', 'node:util',
    '../ledger/credential.js']);
});
