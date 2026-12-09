import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';

const command = promisify(execFile);

async function visit(...args) {
  const executed = await command(process.execPath, ['bin/visit.js', ...args], {
    encoding: 'utf8', timeout: 12_000, maxBuffer: 3_200_000,
  });
  assert.equal(executed.stderr, '');
  return JSON.parse(executed.stdout);
}

test('public workflow returns real reasons, archives bytes and can rerun without writing a second file', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'visit-witness-cli-'));
  try {
    const trial = await visit('collect', '--cabinet', dir, '--id', 'site1', '--situation', 'revoked');
    assert.equal(trial.id, 'site1');
    assert.equal(trial.review.status, 'outside-authority');
    const archive = await visit('review', '--cabinet', dir, '--id', 'site1');
    assert.equal(Buffer.from(archive.tapeBase64, 'base64').length, archive.capture.size);
    const reissued = await visit('reproduce', '--cabinet', dir, '--id', 'site1');
    assert.equal(reissued.result, 'same-findings');
    assert.equal(reissued.delivery.sourceSequenceMatch, true);
    const report = await visit('frame', '--cabinet', dir, '--id', 'site1',
      '--number', String(archive.review.visits[0].witnesses.confirmation.frame));
    assert.equal(report.executed.actor, 'witness');
    assert.ok(report.decision.affected.includes('after-revocation-verify'));
    const small = await visit('tape', '--cabinet', dir, '--id', 'site1', '--limit', '2');
    assert.equal(small.physical.items.length, 2);
    assert.equal(small.physical.complete, false);
    const timing = await visit('timing', '--cabinet', dir, '--id', 'site1');
    assert.equal(timing.overall.records, 7);
    const extracted = await visit('extract', '--cabinet', dir, '--id', 'site1', '--first', '1', '--last', '8');
    assert.equal(extracted.sha256, archive.tapeSha256);
    assert.equal(extracted.view, 'entire-tape');
    const reportOne = await visit('qualify', '--cabinet', dir, '--anchor', 'site1');
    assert.equal(reportOne.result, 'incomplete');
    assert.deepEqual(await readdir(dir), ['site1.json']);
    await assert.rejects(visit('collect', '--cabinet', dir, '--id', 'site1', '--situation', 'routine'), (error) => {
      assert.equal(error.code, 73);
      assert.equal(JSON.parse(error.stderr).code, 'CONFLICT');
      return true;
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('business investigation outcomes and command errors have distinct exit paths', async () => {
  const path = await mkdtemp(join(tmpdir(), 'visit-witness-cli-error-'));
  try {
    const cases = [
      { args: ['review', '--cabinet', path, '--id', 'missing'], status: 66, code: 'NOT_FOUND' },
      { args: ['artifact', '--cabinet', path], status: 64, code: 'ERR_PARSE_ARGS_UNKNOWN_OPTION' },
      { args: ['list', '--cabinet', path, '--limit', '13a'], status: 64, code: 'INPUT' },
      { args: ['collect', '--cabinet', path, '--id', 'x', '--situation', 'never'], status: 64, code: 'INPUT' },
      { args: ['review', '--cabinet', path, '--id', '../x'], status: 64, code: 'INPUT' },
      { args: ['review', '--cabinet', path, '--id', 'x', '--id', 'y'], status: 64, code: 'INPUT' },
    ];
    for (const { args, status, code } of cases) {
      await assert.rejects(visit(...args), (error) => {
        assert.equal(error.code, status);
        assert.equal(error.stdout, '');
        assert.equal(JSON.parse(error.stderr).code, code);
        return true;
      });
    }
    assert.deepEqual(await readdir(path), []);
  } finally {
    await rm(path, { recursive: true, force: true });
  }
});

test('disclose issues a reviewer-only material and the independent entry verifies it without the cabinet', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'visit-witness-credential-cli-'));
  const handover = await mkdtemp(join(tmpdir(), 'visit-handover-cli-'));
  try {
    await visit('collect', '--cabinet', dir, '--id', 'round', '--situation', 'parallel');
    const archiveBefore = await readFile(join(dir, 'round.json'), 'utf8');
    const material = join(handover, 'visit-41.json');
    const issued = await visit('disclose', '--cabinet', dir, '--id', 'round', '--visit', '41', '--out', material);
    assert.equal(issued.result, 'confirmed');
    assert.equal(issued.frames > 0, true);
    assert.match(issued.credentialId, /^disc-[a-f0-9]{32}$/);

    // Independent reviewer CLI: only the material file is needed.
    const checked = await command(process.execPath, ['bin/reviewer.js', '--material', material], { encoding: 'utf8' });
    assert.equal(checked.stderr, '');
    const report = JSON.parse(checked.stdout);
    assert.equal(report.status, 'verified');
    assert.equal(report.subject.visit, 41);
    assert.equal(report.anchors.tapeSha256, issued.tapeSha256);

    // Tampered material is refused with the dedicated reviewer exit code 65.
    const tampered = join(handover, 'tampered.json');
    const envelope = JSON.parse(await readFile(material, 'utf8'));
    envelope.credential.claim.result = 'needs-evidence';
    await writeFile(tampered, JSON.stringify(envelope));
    await assert.rejects(command(process.execPath, ['bin/reviewer.js', '--material', tampered]), (error) => {
      assert.equal(error.code, 65);
      assert.equal(JSON.parse(error.stderr).code, 'CREDENTIAL');
      return true;
    });

    // The internal register is the only new cabinet content; archives stay byte-identical.
    assert.equal(await readFile(join(dir, 'round.json'), 'utf8'), archiveBefore);
    const register = await visit('disclosures', '--cabinet', dir);
    assert.equal(register.items.length, 1);
    assert.deepEqual(register.items.map(({ caseId, visit }) => ({ caseId, visit })), [{ caseId: 'round', visit: 41 }]);
    const filtered = await visit('disclosures', '--cabinet', dir, '--id', 'round');
    assert.equal(filtered.items.length, 1);

    // Output collision is a conflict, and an unknown visit is not found.
    await assert.rejects(visit('disclose', '--cabinet', dir, '--id', 'round', '--visit', '41',
      '--out', material), (error) => error.code === 73);
    await assert.rejects(visit('disclose', '--cabinet', dir, '--id', 'round', '--visit', '99',
      '--out', join(handover, 'x.json')), (error) => error.code === 66);

    // Reviewing a non-existent material is a 65 failure, bad arguments are 64.
    await assert.rejects(command(process.execPath, ['bin/reviewer.js', '--material', join(handover, 'missing.json')]),
      (error) => error.code === 65);
    await assert.rejects(command(process.execPath, ['bin/reviewer.js']), (error) => error.code === 64);
  } finally {
    await rm(dir, { recursive: true, force: true });
    await rm(handover, { recursive: true, force: true });
  }
});
