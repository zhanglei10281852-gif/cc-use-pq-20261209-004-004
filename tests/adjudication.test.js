import assert from 'node:assert/strict';
import { test } from 'node:test';
import { auditTape, projectVisit } from '../review/findings.js';
import { compareDelivery } from '../review/lineage.js';

function observations(changes = {}) {
  const defs = [
    ['open', 'office', 1, 0, 100, 2000],
    ['grant', 'office', 2, 91, 200, 1100],
    ['close', 'office', 3, 0, 2000, 0],
    ['verify', 'witness', 1, 91, 440, 0],
    ['arrive', 'terminal', 1, 91, 400, 0],
    ['depart', 'terminal', 2, 91, 600, 0],
  ];
  return defs.map(([kind, actor, sequence, ticket, tick, detail], i) => ({
    kind, actor, sequence, visit: 41, ticket, tick, detail, frame: i + 1, ...changes[kind],
  }));
}

function draft(records) {
  const end = { actor: 'office', tick: 2300, sequence: 5, kind: 'end', visit: 0, ticket: 0, detail: 1,
    frame: records.length + 1 };
  return { records, end, physicalFrames: records.length + 1, duplicates: [] };
}

test('late receipt and ordering across sources cannot override the clock and the authorized ticket', () => {
  const records = observations();
  assert.deepEqual(records.map(({ kind }) => kind), ['open', 'grant', 'close', 'verify', 'arrive', 'depart']);
  const outcome = auditTape(draft(records));
  assert.equal(outcome.status, 'confirmed');
  assert.deepEqual(outcome.counts, { confirmed: 1, outsideAuthority: 0, needsEvidence: 0 });
  const [visit] = outcome.visits;
  assert.equal(visit.timeline.at(-1).kind, 'close');
  assert.deepEqual(visit.timeline.map(({ frame }) => frame), [1, 2, 5, 4, 6, 3]);
  assert.equal(visit.witnesses.confirmation.frame, 4);
  assert.equal(visit.witnesses.arrival.frame, 5);
  assert.equal(visit.elapsed, 200);
  assert.equal(visit.window.deadline, 1100);
});

test('expiration and revocation cutoffs are half-open, including their exact boundary', () => {
  const edge = observations({ grant: { detail: 600 } });
  const expired = auditTape(draft(edge)).visits[0];
  assert.equal(expired.result, 'outside-authority');
  assert.deepEqual(expired.issues.map(({ code }) => code), ['after-cutoff-depart']);
  const revoked = observations({ close: { sequence: 4 } });
  revoked.push({ kind: 'revoke', actor: 'office', sequence: 3, visit: 41, ticket: 91, tick: 440, detail: 0, frame: 7 });
  const report = auditTape(draft(revoked)).visits[0];
  assert.equal(report.window.deadline, 440);
  assert.equal(report.window.revoked.frame, 7);
  assert.equal(report.result, 'outside-authority');
  assert.deepEqual(report.issues.map(({ code }) => code), ['after-revocation-verify', 'after-revocation-depart']);
  const before = auditTape(draft(observations({ arrive: { tick: 199 } }))).visits[0];
  assert.ok(before.issues.some(({ code }) => code === 'before-grant-arrive'));
  assert.equal(before.result, 'outside-authority');
});

test('an incomplete source or ambiguous sequence does not turn into approval', () => {
  const noWitness = auditTape(draft(observations().filter(({ kind }) => kind !== 'verify')));
  assert.equal(noWitness.status, 'needs-evidence');
  assert.equal(noWitness.visits[0].witnesses.confirmation, null);
  assert.deepEqual(noWitness.visits[0].issues.map(({ code }) => code), ['no-verify']);
  const contradictory = observations();
  contradictory.push({ ...contradictory[4], frame: 7, sequence: 3, tick: 480 });
  const review = auditTape(draft(contradictory)).visits[0];
  assert.equal(review.witnesses.arrival, null);
  assert.deepEqual(review.issues.find(({ code }) => code === 'multiple-arrive').evidence.map(({ frame }) => frame), [5, 7]);
  const noClose = auditTape(draft(observations().filter(({ kind }) => kind !== 'close'))).visits[0];
  assert.equal(noClose.window, null);
  assert.equal(noClose.result, 'needs-evidence');
});

test('present evidence with mismatched ticket and witness timing cannot borrow confirmation', () => {
  const trial = observations({ verify: { tick: 605, ticket: 92 } });
  const visit = auditTape(draft(trial)).visits[0];
  assert.equal(visit.result, 'outside-authority');
  assert.deepEqual(visit.issues.map(({ code }) => code), [
    'wrong-ticket-verify', 'confirmation-outside-contact-window', 'different-confirmation-ticket',
    'departure-does-not-close-confirmation',
  ]);
  const short = auditTape(draft(observations({ depart: { tick: 450 } }))).visits[0];
  assert.equal(short.result, 'needs-evidence');
  assert.equal(short.elapsed, 50);
  assert.equal(short.issues[0].code, 'contact-too-short-or-inverted');
  const same = auditTape(draft(observations({ verify: { tick: 400 } }))).visits[0];
  assert.ok(same.issues.some(({ code }) => code === 'confirmation-outside-contact-window'));
});

test('delivery comparison tracks changed facts independently of move, absence and redelivery', () => {
  const baseline = draft(observations());
  const altered = observations({ arrive: { frame: 4 }, verify: { frame: 5 }, depart: { tick: 601 } });
  const comparison = compareDelivery(baseline, draft(altered));
  assert.equal(comparison.sourceSequenceMatch, false);
  assert.deepEqual(comparison.moved.map(({ kind, previousFrame, currentFrame }) => [kind, previousFrame, currentFrame]),
    [['verify', 4, 5], ['arrive', 5, 4]]);
  assert.deepEqual(comparison.different[0].changed, ['tick']);
  const moved = observations({ arrive: { frame: 4 }, verify: { frame: 5 } });
  const alternative = draft(moved.filter(({ kind }) => kind !== 'depart'));
  alternative.duplicates.push({ frame: 6 });
  const missing = compareDelivery(baseline, alternative);
  assert.equal(missing.missing[0].previous.type, 'depart');
  assert.equal(missing.redeliveries.current, 1);
  assert.deepEqual(projectVisit(auditTape(baseline).visits[0]), projectVisit(auditTape(draft(moved)).visits[0]));
});
