import { demand, int, key } from '../lib/contract.js';

const CAT = {
  routine: { label: 'confirm-in-window', expected: ['confirmed'] },
  revoked: { label: 'refuse-revoked-ticket', expected: ['outside-authority'] },
  unconfirmed: { label: 'surface-missing-witness', expected: ['needs-evidence'] },
  late: { label: 'refuse-expired-ticket', expected: ['outside-authority'] },
  parallel: { label: 'contain-cross-visit-gaps', expected: ['confirmed', 'needs-evidence'] },
};

function evidenceFor(body) {
  const { situation, review } = body;
  const requirement = CAT[situation];
  const outcomes = review.visits.map(({ result }) => result);
  const matching = outcomes.length === requirement.expected.length &&
    outcomes.every((outcome, index) => outcome === requirement.expected[index]);
  if (!matching) return { accepted: false, reason: 'wrong-findings', outcomes };
  const [first, next] = review.visits;
  if (!first.window || !first.witnesses.arrival || !first.witnesses.departure) {
    return { accepted: false, reason: 'missing-scope-evidence', outcomes };
  }
  const recognized = {
    routine: () => first.witnesses.confirmation !== null,
    revoked: () => first.window.revoked !== null &&
      first.issues.some(({ code }) => code === 'after-revocation-arrive'),
    unconfirmed: () => first.witnesses.confirmation === null &&
      first.issues.some(({ code }) => code === 'no-verify'),
    late: () => first.window.revoked === null && first.issues.some(({ code }) => code === 'after-cutoff-arrive'),
    parallel: () => first.witnesses.confirmation !== null && next.witnesses.confirmation === null &&
      next.window && next.window.ticket !== first.window.ticket,
  };
  return recognized[situation]() ? { accepted: true, outcomes } :
    { accepted: false, reason: 'fact-pattern-mismatch', outcomes };
}

function slotFor(situation, row) {
  return {
    situation,
    requirement: row.label,
    expected: row.expected,
    supporting: [],
    contradicted: [],
    identicalTapes: [],
  };
}

function initial(ref) {
  return {
    anchor: ref.id,
    origin: ref.origin,
    policy: ref.review.policy,
    collection: { scanned: 0, complete: false },
    referent: { situation: ref.situation, status: ref.review.status },
    unreadable: [],
    otherProvenance: [],
    controls: Object.entries(CAT).map(([situation, row]) => slotFor(situation, row)),
  };
}

function scope(report, body) {
  if (report.origin.elfSha256 !== body.origin.elfSha256 || report.origin.buildId !== body.origin.buildId)
    return 'different-executable';
  if (report.policy !== body.review.policy) return 'different-policy';
  return null;
}

async function acceptEntry(cabinet, ledger, book, seen, item) {
  if (item.unreadable) {
    ledger.unreadable.push({ id: item.id, reason: item.unreadable });
    return;
  }
  let body;
  try {
    ({ body } = await cabinet.get(item.id));
  } catch (error) {
    ledger.unreadable.push({ id: item.id, reason: error.code ?? 'STORE' });
    return;
  }
  const mismatch = scope(ledger, body);
  if (mismatch) {
    ledger.otherProvenance.push({ id: item.id, reason: mismatch });
    return;
  }
  const control = book.get(body.situation);
  const verdict = evidenceFor(body);
  if (!verdict.accepted) {
    control.contradicted.push({ id: body.id, ...verdict });
    return;
  }
  const fingerprint = body.situation + '/' + body.tapeSha256;
  const first = seen.get(fingerprint);
  if (first !== undefined) control.identicalTapes.push({ id: body.id, sameAs: first });
  else {
    seen.set(fingerprint, body.id);
    control.supporting.push({ id: body.id, outcomes: verdict.outcomes });
  }
}

function decision(record) {
  if (!record.collection.complete || record.unreadable.length > 0) return 'undetermined';
  if (record.controls.some((control) => control.contradicted.length > 0)) return 'needs-review';
  if (record.controls.some((control) => control.supporting.length === 0)) return 'incomplete';
  return 'qualified-for-fixture';
}

export async function qualify(cabinet, anchor, { maxRecords = 300 } = {}) {
  key(anchor);
  int(maxRecords, 1, 300, 'qualification record cap');
  const reference = await cabinet.get(anchor);
  const ledger = initial(reference.body);
  const book = new Map(ledger.controls.map((slot) => [slot.situation, slot]));
  const seen = new Map();
  let after = '';
  while (ledger.collection.scanned < maxRecords) {
    const page = await cabinet.list({ after, limit: Math.min(100, maxRecords - ledger.collection.scanned) });
    for (const entry of page.items) await acceptEntry(cabinet, ledger, book, seen, entry);
    ledger.collection.scanned += page.items.length;
    if (page.next === null) {
      ledger.collection.complete = true;
      break;
    }
    demand(page.next > after && page.items.length > 0, 'STORE', 'Evidence listing cursor did not advance');
    after = page.next;
  }
  return { ...ledger, result: decision(ledger) };
}
