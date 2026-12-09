import { demand } from '../lib/contract.js';
import { checkAuthority, collectAuthority, problem, reference } from './authority.js';

export const POLICY = 'visit-witness/1';
const MIN_CONTACT = 60;
const MAX_VERIFY_DELAY = 150;
const outside = 'outside-authority';
const review = 'needs-evidence';
const arrived = 'confirmed';
const allowedKinds = new Set(['arrive', 'verify', 'depart']);

function sortEvents(a, b) {
  return a.tick - b.tick || a.actor.localeCompare(b.actor, 'en') || a.sequence - b.sequence;
}

function fields(group, kind, concerns) {
  const events = group.filter((event) => event.kind === kind);
  if (events.length !== 1) {
    problem(concerns, events.length === 0 ? 'no-' + kind : 'multiple-' + kind, 'unresolved', events);
    return undefined;
  }
  return events[0];
}

function sequenceCheck({ arrival, confirmation, departure }, issues) {
  if (arrival && departure) {
    if (arrival.sequence >= departure.sequence || departure.tick - arrival.tick < MIN_CONTACT) {
      problem(issues, 'contact-too-short-or-inverted', 'unresolved', [arrival, departure]);
    }
  }
  if (arrival && confirmation) {
    if (confirmation.tick <= arrival.tick || confirmation.tick - arrival.tick > MAX_VERIFY_DELAY) {
      problem(issues, 'confirmation-outside-contact-window', 'unresolved', [arrival, confirmation]);
    }
    if (confirmation.ticket !== arrival.ticket) {
      problem(issues, 'different-confirmation-ticket', 'unresolved', [arrival, confirmation]);
    }
  }
  if (confirmation && departure &&
      (confirmation.tick >= departure.tick || confirmation.ticket !== departure.ticket)) {
    problem(issues, 'departure-does-not-close-confirmation', 'unresolved', [confirmation, departure]);
  }
}

function reconstructVisit(visit, events) {
  const authorityIssues = [];
  const sightingIssues = [];
  const visitEvents = events.filter((event) => allowedKinds.has(event.kind));
  const evidence = {
    arrival: fields(visitEvents, 'arrive', sightingIssues),
    confirmation: fields(visitEvents, 'verify', sightingIssues),
    departure: fields(visitEvents, 'depart', sightingIssues),
  };
  const window = collectAuthority(events, authorityIssues);
  sequenceCheck(evidence, sightingIssues);

  const scopeIssues = [];
  checkAuthority(window, Object.values(evidence), scopeIssues);
  const issues = [...authorityIssues, ...scopeIssues, ...sightingIssues];
  const outOfScope = scopeIssues.some(({ severity }) => severity === 'outside');
  const result = outOfScope ? outside : issues.length ? review : arrived;
  const elapsed = evidence.arrival && evidence.departure ? evidence.departure.tick - evidence.arrival.tick : null;
  return {
    visit,
    result,
    window,
    elapsed,
    witnesses: Object.fromEntries(Object.entries(evidence).map(([label, event]) => [label, reference(event)])),
    issues,
    timeline: [...events].sort(sortEvents).map(({ kind, actor, frame, sequence, tick, ticket, detail }) =>
      ({ kind, actor, frame, sequence, tick, ticket, detail })),
  };
}

function group(records) {
  const visits = new Map();
  for (const event of records) {
    demand(event.visit > 0, 'REVIEW', 'Evidence with an invalid visit identity');
    if (!visits.has(event.visit)) visits.set(event.visit, []);
    visits.get(event.visit).push(event);
  }
  return [...visits.entries()].sort(([a], [b]) => a - b);
}

export function auditTape(tape) {
  const visits = group(tape.records).map(([visit, events]) => reconstructVisit(visit, events));
  const counts = { confirmed: 0, outsideAuthority: 0, needsEvidence: 0 };
  for (const { result } of visits) {
    if (result === arrived) counts.confirmed++;
    else if (result === outside) counts.outsideAuthority++;
    else counts.needsEvidence++;
  }
  return {
    policy: POLICY,
    status: counts.outsideAuthority > 0 ? outside : counts.needsEvidence > 0 ? review : arrived,
    counts,
    visits,
    stream: {
      physicalFrames: tape.physicalFrames,
      distinctRecords: tape.records.length + 1,
      duplicates: tape.duplicates,
      terminalEnd: reference(tape.end),
    },
  };
}

// Re-adjudicate one visit from decoded frames alone. Used by the standalone
// credential reviewer, which never sees the cabinet or the full native tape.
export function adjudicateVisit(visit, records) {
  demand(Number.isSafeInteger(visit) && visit > 0 && visit <= 0xffffffff, 'REVIEW', 'Invalid visit identity');
  demand(Array.isArray(records) && records.length > 0, 'REVIEW', 'A visit needs at least one frame');
  const events = records.filter((event) => event.kind !== 'end');
  demand(events.length > 0, 'REVIEW', 'Disclosed frames do not describe a visit');
  for (const event of events) {
    demand(event.actor === 'office' || event.visit === visit, 'REVIEW', 'Disclosed field frame belongs to another visit');
  }
  // Every native frame names its visit, including office dispatch frames,
  // so scope the adjudication to frames that actually belong to this visit.
  const scoped = events.filter((event) => event.visit === visit);
  demand(scoped.length > 0, 'REVIEW', 'Disclosed frames do not describe the selected visit');
  return reconstructVisit(visit, scoped);
}

export function projectVisit(visit) {
  return {
    visit: visit.visit,
    result: visit.result,
    window: visit.window && {
      ticket: visit.window.ticket,
      opensAt: visit.window.opening.tick,
      grantedAt: visit.window.start,
      effectiveUntil: visit.window.deadline,
      scheduledUntil: visit.window.plannedDeadline,
      closedAt: visit.window.closing.tick,
      revokedAt: visit.window.revoked?.tick ?? null,
    },
    elapsed: visit.elapsed,
    observed: Object.fromEntries(Object.entries(visit.witnesses).map(([label, evidence]) =>
      [label, evidence?.tick ?? null])),
    issues: visit.issues.map(({ code, severity }) => ({ code, severity })),
  };
}
