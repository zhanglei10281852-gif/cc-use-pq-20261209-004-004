import { demand } from '../lib/contract.js';

export function reference(event) {
  return event === undefined ? null : {
    frame: event.frame,
    actor: event.actor,
    sequence: event.sequence,
    tick: event.tick,
  };
}

export function problem(issues, code, severity, sources) {
  issues.push({ code, severity, evidence: sources.map(reference) });
}

function single(events, type, issues) {
  const matches = events.filter(({ kind }) => kind === type);
  if (matches.length > 1) problem(issues, 'duplicate-' + type, 'unresolved', matches);
  return matches.length === 1 ? matches[0] : undefined;
}

function inOfficeOrder(before, after) {
  return before.sequence < after.sequence && before.tick <= after.tick;
}

export function collectAuthority(events, issues) {
  const opening = single(events, 'open', issues);
  const closing = single(events, 'close', issues);
  const grant = single(events, 'grant', issues);
  const revoke = single(events, 'revoke', issues);

  if (!opening) problem(issues, 'no-opening', 'unresolved', []);
  if (!closing) problem(issues, 'no-closure', 'unresolved', []);
  if (!grant) problem(issues, 'no-grant', 'unresolved', []);
  if (opening && closing &&
      (!inOfficeOrder(opening, closing) || closing.tick <= opening.tick || closing.tick > opening.detail)) {
    problem(issues, 'inconsistent-closure', 'unresolved', [opening, closing]);
  }
  if (opening && grant && (!inOfficeOrder(opening, grant) || grant.tick >= opening.detail ||
      (closing && (!inOfficeOrder(grant, closing) || grant.tick >= closing.tick)))) {
    problem(issues, 'grant-outside-visit', 'unresolved', [opening, grant]);
  }
  if (revoke && (!grant || revoke.ticket !== grant.ticket || !inOfficeOrder(grant, revoke) ||
      (closing && (!inOfficeOrder(revoke, closing) || revoke.tick >= closing.tick)))) {
    problem(issues, 'inconsistent-revocation', 'unresolved', [grant, revoke]);
  }
  if (!opening || !closing || !grant || issues.some(({ severity }) => severity === 'unresolved')) return null;

  const cutoff = Math.min(opening.detail, closing.tick, grant.detail, revoke?.tick ?? Infinity);
  demand(Number.isFinite(cutoff), 'REVIEW', 'Missing authority cutoff');
  return {
    ticket: grant.ticket,
    start: grant.tick,
    deadline: cutoff,
    plannedDeadline: opening.detail,
    grantDeadline: grant.detail,
    opening: reference(opening),
    closing: reference(closing),
    granted: reference(grant),
    revoked: reference(revoke),
  };
}

export function checkAuthority(window, evidence, issues) {
  if (!window) return;
  for (const event of evidence.filter(Boolean)) {
    if (event.ticket !== window.ticket) {
      problem(issues, 'wrong-ticket-' + event.kind, 'outside', [event]);
      continue;
    }
    if (event.tick < window.start) {
      problem(issues, 'before-grant-' + event.kind, 'outside', [event]);
    } else if (event.tick >= window.deadline) {
      const revoked = window.revoked?.tick === window.deadline;
      problem(issues, (revoked ? 'after-revocation-' : 'after-cutoff-') + event.kind, 'outside', [event]);
    }
  }
}
