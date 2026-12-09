import { canonical, demand } from '../lib/contract.js';
import { projectVisit } from '../review/findings.js';

function byVisit(outcome) {
  return new Map(outcome.visits.map((visit) => [visit.visit, projectVisit(visit)]));
}

function differences(a, b) {
  if (!a || !b) return ['presence'];
  return ['result', 'window', 'elapsed', 'observed', 'issues'].filter((field) =>
    canonical(a[field]) !== canonical(b[field]));
}

function pair(left, right) {
  if (left.id === right.id) demand(false, 'INPUT', 'Select two different evidence IDs');
  return { a: left.id, b: right.id };
}

function constraints(left, right) {
  const mismatches = [];
  if (left.origin.elfSha256 !== right.origin.elfSha256 ||
      left.origin.buildId !== right.origin.buildId) mismatches.push('executable');
  if (left.review.policy !== right.review.policy) mismatches.push('review-policy');
  return mismatches;
}

export function contrastEvidence(left, right) {
  const identity = pair(left, right);
  const mismatches = constraints(left, right);
  if (mismatches.length) return { ...identity, comparison: 'different-provenance', mismatches };
  const a = byVisit(left.review);
  const b = byVisit(right.review);
  const ids = [...new Set([...a.keys(), ...b.keys()])].sort((x, y) => x - y);
  const reports = ids.map((visit) => {
    const previous = a.get(visit) ?? null;
    const current = b.get(visit) ?? null;
    return { visit, changed: differences(previous, current), previous, current };
  });
  return {
    ...identity,
    comparison: reports.some(({ changed }) => changed.length) ? 'different-findings' : 'same-findings',
    rawMatch: left.tapeSha256 === right.tapeSha256,
    situations: [left.situation, right.situation],
    reports,
  };
}
