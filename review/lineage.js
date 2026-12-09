function key(event) {
  return [event.actor, event.sequence].join('/');
}

function stamp(event) {
  return {
    source: event.actor,
    sequence: event.sequence,
    type: event.kind,
    visit: event.visit,
    ticket: event.ticket,
    occurred: event.tick,
    detail: event.detail,
    receivedFrame: event.frame,
  };
}

function stableContext(event) {
  return event.kind + '/' + event.visit + '/' + event.ticket;
}

function changes(left, right) {
  return ['kind', 'visit', 'ticket', 'tick', 'detail'].filter((field) => left[field] !== right[field]);
}

function entries(tape) {
  return [...tape.records, tape.end];
}

export function compareDelivery(previous, current) {
  const before = entries(previous);
  const after = entries(current);
  const byReceipt = new Map(after.map((record) => [key(record), record]));
  const byContext = new Map();
  for (const record of after) {
    const context = stableContext(record);
    const prior = byContext.get(context) ?? [];
    if (!byContext.has(context)) byContext.set(context, prior);
    prior.push(stamp(record));
  }

  const absent = [];
  const moved = [];
  const different = [];
  const consumed = new Set();
  for (const first of before) {
    const match = byReceipt.get(key(first));
    if (!match) {
      absent.push({ previous: stamp(first), sameContext: byContext.get(stableContext(first)) ?? [] });
      continue;
    }
    consumed.add(key(match));
    const mismatch = changes(first, match);
    if (mismatch.length > 0) {
      different.push({ changed: mismatch, previous: stamp(first), current: stamp(match) });
    } else if (first.frame !== match.frame) {
      moved.push({ source: first.actor, sequence: first.sequence, kind: first.kind,
        previousFrame: first.frame, currentFrame: match.frame });
    }
  }
  const added = after.filter((record) => !consumed.has(key(record))).map(stamp);
  return {
    missing: absent,
    added,
    different,
    moved,
    redeliveries: { previous: previous.duplicates.length, current: current.duplicates.length },
    sourceSequenceMatch: absent.length === 0 && added.length === 0 && different.length === 0,
  };
}
