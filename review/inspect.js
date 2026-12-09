import { int } from '../lib/contract.js';

function byKey(events, event) {
  return events.find(({ actor, sequence, kind }) =>
    actor === event.actor && sequence === event.sequence && kind === event.kind);
}

function arrivals(tape, visit, cap) {
  const records = tape.records.filter((event) => visit === undefined || event.visit === visit);
  return {
    count: records.length,
    items: records.slice(0, cap).map((event) => ({
      frame: event.frame, actor: event.actor, sequence: event.sequence, kind: event.kind,
      visit: event.visit, ticket: event.ticket, tick: event.tick, detail: event.detail,
    })),
    complete: records.length <= cap,
  };
}

function disagreements(reconstruction, physical) {
  const positions = new Map(physical.map((event, index) => [event.frame, index]));
  let latest = -1;
  const delayed = [];
  for (const event of reconstruction) {
    const record = byKey(physical, event);
    if (!record) continue;
    const observed = positions.get(record.frame);
    if (observed < latest) delayed.push({ frame: record.frame, kind: record.kind, tick: record.tick });
    latest = Math.max(latest, observed);
  }
  return delayed;
}

export function inspectTape(tape, outcome, { visit, limit = 40 } = {}) {
  if (visit !== undefined) int(visit, 1, 0xffffffff, 'visit number');
  int(limit, 1, 256, 'record display limit');
  const selection = outcome.visits.filter((entry) => visit === undefined || entry.visit === visit);
  const physical = arrivals(tape, visit, limit);
  const reconstructed = selection.map(({ visit, timeline, result }) => {
    const actual = tape.records.filter((event) => event.visit === visit);
    const delayed = disagreements(timeline, actual);
    return {
      visit,
      status: result,
      sorted: timeline.slice(0, limit),
      outOfArrivalOrder: delayed.slice(0, limit),
      complete: timeline.length <= limit && delayed.length <= limit,
    };
  });
  return {
    physical,
    reconstructed,
    replayedRecords: tape.duplicates,
    end: tape.end.frame,
    selectedVisitFound: visit === undefined || selection.length > 0,
  };
}
