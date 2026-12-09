import { int } from '../lib/contract.js';

class RankCounts {
  #tree;

  constructor(size) {
    this.#tree = new Uint32Array(size + 1);
  }

  add(rank) {
    for (let index = rank; index < this.#tree.length; index += index & -index) {
      this.#tree[index]++;
    }
  }

  upto(rank) {
    let count = 0;
    for (let index = rank; index > 0; index -= index & -index) count += this.#tree[index];
    return count;
  }
}

function timeRanks(records) {
  const sorted = [...new Set(records.map(({ tick }) => tick))].sort((a, b) => a - b);
  return new Map(sorted.map((tick, index) => [tick, index + 1]));
}

function counters(total) {
  return {
    records: total,
    earlierOccurrenceAfterLaterPairs: 0,
    affectedFrames: 0,
    maxPriorLeadMs: 0,
    maxPriorLead: null,
    examples: [],
  };
}

function cite(record) {
  return { frame: record.frame, actor: record.actor, sequence: record.sequence, tick: record.tick };
}

function delayedWithin(records, sampleLimit) {
  const output = counters(records.length);
  const rank = timeRanks(records);
  const seen = new RankCounts(rank.size);
  let newest;
  for (const [index, record] of records.entries()) {
    const currentRank = rank.get(record.tick);
    const inversions = index - seen.upto(currentRank);
    seen.add(currentRank);
    if (!newest || newest.tick < record.tick) newest = record;
    if (inversions === 0) continue;
    const lead = newest.tick - record.tick;
    output.earlierOccurrenceAfterLaterPairs += inversions;
    output.affectedFrames++;
    if (lead > output.maxPriorLeadMs) {
      output.maxPriorLeadMs = lead;
      output.maxPriorLead = { receivedEarlier: cite(newest), receivedAfter: cite(record) };
    }
    if (output.examples.length < sampleLimit) {
      output.examples.push({ delayed: cite(record), inflatedPriorTime: cite(newest), overtakenRecords: inversions });
    }
  }
  return output;
}

function partition(records, label) {
  const values = new Map();
  for (const record of records) {
    const token = record[label];
    const cohort = values.get(token) ?? [];
    if (!values.has(token)) values.set(token, cohort);
    cohort.push(record);
  }
  return values;
}

export function profileDelivery(tape, { visit, sampleLimit = 8 } = {}) {
  if (visit !== undefined) int(visit, 1, 0xffffffff, 'visit number');
  int(sampleLimit, 1, 30, 'delivery example limit');
  const records = tape.records.filter((event) => visit === undefined || event.visit === visit);
  const sources = partition(records, 'actor');
  const segments = partition(records, 'visit');
  return {
    visit: visit ?? null,
    anchor: 'event-clock-ms',
    overall: delayedWithin(records, sampleLimit),
    sources: [...sources].map(([actor, events]) => ({
      actor, ...delayedWithin(events, sampleLimit),
    })).sort((a, b) => a.actor.localeCompare(b.actor, 'en')),
    visits: [...segments].map(([visit, events]) => ({
      visit, ...delayedWithin(events, sampleLimit),
    })).sort((a, b) => a.visit - b.visit),
  };
}
