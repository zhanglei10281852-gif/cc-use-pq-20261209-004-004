import assert from 'node:assert/strict';
import { test } from 'node:test';
import { crc32, decodeRecord, RECORD_SIZE } from '../wire/record.js';
import { BYTE_LIMIT, readTape, TapeReader } from '../wire/reader.js';
import { profileDelivery } from '../wire/delivery.js';

function packet(kind, actor, sequence, visit, ticket, tick, detail = 0) {
  const bytes = Buffer.alloc(32);
  Buffer.from('VLOG').copy(bytes);
  bytes.writeUInt8(1, 4);
  bytes.writeUInt8(kind, 5);
  bytes.writeUInt8(actor, 6);
  for (const [index, value] of [sequence, visit, ticket, tick, detail].entries()) {
    bytes.writeUInt32LE(value, 8 + index * 4);
  }
  bytes.writeUInt32LE(crc32(bytes.subarray(0, 28)), 28);
  return bytes;
}

function routine() {
  const start = packet(1, 1, 1, 41, 0, 100, 2000);
  const issue = packet(2, 1, 2, 41, 91, 200, 1100);
  const startContact = packet(4, 2, 1, 41, 91, 400);
  const close = packet(7, 1, 3, 41, 0, 2000);
  const proof = packet(5, 3, 1, 41, 91, 440);
  const endContact = packet(6, 2, 2, 41, 91, 600);
  const end = packet(8, 1, 4, 0, 0, 2300, 1);
  return [start, issue, close, startContact, proof, endContact, end];
}

test('CRC agrees with the standard vector and the envelope preserves all independent fields', () => {
  assert.equal(crc32(Buffer.from('123456789')), 0xcbf43926);
  const decoded = decodeRecord(packet(2, 1, 5, 42, 92, 321, 825), 35);
  assert.deepEqual(decoded, {
    frame: 35, kind: 'grant', actor: 'office', sequence: 5, visit: 42,
    ticket: 92, tick: 321, detail: 825,
  });
  assert.equal(RECORD_SIZE, 32);
});

test('the same tape yields the same source and arrival identities at every byte boundary', () => {
  const tape = Buffer.concat(routine());
  const expected = readTape(tape);
  for (let width = 1; width <= tape.length; width++) {
    const reader = new TapeReader();
    reader.push(Buffer.alloc(0));
    for (let start = 0; start < tape.length; start += width) reader.push(tape.subarray(start, start + width));
    assert.deepEqual(reader.finish(), expected);
  }
  assert.equal(expected.records.length, 6);
  assert.equal(expected.records[2].kind, 'close');
  assert.equal(expected.records[3].kind, 'arrive');
  assert.deepEqual(expected.records.map(({ frame }) => frame), [1, 2, 3, 4, 5, 6]);
  assert.equal(expected.end.sequence, 4);
});

test('literal redelivery is distinguishable from source sequence conflict and from a real second event', () => {
  const frames = routine();
  const original = frames[3];
  const exact = readTape(Buffer.concat([...frames.slice(0, -1), original, frames.at(-1)]));
  assert.deepEqual(exact.duplicates, [{ frame: 7, originalFrame: 4, actor: 'terminal', sequence: 1 }]);
  assert.equal(exact.physicalFrames, 8);
  assert.equal(exact.records.filter(({ kind }) => kind === 'arrive').length, 1);
  const differentSameSequence = packet(4, 2, 1, 41, 91, 401);
  assert.throws(() => readTape(Buffer.concat([...frames.slice(0, -1), differentSameSequence, frames.at(-1)])),
    { code: 'SEQUENCE', message: /different bytes/ });
  const trulyNew = packet(4, 2, 3, 41, 91, 401);
  const repeatedContact = readTape(Buffer.concat([...frames.slice(0, -1), trulyNew, frames.at(-1)]));
  assert.equal(repeatedContact.duplicates.length, 0);
  assert.equal(repeatedContact.records.filter(({ kind }) => kind === 'arrive').length, 2);
});

test('partial frames, extra bytes, source sequence gaps and wrong end counts fail distinctly', () => {
  const frames = routine();
  const baseline = Buffer.concat(frames);
  assert.throws(() => readTape(baseline.subarray(0, -1)), { code: 'TRUNCATED', message: /Partial/ });
  assert.throws(() => readTape(baseline.subarray(0, -32)), { code: 'TRUNCATED', message: /end marker/ });
  assert.throws(() => readTape(Buffer.concat([baseline, Buffer.of(4)])), { code: 'WIRE', message: /Trailing/ });
  assert.throws(() => readTape(Buffer.concat(frames.filter((_, index) => index !== 3))),
    { code: 'SEQUENCE', message: /gap/ });
  const changed = Buffer.concat([...frames.slice(0, -1), packet(8, 1, 4, 0, 0, 2300, 2)]);
  assert.throws(() => readTape(changed), { code: 'WIRE', message: /count/ });
  const outOfRange = Buffer.concat([...frames.slice(0, -1), packet(8, 1, 4, 0, 0, 500, 1)]);
  assert.throws(() => readTape(outOfRange), { code: 'WIRE', message: /Occurrence/ });
});

test('bytes, logical actor and meaningful fields are independently verified', () => {
  const template = routine()[3];
  const badCrc = Buffer.from(template);
  badCrc[20] ^= 1;
  const wrongVersion = Buffer.from(template);
  wrongVersion[4] = 2;
  assert.throws(() => decodeRecord(badCrc, 11), { code: 'CHECKSUM', message: /11/ });
  assert.throws(() => decodeRecord(wrongVersion, 4), { code: 'WIRE', message: /envelope/ });
  assert.throws(() => decodeRecord(packet(4, 3, 1, 41, 91, 400), 2), { code: 'WIRE', message: /source/ });
  assert.throws(() => decodeRecord(packet(4, 2, 1, 41, 0, 400), 2), { code: 'WIRE', message: /ticket/ });
  assert.throws(() => decodeRecord(packet(4, 2, 1, 41, 91, 120001), 2), { code: 'WIRE', message: /time/ });
  assert.throws(() => decodeRecord(packet(2, 1, 1, 41, 91, 400, 400), 2),
    { code: 'WIRE', message: /expiration/ });
  assert.throws(() => decodeRecord(packet(7, 1, 1, 41, 0, 400, 1), 2), { code: 'WIRE', message: /detail/ });
});

test('corrupt streams do not resume acceptance, and verified streams are bounded', () => {
  const reader = new TapeReader();
  const bad = Buffer.alloc(32);
  assert.throws(() => reader.push(bad), { code: 'WIRE' });
  assert.throws(() => reader.push(routine()[0]), { code: 'WIRE', message: /closed/ });
  assert.throws(() => reader.finish(), { code: 'WIRE', message: /closed/ });
  assert.throws(() => readTape(Buffer.alloc(BYTE_LIMIT + 1)), { code: 'BUDGET' });
  const budgeted = new TapeReader();
  const replay = Buffer.concat(Array(4097).fill(routine()[0]));
  assert.throws(() => budgeted.push(replay), { code: 'BUDGET' });
});

test('delivery profile distinguishes equal clocks, receipt inversions and visit cohorts', () => {
  const records = [
    { frame: 1, actor: 'office', sequence: 1, tick: 10, visit: 1 },
    { frame: 2, actor: 'office', sequence: 2, tick: 30, visit: 2 },
    { frame: 3, actor: 'terminal', sequence: 1, tick: 10, visit: 1 },
    { frame: 4, actor: 'witness', sequence: 1, tick: 20, visit: 1 },
    { frame: 5, actor: 'terminal', sequence: 2, tick: 5, visit: 2 },
  ];
  const report = profileDelivery({ records }, { sampleLimit: 2 });
  const counter = (values) => values.reduce((sum, entry, index) =>
    sum + values.slice(0, index).filter(({ tick }) => tick > entry.tick).length, 0);
  assert.equal(report.overall.earlierOccurrenceAfterLaterPairs, counter(records));
  assert.equal(report.overall.maxPriorLeadMs, 25);
  assert.deepEqual(report.overall.examples.map(({ delayed }) => delayed.frame), [3, 4]);
  assert.equal(report.sources.find(({ actor }) => actor === 'terminal').earlierOccurrenceAfterLaterPairs, 1);
  assert.equal(report.visits[0].earlierOccurrenceAfterLaterPairs, 0);
  assert.equal(report.visits[1].earlierOccurrenceAfterLaterPairs, 1);
  assert.equal(profileDelivery({ records }, { visit: 123 }).overall.records, 0);
  assert.throws(() => profileDelivery({ records }, { sampleLimit: 31 }), { code: 'INPUT' });
});
