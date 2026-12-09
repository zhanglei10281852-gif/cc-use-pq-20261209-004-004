import { demand } from '../lib/contract.js';
import { decodeRecord, End, MAX_FRAMES, RECORD_SIZE } from './record.js';

export const BYTE_LIMIT = MAX_FRAMES * RECORD_SIZE;

export class TapeReader {
  #buffer = Buffer.alloc(RECORD_SIZE);
  #filled = 0;
  #physical = 0;
  #tracks = new Map();
  #events = [];
  #duplicates = [];
  #ending;
  #done = false;
  #broken = false;

  push(chunk) {
    demand(Buffer.isBuffer(chunk), 'WIRE', 'Binary chunk required');
    demand(!this.#done && !this.#broken, 'WIRE', 'Reader is closed');
    try {
      for (let offset = 0; offset < chunk.length;) {
        demand(!this.#ending, 'WIRE', 'Trailing bytes after end marker');
        const count = Math.min(RECORD_SIZE - this.#filled, chunk.length - offset);
        chunk.copy(this.#buffer, this.#filled, offset, offset + count);
        this.#filled += count;
        offset += count;
        if (this.#filled === RECORD_SIZE) {
          this.#append(Buffer.from(this.#buffer));
          this.#filled = 0;
        }
      }
    } catch (error) {
      this.#broken = true;
      throw error;
    }
  }

  #append(raw) {
    const number = ++this.#physical;
    demand(number <= MAX_FRAMES, 'BUDGET', 'Frame count exceeds evidence budget');
    const event = decodeRecord(raw, number);
    const track = this.#tracks.get(event.actor) ?? new Map();
    if (!this.#tracks.has(event.actor)) this.#tracks.set(event.actor, track);
    const first = track.get(event.sequence);
    if (first) {
      demand(first.raw.equals(raw), 'SEQUENCE', 'Source sequence was reused with different bytes');
      this.#duplicates.push({ frame: number, originalFrame: first.frame, actor: event.actor, sequence: event.sequence });
      return;
    }
    demand(event.sequence === track.size + 1, 'SEQUENCE', 'Source sequence has a gap or regressed');
    track.set(event.sequence, { frame: number, raw });
    if (event.kind === End) this.#ending = event;
    else this.#events.push(event);
  }

  finish() {
    demand(!this.#done && !this.#broken, 'WIRE', 'Reader is closed');
    this.#done = true;
    demand(this.#filled === 0, 'TRUNCATED', 'Partial record at end of evidence');
    demand(this.#ending, 'TRUNCATED', 'Terminal end marker is missing');
    demand(this.#events.every(({ tick }) => tick <= this.#ending.tick), 'WIRE', 'Occurrence time exceeds end marker');
    const opened = new Set(this.#events.filter(({ kind }) => kind === 'open').map(({ visit }) => visit));
    demand(opened.size === this.#ending.detail, 'WIRE', 'Terminal visit count disagrees with observed openings');
    return {
      records: this.#events.slice(),
      duplicates: this.#duplicates.slice(),
      physicalFrames: this.#physical,
      end: this.#ending,
    };
  }
}

export function readTape(bytes) {
  demand(Buffer.isBuffer(bytes) && bytes.length <= BYTE_LIMIT, 'BUDGET', 'Tape exceeds evidence budget');
  const reader = new TapeReader();
  reader.push(bytes);
  return reader.finish();
}
