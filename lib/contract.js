import { createHash } from 'node:crypto';

export class VisitFault extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.name = 'VisitFault';
    this.code = code;
  }
}

export function demand(test, code, message) {
  if (!test) throw new VisitFault(code, message);
}

export function wrap(code, description, error) {
  return error instanceof VisitFault ? error : new VisitFault(code, description + ': ' + error.message, { cause: error });
}

export function int(value, min, max, label, code = 'INPUT') {
  demand(Number.isSafeInteger(value) && value >= min && value <= max, code, 'Invalid ' + label);
  return value;
}

export function key(value) {
  demand(typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(value), 'INPUT', 'Invalid evidence ID');
  return value;
}

export function shape(value, fields, message, code = 'ARCHIVE') {
  demand(value !== null && typeof value === 'object' && !Array.isArray(value),
    code, 'Expected object: ' + message);
  const found = Object.keys(value);
  demand(fields.length === found.length && fields.every((field) => Object.hasOwn(value, field)),
    code, 'Invalid fields: ' + message);
}

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function validHex(value, width, label, code = 'ARCHIVE') {
  demand(typeof value === 'string' && value.length === width && /^[0-9a-f]+$/.test(value),
    code, 'Invalid ' + label);
  return value;
}

function ordered(value) {
  if (Array.isArray(value)) return value.map(ordered);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map((field) => [field, ordered(value[field])]));
  }
  return value;
}

export function canonical(value) {
  return JSON.stringify(ordered(value));
}
