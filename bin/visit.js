import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { open } from 'node:fs/promises';
import { qualify } from '../ledger/qualification.js';
import { Cabinet } from '../ledger/cabinet.js';
import { contrastEvidence } from '../ledger/contrast.js';
import { prepareEvidence } from '../ledger/envelope.js';
import { encodeCredential, issueCredential } from '../ledger/credential.js';
import { DisclosureRegister } from '../ledger/disclosure.js';
import { demand, key, VisitFault } from '../lib/contract.js';
import { confirmArtifact, withTerminal } from '../native/artifact.js';
import { runTerminal, validateSituation } from '../native/collection.js';
import { deliveryBreakdown, explainFrame } from '../review/proofs.js';
import { compareDelivery } from '../review/lineage.js';
import { profileDelivery } from '../wire/delivery.js';
import { extractFrames } from '../wire/extract.js';
import { inspectTape } from '../review/inspect.js';

const commands = {
  collect: { required: ['cabinet', 'id', 'situation'], optional: [] },
  review: { required: ['cabinet', 'id'], optional: [] },
  tape: { required: ['cabinet', 'id'], optional: ['visit', 'limit'] },
  list: { required: ['cabinet'], optional: ['after', 'limit'] },
  compare: { required: ['cabinet', 'a', 'b'], optional: [] },
  reproduce: { required: ['cabinet', 'id'], optional: [] },
  artifact: { required: [], optional: [] },
  frame: { required: ['cabinet', 'id', 'number'], optional: [] },
  sources: { required: ['cabinet', 'id'], optional: ['visit'] },
  qualify: { required: ['cabinet', 'anchor'], optional: ['cap'] },
  extract: { required: ['cabinet', 'id', 'first'], optional: ['last'] },
  timing: { required: ['cabinet', 'id'], optional: ['visit', 'examples'] },
  disclose: { required: ['cabinet', 'id', 'visit', 'out'], optional: [] },
  disclosures: { required: ['cabinet'], optional: ['id'] },
};

function option(value, label) {
  if (value === undefined) return;
  demand(/^\d{1,10}$/.test(value), 'INPUT', 'Invalid --' + label);
  return Number(value);
}

function argumentsFor(args) {
  const [name, ...rest] = args;
  demand(Object.hasOwn(commands, name), 'INPUT', 'Unknown or missing command');
  const { required, optional } = commands[name];
  const options = Object.fromEntries([...required, ...optional].map((param) => [param, { type: 'string' }]));
  const { values, tokens } = parseArgs({ args: rest, options, strict: true, tokens: true });
  demand(new Set(tokens.map(({ name }) => name)).size === tokens.length, 'INPUT', 'Duplicate option');
  for (const field of required) demand(values[field]?.trim(), 'INPUT', 'Required option --' + field);
  return { name, values };
}

async function collect(cabinet, { id, situation }) {
  key(id);
  validateSituation(situation);
  try {
    await cabinet.get(id);
    demand(false, 'CONFLICT', 'Evidence ID is already occupied: ' + id);
  } catch (error) {
    if (error.code !== 'NOT_FOUND') throw error;
  }
  return withTerminal(async (workspace) => {
    const run = await runTerminal(workspace, situation);
    const body = prepareEvidence({ id, situation, artifact: workspace.artifact, run });
    await cabinet.put(body);
    return { id, origin: body.origin, capture: body.capture, review: body.review };
  });
}

async function reproduce(body, tape) {
  return withTerminal(async (workspace) => {
    const { artifact } = workspace;
    if (artifact.sha256 !== body.origin.elfSha256 || artifact.buildId !== body.origin.buildId) {
      return { id: body.id, result: 'different-executable',
        recordedBuild: body.origin.buildId, currentBuild: artifact.buildId };
    }
    const run = await runTerminal(workspace, body.situation);
    const current = prepareEvidence({ id: 'reproduction', situation: body.situation, artifact, run });
    const comparison = contrastEvidence(body.id === current.id ? { ...body, id: 'original' } : body, current);
    return { id: body.id, result: comparison.comparison, rawMatch: comparison.rawMatch,
      reports: comparison.reports, delivery: compareDelivery(tape, run.tape), originalTapeSha256: body.tapeSha256, replayTapeSha256: current.tapeSha256 };
  });
}

export async function dispatch(args) {
  const { name, values } = argumentsFor(args);
  if (name === 'artifact') return withTerminal(({ artifact }) => confirmArtifact(artifact));
  const cabinet = new Cabinet(values.cabinet);
  if (name === 'collect') return collect(cabinet, values);
  if (name === 'list') return cabinet.list({ after: values.after, limit: option(values.limit, 'limit') });
  if (name === 'compare') {
    const [a, b] = await Promise.all([cabinet.get(values.a), cabinet.get(values.b)]);
    const result = contrastEvidence(a.body, b.body);
    if (result.comparison === 'different-provenance') return result;
    return { ...result, delivery: compareDelivery(a.tape, b.tape) };
  }
  if (name === 'qualify') return qualify(cabinet, values.anchor, { maxRecords: option(values.cap, 'cap') });
  if (name === 'disclosures') {
    const register = new DisclosureRegister(cabinet.path);
    const ledger = await register.list();
    if (!values.id) return ledger;
    key(values.id);
    return { items: ledger.items.filter((entry) => entry.caseId === values.id) };
  }
  const { body, tape } = await cabinet.get(values.id);
  if (name === 'disclose') {
    const visit = option(values.visit, 'visit');
    const envelope = issueCredential(body, tape, visit);
    const text = encodeCredential(envelope);
    const target = resolve(values.out);
    let handle;
    try {
      handle = await open(target, 'wx', 0o600);
    } catch (error) {
      if (error.code === 'EEXIST') throw new VisitFault('CONFLICT', 'Credential output already exists: ' + target);
      throw error;
    }
    try {
      await handle.writeFile(text, { encoding: 'utf8' });
      await handle.sync();
    } finally {
      await handle.close();
    }
    const entry = await new DisclosureRegister(cabinet.path).record({
      caseId: body.id,
      visit,
      issuedAt: envelope.credential.subject.issuedAt,
      tapeSha256: envelope.credential.anchors.tapeSha256,
      merkleRoot: envelope.credential.anchors.merkleRoot,
      result: envelope.credential.claim.result,
      frameCount: envelope.credential.coverage.frameCount,
      credentialDigest: envelope.digest,
    });
    return {
      credentialId: entry.credentialId,
      output: target,
      caseId: body.id,
      visit,
      result: envelope.credential.claim.result,
      frames: envelope.credential.coverage.frameCount,
      credentialDigest: envelope.digest,
      tapeSha256: envelope.credential.anchors.tapeSha256,
      merkleRoot: envelope.credential.anchors.merkleRoot,
    };
  }
  if (name === 'frame') return explainFrame(body, tape, option(values.number, 'number'));
  if (name === 'sources') return deliveryBreakdown(body, tape, { visit: option(values.visit, 'visit') });
  if (name === 'tape') return inspectTape(tape, body.review, {
    visit: option(values.visit, 'visit'), limit: option(values.limit, 'limit'),
  });
  if (name === 'timing') return profileDelivery(tape, {
    visit: option(values.visit, 'visit'), sampleLimit: option(values.examples, 'examples'),
  });
  if (name === 'extract') return extractFrames(body, tape, {
    first: option(values.first, 'first'), last: option(values.last, 'last'),
  });
  if (name === 'reproduce') return reproduce(body, tape);
  return body;
}

function exitCode(error) {
  if (error.code?.startsWith('ERR_PARSE_ARGS') || error.code === 'INPUT') return 64;
  if (error.code === 'NOT_FOUND') return 66;
  if (error.code === 'CONFLICT') return 73;
  return 1;
}

const help = [
  'visit-witness',
  'collect   --cabinet DIR --id ID --situation routine|revoked|unconfirmed|late|parallel',
  'review    --cabinet DIR --id ID',
  'tape      --cabinet DIR --id ID [--visit N] [--limit N]',
  'list      --cabinet DIR [--after ID] [--limit N]',
  'compare   --cabinet DIR --a ID --b ID',
  'reproduce --cabinet DIR --id ID',
  'frame     --cabinet DIR --id ID --number N',
  'sources   --cabinet DIR --id ID [--visit N]',
  'qualify   --cabinet DIR --anchor ID [--cap N]',
  'extract   --cabinet DIR --id ID --first N [--last N]',
  'timing    --cabinet DIR --id ID [--visit N] [--examples N]',
  'disclose  --cabinet DIR --id ID --visit N --out FILE',
  'disclosures --cabinet DIR [--id ID]',
  'artifact',
].join('\n');

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2);
  try {
    const result = args.length === 1 && args[0] === '--help' ? help : JSON.stringify(await dispatch(args));
    process.stdout.write(result + '\n');
  } catch (error) {
    process.stderr.write(JSON.stringify({ code: error.code ?? 'ERROR', message: error.message }) + '\n');
    process.exitCode = exitCode(error);
  }
}
