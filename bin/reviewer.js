import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { verifyCredential } from '../ledger/credential.js';

// Standalone entry for the external reviewer. The only argument is the
// credential material handed over by the organization. This binary never
// opens a cabinet, never runs the native terminal and never reads another
// case, so its normal output cannot disclose another family's identifiers.
async function main(args) {
  const { values, tokens } = parseArgs({
    args,
    options: { material: { type: 'string' } },
    strict: true,
    tokens: true,
  });
  if (tokens.length !== 1 || !values.material?.trim()) {
    throw Object.assign(new Error('Usage: reviewer --material FILE'), { code: 'INPUT' });
  }
  const text = await readFile(resolve(values.material), 'utf8');
  return verifyCredential(text);
}

const help = 'reviewer --material CREDENTIAL_FILE';

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2);
  try {
    const result = args.length === 1 && args[0] === '--help' ? help : JSON.stringify(await main(args));
    process.stdout.write(result + '\n');
  } catch (error) {
    process.stderr.write(JSON.stringify({ code: error.code ?? 'CREDENTIAL', message: error.message }) + '\n');
    process.exitCode = error.code === 'INPUT' ? 64 : 65;
  }
}

export { main as reviewMaterial };
