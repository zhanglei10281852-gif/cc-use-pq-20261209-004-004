import { execFile } from 'node:child_process';
import { access, chmod, mkdtemp, open, realpath, rm, stat } from 'node:fs/promises';
import { constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { demand, sha256, validHex, wrap } from '../lib/contract.js';

const cwd = fileURLToPath(new URL('../fixtures/native/', import.meta.url)).replace(/\/$/, '');
const exec = promisify(execFile);
const gcc = '/usr/bin/gcc';
const readelf = '/usr/bin/readelf';
const maxImageSize = 1_048_576;

async function tool(binary, args) {
  try {
    const { stdout } = await exec(binary, args, {
      cwd,
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'C', SOURCE_DATE_EPOCH: '0' },
      timeout: 10_000,
      maxBuffer: 262_144,
    });
    return stdout.trim();
  } catch (error) {
    throw wrap('BUILD', binary + ' failed', error);
  }
}

export async function fingerprint(path) {
  const file = await open(path, constants.O_NOFOLLOW | constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const first = await file.stat({ bigint: true });
    demand(first.isFile() && first.size >= 64n && first.size <= BigInt(maxImageSize),
      'BUILD', 'Unexpected commissioned executable size');
    const bytes = await file.readFile();
    const last = await file.stat({ bigint: true });
    demand(last.size === BigInt(bytes.length) && first.size === last.size && first.ctimeNs === last.ctimeNs,
      'BUILD', 'Executable changed during fingerprinting');
    demand(bytes.subarray(0, 7).equals(Buffer.from([0x7f, 69, 76, 70, 2, 1, 1])) &&
      bytes.readUInt16LE(16) === 3 && bytes.readUInt16LE(18) === 62,
    'BUILD', 'Expected little-endian x86-64 ELF PIE');
    const position = bytes.readBigUInt64LE(32);
    const width = bytes.readUInt16LE(54);
    const count = bytes.readUInt16LE(56);
    demand(position >= 64n && width === 56 && count > 0 &&
      position + BigInt(width * count) <= BigInt(bytes.length),
    'BUILD', 'Invalid ELF program headers');
    const notes = [];
    for (let i = 0; i < count; i++) {
      const offset = Number(position) + i * width;
      if (bytes.readUInt32LE(offset) !== 4) continue;
      const firstNote = bytes.readBigUInt64LE(offset + 8);
      const noteSize = bytes.readBigUInt64LE(offset + 32);
      demand(firstNote + noteSize <= BigInt(bytes.length), 'BUILD', 'ELF notes exceed executable bounds');
      notes.push(...buildNotes(bytes.subarray(Number(firstNote), Number(firstNote + noteSize))));
    }
    const identities = [...new Set(notes)];
    demand(identities.length === 1, 'BUILD', 'Expected exactly one GNU build ID');
    return { path, sha256: sha256(bytes), buildId: identities[0], stat: last };
  } finally {
    await file.close();
  }
}

function buildNotes(data) {
  const identities = [];
  for (let start = 0; start < data.length;) {
    demand(data.length - start >= 12, 'BUILD', 'Incomplete ELF note header');
    const nameSize = data.readUInt32LE(start);
    const payloadSize = data.readUInt32LE(start + 4);
    const kind = data.readUInt32LE(start + 8);
    const nameStart = start + 12;
    const payload = nameStart + Math.ceil(nameSize / 4) * 4;
    const end = payload + Math.ceil(payloadSize / 4) * 4;
    demand(end <= data.length, 'BUILD', 'Incomplete ELF note payload');
    if (kind === 3 && nameSize === 4 && data.toString('latin1', nameStart, nameStart + 4) === 'GNU\0') {
      identities.push(validHex(data.toString('hex', payload, payload + payloadSize), 40, 'GNU build ID', 'BUILD'));
    }
    start = end;
  }
  return identities;
}

export async function confirmArtifact(artifact) {
  const output = await tool(readelf, ['--wide', '--notes', artifact.path]);
  const buildIds = [...new Set([...output.matchAll(/Build ID:\s+([a-f0-9]+)/g)].map((match) => match[1]))];
  demand(buildIds.length === 1 && buildIds[0] === artifact.buildId, 'BUILD', 'Binutils identifies a different artifact');
  const symbols = await tool(readelf, ['--wide', '--syms', artifact.path]);
  demand(/\bFUNC\s+LOCAL\s+DEFAULT\s+\d+\s+emit_wire(?:\.constprop\.\d+)?$/m.test(symbols),
    'BUILD', 'Synthetic emission probe symbol not found');
  return { algorithm: 'sha256', digest: artifact.sha256, gnuBuildId: artifact.buildId };
}

export async function sameArtifact(artifact) {
  const current = await stat(artifact.path, { bigint: true });
  demand(current.ino === artifact.stat.ino && current.dev === artifact.stat.dev &&
    current.ctimeNs === artifact.stat.ctimeNs, 'CAPTURE', 'Commissioned executable changed during collection');
}

export async function withTerminal(fn) {
  demand(process.platform === 'linux' && process.arch === 'x64', 'BUILD', 'Linux x86-64 is required');
  await access(gcc, constants.X_OK);
  const version = await tool(gcc, ['-dumpfullversion']);
  demand(version === '12.2.0', 'BUILD', 'Expected GCC 12.2.0, found ' + version);
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'visit-native-'));
  try {
    const path = join(directory, 'terminal');
    await tool(gcc, ['-std=c11', '-g', '-O2', '-Wall', '-Wextra', '-Werror', '-fPIE', '-pie',
      '-fdebug-prefix-map=' + cwd + '=fixture', '-Wl,--build-id=sha1', 'visit-terminal.c', '-o', path]);
    await chmod(path, 0o500);
    const artifact = await fingerprint(path);
    return await fn({ directory, artifact });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const verified = await withTerminal(({ artifact }) => confirmArtifact(artifact));
    process.stdout.write(JSON.stringify(verified) + '\n');
  } catch (error) {
    process.stderr.write(error.message + '\n');
    process.exitCode = 1;
  }
}
