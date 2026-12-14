#!/usr/bin/env node
import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { decode, encode } from './scatter.js';

const defaultOutput = join(dirname(fileURLToPath(import.meta.url)), 'encoded');
const usage = `Usage:
  node cli.js hide <input-file> <PNG...> [-o output-folder]
  node cli.js restore <output-file> <PNG...>
  node cli.js decode <PNG-folder-or-files...> -o <output-file>

By default, hide saves images in encoded/ without overwriting existing files.`;

function findInput(path, fallback) {
  if (!isAbsolute(path) && !/[\\/]/.test(path) && !existsSync(path)) {
    return join(fallback, path);
  }
  return path;
}

function requireFile(path, label) {
  if (!statSync(path, { throwIfNoEntry: false })?.isFile()) {
    throw new Error(`${label} not found: ${path}`);
  }
  return path;
}

async function readPassword(confirm) {
  if (!process.stdin.isTTY) {
    const [password, confirmation] = readFileSync(0, 'utf8').split(/\r?\n/);
    if (!password) throw new Error('Enter a password');
    if (confirm && password !== confirmation) throw new Error('Passwords do not match');
    return password;
  }
  const mutedOutput = new Writable({
    write(_chunk, _encoding, callback) { callback(); },
  });
  const input = createInterface({ input: process.stdin, output: mutedOutput, terminal: true });
  const controller = new AbortController();
  input.on('SIGINT', () => {
    process.exitCode = 130;
    controller.abort();
  });
  input.on('close', () => controller.abort());
  async function ask(label) {
    process.stderr.write(label);
    try {
      return await input.question('', { signal: controller.signal });
    } finally {
      process.stderr.write('\n');
    }
  }
  try {
    const password = await ask('Password: ');
    if (!password) throw new Error('Enter a password');
    if (confirm && password !== await ask('Confirm password: ')) {
      throw new Error('Passwords do not match');
    }
    return password;
  } finally {
    input.close();
  }
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      output: { type: 'string', short: 'o' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const [command, ...args] = positionals;
  if (values.help || !command) {
    console.log(usage);
    return;
  }
  if (command === 'hide' || command === 'encode') {
    if (args.length < 2) throw new Error(usage);
    const downloads = join(homedir(), 'Downloads');
    const source = requireFile(findInput(args[0], downloads), 'Input file');
    const carriers = args.slice(1).map((path) => requireFile(findInput(path, downloads), 'Carrier PNG'));
    const saved = encode(source, carriers, values.output ?? defaultOutput, await readPassword(true));
    for (const path of saved) console.log(`Saved: ${path}`);
    return;
  }
  let inputs;
  let output;
  if (command === 'restore' && args.length >= 2 && !values.output) {
    [output, ...inputs] = args;
    inputs = inputs.map((path) => findInput(path, defaultOutput));
  } else if (command === 'decode' && args.length && values.output) {
    inputs = args;
    output = values.output;
  } else {
    throw new Error(usage);
  }
  decode(inputs, output, await readPassword(false));
  console.log(`Saved: ${output}`);
}

try {
  await main();
} catch (error) {
  if (process.exitCode !== 130) console.error(`Error: ${error.message}`);
  process.exitCode ||= 1;
}
