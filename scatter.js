import {
  createCipheriv, createDecipheriv, createHmac, randomBytes, randomInt, scryptSync,
} from 'node:crypto';
import {
  closeSync, existsSync, lstatSync, linkSync, mkdirSync, mkdtempSync, openSync,
  readFileSync, readSync, readdirSync, rmdirSync, rmSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, extname, join } from 'node:path';
import { deflateSync, inflateSync } from 'node:zlib';
import { PNG } from 'pngjs';
import { caseFold } from 'unicode-case-folding';

const FORMAT = 'png-scatter-v2';
const LEGACY = 'png-scatter-v1';
const SIGNATURE = Buffer.from('89504e470d0a1a0a', 'hex');
const SALT_BYTES = 16;
const TAG_BYTES = 16;
const HEADER_BYTES = 12 + TAG_BYTES;
const OVERHEAD_BITS = (SALT_BYTES + HEADER_BYTES) * 8;
const MAX_NOISE_BYTES = 256;
const UINT64_RANGE = 1n << 64n;

export class AuthenticationError extends Error {}

function passwordKey(password, salt, length) {
  return scryptSync(password, salt, length, { N: 2 ** 16, r: 8, p: 1, maxmem: 128 * 1024 ** 2 });
}

function seal(key, purpose, aad, data) {
  const nonce = Buffer.alloc(12);
  nonce[11] = purpose;
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
}

function unseal(key, purpose, aad, data) {
  const nonce = Buffer.alloc(12);
  nonce[11] = purpose;
  const cipher = createDecipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  cipher.setAuthTag(data.subarray(-TAG_BYTES));
  const plaintext = cipher.update(data.subarray(0, -TAG_BYTES));
  try {
    return Buffer.concat([plaintext, cipher.final()]);
  } catch {
    throw new AuthenticationError('Wrong password or modified PNG');
  }
}

function pngHeader(path) {
  const fd = openSync(path, 'r');
  const header = Buffer.alloc(26);
  let count;
  try {
    count = readSync(fd, header, 0, header.length, 0);
  } finally {
    closeSync(fd);
  }
  if (count !== header.length || !header.subarray(0, 8).equals(SIGNATURE)
      || header.toString('ascii', 12, 16) !== 'IHDR'
      || header[24] !== 8 || ![2, 6].includes(header[25])) {
    throw new Error(`An 8-bit RGB or RGBA PNG is required: ${path}`);
  }
  const width = header.readUInt32BE(16);
  const height = header.readUInt32BE(20);
  if (!width || !height || width * height > 100_000_000) {
    throw new Error(`PNG dimensions are outside the supported range: ${path}`);
  }
  return { width, height, colorType: header[25] };
}

function readImage(path, expected) {
  const raw = readFileSync(path);
  for (let offset = 8; offset + 12 <= raw.length;) {
    const length = raw.readUInt32BE(offset);
    const type = raw.toString('ascii', offset + 4, offset + 8);
    if (type === 'acTL' || type === 'tRNS') {
      throw new Error(`Animated PNGs and PNGs with a transparency color are unsupported: ${path}`);
    }
    offset += length + 12;
    if (type === 'IEND') break;
  }
  const image = PNG.sync.read(raw);
  if (image.width !== expected.width || image.height !== expected.height
      || image.colorType !== expected.colorType || image.depth !== 8) {
    throw new Error(`PNG format changed during processing: ${path}`);
  }
  return image;
}

function compareNames(a, b) {
  return Buffer.compare(Buffer.from(a), Buffer.from(b));
}

function carrierLayout(carriers, format) {
  if (!carriers.length) throw new Error('No PNG images supplied');
  const layout = carriers.map(({ path, name }) => {
    const header = pngHeader(path);
    return { path, name, header, bits: header.width * header.height * 3 };
  });
  if (format === FORMAT) {
    layout.sort((a, b) => Number(a.bits < OVERHEAD_BITS) - Number(b.bits < OVERHEAD_BITS)
      || compareNames(caseFold(a.name), caseFold(b.name)) || compareNames(a.name, b.name));
  }
  if (layout[0].bits < OVERHEAD_BITS) {
    throw new Error('The first PNG is too small to hold the header');
  }
  layout[0].bits -= OVERHEAD_BITS;
  return layout;
}

function* positions(key, index, start, end, domain) {
  const count = end - start;
  if (!count) return;
  const span = BigInt(count);
  const limit = UINT64_RANGE - UINT64_RANGE % span;
  const used = Buffer.alloc(Math.ceil(count / 8));
  const label = Buffer.from(`${domain}/positions/`);
  const seed = Buffer.alloc(label.length + 12);
  label.copy(seed);
  seed.writeUInt32BE(index, label.length);

  let emitted = 0;
  for (let counter = 0n; emitted < count; counter += 1n) {
    seed.writeBigUInt64BE(counter, label.length + 4);
    const block = createHmac('sha512', key).update(seed).digest();
    for (let offset = 0; offset < block.length; offset += 8) {
      const word = block.readBigUInt64BE(offset);
      if (word >= limit) continue;
      const position = Number(word % span);
      const byte = position >>> 3;
      const mask = 1 << (position & 7);
      if (used[byte] & mask) continue;
      used[byte] |= mask;
      emitted++;
      yield start + position;
      if (emitted === count) return;
    }
  }
}

function firstSaltSlots(image, password, format) {
  if (format === LEGACY) return Array.from({ length: SALT_BYTES * 8 }, (_, i) => i);
  const domain = `${FORMAT}/salt`;
  const dimensions = Buffer.alloc(8);
  dimensions.writeUInt32BE(image.width, 0);
  dimensions.writeUInt32BE(image.height, 4);
  const key = passwordKey(password, Buffer.concat([Buffer.from(domain), dimensions]), 32);
  const slots = positions(key, 0, 0, image.width * image.height * 3, domain);
  return Array.from({ length: SALT_BYTES * 8 }, () => slots.next().value);
}

function* imageOffsets(image, key, index, format, saltSlots = []) {
  const start = index === 0 && format === LEGACY ? SALT_BYTES * 8 : 0;
  const reserved = new Set(saltSlots);
  for (const slot of positions(key, index, start, image.width * image.height * 3, format)) {
    if (!reserved.has(slot)) yield slot + Math.floor(slot / 3);
  }
}

function saltOffsets(saltSlots) {
  return saltSlots.map((slot) => slot + Math.floor(slot / 3)).values();
}

function embed(pixels, offsets, data) {
  for (const value of data) {
    for (let shift = 7; shift >= 0; shift--) {
      const offset = offsets.next().value;
      pixels[offset] = (pixels[offset] & 254) | ((value >> shift) & 1);
    }
  }
}

function extract(pixels, offsets, length) {
  const data = Buffer.alloc(length);
  for (let i = 0; i < length; i++) {
    for (let bit = 0; bit < 8; bit++) {
      data[i] = (data[i] << 1) | (pixels[offsets.next().value] & 1);
    }
  }
  return data;
}

function balancedNoise(length) {
  const result = Buffer.alloc(length);
  const slots = Array.from({ length: length * 8 }, (_, i) => i);
  for (let i = 0; i < length * 4; i++) {
    const picked = randomInt(i, slots.length);
    const bit = slots[picked];
    slots[picked] = slots[i];
    result[bit >>> 3] |= 1 << (bit & 7);
  }
  return result;
}

function chunkSizes(layout, length) {
  const capacities = layout.map(({ bits }) => Math.floor(bits / 8));
  const total = capacities.reduce((sum, capacity) => sum + capacity, 0);
  if (length > total) {
    throw new Error(`Insufficient PNG capacity: need ${length} bytes but only ${total} are available`);
  }
  let assigned = 0;
  let capacitySoFar = 0n;
  return capacities.map((capacity) => {
    capacitySoFar += BigInt(capacity);
    const throughHere = Number(BigInt(length) * capacitySoFar / BigInt(total));
    const size = throughHere - assigned;
    assigned = throughHere;
    return size;
  });
}

function namedCarriers(paths, output) {
  const names = new Set(existsSync(output) ? readdirSync(output).map(caseFold) : []);
  return paths.map((path) => {
    const stem = basename(path, extname(path));
    let name = `${stem}.png`;
    for (let i = 2; names.has(caseFold(name)); i++) name = `${stem} (${i}).png`;
    names.add(caseFold(name));
    return { path, name };
  });
}

function publishImages(staging, output, names) {
  const published = [];
  let created = false;
  try {
    try {
      mkdirSync(output);
      created = true;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
    for (const name of names) {
      const destination = join(output, name);
      linkSync(join(staging, name), destination);
      published.push(destination);
    }
  } catch (error) {
    for (const destination of published) unlinkSync(destination);
    if (created) {
      try {
        rmdirSync(output);
      } catch (cleanupError) {
        if (cleanupError.code !== 'ENOTEMPTY') throw cleanupError;
      }
    }
    throw error;
  }
  return published;
}

export function encode(source, paths, output, password) {
  const layout = carrierLayout(namedCarriers(paths, output), FORMAT);
  const compressed = deflateSync(readFileSync(source));
  const sizes = chunkSizes(layout, compressed.length + TAG_BYTES);
  const salt = randomBytes(SALT_BYTES);
  const keys = passwordKey(password, salt, 64);
  const key = keys.subarray(0, 32);
  const positionKey = keys.subarray(32);
  const header = Buffer.alloc(12);
  header.writeBigUInt64BE(BigInt(compressed.length + TAG_BYTES));
  header.writeUInt32BE(layout.length, 8);
  const encryptedHeader = seal(key, 0, Buffer.from(FORMAT), header);
  const ciphertext = seal(key, 1, Buffer.concat([Buffer.from(FORMAT), header]), compressed);
  const staging = mkdtempSync(join(dirname(output), '.png-scatter-'));
  let cursor = 0;
  try {
    for (const [index, carrier] of layout.entries()) {
      const image = readImage(carrier.path, carrier.header);
      const saltSlots = index === 0 ? firstSaltSlots(image, password, FORMAT) : [];
      const offsets = imageOffsets(image, positionKey, index, FORMAT, saltSlots);
      if (index === 0) {
        embed(image.data, saltOffsets(saltSlots), salt);
        embed(image.data, offsets, encryptedHeader);
      }
      const size = sizes[index];
      embed(image.data, offsets, ciphertext.subarray(cursor, cursor + size));
      cursor += size;
      const noiseSize = Math.min(MAX_NOISE_BYTES, size, Math.floor(carrier.bits / 8) - size);
      embed(image.data, offsets, balancedNoise(noiseSize));
      writeFileSync(join(staging, carrier.name), PNG.sync.write(image, {
        colorType: carrier.header.colorType, inputColorType: 6,
      }));
    }
    return publishImages(staging, output, layout.map(({ name }) => name));
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

function recover(paths, password, format) {
  const layout = carrierLayout(paths.map((path) => ({ path, name: basename(path) })), format);
  const first = readImage(layout[0].path, layout[0].header);
  const saltSlots = firstSaltSlots(first, password, format);
  const salt = extract(first.data, saltOffsets(saltSlots), SALT_BYTES);
  const keys = passwordKey(password, salt, 64);
  const key = keys.subarray(0, 32);
  const positionKey = keys.subarray(32);
  const offsets = imageOffsets(first, positionKey, 0, format, saltSlots);
  const domain = Buffer.from(format);
  const header = unseal(key, 0, domain, extract(first.data, offsets, HEADER_BYTES));
  const length = Number(header.readBigUInt64BE());
  if (!Number.isSafeInteger(length) || length <= TAG_BYTES || header.readUInt32BE(8) !== layout.length) {
    throw new Error('PNG count or ciphertext length does not match. Supply only the PNGs saved during the same run');
  }
  const sizes = chunkSizes(layout, length);
  const chunks = [extract(first.data, offsets, sizes[0])];
  for (let index = 1; index < layout.length; index++) {
    const carrier = layout[index];
    const image = readImage(carrier.path, carrier.header);
    chunks.push(extract(image.data, imageOffsets(image, positionKey, index, format), sizes[index]));
  }
  return inflateSync(unseal(key, 1, Buffer.concat([domain, header]), Buffer.concat(chunks, length)));
}

export function decode(inputs, output, password) {
  if (existsSync(output)) throw new Error(`Output file already exists: ${output}`);
  let paths = inputs;
  if (paths.length === 1 && lstatSync(paths[0]).isDirectory()) {
    paths = readdirSync(paths[0], { withFileTypes: true })
      .filter((entry) => entry.isFile() && extname(entry.name).toLowerCase() === '.png')
      .map((entry) => join(paths[0], entry.name));
  }
  if (!paths.length) throw new Error('No PNGs found to restore from');
  const ordered = [...paths].sort((a, b) => compareNames(basename(a), basename(b)));
  let data;
  if (ordered.every((path, index) => basename(path) === `part-${String(index + 1).padStart(10, '0')}.png`)) {
    try {
      data = recover(ordered, password, LEGACY);
    } catch (error) {
      if (!(error instanceof AuthenticationError)) throw error;
    }
  }
  data ??= recover(paths, password, FORMAT);
  const staging = mkdtempSync(join(dirname(output), '.png-scatter-'));
  try {
    const stagedFile = join(staging, 'decoded');
    writeFileSync(stagedFile, data);
    linkSync(stagedFile, output);
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}
