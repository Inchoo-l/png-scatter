import { hmac } from '@noble/hashes/hmac.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { scrypt } from '@noble/hashes/scrypt.js'
import { decode, encode } from 'fast-png'
import { zlibSync } from 'fflate'

const format = 'png-scatter-v2'
const utf8 = new TextEncoder()
const saltDomain = `${format}/salt`
const aad = utf8.encode(format)
const maxFile = 64 * 1024 * 1024
type Bytes = Uint8Array<ArrayBuffer>
const join = (a: Bytes, b: Bytes) => {
  const bytes = new Uint8Array(a.length + b.length)
  bytes.set(a)
  bytes.set(b, a.length)
  return bytes
}

function* positions(key: Bytes, domain: string, count: number) {
  const bitmap = new Uint8Array(Math.ceil(count / 8))
  const range = 1n << 64n,
    span = BigInt(count)
  const limit = range - (range % span)
  // Web mode uses the first carrier (index 0) in the CLI's v2 format.
  const message = join(utf8.encode(`${domain}/positions/`), new Uint8Array(12))
  const counter = new DataView(message.buffer)
  for (let i = 0n; ; i++) {
    counter.setBigUint64(message.length - 8, i)
    const words = new DataView(hmac(sha512, key, message).buffer)
    for (let j = 0; j < 64; j += 8) {
      const word = words.getBigUint64(j)
      if (word >= limit) continue
      const position = Number(word % span)
      const mask = 1 << (position & 7)
      if (bitmap[position >>> 3] & mask) continue
      bitmap[position >>> 3] |= mask
      yield position
    }
  }
}

async function inflate(bytes: ArrayBuffer) {
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate')).getReader()
  const parts: BlobPart[] = []
  let size = 0
  while (true) {
    const { value, done } = await reader.read()
    if (done) return new File(parts, 'restored.bin')
    size += value.byteLength
    if (size > maxFile) {
      await reader.cancel()
      throw new Error('復元サイズが64 MiBを超えます。CLI版を使ってください。')
    }
    parts.push(new Uint8Array(value))
  }
}

async function processImage(file: File, password: string, payload?: File) {
  const raw = await file.arrayBuffer()
  const view = new DataView(raw)
  const info = '8ビットのRGBまたはRGBAの静止PNGを指定してください。'
  if (
    raw.byteLength < 33 ||
    view.getBigUint64(0) !== 0x89504e470d0a1a0an ||
    view.getUint8(24) !== 8 ||
    ![2, 6].includes(view.getUint8(25))
  )
    throw new Error(info)
  const count = view.getUint32(16) * view.getUint32(20) * 3
  const capacity = Math.floor((count - 352) / 8)
  if (capacity <= 16 || count > 60_000_000) throw new Error('画像が小さすぎるか、2,000万画素を超えています。')
  for (let i = 8; i + 12 <= raw.byteLength; i += 12 + view.getUint32(i)) {
    if ([0x6163544c, 0x74524e53].includes(view.getUint32(i + 4))) throw new Error(info)
  }
  const image = decode(raw, { checkCrc: true })
  const { data, width, height, channels } = image
  const compressed = payload ? new Uint8Array(zlibSync(new Uint8Array(await payload.arrayBuffer()))) : null
  if (compressed && compressed.length + 16 > capacity)
    throw new Error('容量が足りません。より大きなPNGを選んでください。')
  const dimensions = new Uint8Array(8)
  const dims = new DataView(dimensions.buffer)
  dims.setUint32(0, width)
  dims.setUint32(4, height)
  const derive = (salt: Bytes, dkLen: number) =>
    new Uint8Array(scrypt(utf8.encode(password), salt, { N: 65536, r: 8, p: 1, dkLen }))
  const saltKey = derive(join(utf8.encode(saltDomain), dimensions), 32)
  const saltStream = positions(saltKey, saltDomain, count)
  const reserved = new Set<number>()
  function transfer(bytes: Bytes, stream: Generator<number>, salt = false) {
    for (let i = 0; i < bytes.length; i++) {
      for (let shift = 7; shift >= 0; shift--) {
        let pos: number
        do {
          pos = stream.next().value
        } while (reserved.has(pos))
        if (salt) reserved.add(pos)
        const offset = channels === 4 ? pos + Math.floor(pos / 3) : pos
        if (payload) data[offset] = (data[offset] & 254) | ((bytes[i] >> shift) & 1)
        else bytes[i] |= (data[offset] & 1) << shift
      }
    }
    return bytes
  }
  const salt = new Uint8Array(16)
  if (payload) crypto.getRandomValues(salt)
  transfer(salt, saltStream, true)
  const keys = derive(salt, 64)
  const stream = positions(keys.slice(32), format, count)
  const key = await crypto.subtle.importKey('raw', keys.slice(0, 32), 'AES-GCM', false, [
    'encrypt',
    'decrypt',
  ])
  const iv = new Uint8Array(12)
  const header = new Uint8Array(12)
  const fields = new DataView(header.buffer)
  const params = { name: 'AES-GCM', iv, additionalData: aad }
  if (compressed) {
    fields.setBigUint64(0, BigInt(compressed.length + 16))
    fields.setUint32(8, 1)
    transfer(new Uint8Array(await crypto.subtle.encrypt(params, key, header)), stream)
    iv[11] = 1
    params.additionalData = join(aad, header)
    transfer(new Uint8Array(await crypto.subtle.encrypt(params, key, compressed)), stream)
    return new File(
      [new Uint8Array(encode({ width, height, data, channels, depth: 8 }))],
      `${file.name.replace(/\.png$/i, '')}-encoded.png`,
      { type: 'image/png' },
    )
  }
  header.set(new Uint8Array(await crypto.subtle.decrypt(params, key, transfer(new Uint8Array(28), stream))))
  const length = Number(fields.getBigUint64(0))
  if (fields.getUint32(8) !== 1) throw new Error('複数画像に分散したファイルはCLI版で復元してください。')
  if (length <= 16 || length > capacity) throw new Error('埋め込みデータが破損しています。')
  iv[11] = 1
  params.additionalData = join(aad, header)
  return inflate(await crypto.subtle.decrypt(params, key, transfer(new Uint8Array(length), stream)))
}

self.onmessage = async ({ data }) => {
  try {
    self.postMessage({ file: await processImage(data.image, data.password, data.payload) })
  } catch (error) {
    self.postMessage({
      error:
        error instanceof DOMException
          ? 'パスワードが違うか、埋め込みデータが破損しています。'
          : error instanceof Error
            ? error.message
            : 'PNGを処理できませんでした。',
    })
  }
}
