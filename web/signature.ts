import * as asn from 'asn1js'

const format = 'png-scatter-image-signature-v1'
const utf8 = new TextEncoder()
const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b), (n) => n.toString(16).padStart(2, '0')).join('')
const digest = async (bytes: ArrayBuffer) => hex(await crypto.subtle.digest('SHA-256', bytes))
const der = (value: string) =>
  Uint8Array.from(atob(value.replace(/-----[^-]+-----|\s/g, '')), (c) => c.charCodeAt(0))
function pem(label: string, data: ArrayBuffer) {
  const encoded = btoa(String.fromCharCode(...new Uint8Array(data)))
  return `-----BEGIN ${label}-----\n${encoded.match(/.{1,64}/g)!.join('\n')}\n-----END ${label}-----\n`
}

// Match Python json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True).
function canonical(author: string, sha256: string) {
  return utf8.encode(
    JSON.stringify({ author, format, sha256 }).replace(
      /[\u007f-\uffff]/g,
      (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
    ),
  )
}

export async function verify(image: File, signature: File, publicKey: File) {
  const text = await signature.text()
  const record = JSON.parse(text)
  const { author, sha256, signature: sig } = record
  // Only flat string fields are valid. Reject duplicate names before trusting JSON.parse.
  const keys = text.match(/"(?:[^"\\]|\\.)*"\s*:/g)
  if (
    keys?.length !== 4 ||
    Object.keys(record).length !== 4 ||
    record.format !== format ||
    typeof author !== 'string' ||
    !author.trim() ||
    typeof sha256 !== 'string' ||
    !/^[a-f0-9]{64}$/.test(sha256) ||
    typeof sig !== 'string' ||
    !/^[a-f0-9]{128}$/.test(sig)
  )
    throw new Error('PNG Scatterの署名ファイルを指定してください。')
  const key = await crypto.subtle.importKey('spki', der(await publicKey.text()), 'Ed25519', true, ['verify'])
  const bytes = Uint8Array.from(sig.match(/../g)!, (s) => parseInt(s, 16))
  if (!(await crypto.subtle.verify('Ed25519', key, bytes, canonical(author, sha256))))
    throw new Error('署名が一致しません。公開鍵と署名ファイルを確認してください。')
  if (sha256 !== (await digest(await image.arrayBuffer())))
    throw new Error('画像が署名時のファイルと一致しません。')
  return { author, fingerprint: await digest(await crypto.subtle.exportKey('raw', key)) }
}

// Encrypted PKCS#8: PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC.
const pbes2 = '1.2.840.113549.1.5.13',
  pbkdf2 = '1.2.840.113549.1.5.12'
const sha256Prf = '1.2.840.113549.2.9',
  aes = '2.16.840.1.101.3.4.1.42'
const seq = (...value: asn.BaseBlock[]) => new asn.Sequence({ value })
const oid = (value: string) => new asn.ObjectIdentifier({ value })
const octets = (valueHex: ArrayBuffer) => new asn.OctetString({ valueHex })

async function wrappingKey(password: string, salt: ArrayBuffer, iterations: number) {
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 5_000_000)
    throw new Error('鍵の反復回数が対応範囲外です。')
  const material = await crypto.subtle.importKey('raw', utf8.encode(password), 'PBKDF2', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-CBC', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

export async function generate(password: string) {
  const pair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair
  const salt = crypto.getRandomValues(new Uint8Array(16)),
    iv = crypto.getRandomValues(new Uint8Array(16))
  const iterations = 600000
  const key = await wrappingKey(password, salt.buffer, iterations)
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-CBC', iv },
    key,
    await crypto.subtle.exportKey('pkcs8', pair.privateKey),
  )
  const kdf = seq(
    oid(pbkdf2),
    seq(octets(salt.buffer), new asn.Integer({ value: iterations }), seq(oid(sha256Prf), new asn.Null())),
  )
  const wrapped = seq(seq(oid(pbes2), seq(kdf, seq(oid(aes), octets(iv.buffer)))), octets(encrypted))
  return [
    new File([pem('ENCRYPTED PRIVATE KEY', wrapped.toBER(false))], 'artist.private.pem'),
    new File([pem('PUBLIC KEY', await crypto.subtle.exportKey('spki', pair.publicKey))], 'artist.public.pem'),
  ]
}

async function unlock(input: File, password: string) {
  const list = (node: asn.BaseBlock) => (node as asn.Sequence).valueBlock.value
  const id = (node: asn.BaseBlock) => (node as asn.ObjectIdentifier).valueBlock.toString()
  const data = (node: asn.BaseBlock) => (node as asn.OctetString).getValue()
  try {
    const [scheme, payload] = list(asn.fromBER(der(await input.text())).result)
    const [algorithm, params] = list(scheme)
    const [kdf, enc] = list(params)
    const [salt, rounds, ...rest] = list(list(kdf)[1])
    if (
      id(algorithm) !== pbes2 ||
      id(list(kdf)[0]) !== pbkdf2 ||
      id(list(enc)[0]) !== aes ||
      id(list(rest.at(-1)!)[0]) !== sha256Prf
    )
      throw new Error()
    const key = await wrappingKey(password, data(salt), (rounds as asn.Integer).valueBlock.valueDec)
    const plain = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: data(list(enc)[1]) }, key, data(payload))
    return await crypto.subtle.importKey('pkcs8', plain, 'Ed25519', false, ['sign'])
  } catch {
    throw new Error('秘密鍵を開けません。暗号化されたEd25519のPEMとパスワードを確認してください。')
  }
}

export async function sign(image: File, keyFile: File, password: string, author: string) {
  const key = await unlock(keyFile, password)
  const sha256 = await digest(await image.arrayBuffer())
  const signature = hex(await crypto.subtle.sign('Ed25519', key, canonical(author, sha256)))
  return new File([JSON.stringify({ format, author, sha256, signature }, null, 2)], image.name + '.sig.json')
}
