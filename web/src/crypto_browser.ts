export interface BrowserEncryptedPayload {
  algorithm: 'AES-256-GCM' | 'ChaCha20-Poly1305';
  ciphertext: string;
  iv: string;
  tag: string;
}

export interface BrowserEnvelopePackage {
  version: '1.0';
  keyId: string;
  encryptedDEK: string;
  payload: BrowserEncryptedPayload;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function zeroizeUint8(buf: Uint8Array): void {
  buf.fill(0);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function aesGcmEncrypt(
  plaintext: string,
  keyBytes: Uint8Array,
  aadText?: string
): Promise<BrowserEncryptedPayload> {
  if (keyBytes.length !== 32) {
    throw new Error('AES-256-GCM requires a 32-byte (64 hex char) key');
  }
  const iv = randomBytes(12);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );

  const params: AesGcmParams = {
    name: 'AES-GCM',
    iv: toArrayBuffer(iv),
    tagLength: 128
  };
  if (aadText && aadText.length > 0) {
    params.additionalData = toArrayBuffer(encoder.encode(aadText));
  }

  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(params, cryptoKey, toArrayBuffer(encoder.encode(plaintext)))
  );
  const ct = encrypted.slice(0, encrypted.length - 16);
  const tag = encrypted.slice(encrypted.length - 16);

  return {
    algorithm: 'AES-256-GCM',
    ciphertext: bytesToBase64(ct),
    iv: bytesToBase64(iv),
    tag: bytesToBase64(tag)
  };
}

export async function aesGcmDecrypt(
  payload: BrowserEncryptedPayload,
  keyBytes: Uint8Array,
  aadText?: string
): Promise<string> {
  if (keyBytes.length !== 32) {
    throw new Error('AES-256-GCM requires a 32-byte key');
  }
  const iv = base64ToBytes(payload.iv);
  const ct = base64ToBytes(payload.ciphertext);
  const tag = base64ToBytes(payload.tag);
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error('Invalid IV or Authentication Tag length');
  }

  const combined = new Uint8Array(ct.length + tag.length);
  combined.set(ct, 0);
  combined.set(tag, ct.length);

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );
  const params: AesGcmParams = {
    name: 'AES-GCM',
    iv: toArrayBuffer(iv),
    tagLength: 128
  };
  if (aadText && aadText.length > 0) {
    params.additionalData = toArrayBuffer(encoder.encode(aadText));
  }

  const plain = await crypto.subtle.decrypt(params, cryptoKey, toArrayBuffer(combined));
  return decoder.decode(plain);
}

// --- Pure TypeScript RFC 8439 ChaCha20-Poly1305 ---

function rotl32(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}

function readLe32(buf: Uint8Array, offset: number): number {
  return (
    (buf[offset] |
      (buf[offset + 1] << 8) |
      (buf[offset + 2] << 16) |
      (buf[offset + 3] << 24)) >>> 0
  );
}

function chacha20Block(key: Uint8Array, counter: number, nonce: Uint8Array): Uint8Array {
  const state = new Uint32Array(16);
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) {
    state[4 + i] = readLe32(key, i * 4);
  }
  state[12] = counter >>> 0;
  state[13] = readLe32(nonce, 0);
  state[14] = readLe32(nonce, 4);
  state[15] = readLe32(nonce, 8);

  const working = new Uint32Array(state);
  for (let i = 0; i < 10; i++) {
    quarterRound(working, 0, 4, 8, 12);
    quarterRound(working, 1, 5, 9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7, 8, 13);
    quarterRound(working, 3, 4, 9, 14);
  }

  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const word = (working[i] + state[i]) >>> 0;
    out[i * 4] = word & 0xff;
    out[i * 4 + 1] = (word >>> 8) & 0xff;
    out[i * 4 + 2] = (word >>> 16) & 0xff;
    out[i * 4 + 3] = (word >>> 24) & 0xff;
  }
  return out;
}

function chacha20Xor(key: Uint8Array, counter: number, nonce: Uint8Array, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let offset = 0, blk = counter; offset < data.length; offset += 64, blk++) {
    const keystream = chacha20Block(key, blk, nonce);
    const take = Math.min(64, data.length - offset);
    for (let i = 0; i < take; i++) {
      out[offset + i] = data[offset + i] ^ keystream[i];
    }
  }
  return out;
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    result = (result << 8n) + BigInt(bytes[i]);
  }
  return result;
}

function poly1305Tag(macData: Uint8Array, oneTimeKey: Uint8Array): Uint8Array {
  const rBytes = new Uint8Array(oneTimeKey.slice(0, 16));
  rBytes[3] &= 15;
  rBytes[7] &= 15;
  rBytes[11] &= 15;
  rBytes[15] &= 15;
  rBytes[4] &= 252;
  rBytes[8] &= 252;
  rBytes[12] &= 252;

  const r = leBytesToBigInt(rBytes);
  const s = leBytesToBigInt(oneTimeKey.slice(16, 32));
  const p = (1n << 130n) - 5n;

  let acc = 0n;
  for (let offset = 0; offset < macData.length; offset += 16) {
    const chunk = macData.slice(offset, Math.min(offset + 16, macData.length));
    const n = leBytesToBigInt(chunk) + (1n << BigInt(8 * chunk.length));
    acc = ((acc + n) * r) % p;
  }

  const tagVal = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  let tmp = tagVal;
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return tag;
}

function buildPolyMacData(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const padAad = (16 - (aad.length % 16)) % 16;
  const padCt = (16 - (ciphertext.length % 16)) % 16;
  const total = aad.length + padAad + ciphertext.length + padCt + 16;
  const out = new Uint8Array(total);
  out.set(aad, 0);
  const ctOffset = aad.length + padAad;
  out.set(ciphertext, ctOffset);

  const view = new DataView(out.buffer);
  view.setBigUint64(ctOffset + ciphertext.length + padCt, BigInt(aad.length), true);
  view.setBigUint64(ctOffset + ciphertext.length + padCt + 8, BigInt(ciphertext.length), true);
  return out;
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function chacha20Poly1305Encrypt(
  plaintext: string,
  keyBytes: Uint8Array,
  aadText?: string
): BrowserEncryptedPayload {
  if (keyBytes.length !== 32) {
    throw new Error('ChaCha20-Poly1305 requires a 32-byte key');
  }
  const iv = randomBytes(12);
  const aad = aadText ? encoder.encode(aadText) : new Uint8Array(0);
  const otk = chacha20Block(keyBytes, 0, iv).slice(0, 32);
  const ciphertext = chacha20Xor(keyBytes, 1, iv, encoder.encode(plaintext));
  const tag = poly1305Tag(buildPolyMacData(aad, ciphertext), otk);

  return {
    algorithm: 'ChaCha20-Poly1305',
    ciphertext: bytesToBase64(ciphertext),
    iv: bytesToBase64(iv),
    tag: bytesToBase64(tag)
  };
}

export function chacha20Poly1305Decrypt(
  payload: BrowserEncryptedPayload,
  keyBytes: Uint8Array,
  aadText?: string
): string {
  if (keyBytes.length !== 32) {
    throw new Error('ChaCha20-Poly1305 requires a 32-byte key');
  }
  const iv = base64ToBytes(payload.iv);
  const ciphertext = base64ToBytes(payload.ciphertext);
  const tag = base64ToBytes(payload.tag);
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error('Invalid IV or Poly1305 Tag length');
  }

  const aad = aadText ? encoder.encode(aadText) : new Uint8Array(0);
  const otk = chacha20Block(keyBytes, 0, iv).slice(0, 32);
  const expectedTag = poly1305Tag(buildPolyMacData(aad, ciphertext), otk);
  if (!constantTimeEqualBytes(tag, expectedTag)) {
    throw new Error('Authentication failed: Poly1305 tag mismatch');
  }

  const plain = chacha20Xor(keyBytes, 1, iv, ciphertext);
  return decoder.decode(plain);
}

export async function envelopeEncryptBrowser(
  plaintext: string,
  masterKek: Uint8Array,
  keyId: string
): Promise<{ pkg: BrowserEnvelopePackage; dekSnapshot: Uint8Array }> {
  const dek = randomBytes(32);
  const dekSnapshot = new Uint8Array(dek);
  try {
    // Wrap DEK with KEK bound to keyId via AAD
    const wrapped = await aesGcmEncrypt(bytesToBase64(dek), masterKek, keyId);
    const wrappedBytes = new Uint8Array(
      12 + 16 + base64ToBytes(wrapped.ciphertext).length
    );
    wrappedBytes.set(base64ToBytes(wrapped.iv), 0);
    wrappedBytes.set(base64ToBytes(wrapped.tag), 12);
    wrappedBytes.set(base64ToBytes(wrapped.ciphertext), 28);

    const payload = await aesGcmEncrypt(plaintext, dek);
    return {
      pkg: {
        version: '1.0',
        keyId,
        encryptedDEK: bytesToBase64(wrappedBytes),
        payload
      },
      dekSnapshot
    };
  } finally {
    zeroizeUint8(dek);
  }
}

export async function envelopeDecryptBrowser(
  pkg: BrowserEnvelopePackage,
  masterKek: Uint8Array,
  overrideKeyId?: string
): Promise<string> {
  const wrapped = base64ToBytes(pkg.encryptedDEK);
  if (wrapped.length <= 28) {
    throw new Error('Corrupted encryptedDEK header');
  }
  const iv = wrapped.slice(0, 12);
  const tag = wrapped.slice(12, 28);
  const ct = wrapped.slice(28);

  const dekBase64 = await aesGcmDecrypt(
    {
      algorithm: 'AES-256-GCM',
      iv: bytesToBase64(iv),
      tag: bytesToBase64(tag),
      ciphertext: bytesToBase64(ct)
    },
    masterKek,
    overrideKeyId ?? pkg.keyId
  );

  const dek = base64ToBytes(dekBase64);
  try {
    return await aesGcmDecrypt(pkg.payload, dek);
  } finally {
    zeroizeUint8(dek);
  }
}
