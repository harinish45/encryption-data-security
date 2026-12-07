const assert = require('assert');
const test = require('node:test');
const crypto = require('crypto');
const {
  AES256GCMCipher,
  ChaCha20Poly1305Cipher,
  EnvelopeEncryptionEngine,
  MockKMSProvider,
  zeroizeBuffer,
  constantTimeEqual
} = require('../dist/index.js');

test('AES256GCMCipher encrypts and decrypts with unique IVs and optional AAD', () => {
  const key = crypto.randomBytes(32);
  const secret = Buffer.from('Confidential Enterprise Security Payload 2026', 'utf8');
  const aad = Buffer.from('tenant=acme;classification=SECRET', 'utf8');

  const payload1 = AES256GCMCipher.encrypt(secret, key, aad);
  const payload2 = AES256GCMCipher.encrypt(secret, key, aad);

  assert.strictEqual(payload1.algorithm, 'AES-256-GCM');
  assert.notStrictEqual(payload1.iv, payload2.iv, 'IV must be unique per encryption');

  const decrypted = AES256GCMCipher.decrypt(payload1, key, aad);
  assert.strictEqual(decrypted.toString('utf8'), secret.toString('utf8'));
});

test('AES256GCMCipher rejects tampered tag, wrong key, wrong AAD, and invalid key sizes', () => {
  const key = crypto.randomBytes(32);
  const wrongKey = crypto.randomBytes(32);
  const secret = Buffer.from('Sensitive payload', 'utf8');
  const aad = Buffer.from('aad-v1', 'utf8');

  const payload = AES256GCMCipher.encrypt(secret, key, aad);

  const tamperedTag = Buffer.from(payload.tag, 'base64');
  tamperedTag[0] ^= 0xff;
  assert.throws(() => {
    AES256GCMCipher.decrypt({ ...payload, tag: tamperedTag.toString('base64') }, key, aad);
  });

  assert.throws(() => AES256GCMCipher.decrypt(payload, wrongKey, aad));
  assert.throws(() => AES256GCMCipher.decrypt(payload, key, Buffer.from('wrong-aad', 'utf8')));
  assert.throws(() => AES256GCMCipher.encrypt(secret, Buffer.alloc(16)), /32 bytes/);
});

test('ChaCha20Poly1305Cipher encrypts and decrypts with AAD', () => {
  const key = crypto.randomBytes(32);
  const aad = Buffer.from('tenant_id=45;classification=RESTRICTED', 'utf8');
  const plaintext = Buffer.from('High-performance biometric payload', 'utf8');

  const payload = ChaCha20Poly1305Cipher.encrypt(plaintext, key, aad);
  assert.strictEqual(payload.algorithm, 'ChaCha20-Poly1305');

  const decrypted = ChaCha20Poly1305Cipher.decrypt(payload, key, aad);
  assert.strictEqual(decrypted.toString('utf8'), plaintext.toString('utf8'));

  assert.throws(() => ChaCha20Poly1305Cipher.decrypt(payload, key, Buffer.from('tampered', 'utf8')));
});

test('MockKMSProvider generates, wraps, unwraps DEKs and binds keyId via AAD', async () => {
  const kms = new MockKMSProvider();
  const { plaintextKey, encryptedKey } = await kms.generateDataKey('master-key-1');

  assert.strictEqual(plaintextKey.length, 32);
  assert.strictEqual(encryptedKey.length, 12 + 16 + 32);

  const unwrapped = await kms.decryptDataKey('master-key-1', encryptedKey);
  assert.strictEqual(constantTimeEqual(unwrapped, plaintextKey), true);

  await assert.rejects(kms.decryptDataKey('wrong-key-id', encryptedKey));
  await assert.rejects(kms.decryptDataKey('master-key-1', Buffer.alloc(10)));

  kms.destroy();
});

test('EnvelopeEncryptionEngine roundtrip encryption, decryption, and tamper protection', async () => {
  const kms = new MockKMSProvider();
  const engine = new EnvelopeEncryptionEngine(kms, 'prod-vault-key');
  const payload = Buffer.from(JSON.stringify({ ssn: '000-12-3456', balance: 1500000 }), 'utf8');

  const envelope = await engine.encrypt(payload);
  assert.strictEqual(envelope.version, '1.0');
  assert.strictEqual(envelope.keyId, 'prod-vault-key');

  const decrypted = await engine.decrypt(envelope);
  assert.strictEqual(decrypted.toString('utf8'), payload.toString('utf8'));

  const corrupted = {
    ...envelope,
    payload: { ...envelope.payload, ciphertext: Buffer.from('tampered-data').toString('base64') }
  };
  await assert.rejects(engine.decrypt(corrupted));
});

test('zeroizeBuffer and constantTimeEqual operate safely', () => {
  const buf = Buffer.from('secret-key-material-in-heap', 'utf8');
  const copy = Buffer.from(buf);

  assert.strictEqual(constantTimeEqual(buf, copy), true);
  zeroizeBuffer(buf);
  assert.strictEqual(buf.every((byte) => byte === 0), true);
  assert.strictEqual(constantTimeEqual(buf, copy), false);
  assert.strictEqual(constantTimeEqual(Buffer.alloc(4), Buffer.alloc(5)), false);
});
