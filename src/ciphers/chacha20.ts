import * as crypto from 'crypto';

export interface ChaCha20Payload {
  algorithm: 'ChaCha20-Poly1305';
  ciphertext: string; // base64
  iv: string;         // base64 (12 bytes)
  tag: string;        // base64 (16 bytes)
}

export class ChaCha20Poly1305Cipher {
  private static readonly ALGORITHM = 'chacha20-poly1305' as const;
  private static readonly KEY_LENGTH = 32;
  private static readonly IV_LENGTH = 12;
  private static readonly TAG_LENGTH = 16;

  public static encrypt(plaintext: Buffer, key: Buffer, aad?: Buffer): ChaCha20Payload {
    if (!Buffer.isBuffer(plaintext)) {
      throw new TypeError('Plaintext must be a Buffer');
    }
    if (!Buffer.isBuffer(key) || key.length !== this.KEY_LENGTH) {
      throw new Error('Key must be exactly 32 bytes (256 bits) for ChaCha20-Poly1305');
    }
    if (aad !== undefined && !Buffer.isBuffer(aad)) {
      throw new TypeError('AAD must be a Buffer when provided');
    }

    const iv = crypto.randomBytes(this.IV_LENGTH);
    const options: crypto.CipherChaCha20Poly1305Options = {
      authTagLength: this.TAG_LENGTH
    };
    const cipher = crypto.createCipheriv(this.ALGORITHM, key, iv, options);

    if (aad) {
      cipher.setAAD(aad, { plaintextLength: plaintext.length });
    }

    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      algorithm: 'ChaCha20-Poly1305',
      ciphertext: ciphertext.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64')
    };
  }

  public static decrypt(payload: ChaCha20Payload, key: Buffer, aad?: Buffer): Buffer {
    if (!payload || payload.algorithm !== 'ChaCha20-Poly1305') {
      throw new Error('Invalid ChaCha20-Poly1305 payload');
    }
    if (!Buffer.isBuffer(key) || key.length !== this.KEY_LENGTH) {
      throw new Error('Key must be exactly 32 bytes (256 bits) for ChaCha20-Poly1305');
    }
    if (aad !== undefined && !Buffer.isBuffer(aad)) {
      throw new TypeError('AAD must be a Buffer when provided');
    }

    const iv = Buffer.from(payload.iv, 'base64');
    const ciphertext = Buffer.from(payload.ciphertext, 'base64');
    const tag = Buffer.from(payload.tag, 'base64');

    if (iv.length !== this.IV_LENGTH) {
      throw new Error(`Invalid IV length: expected ${this.IV_LENGTH} bytes, got ${iv.length}`);
    }
    if (tag.length !== this.TAG_LENGTH) {
      throw new Error(`Invalid authentication tag length: expected ${this.TAG_LENGTH} bytes, got ${tag.length}`);
    }

    const options: crypto.CipherChaCha20Poly1305Options = {
      authTagLength: this.TAG_LENGTH
    };
    const decipher = crypto.createDecipheriv(this.ALGORITHM, key, iv, options);
    decipher.setAuthTag(tag);

    if (aad) {
      decipher.setAAD(aad, { plaintextLength: ciphertext.length });
    }

    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }
}
