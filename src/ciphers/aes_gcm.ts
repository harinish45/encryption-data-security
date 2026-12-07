import * as crypto from 'crypto';

export interface EncryptedPayload {
  algorithm: 'AES-256-GCM';
  ciphertext: string; // base64
  iv: string;         // base64 (12 bytes)
  tag: string;        // base64 (16 bytes)
}

export class AES256GCMCipher {
  private static readonly ALGORITHM = 'aes-256-gcm';
  private static readonly KEY_LENGTH = 32;
  private static readonly IV_LENGTH = 12; // 96 bits recommended for GCM
  private static readonly TAG_LENGTH = 16; // 128 bits

  public static encrypt(plaintext: Buffer, key: Buffer, aad?: Buffer): EncryptedPayload {
    if (!Buffer.isBuffer(plaintext)) {
      throw new TypeError('Plaintext must be a Buffer');
    }
    if (!Buffer.isBuffer(key) || key.length !== this.KEY_LENGTH) {
      throw new Error('Key must be exactly 32 bytes (256 bits) for AES-256-GCM');
    }
    if (aad !== undefined && !Buffer.isBuffer(aad)) {
      throw new TypeError('AAD must be a Buffer when provided');
    }

    const iv = crypto.randomBytes(this.IV_LENGTH);
    const cipher = crypto.createCipheriv(this.ALGORITHM, key, iv, {
      authTagLength: this.TAG_LENGTH
    });

    if (aad) {
      cipher.setAAD(aad);
    }

    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      algorithm: 'AES-256-GCM',
      ciphertext: ciphertext.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64')
    };
  }

  public static decrypt(payload: EncryptedPayload, key: Buffer, aad?: Buffer): Buffer {
    if (!payload || payload.algorithm !== 'AES-256-GCM') {
      throw new Error('Invalid AES-256-GCM payload');
    }
    if (!Buffer.isBuffer(key) || key.length !== this.KEY_LENGTH) {
      throw new Error('Key must be exactly 32 bytes (256 bits) for AES-256-GCM');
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

    const decipher = crypto.createDecipheriv(this.ALGORITHM, key, iv, {
      authTagLength: this.TAG_LENGTH
    });
    decipher.setAuthTag(tag);

    if (aad) {
      decipher.setAAD(aad);
    }

    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }
}
