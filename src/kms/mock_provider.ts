import * as crypto from 'crypto';
import { IKMSProvider } from './provider_interface';
import { zeroizeBuffer } from '../memory/zeroize';

export class MockKMSProvider implements IKMSProvider {
  private static readonly KEY_LENGTH = 32;
  private static readonly IV_LENGTH = 12;
  private static readonly TAG_LENGTH = 16;
  private readonly masterKey: Buffer;

  constructor(masterKey?: Buffer) {
    if (masterKey !== undefined) {
      if (!Buffer.isBuffer(masterKey) || masterKey.length !== MockKMSProvider.KEY_LENGTH) {
        throw new Error('Master key must be exactly 32 bytes (256 bits)');
      }
      this.masterKey = Buffer.from(masterKey);
    } else {
      this.masterKey = crypto.randomBytes(MockKMSProvider.KEY_LENGTH);
    }
  }

  public async generateDataKey(keyId: string): Promise<{ plaintextKey: Buffer; encryptedKey: Buffer }> {
    if (!keyId || keyId.trim().length === 0) {
      throw new Error('keyId must be a non-empty string');
    }

    const plaintextKey = crypto.randomBytes(MockKMSProvider.KEY_LENGTH);
    const iv = crypto.randomBytes(MockKMSProvider.IV_LENGTH);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.masterKey, iv, {
      authTagLength: MockKMSProvider.TAG_LENGTH
    });
    cipher.setAAD(Buffer.from(keyId, 'utf8'));

    const encryptedDEK = Buffer.concat([cipher.update(plaintextKey), cipher.final()]);
    const tag = cipher.getAuthTag();

    // Format: [IV(12)][Tag(16)][EncryptedDEK(32)]
    const encryptedKey = Buffer.concat([iv, tag, encryptedDEK]);

    return { plaintextKey, encryptedKey };
  }

  public async decryptDataKey(keyId: string, encryptedKey: Buffer): Promise<Buffer> {
    if (!keyId || keyId.trim().length === 0) {
      throw new Error('keyId must be a non-empty string');
    }
    const headerLength = MockKMSProvider.IV_LENGTH + MockKMSProvider.TAG_LENGTH;
    if (!Buffer.isBuffer(encryptedKey) || encryptedKey.length <= headerLength) {
      throw new Error('Invalid encrypted data key length');
    }

    const iv = encryptedKey.subarray(0, MockKMSProvider.IV_LENGTH);
    const tag = encryptedKey.subarray(MockKMSProvider.IV_LENGTH, headerLength);
    const ciphertext = encryptedKey.subarray(headerLength);

    const decipher = crypto.createDecipheriv('aes-256-gcm', this.masterKey, iv, {
      authTagLength: MockKMSProvider.TAG_LENGTH
    });
    decipher.setAAD(Buffer.from(keyId, 'utf8'));
    decipher.setAuthTag(tag);

    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }

  public destroy(): void {
    zeroizeBuffer(this.masterKey);
  }
}
