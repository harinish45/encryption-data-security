import { IKMSProvider } from '../kms/provider_interface';
import { AES256GCMCipher, EncryptedPayload } from '../ciphers/aes_gcm';
import { zeroizeBuffer } from '../memory/zeroize';

export interface EnvelopePackage {
  version: '1.0';
  keyId: string;
  encryptedDEK: string; // base64
  payload: EncryptedPayload;
}

export class EnvelopeEncryptionEngine {
  private readonly kmsProvider: IKMSProvider;
  private readonly keyId: string;

  constructor(kmsProvider: IKMSProvider, keyId: string = 'default-master-key') {
    if (!kmsProvider) {
      throw new Error('KMS provider is required');
    }
    if (!keyId || keyId.trim().length === 0) {
      throw new Error('keyId must be a non-empty string');
    }
    this.kmsProvider = kmsProvider;
    this.keyId = keyId;
  }

  public async encrypt(plaintext: Buffer, aad?: Buffer): Promise<EnvelopePackage> {
    if (!Buffer.isBuffer(plaintext)) {
      throw new TypeError('Plaintext must be a Buffer');
    }

    const { plaintextKey, encryptedKey } = await this.kmsProvider.generateDataKey(this.keyId);

    try {
      const payload = AES256GCMCipher.encrypt(plaintext, plaintextKey, aad);
      return {
        version: '1.0',
        keyId: this.keyId,
        encryptedDEK: encryptedKey.toString('base64'),
        payload
      };
    } finally {
      zeroizeBuffer(plaintextKey);
    }
  }

  public async decrypt(envelope: EnvelopePackage, aad?: Buffer): Promise<Buffer> {
    if (!envelope || envelope.version !== '1.0' || !envelope.keyId || !envelope.encryptedDEK || !envelope.payload) {
      throw new Error('Invalid envelope package format');
    }

    const encryptedKey = Buffer.from(envelope.encryptedDEK, 'base64');
    const plaintextKey = await this.kmsProvider.decryptDataKey(envelope.keyId, encryptedKey);

    try {
      return AES256GCMCipher.decrypt(envelope.payload, plaintextKey, aad);
    } finally {
      zeroizeBuffer(plaintextKey);
    }
  }
}
