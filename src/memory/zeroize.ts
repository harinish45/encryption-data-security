import * as crypto from 'crypto';

/**
 * Overwrite buffer memory with zeros to prevent sensitive data lingering in heap
 */
export function zeroizeBuffer(buf: Buffer): void {
  if (buf && Buffer.isBuffer(buf)) {
    buf.fill(0);
  }
}

/**
 * Constant-time comparison of two equal-length buffers to prevent timing side-channels
 */
export function constantTimeEqual(a: Buffer, b: Buffer): boolean {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b)) {
    return false;
  }
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}
