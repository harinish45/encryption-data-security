import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
  envelopeDecryptBrowser,
  envelopeEncryptBrowser,
  hexToBytes,
  randomBytes,
  zeroizeUint8,
  type BrowserEncryptedPayload,
  type BrowserEnvelopePackage
} from './crypto_browser';
import { initCryptoLatticeScene } from './scene';

function mustEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el as T;
}

const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab'));
const tabPanels = Array.from(document.querySelectorAll<HTMLElement>('.tab-panel'));

for (const tab of tabs) {
  tab.addEventListener('click', () => {
    const target = tab.dataset.tab;
    tabs.forEach((t) => {
      const active = t === tab;
      t.classList.toggle('active', active);
      t.setAttribute('aria-selected', String(active));
    });
    tabPanels.forEach((p) => p.classList.toggle('active', p.id === `tab-${target}`));
  });
}

const teleOp = mustEl<HTMLElement>('tele-op');
const teleLatency = mustEl<HTMLElement>('tele-latency');
const teleMotion = mustEl<HTMLElement>('tele-motion');

const sceneCtrl = initCryptoLatticeScene(
  mustEl('three-container'),
  mustEl('node-tooltip'),
  mustEl('scene-hud'),
  (reduced) => {
    teleMotion.textContent = reduced ? 'Reduced (Accessible)' : 'Standard 60fps';
  }
);

function recordTelemetry(op: string, startMs: number): void {
  teleOp.textContent = op;
  teleLatency.textContent = `${(performance.now() - startMs).toFixed(2)} ms`;
}

mustEl('btn-trigger-pulse').addEventListener('click', () => {
  const start = performance.now();
  sceneCtrl.triggerPulse('encrypt');
  recordTelemetry('Manual Lattice Pulse', start);
});

// --- TAB 1: Symmetric AEAD ---
const cipherAlgo = mustEl<HTMLSelectElement>('cipher-algo');
const cipherKeyInput = mustEl<HTMLInputElement>('cipher-key');
const cipherAadInput = mustEl<HTMLInputElement>('cipher-aad');
const cipherPlainInput = mustEl<HTMLTextAreaElement>('cipher-plaintext');
const cipherVerdict = mustEl<HTMLElement>('cipher-verdict');
const outIv = mustEl<HTMLElement>('out-iv');
const outTag = mustEl<HTMLElement>('out-tag');
const outCt = mustEl<HTMLElement>('out-ciphertext');
const outDecrypted = mustEl<HTMLElement>('out-decrypted');

let lastPayload: BrowserEncryptedPayload | null = null;
cipherKeyInput.value = bytesToHex(randomBytes(32));

mustEl('btn-gen-key').addEventListener('click', () => {
  cipherKeyInput.value = bytesToHex(randomBytes(32));
  sceneCtrl.triggerPulse('wrap');
});

function setBadge(el: HTMLElement, text: string, kind: 'ok' | 'err' | 'neutral'): void {
  el.textContent = text;
  el.className = `badge ${kind === 'neutral' ? '' : kind}`.trim();
}

mustEl('btn-encrypt').addEventListener('click', async () => {
  const start = performance.now();
  try {
    const key = hexToBytes(cipherKeyInput.value);
    const algo = cipherAlgo.value as 'AES-256-GCM' | 'ChaCha20-Poly1305';
    const aad = cipherAadInput.value;
    const plaintext = cipherPlainInput.value;

    lastPayload =
      algo === 'AES-256-GCM'
        ? await aesGcmEncrypt(plaintext, key, aad)
        : chacha20Poly1305Encrypt(plaintext, key, aad);

    zeroizeUint8(key);
    outIv.textContent = lastPayload.iv;
    outTag.textContent = lastPayload.tag;
    outCt.textContent = lastPayload.ciphertext;
    outDecrypted.textContent = 'Encrypted with fresh 96-bit CSPRNG IV (ready to verify)';
    setBadge(cipherVerdict, `${algo} SEALED`, 'ok');
    sceneCtrl.triggerPulse('encrypt');
    recordTelemetry(`${algo} Encrypt`, start);
  } catch (err) {
    setBadge(cipherVerdict, 'ERROR', 'err');
    outDecrypted.textContent = err instanceof Error ? err.message : String(err);
    sceneCtrl.triggerPulse('error');
  }
});

mustEl('btn-decrypt').addEventListener('click', async () => {
  const start = performance.now();
  if (!lastPayload) {
    setBadge(cipherVerdict, 'NO PAYLOAD', 'err');
    return;
  }
  try {
    const key = hexToBytes(cipherKeyInput.value);
    const aad = cipherAadInput.value;
    const plain =
      lastPayload.algorithm === 'AES-256-GCM'
        ? await aesGcmDecrypt(lastPayload, key, aad)
        : chacha20Poly1305Decrypt(lastPayload, key, aad);

    zeroizeUint8(key);
    outDecrypted.textContent = plain;
    setBadge(cipherVerdict, 'TAG VERIFIED · DECRYPTED', 'ok');
    sceneCtrl.triggerPulse('decrypt');
    recordTelemetry(`${lastPayload.algorithm} Verify`, start);
  } catch (err) {
    setBadge(cipherVerdict, 'AUTH TAG REJECTED', 'err');
    outDecrypted.textContent = err instanceof Error ? err.message : 'Decryption failed (tampered tag or mismatched key/AAD)';
    sceneCtrl.triggerPulse('error');
    recordTelemetry('Tag Reject', start);
  }
});

mustEl('btn-tamper').addEventListener('click', () => {
  if (!lastPayload) return;
  const tagBytes = base64ToBytes(lastPayload.tag);
  tagBytes[0] ^= 0x01;
  lastPayload = { ...lastPayload, tag: bytesToBase64(tagBytes) };
  outTag.textContent = lastPayload.tag;
  setBadge(cipherVerdict, 'TAG BIT FLIPPED — CLICK DECRYPT', 'err');
  sceneCtrl.triggerPulse('error');
});

// --- TAB 2: Envelope & KMS Wrap ---
const kmsKeyIdInput = mustEl<HTMLInputElement>('kms-key-id');
const kmsMasterHexInput = mustEl<HTMLInputElement>('kms-master-hex');
const envPlainInput = mustEl<HTMLTextAreaElement>('env-plaintext');
const envJsonEl = mustEl<HTMLElement>('env-json');
const envVerdict = mustEl<HTMLElement>('env-verdict');

const pipeSteps = [
  mustEl('pipe-dek'),
  mustEl('pipe-wrap'),
  mustEl('pipe-seal'),
  mustEl('pipe-wipe')
];

let lastEnvelope: BrowserEnvelopePackage | null = null;
kmsMasterHexInput.value = bytesToHex(randomBytes(32));

function setPipelineActive(count: number): void {
  pipeSteps.forEach((step, idx) => step.classList.toggle('active', idx < count));
}

mustEl('btn-rotate-kek').addEventListener('click', () => {
  kmsMasterHexInput.value = bytesToHex(randomBytes(32));
  setBadge(envVerdict, 'NEW MASTER KEK GENERATED', 'neutral');
  sceneCtrl.triggerPulse('wrap');
});

mustEl('btn-env-encrypt').addEventListener('click', async () => {
  const start = performance.now();
  try {
    const kek = hexToBytes(kmsMasterHexInput.value);
    const keyId = kmsKeyIdInput.value.trim() || 'default-master-key';
    const { pkg, dekSnapshot } = await envelopeEncryptBrowser(envPlainInput.value, kek, keyId);
    zeroizeUint8(kek);

    // Also load DEK snapshot into Memory Zeroize grid so user can inspect or verify wiping!
    renderMemoryBuffer(dekSnapshot, false);
    zeroizeUint8(dekSnapshot);

    lastEnvelope = pkg;
    envJsonEl.textContent = JSON.stringify(pkg, null, 2);
    setPipelineActive(4);
    setBadge(envVerdict, 'ENVELOPE SEALED & DEK WIPED', 'ok');
    sceneCtrl.triggerPulse('wrap');
    recordTelemetry('Envelope KMS Seal', start);
  } catch (err) {
    setBadge(envVerdict, 'ENVELOPE ERROR', 'err');
    envJsonEl.textContent = err instanceof Error ? err.message : String(err);
    sceneCtrl.triggerPulse('error');
  }
});

async function runEnvelopeDecrypt(wrongKeyId: boolean): Promise<void> {
  const start = performance.now();
  if (!lastEnvelope) {
    setBadge(envVerdict, 'SEAL AN ENVELOPE FIRST', 'err');
    return;
  }
  try {
    const kek = hexToBytes(kmsMasterHexInput.value);
    const recovered = await envelopeDecryptBrowser(
      lastEnvelope,
      kek,
      wrongKeyId ? `${lastEnvelope.keyId}-tampered` : undefined
    );
    zeroizeUint8(kek);
    setBadge(envVerdict, 'KMS UNWRAPPED · VERIFIED', 'ok');
    envJsonEl.textContent = `Decrypted Plaintext:\n${recovered}\n\n${JSON.stringify(lastEnvelope, null, 2)}`;
    sceneCtrl.triggerPulse('decrypt');
    recordTelemetry('Envelope Unwrap', start);
  } catch {
    setBadge(envVerdict, wrongKeyId ? 'AAD KEYID MISMATCH BLOCKED' : 'UNWRAP FAILED', 'err');
    sceneCtrl.triggerPulse('error');
    recordTelemetry('KMS AAD Reject', start);
  }
}

mustEl('btn-env-decrypt').addEventListener('click', () => void runEnvelopeDecrypt(false));
mustEl('btn-env-wrong-key').addEventListener('click', () => void runEnvelopeDecrypt(true));

// --- TAB 3: Memory Zeroize Visualizer ---
const memState = mustEl<HTMLElement>('mem-state');
const memNonZero = mustEl<HTMLElement>('mem-nonzero');
const memRisk = mustEl<HTMLElement>('mem-risk');
const memGrid = mustEl<HTMLElement>('mem-hex-grid');

let secretHeapBuffer: Uint8Array<ArrayBufferLike> = new Uint8Array(32);

function renderMemoryBuffer(buf: Uint8Array, isHot: boolean): void {
  memGrid.innerHTML = '';
  let nonZeroCount = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== 0) nonZeroCount++;
    const cell = document.createElement('div');
    cell.className = `hex-cell ${isHot && buf[i] !== 0 ? 'hot' : buf[i] === 0 ? 'wiped' : ''}`.trim();
    cell.textContent = buf[i].toString(16).padStart(2, '0').toUpperCase();
    memGrid.appendChild(cell);
  }
  memNonZero.textContent = `${nonZeroCount} / ${buf.length}`;
  if (nonZeroCount === 0) {
    memState.textContent = 'ZEROIZED (0x00)';
    memRisk.textContent = 'NONE (SAFE)';
  } else {
    memState.textContent = 'PLAINTEXT IN HEAP';
    memRisk.textContent = 'HIGH (EXPOSED)';
  }
}

renderMemoryBuffer(secretHeapBuffer, false);

mustEl('btn-alloc-secret').addEventListener('click', () => {
  const start = performance.now();
  secretHeapBuffer = randomBytes(32);
  renderMemoryBuffer(secretHeapBuffer, true);
  sceneCtrl.triggerPulse('error');
  recordTelemetry('Heap Secret Allocated', start);
});

mustEl('btn-zeroize-now').addEventListener('click', () => {
  const start = performance.now();
  zeroizeUint8(secretHeapBuffer);
  renderMemoryBuffer(secretHeapBuffer, false);
  sceneCtrl.triggerPulse('zeroize');
  recordTelemetry('zeroizeBuffer(buf)', start);
});

// Trigger initial encryption example on load so dashboard is immediately populated
void (async () => {
  const key = hexToBytes(cipherKeyInput.value);
  lastPayload = await aesGcmEncrypt(cipherPlainInput.value, key, cipherAadInput.value);
  zeroizeUint8(key);
  outIv.textContent = lastPayload.iv;
  outTag.textContent = lastPayload.tag;
  outCt.textContent = lastPayload.ciphertext;
  outDecrypted.textContent = 'Initial payload sealed via WebCrypto AES-256-GCM';
  setBadge(cipherVerdict, 'AES-256-GCM SEALED', 'ok');
})();
