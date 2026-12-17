import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa';
import { getMessage } from '@noble/post-quantum/utils';

export const QORVA_CONTEXT_STR = 'QORVA-VAULT-V1';
const QORVA_CONTEXT_BYTES = new TextEncoder().encode(QORVA_CONTEXT_STR);

export type MlDsaLevel = 44 | 65 | 87;

export interface GeneratedPqKey {
  level: MlDsaLevel;
  nistCategory: string;
  role: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyHex: string;
  fingerprint: string;
  keygenMs: number;
}

export interface SignedPqResult {
  level: MlDsaLevel;
  signature: Uint8Array;
  signatureHex: string;
  signMs: number;
  verifyMs: number;
  valid: boolean;
}

export const ML_DSA_SPECS: Record<
  MlDsaLevel,
  { name: string; nist: string; role: string; pkBytes: number; sigBytes: number }
> = {
  44: {
    name: 'ML-DSA-44',
    nist: 'NIST Category 2',
    role: 'Fast-Tier Daily Transfers',
    pkBytes: 1312,
    sigBytes: 2420,
  },
  65: {
    name: 'ML-DSA-65',
    nist: 'NIST Category 3',
    role: 'Primary Operational Vault',
    pkBytes: 1952,
    sigBytes: 3309,
  },
  87: {
    name: 'ML-DSA-87',
    nist: 'NIST Category 5',
    role: 'Q-Day Cold Recovery Key',
    pkBytes: 2592,
    sigBytes: 4627,
  },
};

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes);
  const digest = await crypto.subtle.digest('SHA-256', copy);
  return toHex(new Uint8Array(digest));
}

function getScheme(level: MlDsaLevel) {
  if (level === 44) return ml_dsa44;
  if (level === 65) return ml_dsa65;
  return ml_dsa87;
}

export async function generateBrowserPqKey(level: MlDsaLevel): Promise<GeneratedPqKey> {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);

  const t0 = performance.now();
  const { publicKey, secretKey } = getScheme(level).keygen(seed);
  const keygenMs = Math.round((performance.now() - t0) * 100) / 100;

  const fingerprint = await sha256Hex(publicKey);
  const spec = ML_DSA_SPECS[level];

  return {
    level,
    nistCategory: spec.nist,
    role: spec.role,
    publicKey,
    secretKey,
    publicKeyHex: toHex(publicKey),
    fingerprint,
    keygenMs,
  };
}

export function signAndVerifyBrowserPq(
  key: GeneratedPqKey,
  messageText: string
): SignedPqResult {
  const msgBytes = new TextEncoder().encode(messageText);
  // FIPS 204 domain separation: M' = 0x00 || len(ctx) || ctx || msg
  const domainMsg = getMessage(msgBytes, QORVA_CONTEXT_BYTES);
  const scheme = getScheme(key.level);

  const t0 = performance.now();
  const signature = scheme.internal.sign(key.secretKey, domainMsg);
  const signMs = Math.round((performance.now() - t0) * 100) / 100;

  const t1 = performance.now();
  const valid = scheme.internal.verify(key.publicKey, domainMsg, signature);
  const verifyMs = Math.round((performance.now() - t1) * 100) / 100;

  return {
    level: key.level,
    signature,
    signatureHex: toHex(signature),
    signMs,
    verifyMs,
    valid,
  };
}

export async function computeFailoverDigestLocal(
  contractId: string,
  nonce: bigint,
  newPq65PublicKey: Uint8Array
): Promise<string> {
  const prefix = new TextEncoder().encode('QORVA:QDAY_FAILOVER:V1:');
  const contractBytes = new TextEncoder().encode(contractId.trim());
  const nonceBuf = new Uint8Array(8);
  new DataView(nonceBuf.buffer).setBigUint64(0, nonce, false);
  const newKeyHash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new Uint8Array(newPq65PublicKey))
  );

  const payload = new Uint8Array(
    prefix.length + contractBytes.length + nonceBuf.length + newKeyHash.length
  );
  let offset = 0;
  payload.set(prefix, offset);
  offset += prefix.length;
  payload.set(contractBytes, offset);
  offset += contractBytes.length;
  payload.set(nonceBuf, offset);
  offset += nonceBuf.length;
  payload.set(newKeyHash, offset);

  return sha256Hex(payload);
}

/** Re-checks an existing signature against any message (used by the tamper test). */
export function verifyBrowserPq(
  key: GeneratedPqKey,
  signature: Uint8Array,
  messageText: string
): boolean {
  const domainMsg = getMessage(new TextEncoder().encode(messageText), QORVA_CONTEXT_BYTES);
  return getScheme(key.level).internal.verify(key.publicKey, domainMsg, signature);
}
