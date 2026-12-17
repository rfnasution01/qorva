import {
  Account,
  Contract,
  Networks,
  TransactionBuilder,
  rpc,
  scValToNative,
} from '@stellar/stellar-sdk';

export const TESTNET_RPC_URL = 'https://soroban-testnet.stellar.org';
export const NETWORK_PASSPHRASE = Networks.TESTNET;

// Dummy funded-format account solely for read-only simulateTransaction calls.
const SIMULATE_SOURCE = 'GBMHVZEY3UBBBX656S2FSA55P4GVVNXMMWJRMVKHGVT6VJZCW3YPH5FW';

export const DEPLOYED_VAULTS = [
  {
    name: 'Hybrid Treasury Vault',
    badge: 'Hybrid (Ed25519 + ML-DSA)',
    contractId: 'CA3NTDXEK2IEWJCYDLO32TVFONHWBWVZ54UULVNJBHMRWP3NJONVI7B5',
    deployTx: 'e19280051da855ceb27e31b15e1304c205a43dd56f6c63d28193862364e4e443',
    description:
      'Active dual-layer vault requiring classical Ed25519 + post-quantum ML-DSA-65 (or ML-DSA-44 fast tier <= 10 XLM).',
  },
  {
    name: 'Post-Q-Day Recovered Vault',
    badge: 'PurePQ (Failover Executed)',
    contractId: 'CDP5BCB4LIMVZ3WNBZ4UVPISMQDCDB2VGK3IQEHYUTVL64WERBQE3IBS',
    deployTx: 'af5ad6895d789074fc42b88ac1269a23485226479be8d82121b7f0d873eeeaf6',
    description:
      'Vault that executed a live NIST Level 5 ML-DSA-87 Q-Day Emergency Failover on Testnet (failover_nonce = 1).',
  },
] as const;

export const VERIFIED_TESTNET_TXS = [
  {
    label: 'WASM Upload (qorva_vault.wasm, 18.9 KB)',
    hash: 'b43491e7065d0481784d9ae64042b72d680044b61dee9274126e1e76d71e8bcd',
    detail: 'WASM hash 88a0445f...fa02fabf on Protocol 30 Testnet',
  },
  {
    label: 'Hybrid Vault Deploy (Ed25519 + ML-DSA-44/65/87)',
    hash: 'e19280051da855ceb27e31b15e1304c205a43dd56f6c63d28193862364e4e443',
    detail: 'Contract CA3NTDXE...JONVI7B5',
  },
  {
    label: 'On-Chain ML-DSA-65 Verification (CAP-0087)',
    hash: 'c6d52eff62dd886d09bd2735f3b40d58834df5c62a0155e368be3ee776c4899c',
    detail: 'verify_pq_signature(MlDsa65) returned true on-chain',
  },
  {
    label: 'PurePQ Vault Deploy',
    hash: 'af5ad6895d789074fc42b88ac1269a23485226479be8d82121b7f0d873eeeaf6',
    detail: 'Contract CDP5BCB4...RBQE3IBS',
  },
  {
    label: 'Live Q-Day Emergency Failover (ML-DSA-87)',
    hash: '942e032ad8e181e977fc13f25bf3e5913e7b18542304b18acc34649e11f9487f',
    detail: 'QDayFailoverEvent emitted; rotated ML-DSA-65 key & nonce -> 1',
  },
] as const;

export type SecurityModeLabel = 'Hybrid' | 'PurePQ' | 'Frozen';

export interface VaultStatusData {
  modeCode: number;
  modeLabel: SecurityModeLabel;
  hasEd25519: boolean;
  hasPq44: boolean;
  pq65Fingerprint: string;
  recoveryPq87Fingerprint: string;
  pq44Fingerprint: string | null;
  fastTierLimitStroops: bigint;
  actionCount: bigint;
  failoverNonce: bigint;
  qdayTriggeredAt: bigint;
  createdAt: bigint;
}

function bytesToHex(input: unknown): string {
  if (!input) return '';
  if (typeof input === 'string') return input;
  const arr = input instanceof Uint8Array ? input : new Uint8Array(input as ArrayBufferLike);
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function decodeMode(modeVal: unknown): { code: number; label: SecurityModeLabel } {
  const num = typeof modeVal === 'number' ? modeVal : Number(modeVal);
  if (num === 0) return { code: 0, label: 'Hybrid' };
  if (num === 1) return { code: 1, label: 'PurePQ' };
  return { code: 2, label: 'Frozen' };
}

export async function fetchVaultStatus(contractId: string): Promise<VaultStatusData> {
  const server = new rpc.Server(TESTNET_RPC_URL);
  const contract = new Contract(contractId.trim());
  const sourceAccount = new Account(SIMULATE_SOURCE, '0');

  const tx = new TransactionBuilder(sourceAccount, {
    fee: '100',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call('get_status'))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(sim.error || 'Simulation failed while querying get_status()');
  }
  if (!sim.result?.retval) {
    throw new Error('No return value received from get_status()');
  }

  const raw = scValToNative(sim.result.retval) as Record<string, unknown>;
  const mode = decodeMode(raw.mode);

  return {
    modeCode: mode.code,
    modeLabel: mode.label,
    hasEd25519: Boolean(raw.has_ed25519),
    hasPq44: Boolean(raw.has_pq44),
    pq65Fingerprint: bytesToHex(raw.pq65_fingerprint),
    recoveryPq87Fingerprint: bytesToHex(raw.recovery_pq87_fingerprint),
    pq44Fingerprint: raw.pq44_fingerprint ? bytesToHex(raw.pq44_fingerprint) : null,
    fastTierLimitStroops: BigInt(String(raw.fast_tier_limit ?? 0)),
    actionCount: BigInt(String(raw.action_count ?? 0)),
    failoverNonce: BigInt(String(raw.failover_nonce ?? 0)),
    qdayTriggeredAt: BigInt(String(raw.qday_triggered_at ?? 0)),
    createdAt: BigInt(String(raw.created_at ?? 0)),
  };
}
