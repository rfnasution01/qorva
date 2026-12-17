import { useState, type FormEvent } from 'react';
import {
  ExternalLink,
  KeyRound,
  LifeBuoy,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { DEPLOYED_VAULTS, type VaultStatusData } from '../lib/stellar';
import CopyButton from './CopyButton';

interface Props {
  contractId: string;
  onSelect: (id: string) => void;
  onRefresh: () => void;
  status: VaultStatusData | null;
  loading: boolean;
  error: string | null;
}

const VAULT_TABS = ['Hybrid vault', 'Recovered vault'];

const MODE_COPY = {
  Hybrid: {
    tone: 'hybrid',
    title: 'Dual-lock active',
    desc: 'Every action needs both the classical Stellar key and the quantum-safe key.',
  },
  PurePQ: {
    tone: 'pure',
    title: 'Full quantum shield',
    desc: 'The legacy Ed25519 key is permanently retired on this vault.',
  },
  Frozen: {
    tone: 'frozen',
    title: 'Vault locked',
    desc: 'Spending is paused until the offline recovery key rotates the vault.',
  },
} as const;

function formatXlm(stroops: bigint): string {
  const whole = stroops / 10_000_000n;
  const frac = (stroops % 10_000_000n).toString().padStart(7, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac} XLM` : `${whole} XLM`;
}

function formatDate(ts: bigint): string {
  return new Date(Number(ts) * 1000).toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

function short(value: string): string {
  return value.length > 20 ? `${value.slice(0, 8)}…${value.slice(-8)}` : value;
}

export default function VaultPanel({
  contractId,
  onSelect,
  onRefresh,
  status,
  loading,
  error,
}: Props) {
  const [customInput, setCustomInput] = useState('');
  const [inputError, setInputError] = useState<string | null>(null);

  function handleInspect(e: FormEvent) {
    e.preventDefault();
    const trimmed = customInput.trim();
    if (trimmed.length !== 56 || !trimmed.startsWith('C')) {
      setInputError('A contract ID starts with C and is 56 characters long.');
      return;
    }
    setInputError(null);
    setCustomInput('');
    onSelect(trimmed);
  }

  const mode = status ? MODE_COPY[status.modeLabel] : null;
  const frozen = status?.modeLabel === 'Frozen';

  const locks = status
    ? [
        {
          icon: <KeyRound size={16} />,
          name: 'Ed25519',
          role: 'Classical Stellar key',
          fingerprint: null,
          state: status.hasEd25519 ? 'Active' : 'Retired',
          tone: status.hasEd25519 ? 'classical' : 'retired',
        },
        {
          icon: <ShieldCheck size={16} />,
          name: 'ML-DSA-65',
          role: 'Primary quantum-safe key',
          fingerprint: status.pq65Fingerprint,
          state: frozen ? 'Paused' : 'Active',
          tone: frozen ? 'standby' : 'quantum',
        },
        ...(status.pq44Fingerprint
          ? [
              {
                icon: <Zap size={16} />,
                name: 'ML-DSA-44',
                role: `Fast tier, up to ${formatXlm(status.fastTierLimitStroops)}`,
                fingerprint: status.pq44Fingerprint,
                state: frozen ? 'Paused' : 'Active',
                tone: frozen ? 'standby' : 'quantum',
              },
            ]
          : []),
        {
          icon: <LifeBuoy size={16} />,
          name: 'ML-DSA-87',
          role: 'Offline recovery key',
          fingerprint: status.recoveryPq87Fingerprint,
          state: 'Standby',
          tone: 'standby',
        },
      ]
    : [];

  return (
    <section className={`vault ${mode?.tone ?? ''}`} aria-label="Live vault inspector">
      <div className="vault-head">
        <span className="live">
          <span className="live-dot" /> Live from Stellar Testnet
        </span>
        <button
          type="button"
          className="icon-btn small"
          onClick={onRefresh}
          disabled={loading}
          aria-label="Refresh vault status"
          title="Refresh"
        >
          <RefreshCw size={14} className={loading ? 'spin' : ''} />
        </button>
      </div>

      <div className="segmented" role="group" aria-label="Select vault">
        {DEPLOYED_VAULTS.map((v, i) => (
          <button
            type="button"
            key={v.contractId}
            aria-pressed={contractId === v.contractId}
            onClick={() => onSelect(v.contractId)}
          >
            {VAULT_TABS[i] ?? v.name}
          </button>
        ))}
      </div>

      {error && (
        <div className="alert" role="alert">
          <ShieldAlert size={16} />
          <span>{error}</span>
        </div>
      )}

      {loading && !status && (
        <div aria-busy="true" aria-label="Loading vault status">
          <div className="skeleton tall" />
          <div className="skeleton" />
          <div className="skeleton" />
          <div className="skeleton" />
        </div>
      )}

      {status && mode && (
        <>
          <div className="mode">
            <div className="mode-title">{mode.title}</div>
            <p>{mode.desc}</p>
          </div>

          <ul className="locks">
            {locks.map((lock) => (
              <li key={lock.name} className={`lock ${lock.tone}`}>
                <span className="lock-icon">{lock.icon}</span>
                <span className="lock-body">
                  <span className="lock-name">{lock.name}</span>
                  <span className="lock-role">{lock.role}</span>
                  {lock.fingerprint && (
                    <span className="lock-print">
                      {short(lock.fingerprint)}
                      <CopyButton value={lock.fingerprint} label={`${lock.name} fingerprint`} />
                    </span>
                  )}
                </span>
                <span className="lock-state">{lock.state}</span>
              </li>
            ))}
          </ul>

          <dl className="vault-meta">
            <div>
              <dt>Emergency failovers</dt>
              <dd>
                {status.failoverNonce.toString()}
                {status.qdayTriggeredAt !== 0n && ` · ${formatDate(status.qdayTriggeredAt)}`}
              </dd>
            </div>
            <div>
              <dt>Contract</dt>
              <dd>
                <a
                  href={`https://lab.stellar.org/r/testnet/contract/${contractId}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {short(contractId)} <ExternalLink size={12} />
                </a>
                <CopyButton value={contractId} label="contract ID" />
              </dd>
            </div>
          </dl>
        </>
      )}

      <details className="inspect">
        <summary>Inspect another QORVA vault</summary>
        <form onSubmit={handleInspect}>
          <input
            className="input mono"
            aria-label="Contract ID"
            placeholder="C…"
            value={customInput}
            onChange={(e) => setCustomInput(e.target.value)}
          />
          <button type="submit" className="btn">
            Load
          </button>
        </form>
        {inputError && <p className="field-error">{inputError}</p>}
      </details>
    </section>
  );
}
