import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowRight, ExternalLink, Moon, ShieldCheck, Sun } from 'lucide-react';
import {
  DEPLOYED_VAULTS,
  VERIFIED_TESTNET_TXS,
  fetchVaultStatus,
  type VaultStatusData,
} from './lib/stellar';
import SigningLab from './components/SigningLab';
import VaultPanel from './components/VaultPanel';

type Theme = 'light' | 'dark';

const FAILOVER_TX = '942e032ad8e181e977fc13f25bf3e5913e7b18542304b18acc34649e11f9487f';
const txUrl = (hash: string) => `https://stellar.expert/explorer/testnet/tx/${hash}`;

function initialTheme(): Theme {
  try {
    return localStorage.getItem('qorva-theme') === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

export default function App() {
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [contractId, setContractId] = useState<string>(DEPLOYED_VAULTS[0].contractId);
  const [status, setStatus] = useState<VaultStatusData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const requestRef = useRef(0);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      localStorage.setItem('qorva-theme', theme);
    } catch {
      /* storage unavailable: theme just isn't remembered */
    }
  }, [theme]);

  // Only the latest request may update the panel, so fast switching can't show stale data.
  const loadVault = useCallback(async (id: string) => {
    const request = ++requestRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchVaultStatus(id);
      if (request === requestRef.current) setStatus(data);
    } catch (err) {
      if (request !== requestRef.current) return;
      setStatus(null);
      setError(err instanceof Error ? err.message : 'Unable to reach Stellar Testnet.');
    } finally {
      if (request === requestRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    setStatus(null);
    void loadVault(contractId);
  }, [contractId, loadVault]);

  function showRecoveredVault() {
    setContractId(DEPLOYED_VAULTS[1].contractId);
    document.getElementById('top')?.scrollIntoView();
  }

  return (
    <>
      <header className="nav">
        <div className="wrap nav-inner">
          <a href="#top" className="brand">
            <span className="brand-icon">
              <ShieldCheck size={18} />
            </span>
            QORVA
          </a>
          <nav aria-label="Sections">
            <a href="#lab">Signing lab</a>
            <a href="#recovery">Q-Day recovery</a>
            <a href="#proof">On-chain proof</a>
          </nav>
          <button
            type="button"
            className="icon-btn"
            aria-label="Toggle color theme"
            onClick={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
          >
            {theme === 'light' ? <Moon size={16} /> : <Sun size={16} />}
          </button>
        </div>
      </header>

      <main className="wrap">
        <div className="hero" id="top">
          <div>
            <p className="hero-tag">Post-quantum smart accounts on Stellar Protocol 30</p>
            <h1>
              Your vault stays locked, <em>even after Q-Day.</em>
            </h1>
            <p className="hero-lead">
              QORVA pairs today&apos;s Stellar keys with NIST post-quantum signatures, verified
              on-chain. If classical cryptography breaks, one recovery transaction retires the old
              key for good.
            </p>
            <div className="actions">
              <a className="btn primary" href="#lab">
                Try signing now <ArrowRight size={16} />
              </a>
              <a className="btn" href="#proof">
                See on-chain proof
              </a>
            </div>
            <dl className="stats">
              <div>
                <dt>ML-DSA security levels</dt>
                <dd>3</dd>
              </div>
              <div>
                <dt>Verifiable Testnet transactions</dt>
                <dd>{VERIFIED_TESTNET_TXS.length}</dd>
              </div>
              <div>
                <dt>Live deployed vaults</dt>
                <dd>{DEPLOYED_VAULTS.length}</dd>
              </div>
            </dl>
          </div>

          <VaultPanel
            contractId={contractId}
            onSelect={setContractId}
            onRefresh={() => void loadVault(contractId)}
            status={status}
            loading={loading}
            error={error}
          />
        </div>

        <SigningLab contractId={contractId} nonce={status?.failoverNonce ?? 0n} />

        <section className="section" id="recovery">
          <header className="section-head">
            <h2>What happens when classical keys break</h2>
            <p>
              A single transaction, signed by the offline ML-DSA-87 recovery key, moves the whole
              vault to post-quantum only.
            </p>
          </header>

          <ol className="timeline">
            <li className="hybrid">
              <span className="timeline-when">Before</span>
              <h3>Two locks</h3>
              <p>Ed25519 and ML-DSA must both sign. An attacker has to break both.</p>
            </li>
            <li className="frozen">
              <span className="timeline-when">Q-Day</span>
              <h3>Emergency failover</h3>
              <p>
                The ML-DSA-87 key signs a nonce-protected digest, so the request cannot be
                replayed.
              </p>
            </li>
            <li className="pure">
              <span className="timeline-when">After</span>
              <h3>Quantum-only</h3>
              <p>Ed25519 is revoked and fresh ML-DSA keys are rotated in, atomically.</p>
            </li>
          </ol>

          <div className="actions">
            <button type="button" className="btn primary" onClick={showRecoveredVault}>
              Inspect the recovered vault <ArrowRight size={16} />
            </button>
            <a className="btn" href={txUrl(FAILOVER_TX)} target="_blank" rel="noreferrer">
              View the failover transaction <ExternalLink size={15} />
            </a>
          </div>
        </section>

        <section className="section" id="proof">
          <header className="section-head">
            <h2>Don&apos;t trust us, check the chain</h2>
            <p>Deployments, post-quantum verification and failover, all public on Testnet.</p>
          </header>

          <ul className="tx-list">
            {VERIFIED_TESTNET_TXS.map((tx) => (
              <li key={tx.hash}>
                <a href={txUrl(tx.hash)} target="_blank" rel="noreferrer">
                  <span className="tx-body">
                    <span className="tx-label">{tx.label}</span>
                    <span className="tx-detail">{tx.detail}</span>
                  </span>
                  <span className="tx-hash">
                    {tx.hash.slice(0, 8)}…{tx.hash.slice(-6)}
                  </span>
                  <ExternalLink size={15} />
                </a>
              </li>
            ))}
          </ul>
        </section>
      </main>

      <footer className="wrap footer">
        QORVA · Secure today. Ready for Q-Day. · Built for Stellar Hacks: Full Orbit
      </footer>
    </>
  );
}
