import { useState } from 'react';
import { CheckCircle2, FlaskConical, LoaderCircle, PenLine, XCircle } from 'lucide-react';
import {
  ML_DSA_SPECS,
  QORVA_CONTEXT_STR,
  computeFailoverDigestLocal,
  generateBrowserPqKey,
  signAndVerifyBrowserPq,
  verifyBrowserPq,
  type GeneratedPqKey,
  type MlDsaLevel,
  type SignedPqResult,
} from '../lib/pq';
import CopyButton from './CopyButton';

const TIERS: Array<{ level: MlDsaLevel; title: string; desc: string }> = [
  { level: 44, title: 'Everyday transfer', desc: 'Small payments within the vault limit' },
  { level: 65, title: 'Standard vault', desc: 'Treasury transfers and policy changes' },
  { level: 87, title: 'Emergency recovery', desc: 'Offline key reserved for Q-Day' },
];

const PRESETS = [
  'Send 5 XLM to supplier invoice #1042',
  'Approve monthly treasury rebalance',
  'Rotate vault operational key',
];

interface Approval {
  key: GeneratedPqKey;
  signed: SignedPqResult;
  message: string;
  digest: string | null;
}

interface Tamper {
  message: string;
  valid: boolean;
}

/** Changes a single character so the tamper test is easy to see. */
function tamperWith(message: string): string {
  if (/\d/.test(message)) return message.replace(/\d/, (d) => String((Number(d) + 1) % 10));
  return `${message}!`;
}

function bytes(n: number): string {
  return `${n.toLocaleString('en-US')} B`;
}

export default function SigningLab({ contractId, nonce }: { contractId: string; nonce: bigint }) {
  const [level, setLevel] = useState<MlDsaLevel>(65);
  const [message, setMessage] = useState(PRESETS[0]);
  const [signing, setSigning] = useState(false);
  const [approval, setApproval] = useState<Approval | null>(null);
  const [tamper, setTamper] = useState<Tamper | null>(null);
  const [error, setError] = useState<string | null>(null);

  function reset() {
    setApproval(null);
    setTamper(null);
    setError(null);
  }

  function changeMessage(next: string) {
    setMessage(next);
    reset();
  }

  async function sign() {
    reset();
    setSigning(true);
    try {
      // Let the spinner paint before the synchronous crypto blocks the thread.
      await new Promise((resolve) => window.setTimeout(resolve, 30));
      const key = await generateBrowserPqKey(level);
      const signed = signAndVerifyBrowserPq(key, message);
      const digest =
        level === 65 ? await computeFailoverDigestLocal(contractId, nonce, key.publicKey) : null;
      setApproval({ key, signed, message, digest });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Signing failed in this browser.');
    } finally {
      setSigning(false);
    }
  }

  function runTamperTest() {
    if (!approval) return;
    const altered = tamperWith(approval.message);
    setTamper({
      message: altered,
      valid: verifyBrowserPq(approval.key, approval.signed.signature, altered),
    });
  }

  return (
    <section className="section" id="lab">
      <header className="section-head">
        <h2>Sign with a post-quantum key</h2>
        <p>
          Real NIST FIPS 204 ML-DSA, running entirely in your browser. No wallet, no extension, no
          setup.
        </p>
      </header>

      <div className="lab">
        <div className="panel">
          <fieldset disabled={signing}>
            <legend>1. Choose a security level</legend>
            <div className="tiers">
              {TIERS.map((t) => (
                <button
                  type="button"
                  key={t.level}
                  className="tier"
                  aria-pressed={level === t.level}
                  onClick={() => {
                    setLevel(t.level);
                    reset();
                  }}
                >
                  <span className="tier-title">{t.title}</span>
                  <span className="tier-level">ML-DSA-{t.level}</span>
                  <span className="tier-desc">{t.desc}</span>
                  <span className="tier-size">{bytes(ML_DSA_SPECS[t.level].sigBytes)} signature</span>
                </button>
              ))}
            </div>
          </fieldset>

          <fieldset disabled={signing}>
            <legend>2. Describe what you are approving</legend>
            <input
              className="input"
              aria-label="Transaction or action to approve"
              value={message}
              onChange={(e) => changeMessage(e.target.value)}
            />
            <div className="chips">
              {PRESETS.map((preset) => (
                <button
                  type="button"
                  key={preset}
                  className="chip"
                  onClick={() => changeMessage(preset)}
                >
                  {preset}
                </button>
              ))}
            </div>
          </fieldset>

          <button
            type="button"
            className="btn primary block"
            onClick={() => void sign()}
            disabled={signing || !message.trim()}
          >
            {signing ? <LoaderCircle size={17} className="spin" /> : <PenLine size={17} />}
            {signing ? 'Generating key and signing…' : 'Generate key and sign'}
          </button>
        </div>

        <div className="panel result" aria-live="polite">
          {error && (
            <div className="alert" role="alert">
              <XCircle size={16} />
              <span>{error}</span>
            </div>
          )}

          {!approval && !error && (
            <div className="empty">
              <FlaskConical size={30} />
              <p>
                {signing
                  ? 'Working…'
                  : 'Your signature, timings and verification result appear here.'}
              </p>
            </div>
          )}

          {approval && (
            <>
              <div className={`verdict ${approval.signed.valid ? 'ok' : 'bad'}`}>
                {approval.signed.valid ? <CheckCircle2 size={22} /> : <XCircle size={22} />}
                <div>
                  <strong>
                    {approval.signed.valid ? 'Signature verified' : 'Verification failed'}
                  </strong>
                  <span>{approval.message}</span>
                </div>
              </div>

              <dl className="timings">
                <div>
                  <dt>Keygen</dt>
                  <dd>{approval.key.keygenMs} ms</dd>
                </div>
                <div>
                  <dt>Sign</dt>
                  <dd>{approval.signed.signMs} ms</dd>
                </div>
                <div>
                  <dt>Verify</dt>
                  <dd>{approval.signed.verifyMs} ms</dd>
                </div>
              </dl>

              <dl className="proof-data">
                <div>
                  <dt>
                    Signature · {bytes(approval.signed.signature.length)}
                    <CopyButton value={approval.signed.signatureHex} label="signature" />
                  </dt>
                  <dd>{approval.signed.signatureHex.slice(0, 128)}…</dd>
                </div>
                <div>
                  <dt>
                    Public key SHA-256 · key is {bytes(approval.key.publicKey.length)}
                    <CopyButton value={approval.key.fingerprint} label="key fingerprint" />
                  </dt>
                  <dd>{approval.key.fingerprint}</dd>
                </div>
                {approval.digest && (
                  <div>
                    <dt>
                      Q-Day failover digest for this key
                      <CopyButton value={approval.digest} label="failover digest" />
                    </dt>
                    <dd>{approval.digest}</dd>
                  </div>
                )}
                <div>
                  <dt>Domain context</dt>
                  <dd>{QORVA_CONTEXT_STR}</dd>
                </div>
              </dl>

              <button type="button" className="btn block" onClick={runTamperTest}>
                Tamper test: change one character and re-verify
              </button>

              {tamper && (
                <div className={`verdict ${tamper.valid ? 'bad' : 'ok'}`}>
                  {tamper.valid ? <XCircle size={22} /> : <CheckCircle2 size={22} />}
                  <div>
                    <strong>
                      {tamper.valid
                        ? 'Altered message was accepted'
                        : 'Altered message rejected, as it should be'}
                    </strong>
                    <span>{tamper.message}</span>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </section>
  );
}
