import { type FormEvent, useState } from 'react';
import { CheckCircle2, Clock, Plus, Radar, ShieldX, Trash2, KeyRound } from 'lucide-react';
import {
  gatewayApi,
  type ChallengeResponse,
  type TargetType,
  type TargetView,
} from '../api';

interface TargetsViewProps {
  token: string;
  targets: TargetView[];
  onRefresh: () => Promise<void>;
  onSelectFindings: (target: TargetView) => void;
}

export function TargetsView({ token, targets, onRefresh, onSelectFindings }: TargetsViewProps) {
  const [type, setType] = useState<TargetType>('domain');
  const [value, setValue] = useState('');
  const [platform, setPlatform] = useState('');
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err' | 'warn'; text: string } | null>(null);
  const [activeChallenge, setActiveChallenge] = useState<{
    targetId: string;
    challenge: ChallengeResponse;
  } | null>(null);
  const [otpInput, setOtpInput] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleAddTarget(e: FormEvent) {
    e.preventDefault();
    setFeedback(null);
    setSubmitting(true);
    try {
      await gatewayApi.createTarget(token, {
        type,
        value,
        platform: type === 'username' ? platform : undefined,
      });
      setValue('');
      setPlatform('');
      setFeedback({ kind: 'ok', text: 'Target added. Verify ownership before running any scan.' });
      await onRefresh();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to add target.' });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleIssueChallenge(target: TargetView) {
    setFeedback(null);
    setBusyId(target.id);
    try {
      const challenge = await gatewayApi.issueChallenge(token, target.id);
      setActiveChallenge({ targetId: target.id, challenge });
      setOtpInput('');
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Challenge failed.' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleVerify(target: TargetView) {
    setFeedback(null);
    setBusyId(target.id);
    try {
      await gatewayApi.verifyTarget(
        token,
        target.id,
        target.type === 'email' ? otpInput : undefined,
      );
      setActiveChallenge(null);
      setOtpInput('');
      setFeedback({
        kind: 'ok',
        text: `Ownership verified for ${target.value}. Proof expires in 30 days.`,
      });
      await onRefresh();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Verification failed.' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleScan(target: TargetView, mode: 'discovery' | 'vulnerability' = 'discovery') {
    setFeedback(null);
    setBusyId(target.id);
    try {
      const result = await gatewayApi.startScan(token, target.id, {
        scanMode: mode,
        optInVulnerabilityScan: mode === 'vulnerability',
      });
      setFeedback({
        kind: 'ok',
        text:
          typeof result.findingsCount === 'number'
            ? `Passive DNS & TLS scan completed (${result.findingsCount} findings recorded). Open Findings & report to view ranked fixes and the exposure graph.`
            : 'Scan completed.',
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scan request rejected.';
      setFeedback({ kind: 'warn', text: msg });
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(target: TargetView) {
    setFeedback(null);
    setBusyId(target.id);
    try {
      await gatewayApi.deleteTarget(token, target.id);
      if (activeChallenge?.targetId === target.id) setActiveChallenge(null);
      setFeedback({ kind: 'ok', text: `Deleted ${target.value} and associated records.` });
      await onRefresh();
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Delete failed.' });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-6">
      <section className="border border-slate-800 bg-slate-900/70 p-5">
        <h2 className="text-sm font-semibold text-slate-100 mb-3">Add target for verification</h2>
        <form onSubmit={handleAddTarget} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-2">
            <label htmlFor="target-type" className="block text-xs text-slate-400 mb-1">
              Type
            </label>
            <select
              id="target-type"
              value={type}
              onChange={(e) => setType(e.target.value as TargetType)}
              className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
            >
              <option value="domain">Domain</option>
              <option value="email">Email</option>
              <option value="username">Username</option>
            </select>
          </div>

          <div className={type === 'username' ? 'md:col-span-4' : 'md:col-span-7'}>
            <label htmlFor="target-value" className="block text-xs text-slate-400 mb-1">
              {type === 'domain'
                ? 'Domain (bare hostname)'
                : type === 'email'
                  ? 'Email address'
                  : 'Username'}
            </label>
            <input
              id="target-value"
              type="text"
              required
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={
                type === 'domain'
                  ? 'example.com'
                  : type === 'email'
                    ? 'you@example.com'
                    : 'handle'
              }
              className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {type === 'username' && (
            <div className="md:col-span-3">
              <label htmlFor="target-platform" className="block text-xs text-slate-400 mb-1">
                Platform (required)
              </label>
              <input
                id="target-platform"
                type="text"
                required
                value={platform}
                onChange={(e) => setPlatform(e.target.value)}
                placeholder="github"
                className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          )}

          <div className="md:col-span-3">
            <button
              type="submit"
              disabled={submitting}
              className="w-full bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 text-white text-sm font-medium py-2 px-4 flex items-center justify-center gap-2 cursor-pointer"
            >
              <Plus className="h-4 w-4" />
              {submitting ? 'Adding…' : 'Add target'}
            </button>
          </div>
        </form>
      </section>

      {feedback && (
        <div
          role="status"
          className={`border px-4 py-2.5 text-xs ${
            feedback.kind === 'ok'
              ? 'border-emerald-500/40 bg-emerald-950/40 text-emerald-200'
              : feedback.kind === 'warn'
                ? 'border-amber-500/40 bg-amber-950/40 text-amber-200'
                : 'border-rose-500/40 bg-rose-950/40 text-rose-200'
          }`}
        >
          {feedback.text}
        </div>
      )}

      <section className="border border-slate-800 bg-slate-900/70">
        <div className="px-5 py-3 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Your targets ({targets.length})</h2>
          <span className="text-xs text-slate-400">Verification expires after 30 days</span>
        </div>

        {targets.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-400">
            No targets registered yet. Add a domain, email, or platform-scoped username above.
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {targets.map((target) => {
              const challenge =
                activeChallenge?.targetId === target.id ? activeChallenge.challenge : null;
              return (
                <div key={target.id} className="p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2.5">
                        <span className="text-xs uppercase tracking-wider font-mono text-slate-400">
                          {target.type}
                          {target.platform ? ` / ${target.platform}` : ''}
                        </span>
                        <span className="font-mono text-sm font-medium text-slate-100">
                          {target.value}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 text-xs">
                        {target.verification.status === 'verified' ? (
                          <>
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                            <span className="text-emerald-300">
                              Verified until{' '}
                              {new Date(target.verification.expiresAt!).toLocaleDateString()}
                            </span>
                          </>
                        ) : target.verification.status === 'expired' ? (
                          <>
                            <Clock className="h-3.5 w-3.5 text-amber-400" />
                            <span className="text-amber-300">Expired — re-verify to scan</span>
                          </>
                        ) : (
                          <>
                            <ShieldX className="h-3.5 w-3.5 text-slate-500" />
                            <span className="text-slate-400">Unverified — scans blocked (403)</span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        disabled={busyId === target.id}
                        onClick={() => handleIssueChallenge(target)}
                        className="border border-slate-700 hover:border-slate-500 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        Verify
                      </button>

                      <button
                        type="button"
                        disabled={busyId === target.id}
                        onClick={() => handleScan(target, 'discovery')}
                        className="border border-emerald-700/60 hover:bg-emerald-950/60 bg-slate-950 px-3 py-1.5 text-xs text-emerald-300 flex items-center gap-1.5 cursor-pointer"
                      >
                        <Radar className="h-3.5 w-3.5" />
                        {target.type === 'domain' ? 'Discovery scan' : 'Check exposure'}
                      </button>

                      <button
                        type="button"
                        onClick={() => onSelectFindings(target)}
                        className="border border-slate-700 hover:border-slate-500 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 cursor-pointer"
                      >
                        Findings & report
                      </button>

                      <button
                        type="button"
                        aria-label={`Delete target ${target.value}`}
                        disabled={busyId === target.id}
                        onClick={() => handleDelete(target)}
                        className="border border-rose-900/60 hover:bg-rose-950/60 bg-slate-950 p-1.5 text-rose-300 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {challenge && (
                    <div className="border border-slate-700 bg-slate-950 p-4 space-y-3 text-xs">
                      <p className="text-slate-200 font-medium">{challenge.instructions}</p>
                      {challenge.recordName && challenge.token && (
                        <div className="font-mono text-emerald-300 bg-slate-900 border border-slate-800 p-2.5 break-all">
                          {challenge.method === 'dns_txt'
                            ? `${challenge.recordName}  TXT  "${challenge.token}"`
                            : `Bio token: ${challenge.token}`}
                        </div>
                      )}
                      {challenge.method === 'email_otp' && (
                        <div className="max-w-xs">
                          <label
                            htmlFor={`otp-${target.id}`}
                            className="block text-slate-400 mb-1"
                          >
                            One-time code from email
                          </label>
                          <input
                            id={`otp-${target.id}`}
                            type="text"
                            value={otpInput}
                            onChange={(e) => setOtpInput(e.target.value)}
                            placeholder="12345678"
                            className="w-full border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-slate-100"
                          />
                        </div>
                      )}
                      <div className="flex items-center gap-3">
                        <button
                          type="button"
                          disabled={busyId === target.id}
                          onClick={() => handleVerify(target)}
                          className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 font-medium cursor-pointer"
                        >
                          Confirm proof
                        </button>
                        <span className="text-slate-500">
                          Challenge expires {new Date(challenge.expiresAt).toLocaleTimeString()}
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
