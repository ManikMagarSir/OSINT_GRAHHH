import { type FormEvent, useEffect, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  FileText,
  Search,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import { scanApi, type AiConfigView } from '../api';
import {
  AI_PROVIDER_PRESETS,
  nextOnboardingStep,
  prevOnboardingStep,
  type SetupStep,
  validateOnboardingAiFields,
} from '../utils/onboarding';

interface SetupGuideModalProps {
  open: boolean;
  aiConfig: AiConfigView | null;
  onAiConfigChange: (next: AiConfigView) => void;
  onFinish: () => void;
}

const STEP_LABELS: ReadonlyArray<{ step: SetupStep; num: string; label: string; hint: string }> = [
  { step: 1, num: '01', label: 'Welcome', hint: 'What it checks' },
  { step: 2, num: '02', label: 'Quick Guide', hint: '3-step workflow' },
  { step: 3, num: '03', label: 'AI Sidekick', hint: 'Optional API key' },
];

export function SetupGuideModal({
  open,
  aiConfig,
  onAiConfigChange,
  onFinish,
}: SetupGuideModalProps) {
  const [step, setStep] = useState<SetupStep>(1);
  const [baseUrl, setBaseUrl] = useState(aiConfig?.baseUrl ?? '');
  const [model, setModel] = useState(aiConfig?.model ?? '');
  const [apiKey, setApiKey] = useState('');
  const [editingConfigured, setEditingConfigured] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setStep(1);
    setError(null);
    setStatusMessage(null);
    setApiKey('');
    setEditingConfigured(false);
    setBaseUrl(aiConfig?.baseUrl ?? '');
    setModel(aiConfig?.model ?? '');
  }, [open, aiConfig?.baseUrl, aiConfig?.model]);

  useEffect(() => {
    if (!open) return;
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        onFinish();
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, onFinish]);

  if (!open) return null;

  const showApiForm = !aiConfig?.configured || editingConfigured;

  async function handleTestConnection() {
    const check = validateOnboardingAiFields({ baseUrl, model });
    if (!check.ok) {
      setError(check.error);
      setStatusMessage(null);
      return;
    }
    setTesting(true);
    setError(null);
    setStatusMessage(null);
    try {
      const res = await scanApi.testAiConnection({
        baseUrl: baseUrl.trim(),
        model: model.trim(),
        apiKey: apiKey.trim() || undefined,
      });
      if (res.ok) {
        setStatusMessage(res.message);
      } else {
        setError(res.message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Connection test could not complete.');
    } finally {
      setTesting(false);
    }
  }

  async function handleSaveAndFinish(e: FormEvent) {
    e.preventDefault();
    const check = validateOnboardingAiFields({ baseUrl, model });
    if (!check.ok) {
      setError(check.error);
      setStatusMessage(null);
      return;
    }
    setSaving(true);
    setError(null);
    setStatusMessage(null);
    try {
      const saved = await scanApi.saveAiConfig({
        baseUrl: baseUrl.trim(),
        model: model.trim(),
        apiKey: apiKey.trim() || undefined,
      });
      onAiConfigChange(saved);
      onFinish();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save AI API settings.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      className="no-print fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6 bg-zinc-950/60 backdrop-blur-sm"
      role="presentation"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="setup-guide-title"
        className="w-full max-w-3xl rounded-2xl sm:rounded-3xl border border-black/10 bg-white shadow-[0_24px_70px_-12px_rgba(0,0,0,0.3)] flex flex-col sm:grid sm:grid-cols-[220px_1fr] max-h-[92dvh] overflow-hidden"
      >
        {/* Desktop left obsidian step rail */}
        <aside className="hidden sm:flex flex-col justify-between bg-[#09090B] text-white p-6">
          <div className="space-y-7">
            <div className="space-y-1">
              <div className="text-base font-bold tracking-[-0.02em] font-[var(--font-display)]">
                Exposure Audit
              </div>
              <div className="text-xs text-zinc-400">First-time setup</div>
            </div>

            <nav className="space-y-1.5" role="tablist" aria-label="Setup steps">
              {STEP_LABELS.map((item) => {
                const active = step === item.step;
                const passed = item.step < step;
                return (
                  <button
                    key={item.step}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => {
                      setError(null);
                      setStatusMessage(null);
                      setStep(item.step);
                    }}
                    className={`w-full text-left px-3 py-2.5 rounded-xl flex items-start gap-3 transition-colors cursor-pointer ${
                      active
                        ? 'bg-white/10 text-white'
                        : 'text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.04]'
                    }`}
                  >
                    <span
                      className={`font-mono text-[11px] tabular-nums mt-0.5 ${
                        active ? 'text-blue-400 font-semibold' : passed ? 'text-emerald-400' : 'text-zinc-500'
                      }`}
                    >
                      {item.num}
                    </span>
                    <div className="min-w-0">
                      <div className={`text-xs ${active ? 'font-semibold text-white' : 'font-medium'}`}>
                        {item.label}
                      </div>
                      <div className="text-[11px] text-zinc-500 truncate">{item.hint}</div>
                    </div>
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="pt-6 border-t border-white/10 text-[11px] text-zinc-400 leading-relaxed">
            Public internet records only. Everything stays private on this device.
          </div>
        </aside>

        {/* Right content column (full column on mobile) */}
        <div className="flex flex-col min-h-0 flex-1 bg-white">
          {/* Mobile compact dark header + step progress */}
          <div className="sm:hidden bg-[#09090B] text-white px-4 pt-3.5 pb-3 space-y-2.5 shrink-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-zinc-200 tabular-nums">
                Exposure Audit · Step {step} of 3
              </span>
              <button
                type="button"
                onClick={onFinish}
                aria-label="Skip setup and load dashboard"
                className="min-h-[36px] px-2 -mr-1.5 rounded-lg inline-flex items-center gap-1 text-xs font-medium text-zinc-300 hover:text-white cursor-pointer whitespace-nowrap"
              >
                <span>Skip</span>
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              {STEP_LABELS.map((item) => (
                <button
                  key={item.step}
                  type="button"
                  onClick={() => {
                    setError(null);
                    setStatusMessage(null);
                    setStep(item.step);
                  }}
                  className="text-left space-y-1 cursor-pointer"
                >
                  <div
                    className={`h-1 rounded-full transition-colors ${
                      item.step <= step ? 'bg-blue-500' : 'bg-white/15'
                    }`}
                  />
                  <div
                    className={`text-[11px] truncate ${
                      step === item.step ? 'text-white font-semibold' : 'text-zinc-400'
                    }`}
                  >
                    {item.label}
                  </div>
                </button>
              ))}
            </div>
          </div>

          {/* Desktop subtle close / step header */}
          <div className="hidden sm:flex items-center justify-between px-7 pt-5 pb-1 shrink-0">
            <span className="text-xs font-medium text-zinc-500 tabular-nums">
              Step {step} of 3
            </span>
            <button
              type="button"
              onClick={onFinish}
              aria-label="Skip setup and load dashboard"
              className="min-h-[34px] px-2.5 -mr-2 rounded-lg inline-flex items-center gap-1.5 text-xs font-medium text-zinc-500 hover:text-zinc-950 hover:bg-zinc-100 transition-colors cursor-pointer whitespace-nowrap"
            >
              <span>Skip</span>
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="px-4 sm:px-7 py-4 sm:py-5 overflow-y-auto flex-1 space-y-4 sm:space-y-5">
            {step === 1 && (
              <>
                <div className="space-y-2">
                  <h2
                    id="setup-guide-title"
                    className="text-xl sm:text-2xl font-bold tracking-[-0.025em] text-zinc-950 text-balance"
                  >
                    Welcome to Exposure Audit
                  </h2>
                  <p className="text-sm text-zinc-600 leading-relaxed">
                    See what strangers, data leaks, and public sites reveal about an email, username, phone number, or link — explained in plain English.
                  </p>
                </div>

                <div className="space-y-2.5">
                  <div className="rounded-2xl bg-zinc-50 p-3.5 sm:p-4 flex items-start gap-3.5">
                    <div className="w-9 h-9 rounded-xl bg-emerald-100/80 text-emerald-700 flex items-center justify-center shrink-0">
                      <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    </div>
                    <div className="space-y-0.5 min-w-0">
                      <div className="text-sm font-semibold text-zinc-950">
                        Public info only, kept private
                      </div>
                      <p className="text-xs text-zinc-600 leading-relaxed">
                        Never logs into accounts or alerts anyone you check. Your history stays saved locally on this device.
                      </p>
                    </div>
                  </div>

                  <div className="rounded-2xl bg-zinc-50 p-3.5 sm:p-4 flex items-start gap-3.5">
                    <div className="w-9 h-9 rounded-xl bg-blue-100/80 text-blue-700 flex items-center justify-center shrink-0">
                      <Search className="h-4 w-4" aria-hidden="true" />
                    </div>
                    <div className="space-y-0.5 min-w-0">
                      <div className="text-sm font-semibold text-zinc-950">
                        Works immediately with no API key
                      </div>
                      <p className="text-xs text-zinc-600 leading-relaxed">
                        Instant lookups check social accounts, leaked paste pages, phone regions, site previews, and archived snapshots.
                      </p>
                    </div>
                  </div>

                  <div className="rounded-2xl bg-zinc-50 p-3.5 sm:p-4 flex items-start gap-3.5">
                    <div className="w-9 h-9 rounded-xl bg-amber-100/80 text-amber-700 flex items-center justify-center shrink-0">
                      <FileText className="h-4 w-4" aria-hidden="true" />
                    </div>
                    <div className="space-y-0.5 min-w-0">
                      <div className="text-sm font-semibold text-zinc-950">
                        Clear answers &amp; one-click PDF reports
                      </div>
                      <p className="text-xs text-zinc-600 leading-relaxed">
                        Separates real red flags from harmless setup noise and lets you export clean summary reports.
                      </p>
                    </div>
                  </div>
                </div>
              </>
            )}

            {step === 2 && (
              <>
                <div className="space-y-2">
                  <h2
                    id="setup-guide-title"
                    className="text-xl sm:text-2xl font-bold tracking-[-0.025em] text-zinc-950 text-balance"
                  >
                    Quick guide: 3 steps to a clean check
                  </h2>
                  <p className="text-sm text-zinc-600 leading-relaxed">
                    Follow these three quick habits whenever you check your own footprint, a friend&apos;s email, or an unfamiliar link.
                  </p>
                </div>

                <div className="space-y-2.5">
                  <div className="rounded-2xl bg-zinc-50 p-3.5 sm:p-4 flex items-start gap-3.5">
                    <span className="w-7 h-7 rounded-full bg-zinc-950 text-white font-mono text-xs font-semibold tabular-nums flex items-center justify-center shrink-0 mt-0.5">
                      1
                    </span>
                    <div className="space-y-0.5 min-w-0">
                      <div className="text-sm font-semibold text-zinc-950">
                        Drop anything into the lookup bar
                      </div>
                      <p className="text-xs text-zinc-600 leading-relaxed">
                        Type an email, @username, phone number, website, or IP. Use <strong className="font-semibold text-zinc-900">Check several at once</strong> for a full list.
                      </p>
                    </div>
                  </div>

                  <div className="rounded-2xl bg-zinc-50 p-3.5 sm:p-4 flex items-start gap-3.5">
                    <span className="w-7 h-7 rounded-full bg-zinc-950 text-white font-mono text-xs font-semibold tabular-nums flex items-center justify-center shrink-0 mt-0.5">
                      2
                    </span>
                    <div className="space-y-0.5 min-w-0">
                      <div className="text-sm font-semibold text-zinc-950">
                        Follow connected clues &amp; archives
                      </div>
                      <p className="text-xs text-zinc-600 leading-relaxed">
                        Click any card to preview profiles, check old deleted pages in <strong className="font-semibold text-zinc-900">Time Machine</strong>, and connect linked leads automatically.
                      </p>
                    </div>
                  </div>

                  <div className="rounded-2xl bg-zinc-50 p-3.5 sm:p-4 flex items-start gap-3.5">
                    <span className="w-7 h-7 rounded-full bg-zinc-950 text-white font-mono text-xs font-semibold tabular-nums flex items-center justify-center shrink-0 mt-0.5">
                      3
                    </span>
                    <div className="space-y-0.5 min-w-0">
                      <div className="text-sm font-semibold text-zinc-950">
                        Mark what you reviewed &amp; export
                      </div>
                      <p className="text-xs text-zinc-600 leading-relaxed">
                        Tag clues as <strong className="font-semibold text-zinc-900">Sorted out</strong> or <strong className="font-semibold text-zinc-900">Looks fine</strong>, add notes, and save a PDF or text summary.
                      </p>
                    </div>
                  </div>
                </div>
              </>
            )}

            {step === 3 && (
              <form id="onboarding-ai-form" onSubmit={handleSaveAndFinish} noValidate className="space-y-3.5 sm:space-y-4">
                <div className="space-y-1.5">
                  <h2
                    id="setup-guide-title"
                    className="text-xl sm:text-2xl font-bold tracking-[-0.025em] text-zinc-950 text-balance"
                  >
                    Connect an AI Sidekick (optional)
                  </h2>
                  <p className="text-sm text-zinc-600 leading-relaxed">
                    Standard lookups work 100% without AI. Add an OpenAI-compatible API key or local app (like Ollama) only if you want automated follow-up checks.
                  </p>
                </div>

                {!showApiForm && aiConfig ? (
                  <div className="rounded-2xl bg-zinc-50 p-4 space-y-2.5">
                    <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700">
                      <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>AI Sidekick is already connected</span>
                    </div>
                    <div className="text-xs text-zinc-600 font-mono break-all">
                      {aiConfig.model} · {aiConfig.baseUrl}
                    </div>
                    <button
                      type="button"
                      onClick={() => setEditingConfigured(true)}
                      className="text-xs font-semibold text-blue-600 hover:text-blue-700 underline underline-offset-2 cursor-pointer"
                    >
                      Change API settings
                    </button>
                  </div>
                ) : (
                  <div className="space-y-3 pt-0.5">
                    <div className="space-y-1.5">
                      <div className="text-xs font-medium text-zinc-700">Quick-fill a provider:</div>
                      <div className="flex flex-wrap gap-1.5">
                        {AI_PROVIDER_PRESETS.filter((p) => p.label !== 'Ollama (Docker)').map((preset) => {
                          const selected = baseUrl === preset.baseUrl && model === preset.model;
                          return (
                            <button
                              key={preset.label}
                              type="button"
                              onClick={() => {
                                setBaseUrl(preset.baseUrl);
                                setModel(preset.model);
                                setError(null);
                                setStatusMessage(null);
                              }}
                              className={`min-h-[34px] px-3 py-1 rounded-xl text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                                selected
                                  ? 'bg-zinc-950 text-white'
                                  : 'bg-zinc-100 hover:bg-zinc-200/80 text-zinc-800'
                              }`}
                            >
                              {preset.shortLabel}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 sm:gap-3">
                      <label className="space-y-1 block">
                        <span className="text-xs font-semibold text-zinc-800">Service web address</span>
                        <input
                          type="url"
                          value={baseUrl}
                          onChange={(e) => {
                            setBaseUrl(e.target.value);
                            if (error) setError(null);
                          }}
                          placeholder="https://api.openai.com/v1"
                          className="w-full h-10 sm:h-11 px-3 rounded-xl bg-zinc-100/80 border border-transparent focus:bg-white focus:border-zinc-900 text-xs font-mono text-zinc-950 placeholder:text-zinc-500 transition-colors"
                        />
                      </label>

                      <label className="space-y-1 block">
                        <span className="text-xs font-semibold text-zinc-800">AI model name</span>
                        <input
                          type="text"
                          value={model}
                          onChange={(e) => {
                            setModel(e.target.value);
                            if (error) setError(null);
                          }}
                          placeholder="gpt-4.1-mini"
                          className="w-full h-10 sm:h-11 px-3 rounded-xl bg-zinc-100/80 border border-transparent focus:bg-white focus:border-zinc-900 text-xs font-mono text-zinc-950 placeholder:text-zinc-500 transition-colors"
                        />
                      </label>
                    </div>

                    <label className="space-y-1 block">
                      <span className="text-xs font-semibold text-zinc-800">
                        API key (leave blank for local apps like Ollama)
                      </span>
                      <input
                        type="password"
                        autoComplete="off"
                        value={apiKey}
                        onChange={(e) => setApiKey(e.target.value)}
                        placeholder="Paste API key (stays safely on server)"
                        className="w-full h-10 sm:h-11 px-3 rounded-xl bg-zinc-100/80 border border-transparent focus:bg-white focus:border-zinc-900 text-xs font-mono text-zinc-950 placeholder:text-zinc-500 transition-colors"
                      />
                    </label>

                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <button
                        type="button"
                        disabled={testing}
                        onClick={handleTestConnection}
                        className="min-h-[38px] px-3.5 rounded-xl border border-black/10 bg-white hover:border-black/25 disabled:text-zinc-400 text-xs font-medium text-zinc-800 transition-colors cursor-pointer whitespace-nowrap"
                      >
                        {testing ? 'Checking connection…' : 'Test connection'}
                      </button>
                      <span className="text-xs text-zinc-500">
                        Change or skip anytime in AI Sidekick
                      </span>
                    </div>
                  </div>
                )}

                {error && (
                  <div
                    role="alert"
                    className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900"
                  >
                    {error}
                  </div>
                )}

                {statusMessage && (
                  <div
                    role="status"
                    className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900"
                  >
                    {statusMessage}
                  </div>
                )}
              </form>
            )}
          </div>

          <div
            key={`footer-step-${step}`}
            className="px-4 sm:px-7 py-3 sm:py-4 border-t border-black/[0.06] bg-zinc-50/70 flex items-center justify-between gap-2 shrink-0"
          >
            {step === 1 ? (
              <>
                <button
                  key="step1-skip"
                  type="button"
                  onClick={onFinish}
                  className="min-h-[44px] sm:min-h-[40px] px-3 rounded-xl text-xs font-medium text-zinc-600 hover:text-zinc-950 hover:bg-zinc-200/60 transition-colors cursor-pointer whitespace-nowrap"
                >
                  Skip setup
                </button>
                <button
                  key="step1-next"
                  type="button"
                  onClick={() => setStep(nextOnboardingStep(step))}
                  className="min-h-[44px] sm:min-h-[40px] px-5 rounded-xl bg-zinc-950 hover:bg-zinc-800 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <span>Next: Quick Guide</span>
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </>
            ) : step === 2 ? (
              <>
                <button
                  key="step2-back"
                  type="button"
                  onClick={() => setStep(prevOnboardingStep(step))}
                  className="min-h-[44px] sm:min-h-[40px] px-2.5 sm:px-3 rounded-xl text-xs font-medium text-zinc-600 hover:text-zinc-950 hover:bg-zinc-200/60 inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Back</span>
                </button>
                <div className="flex items-center gap-2">
                  <button
                    key="step2-skip"
                    type="button"
                    onClick={onFinish}
                    className="min-h-[44px] sm:min-h-[40px] px-3 rounded-xl text-xs font-medium text-zinc-600 hover:text-zinc-950 hover:bg-zinc-200/60 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <span className="sm:hidden">Skip</span>
                    <span className="hidden sm:inline">Skip to dashboard</span>
                  </button>
                  <button
                    key="step2-next"
                    type="button"
                    onClick={() => setStep(nextOnboardingStep(step))}
                    className="min-h-[44px] sm:min-h-[40px] px-4 sm:px-5 rounded-xl bg-zinc-950 hover:bg-zinc-800 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <span>Next: AI Setup</span>
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </>
            ) : (
              <>
                <button
                  key="step3-back"
                  type="button"
                  onClick={() => {
                    setError(null);
                    setStatusMessage(null);
                    setStep(prevOnboardingStep(step));
                  }}
                  className="min-h-[44px] sm:min-h-[40px] px-2.5 sm:px-3 rounded-xl text-xs font-medium text-zinc-600 hover:text-zinc-950 hover:bg-zinc-200/60 inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Back</span>
                </button>
                <div className="flex items-center justify-end gap-2">
                  {showApiForm ? (
                    <>
                      <button
                        key="step3-skip"
                        type="button"
                        onClick={onFinish}
                        className="min-h-[44px] sm:min-h-[40px] px-3 sm:px-3.5 rounded-xl border border-black/10 bg-white hover:border-black/25 text-xs font-medium text-zinc-700 hover:text-zinc-950 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                      >
                        <span className="sm:hidden">Skip</span>
                        <span className="hidden sm:inline">Skip &amp; Load Dashboard</span>
                      </button>
                      <button
                        key="step3-submit"
                        type="submit"
                        form="onboarding-ai-form"
                        disabled={saving}
                        className="min-h-[44px] sm:min-h-[40px] px-3.5 sm:px-5 rounded-xl bg-zinc-950 hover:bg-zinc-800 disabled:bg-zinc-200 disabled:text-zinc-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                      >
                        <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{saving ? 'Saving…' : 'Save & Load Dashboard'}</span>
                      </button>
                    </>
                  ) : (
                    <button
                      key="step3-finish"
                      type="button"
                      onClick={onFinish}
                      className="min-h-[44px] sm:min-h-[40px] px-5 rounded-xl bg-zinc-950 hover:bg-zinc-800 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <span>Load Dashboard</span>
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
