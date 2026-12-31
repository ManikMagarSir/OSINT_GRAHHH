import { type FormEvent, useEffect, useState } from 'react';
import { scanApi, type AiConfigView, type OsintToolInfo } from '../api';
import { AI_PROVIDER_PRESETS } from '../utils/onboarding';

const PRESETS = AI_PROVIDER_PRESETS;

const CATEGORY_LABELS: Record<OsintToolInfo['category'], string> = {
  dns: 'Website & email setup',
  network: 'Server & hosting',
  identity: 'Public profiles & leaks',
  web: 'Web pages & history',
  report: 'Saving findings',
};

interface AiSettingsViewProps {
  config: AiConfigView | null;
  tools: OsintToolInfo[];
  onConfigChange: (next: AiConfigView) => void;
}

export function AiSettingsView({ config, tools, onConfigChange }: AiSettingsViewProps) {
  const [baseUrl, setBaseUrl] = useState(config?.baseUrl ?? '');
  const [model, setModel] = useState(config?.model ?? '');
  const [apiKey, setApiKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [availableModels, setAvailableModels] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    setBaseUrl(config?.baseUrl ?? '');
    setModel(config?.model ?? '');
  }, [config?.baseUrl, config?.model]);

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    if (!baseUrl.trim() || !model.trim()) {
      setError('Pick a provider above or enter both the service address and model name first.');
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
      setApiKey('');
      onConfigChange(saved);
      setStatusMessage(`Connected ${saved.model}. Your API key is saved privately on this server.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save AI Helper settings.');
    } finally {
      setSaving(false);
    }
  }

  async function handleTest() {
    if (!baseUrl.trim()) {
      setError('Choose a provider preset or enter a service address first.');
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
      setAvailableModels(res.models);
      if (res.ok) {
        setStatusMessage(res.message);
      } else {
        setError(res.message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Connection check failed.');
    } finally {
      setTesting(false);
    }
  }

  async function handleRemove() {
    setRemoving(true);
    setError(null);
    setStatusMessage(null);
    try {
      const cleared = await scanApi.deleteAiConfig();
      setApiKey('');
      setAvailableModels([]);
      onConfigChange(cleared);
      setStatusMessage('AI Helper settings removed.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not remove AI Helper settings.');
    } finally {
      setRemoving(false);
    }
  }

  return (
    <div className="space-y-8">
      <section className="rounded-3xl border border-black/[0.08] bg-white p-6 sm:p-7 space-y-5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
        <div className="space-y-1.5">
          <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-950 text-balance">
            AI Sidekick (Optional)
          </h1>
          <p className="text-sm text-zinc-600 max-w-3xl leading-relaxed">
            Quick lookups work right away with no AI key. If you want an AI Sidekick to automatically follow clues and write friendly plain-English summaries, connect your preferred AI service or local model below.
          </p>
        </div>

        <form onSubmit={handleSave} noValidate className="space-y-5 pt-3 border-t border-zinc-100">
          <div className="space-y-2">
            <div className="text-xs font-medium text-zinc-700">Quick-fill a popular service:</div>
            <div className="flex flex-wrap items-center gap-2">
              {PRESETS.map((preset) => {
                const isSelected = baseUrl === preset.baseUrl && model === preset.model;
                return (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => {
                      setBaseUrl(preset.baseUrl);
                      setModel(preset.model);
                      setStatusMessage(null);
                      setError(null);
                    }}
                    className={`min-h-[34px] px-3 py-1 rounded-xl border text-xs font-medium transition-colors cursor-pointer ${
                      isSelected
                        ? 'border-zinc-950 bg-zinc-950 text-white'
                        : 'border-black/[0.08] bg-zinc-100/80 hover:border-zinc-400 text-zinc-800'
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <label className="space-y-1.5 block">
              <span className="text-xs font-semibold text-zinc-800">Service web address</span>
              <input
                type="url"
                required
                aria-invalid={Boolean(error && !baseUrl.trim())}
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="https://api.openai.com/v1"
                className="w-full h-11 px-3.5 rounded-xl bg-zinc-100/80 border border-black/[0.08] focus:bg-white focus:border-zinc-950 text-xs font-mono text-zinc-950 placeholder:text-zinc-400"
              />
            </label>

            <label className="space-y-1.5 block">
              <span className="text-xs font-semibold text-zinc-800">AI model name</span>
              <input
                type="text"
                required
                aria-invalid={Boolean(error && !model.trim())}
                list="ai-model-options"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder="gpt-4.1-mini"
                className="w-full h-11 px-3.5 rounded-xl bg-zinc-100/80 border border-black/[0.08] focus:bg-white focus:border-zinc-950 text-xs font-mono text-zinc-950 placeholder:text-zinc-400"
              />
              {availableModels.length > 0 && (
                <datalist id="ai-model-options">
                  {availableModels.map((m) => (
                    <option key={m} value={m} />
                  ))}
                </datalist>
              )}
            </label>
          </div>

          <label className="space-y-1.5 block">
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-xs font-semibold text-zinc-800">API key (leave blank for local apps like Ollama)</span>
              {config?.hasApiKey && (
                <span className="text-xs font-semibold text-blue-600">
                  Saved ({config.apiKeyPreview})
                </span>
              )}
            </div>
            <input
              type="password"
              autoComplete="off"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder={
                config?.hasApiKey
                  ? 'Leave blank to keep saved key, or paste new'
                  : 'Paste API key (stays safely on server)'
              }
              className="w-full h-11 px-3.5 rounded-xl bg-zinc-100/80 border border-black/[0.08] focus:bg-white focus:border-zinc-950 text-xs font-mono text-zinc-950 placeholder:text-zinc-400"
            />
          </label>

          {error && (
            <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
              {error}
            </div>
          )}

          {statusMessage && (
            <div role="status" className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900">
              {statusMessage}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="submit"
                disabled={saving}
                className="min-h-[42px] px-5 rounded-xl bg-zinc-950 hover:bg-zinc-800 disabled:bg-zinc-200 disabled:text-zinc-500 text-white text-xs font-semibold transition-colors cursor-pointer disabled:cursor-not-allowed whitespace-nowrap"
              >
                {saving ? 'Saving…' : 'Save AI Sidekick'}
              </button>
              <button
                type="button"
                disabled={testing}
                onClick={handleTest}
                className="min-h-[42px] px-4 rounded-xl border border-black/[0.08] bg-white hover:border-zinc-400 disabled:text-zinc-400 text-xs font-medium text-zinc-800 transition-colors cursor-pointer disabled:cursor-not-allowed whitespace-nowrap"
              >
                {testing ? 'Checking…' : 'Test connection'}
              </button>
            </div>

            {config?.configured && (
              <button
                type="button"
                disabled={removing}
                onClick={handleRemove}
                className="min-h-[40px] px-3 text-xs font-medium text-rose-700 hover:text-rose-800 transition-colors cursor-pointer whitespace-nowrap"
              >
                {removing ? 'Removing…' : 'Remove saved settings'}
              </button>
            )}
          </div>

          <p className="text-xs text-zinc-500 leading-relaxed">
            Your key stays inside the app&apos;s private database and is never shared with third parties.
            {config?.allowLocalBaseUrl
              ? ' Local tools like Ollama and LM Studio work automatically with no API key.'
              : ' Only encrypted HTTPS endpoints are enabled on this server.'}
          </p>
        </form>
      </section>

      <section className="space-y-3">
        <div className="space-y-1">
          <h2 className="font-display text-lg font-semibold text-zinc-950">
            What AI Sidekick can look up ({tools.length} built-in checks)
          </h2>
          <p className="text-sm text-zinc-600">
            Every check looks strictly at public internet records and never touches private networks or logins.
          </p>
        </div>

        <div className="rounded-2xl border border-black/[0.08] bg-white overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-black/[0.08] bg-zinc-50/90 text-zinc-600 font-semibold">
              <tr>
                <th className="px-4 py-3">Area</th>
                <th className="px-4 py-3">Check name</th>
                <th className="px-4 py-3">What it looks up</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 align-top">
              {tools.map((tool) => (
                <tr key={tool.name} className="hover:bg-zinc-50 transition-colors">
                  <td className="px-4 py-3 text-blue-600 font-medium whitespace-nowrap">
                    {CATEGORY_LABELS[tool.category] ?? tool.category}
                  </td>
                  <td className="px-4 py-3 font-mono text-zinc-700 whitespace-nowrap">
                    {tool.name.replaceAll('_', ' ')}
                  </td>
                  <td className="px-4 py-3 text-zinc-600 leading-relaxed min-w-[280px]">
                    {tool.description}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
