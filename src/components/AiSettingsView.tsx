import { type FormEvent, useEffect, useState } from 'react';
import { scanApi, type AiConfigView, type OsintToolInfo } from '../api';

const PRESETS = [
  { label: 'OpenAI', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4.1-mini' },
  { label: 'OpenRouter', baseUrl: 'https://openrouter.ai/api/v1', model: 'openai/gpt-4.1-mini' },
  { label: 'Groq', baseUrl: 'https://api.groq.com/openai/v1', model: 'llama-3.3-70b-versatile' },
  { label: 'DeepSeek', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
  { label: 'Ollama (Local)', baseUrl: 'http://127.0.0.1:11434/v1', model: 'llama3.2' },
  { label: 'Ollama (Docker)', baseUrl: 'http://host.docker.internal:11434/v1', model: 'llama3.2' },
  { label: 'LM Studio', baseUrl: 'http://127.0.0.1:1234/v1', model: 'local-model' },
] as const;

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
    setSaving(true);
    setError(null);
    setStatusMessage(null);
    try {
      const saved = await scanApi.saveAiConfig({
        baseUrl,
        model,
        apiKey: apiKey.trim() || undefined,
      });
      setApiKey('');
      onConfigChange(saved);
      setStatusMessage(`Saved ${saved.model} on the server database. Your API key stays on the server.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save AI settings.');
    } finally {
      setSaving(false);
    }
  }

  async function handleTest() {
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
      setError(err instanceof Error ? err.message : 'Connection test failed.');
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
      setStatusMessage('Removed saved AI configuration and key.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not remove AI settings.');
    } finally {
      setRemoving(false);
    }
  }

  return (
    <div className="space-y-10">
      <section className="space-y-5">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">AI investigator</h1>
          <p className="text-sm text-slate-400 max-w-3xl">
            Connect any OpenAI-compatible API endpoint so the model can autonomously choose OSINT tools, follow leads, and save findings to the server database.
          </p>
        </div>

        <form
          onSubmit={handleSave}
          className="border border-slate-800 bg-slate-900/50 p-6 space-y-5"
        >
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="text-slate-500">Presets:</span>
            {PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => {
                  setBaseUrl(preset.baseUrl);
                  setModel(preset.model);
                  setStatusMessage(null);
                  setError(null);
                }}
                className="font-mono text-slate-300 hover:text-emerald-400 transition-colors cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <label className="space-y-1.5 block">
              <span className="text-xs font-medium text-slate-300">API base URL</span>
              <input
                type="url"
                required
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="https://api.openai.com/v1"
                className="w-full h-10 px-3 bg-[#0b0f17] border border-slate-700 focus:border-emerald-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
              />
            </label>

            <label className="space-y-1.5 block">
              <span className="text-xs font-medium text-slate-300">Model</span>
              <input
                type="text"
                required
                list="ai-model-options"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder="gpt-4.1-mini"
                className="w-full h-10 px-3 bg-[#0b0f17] border border-slate-700 focus:border-emerald-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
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
              <span className="text-xs font-medium text-slate-300">API key</span>
              {config?.hasApiKey && (
                <span className="text-[11px] font-mono text-emerald-400">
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
                  ? 'Leave blank to keep the saved key, or paste a new one'
                  : 'Optional for local LLMs; sk-… stored server-side and never returned to browser'
              }
              className="w-full h-10 px-3 bg-[#0b0f17] border border-slate-700 focus:border-emerald-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
            />
          </label>

          {error && (
            <div role="alert" className="border border-rose-500/40 bg-rose-950/30 px-3.5 py-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}

          {statusMessage && (
            <div role="status" className="border border-emerald-500/40 bg-emerald-950/30 px-3.5 py-2.5 text-xs text-emerald-200">
              {statusMessage}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="submit"
                disabled={saving || !baseUrl.trim() || !model.trim()}
                className="h-9 px-5 bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed"
              >
                {saving ? 'Saving…' : 'Save settings'}
              </button>
              <button
                type="button"
                disabled={testing || !baseUrl.trim()}
                onClick={handleTest}
                className="h-9 px-4 border border-slate-700 hover:border-slate-500 disabled:text-slate-600 text-xs font-medium text-slate-200 transition-colors cursor-pointer disabled:cursor-not-allowed"
              >
                {testing ? 'Testing…' : 'Test & fetch models'}
              </button>
            </div>

            {config?.configured && (
              <button
                type="button"
                disabled={removing}
                onClick={handleRemove}
                className="h-9 px-3 text-xs text-rose-400 hover:text-rose-300 transition-colors cursor-pointer"
              >
                {removing ? 'Removing…' : 'Remove config'}
              </button>
            )}
          </div>

          <p className="text-[11px] text-slate-500 leading-relaxed">
            For remote APIs, use HTTPS. API keys are saved only inside the server database and masked in API responses.
            {config?.allowLocalBaseUrl
              ? ' Local & Docker-host HTTP endpoints (Ollama / LM Studio / host.docker.internal) work out of the box with no API key required.'
              : ' Local HTTP AI endpoints are disabled on this server (ALLOW_LOCAL_AI_BASE_URL=false).'}
          </p>
        </form>
      </section>

      <section className="space-y-3">
        <div className="space-y-1">
          <h2 className="text-lg font-semibold tracking-tight text-slate-100">
            OSINT tools available to the AI ({tools.length})
          </h2>
          <p className="text-xs text-slate-400">
            Every tool validates inputs server-side, blocks private/internal networks, and reports blocked or timed-out probes as <span className="font-mono text-slate-300">unknown</span>.
          </p>
        </div>

        <div className="border border-slate-800 bg-slate-900/50 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400 font-medium">
              <tr>
                <th className="px-4 py-3">Tool</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Parameters</th>
                <th className="px-4 py-3">What it does</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 align-top">
              {tools.map((tool) => {
                const props = Object.keys(tool.parameters.properties ?? {});
                const required = new Set(tool.parameters.required ?? []);
                return (
                  <tr key={tool.name} className="hover:bg-slate-800/30 transition-colors">
                    <td className="px-4 py-3 font-mono text-emerald-300 whitespace-nowrap">
                      {tool.name}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400 whitespace-nowrap">
                      {tool.category}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300 min-w-[160px]">
                      {props.map((name) => (required.has(name) ? name : `${name}?`)).join(', ')}
                    </td>
                    <td className="px-4 py-3 text-slate-300 leading-relaxed min-w-[280px]">
                      {tool.description}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
