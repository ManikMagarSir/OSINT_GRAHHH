export const ONBOARDING_STORAGE_KEY = 'exposure_audit_onboarding_v1';

export type SetupStep = 1 | 2 | 3;

export interface AiProviderPreset {
  readonly label: string;
  readonly shortLabel: string;
  readonly baseUrl: string;
  readonly model: string;
}

export const AI_PROVIDER_PRESETS: readonly AiProviderPreset[] = [
  { label: 'OpenAI', shortLabel: 'OpenAI', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4.1-mini' },
  { label: 'OpenRouter', shortLabel: 'OpenRouter', baseUrl: 'https://openrouter.ai/api/v1', model: 'openai/gpt-4.1-mini' },
  { label: 'Groq', shortLabel: 'Groq', baseUrl: 'https://api.groq.com/openai/v1', model: 'llama-3.3-70b-versatile' },
  { label: 'DeepSeek', shortLabel: 'DeepSeek', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
  { label: 'Ollama (On this PC)', shortLabel: 'Ollama (PC)', baseUrl: 'http://127.0.0.1:11434/v1', model: 'llama3.2' },
  { label: 'Ollama (Docker)', shortLabel: 'Ollama (Docker)', baseUrl: 'http://host.docker.internal:11434/v1', model: 'llama3.2' },
  { label: 'LM Studio', shortLabel: 'LM Studio', baseUrl: 'http://127.0.0.1:1234/v1', model: 'local-model' },
] as const;

export function shouldOpenOnboarding(options: {
  search: string;
  storedCompleted: boolean;
}): boolean {
  try {
    const params = new URLSearchParams(options.search);
    if (params.get('autostart') === '1') {
      return false;
    }
  } catch {
    // Ignore malformed query strings and fall through to stored preference.
  }
  return !options.storedCompleted;
}

export function readOnboardingCompleted(
  storage: Pick<Storage, 'getItem'> | null | undefined = typeof window !== 'undefined'
    ? window.localStorage
    : null,
): boolean {
  if (!storage) return false;
  try {
    return storage.getItem(ONBOARDING_STORAGE_KEY) === 'done';
  } catch {
    return false;
  }
}

export function markOnboardingCompleted(
  storage: Pick<Storage, 'setItem'> | null | undefined = typeof window !== 'undefined'
    ? window.localStorage
    : null,
): void {
  if (!storage) return;
  try {
    storage.setItem(ONBOARDING_STORAGE_KEY, 'done');
  } catch {
    // Ignore private-browsing quota/storage errors.
  }
}

export function nextOnboardingStep(step: SetupStep): SetupStep {
  if (step === 1) return 2;
  return 3;
}

export function prevOnboardingStep(step: SetupStep): SetupStep {
  if (step === 3) return 2;
  return 1;
}

export function validateOnboardingAiFields(input: {
  baseUrl: string;
  model: string;
}): { ok: true } | { ok: false; error: string } {
  const baseUrl = input.baseUrl.trim();
  const model = input.model.trim();
  if (!baseUrl && !model) {
    return {
      ok: false,
      error: 'Pick a service above or enter a service address and model — or click "Skip & Load Dashboard".',
    };
  }
  if (!baseUrl) {
    return { ok: false, error: 'Enter a service web address (for example https://api.openai.com/v1).' };
  }
  try {
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, error: 'Service web address must start with https:// or http://.' };
    }
  } catch {
    return { ok: false, error: 'Enter a valid service web address (for example https://api.openai.com/v1).' };
  }
  if (!model) {
    return { ok: false, error: 'Enter the AI model name to use (for example gpt-4.1-mini).' };
  }
  return { ok: true };
}
