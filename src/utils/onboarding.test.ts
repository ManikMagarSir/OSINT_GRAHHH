import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AI_PROVIDER_PRESETS,
  markOnboardingCompleted,
  nextOnboardingStep,
  ONBOARDING_STORAGE_KEY,
  prevOnboardingStep,
  readOnboardingCompleted,
  shouldOpenOnboarding,
  validateOnboardingAiFields,
} from './onboarding';

test('shouldOpenOnboarding opens on fresh visit and honors stored completion or autostart=1', () => {
  assert.equal(shouldOpenOnboarding({ search: '', storedCompleted: false }), true);
  assert.equal(shouldOpenOnboarding({ search: '', storedCompleted: true }), false);
  assert.equal(shouldOpenOnboarding({ search: '?autostart=1', storedCompleted: false }), false);
  assert.equal(shouldOpenOnboarding({ search: '?tab=history&autostart=1', storedCompleted: false }), false);
  assert.equal(shouldOpenOnboarding({ search: '?autostart=0', storedCompleted: false }), true);
});

test('readOnboardingCompleted and markOnboardingCompleted persist safely across storage adapters', () => {
  const map = new Map<string, string>();
  const mockStorage = {
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => {
      map.set(k, v);
    },
  };

  assert.equal(readOnboardingCompleted(mockStorage), false);
  markOnboardingCompleted(mockStorage);
  assert.equal(map.get(ONBOARDING_STORAGE_KEY), 'done');
  assert.equal(readOnboardingCompleted(mockStorage), true);

  assert.equal(readOnboardingCompleted(null), false);
  assert.doesNotThrow(() => markOnboardingCompleted(null));
  assert.doesNotThrow(() =>
    markOnboardingCompleted({
      setItem: () => {
        throw new Error('QuotaExceededError');
      },
    }),
  );
  assert.equal(
    readOnboardingCompleted({
      getItem: () => {
        throw new Error('SecurityError');
      },
    }),
    false,
  );
});

test('onboarding step navigation clamps cleanly between steps 1 and 3', () => {
  assert.equal(nextOnboardingStep(1), 2);
  assert.equal(nextOnboardingStep(2), 3);
  assert.equal(nextOnboardingStep(3), 3);

  assert.equal(prevOnboardingStep(3), 2);
  assert.equal(prevOnboardingStep(2), 1);
  assert.equal(prevOnboardingStep(1), 1);
});

test('validateOnboardingAiFields checks URL and model before saving API setup', () => {
  assert.equal(validateOnboardingAiFields({ baseUrl: '', model: '' }).ok, false);
  assert.equal(validateOnboardingAiFields({ baseUrl: 'not-a-url', model: 'gpt-4.1-mini' }).ok, false);
  assert.equal(validateOnboardingAiFields({ baseUrl: 'ftp://example.com', model: 'gpt-4.1-mini' }).ok, false);
  assert.equal(validateOnboardingAiFields({ baseUrl: 'https://api.openai.com/v1', model: '' }).ok, false);
  assert.equal(
    validateOnboardingAiFields({ baseUrl: 'https://api.openai.com/v1', model: 'gpt-4.1-mini' }).ok,
    true,
  );
  assert.ok(AI_PROVIDER_PRESETS.length >= 5);
});
