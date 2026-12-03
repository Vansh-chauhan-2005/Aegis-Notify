import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ASSISTANT_MODELS,
  FALLBACK_ASSISTANT_MODELS,
  resolveAssistantModelForMode,
  buildAssistantModelFallbackChain,
} from '../assistantModels.js';

describe('assistantModels configuration and fallback chain', () => {
  it('resolves default General, Deep, and Fast models when env vars are unset', () => {
    assert.equal(resolveAssistantModelForMode('standard', {}), ASSISTANT_MODELS.general);
    assert.equal(resolveAssistantModelForMode('deep', {}), ASSISTANT_MODELS.deep);
    assert.equal(resolveAssistantModelForMode('fast', {}), ASSISTANT_MODELS.fast);
  });

  it('respects ASSISTANT_MODEL, ASSISTANT_DEEP_MODEL, and ASSISTANT_FAST_MODEL env overrides', () => {
    const env = {
      ASSISTANT_MODEL: 'gemini-2.5-flash',
      ASSISTANT_DEEP_MODEL: 'gemini-2.5-pro',
      ASSISTANT_FAST_MODEL: 'gemini-3.1-flash-lite',
    };
    assert.equal(resolveAssistantModelForMode('standard', env), 'gemini-2.5-flash');
    assert.equal(resolveAssistantModelForMode('deep', env), 'gemini-2.5-pro');
    assert.equal(resolveAssistantModelForMode('fast', env), 'gemini-3.1-flash-lite');
  });

  it('falls back to ASSISTANT_MODEL for deep mode when ASSISTANT_DEEP_MODEL is empty', () => {
    const env = { ASSISTANT_MODEL: 'gemini-2.5-flash' };
    assert.equal(resolveAssistantModelForMode('deep', env), 'gemini-2.5-flash');
    assert.equal(resolveAssistantModelForMode('fast', env), ASSISTANT_MODELS.fast);
  });

  it('builds a deduplicated fallback chain starting with the primary model', () => {
    const chain = buildAssistantModelFallbackChain('standard', {
      ASSISTANT_MODEL: 'custom-preview-model',
    });
    assert.equal(chain[0], 'custom-preview-model');
    for (const fallback of FALLBACK_ASSISTANT_MODELS) {
      assert.ok(chain.includes(fallback));
    }
    assert.equal(new Set(chain).size, chain.length);
  });

  it('does not duplicate models when primary is already in the fallback list', () => {
    const chain = buildAssistantModelFallbackChain('fast', {});
    assert.equal(chain[0], ASSISTANT_MODELS.fast);
    assert.equal(new Set(chain).size, chain.length);
  });
});
