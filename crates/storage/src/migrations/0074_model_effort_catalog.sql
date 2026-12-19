-- 0074_model_effort_catalog: global cross-provider reasoning effort normalization catalog (F38).

CREATE TABLE model_effort_catalog (
  provider          TEXT NOT NULL,
  raw_label         TEXT NOT NULL,
  normalized_effort TEXT NOT NULL CHECK (normalized_effort IN ('low','medium','high','xhigh')),
  budget_min        INTEGER CHECK (budget_min IS NULL OR budget_min >= 0),
  budget_max        INTEGER CHECK (budget_max IS NULL OR budget_max >= 0),
  notes             TEXT NOT NULL DEFAULT '',
  updated_at        INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (provider, raw_label),
  CHECK (budget_min IS NULL OR budget_max IS NULL OR budget_min <= budget_max)
);

CREATE INDEX idx_mec_normalized ON model_effort_catalog(normalized_effort, provider);

INSERT INTO model_effort_catalog (provider, raw_label, normalized_effort, budget_min, budget_max, notes, updated_at) VALUES
  ('*', 'low', 'low', NULL, NULL, 'Canonical low reasoning effort', 0),
  ('*', 'medium', 'medium', NULL, NULL, 'Canonical medium reasoning effort', 0),
  ('*', 'high', 'high', NULL, NULL, 'Canonical high reasoning effort', 0),
  ('*', 'xhigh', 'xhigh', NULL, NULL, 'Canonical extra-high reasoning effort', 0),
  ('*', 'none', 'low', 0, 0, 'Disabled thinking / minimal reasoning', 0),
  ('*', 'off', 'low', 0, 0, 'Disabled thinking / minimal reasoning', 0),
  ('*', 'minimal', 'low', NULL, NULL, 'Minimal reasoning alias', 0),
  ('*', 'min', 'low', NULL, NULL, 'Minimal reasoning alias', 0),
  ('*', 'fast', 'low', NULL, NULL, 'Latency-prioritized low effort alias', 0),
  ('*', 'med', 'medium', NULL, NULL, 'Medium reasoning shorthand', 0),
  ('*', 'mid', 'medium', NULL, NULL, 'Medium reasoning shorthand', 0),
  ('*', 'moderate', 'medium', NULL, NULL, 'Medium reasoning alias', 0),
  ('*', 'standard', 'medium', NULL, NULL, 'Default balanced reasoning effort', 0),
  ('*', 'default', 'medium', NULL, NULL, 'Default balanced reasoning effort', 0),
  ('*', 'auto', 'medium', NULL, NULL, 'Auto-selected reasoning effort baseline', 0),
  ('*', 'enabled', 'high', NULL, NULL, 'Extended thinking enabled alias', 0),
  ('*', 'thinking', 'high', NULL, NULL, 'Extended thinking enabled alias', 0),
  ('*', 'deep', 'high', NULL, NULL, 'Deep reasoning alias', 0),
  ('*', 'x-high', 'xhigh', NULL, NULL, 'Extra-high reasoning alias', 0),
  ('*', 'x_high', 'xhigh', NULL, NULL, 'Extra-high reasoning alias', 0),
  ('*', 'extra_high', 'xhigh', NULL, NULL, 'Extra-high reasoning alias', 0),
  ('*', 'extra-high', 'xhigh', NULL, NULL, 'Extra-high reasoning alias', 0),
  ('*', 'max', 'xhigh', NULL, NULL, 'Maximum reasoning effort alias', 0),
  ('*', 'maximum', 'xhigh', NULL, NULL, 'Maximum reasoning effort alias', 0),
  ('openai', 'minimal', 'low', NULL, NULL, 'OpenAI reasoning_effort minimal', 0),
  ('openai', 'low', 'low', NULL, NULL, 'OpenAI reasoning_effort low', 0),
  ('openai', 'medium', 'medium', NULL, NULL, 'OpenAI reasoning_effort medium', 0),
  ('openai', 'high', 'high', NULL, NULL, 'OpenAI reasoning_effort high', 0),
  ('openai', 'xhigh', 'xhigh', NULL, NULL, 'OpenAI reasoning_effort xhigh', 0),
  ('google', 'thinking_budget:off', 'low', 0, 0, 'Gemini thinking budget disabled', 0),
  ('google', 'thinking_budget:low', 'medium', 1, 4096, 'Gemini thinking budget 1..=4096 tokens', 0),
  ('google', 'thinking_budget:high', 'high', 4097, 16384, 'Gemini thinking budget 4097..=16384 tokens', 0),
  ('google', 'thinking_budget:xhigh', 'xhigh', 16385, NULL, 'Gemini thinking budget >16384 tokens', 0),
  ('anthropic', 'off', 'low', 0, 0, 'Claude extended thinking disabled', 0),
  ('anthropic', 'budget_tokens:standard', 'medium', 1, 4096, 'Claude extended thinking 1..=4096 tokens', 0),
  ('anthropic', 'budget_tokens:high', 'high', 4097, 16384, 'Claude extended thinking 4097..=16384 tokens', 0),
  ('anthropic', 'budget_tokens:xhigh', 'xhigh', 16385, NULL, 'Claude extended thinking >16384 tokens', 0);
