CREATE TABLE IF NOT EXISTS model_settings (
  id TEXT PRIMARY KEY,
  model TEXT NOT NULL,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

INSERT INTO model_settings (id, model, updated_at)
VALUES ('active', 'openai/gpt-oss-120b', NOW())
ON CONFLICT (id) DO NOTHING;
