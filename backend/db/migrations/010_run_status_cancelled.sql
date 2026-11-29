ALTER TABLE runs DROP CONSTRAINT IF EXISTS runs_status_check;

ALTER TABLE runs
  ADD CONSTRAINT runs_status_check
  CHECK (status IN ('queued', 'running', 'stopped', 'cancelled', 'complete', 'failed'));

ALTER TABLE reports ADD COLUMN IF NOT EXISTS roe_id UUID;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS target TEXT;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS overall_severity TEXT;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS counts JSONB;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS status TEXT;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS report_html TEXT;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS schema_version TEXT;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS engine_run_id TEXT;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS finished_at TIMESTAMPTZ;

ALTER TABLE reports ALTER COLUMN markdown SET DEFAULT '';
