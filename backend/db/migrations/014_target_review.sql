ALTER TABLE targets DROP CONSTRAINT IF EXISTS targets_status_check;
ALTER TABLE targets ADD CONSTRAINT targets_status_check
  CHECK (status IN ('pending', 'verified', 'approved', 'rejected', 'blocked'));
ALTER TABLE targets ADD COLUMN IF NOT EXISTS reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS reject_reason TEXT;
CREATE INDEX IF NOT EXISTS targets_status_idx ON targets(status, created_at DESC);
