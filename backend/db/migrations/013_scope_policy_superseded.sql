ALTER TABLE scope_policies DROP CONSTRAINT IF EXISTS scope_policies_status_check;

ALTER TABLE scope_policies
  ADD CONSTRAINT scope_policies_status_check
  CHECK (status IN ('draft', 'active', 'superseded', 'revoked'));
