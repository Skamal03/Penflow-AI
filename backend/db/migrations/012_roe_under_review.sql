ALTER TABLE roe_documents DROP CONSTRAINT IF EXISTS roe_documents_status_check;
UPDATE roe_documents SET status = 'under_review' WHERE status = 'review_pending';
ALTER TABLE roe_documents
  ADD CONSTRAINT roe_documents_status_check
  CHECK (status IN ('draft', 'submitted', 'rejected', 'ownership_pending', 'ownership_verified', 'under_review', 'approved', 'expired', 'revoked'));
