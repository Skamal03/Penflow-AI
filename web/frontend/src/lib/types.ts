export type Role = 'requester' | 'reviewer' | 'admin';

export type Status =
  | 'draft'
  | 'submitted'
  | 'pending'
  | 'validating'
  | 'ownership_pending'
  | 'ownership_verified'
  | 'under_review'
  | 'approved'
  | 'rejected'
  | 'expired'
  | 'revoked'
  | 'verified'
  | 'blocked'
  | 'queued'
  | 'running'
  | 'stopped'
  | 'cancelled'
  | 'complete'
  | 'failed'
  | 'superseded';

export type User = {
  id: string;
  email: string;
  displayName: string;
  role: Role;
  emailVerified: boolean;
  isActive: boolean;
  planId: string;
  accountType: string;
  createdAt: string;
};

export type Target = {
  id: string;
  url: string;
  label: string;
  verification_method: string;
  verification_token?: string | null;
  status: 'pending' | 'verified' | 'approved' | 'rejected' | 'blocked';
  reviewed_by?: string | null;
  reviewed_at?: string | null;
  reject_reason?: string | null;
};

export type Roe = {
  id: string;
  file_name: string;
  target_ids_json: string;
  scope_json: string;
  status: 'draft' | 'submitted' | 'ownership_pending' | 'ownership_verified' | 'under_review' | 'approved' | 'rejected' | 'expired' | 'revoked';
  automated_decision: string;
  confidence: number | null;
  reasons_json: string;
  reviewer_id: string | null;
  decision: string | null;
  note: string | null;
  decided_at: string | null;
  scope_token: string | null;
  scope_token_issued_at: string | null;
};

export type ScopePolicyRules = {
  target: string | null;
  allowed_tools: string[];
  mode: 'passive' | 'active';
  max_intrusion_level: string | null;
  limits: Array<{
    tool: string;
    max_rate: number | null;
    max_requests: number | null;
    max_duration_seconds: number | null;
    allowed_flags: string[];
  }>;
  forbidden_actions: string[];
  time_window: { start: string | null; end: string | null };
};

export type ScopePolicy = {
  id: string;
  roe_id: string;
  user_id: string;
  target_id: string;
  version: number;
  status: 'draft' | 'active' | 'superseded' | 'revoked';
  rules: ScopePolicyRules;
  policy_json: {
    selected_tools?: string[];
    tool_limits?: Record<string, Record<string, unknown>>;
    blocked_actions?: string[];
    time_window?: { start?: string; end?: string };
    max_intrusion_level?: string;
    target?: { url?: string; host?: string; port?: number; lab_mode?: boolean };
  };
  policy_hash: string;
  created_by: string;
  created_at: string;
  expires_at: string;
};

export type Run = {
  id: string;
  roe_id: string;
  policy_id: string | null;
  target_id: string | null;
  status: 'queued' | 'running' | 'stopped' | 'cancelled' | 'complete' | 'failed';
  stage: 'recon' | 'scan' | 'identify' | 'verify';
  started_at: string;
  finished_at: string | null;
  scope_json: string;
};

export type Finding = {
  id: string;
  type: string;
  title: string;
  component: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  risk_score: number | null;
  score_rationale: string;
  cve_id: string | null;
  actively_exploited: number;
  evidence: string;
  plain_language: string;
};

export type AuditEvent = {
  id: string;
  actor: string;
  action: string;
  target: string;
  blocked: number;
  detail: string;
  created_at: string;
};

export type Plan = {
  id: 'free' | 'starter' | 'pro' | 'team';
  name: string;
  monthlyUsd: number;
  monthlyPkr: number;
  yearlyUsd: number | null;
  yearlyPkr: number | null;
  segment: string;
  seats: string;
  scans: number;
  guardrails: string;
  report: string;
  retention: string;
  recommended?: boolean;
};

export type PlanChangeRequest = {
  id: string;
  userId: string;
  planId: string;
  status: 'pending_activation' | 'approved' | 'rejected' | 'cancelled';
  createdAt: string;
  cancelledAt: string | null;
  decidedAt: string | null;
  decidedBy: string | null;
  decisionNote: string | null;
  email?: string;
  displayName?: string;
};
