import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { Alert, Badge, Button, Checkbox, ConfirmDialog, EmptyState, ErrorState, Field, GlassCard, LoadingState, LogViewer, LucideIcon, RiskScore, StageTracker } from '../components/ui';
import { api } from '../lib/api';
import { useSession } from '../lib/session';
import type { AuditEvent, Finding, Plan, Roe, Run, ScopePolicy, ScopePolicyRules, Target } from '../lib/types';
import { ReportPage } from './ReportPage';

function useApi<T>(path: string) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    let active = true;
    setLoading(true); setError('');
    if (!path) {
      setData(null);
      setLoading(false);
      return () => { active = false; };
    }
    api.get<T>(path).then((result) => { if (active) setData(result); }).catch((caught: Error) => { if (active) setError(caught.message); }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [path, revision]);
  return { data, loading, error, reload: () => setRevision((value) => value + 1) };
}

function PageHeader({ eyebrow, title, detail, action }: { eyebrow: string; title: string; detail?: ReactNode; action?: ReactNode }) {
  return <header className="app-page-header"><div><span className="eyebrow">{eyebrow}</span><h1>{title}</h1>{detail && <p>{detail}</p>}</div>{action}</header>;
}

function StatusBadge({ value }: { value: string }) {
  const tone = value === 'approved' || value === 'verified' || value === 'complete' || value === 'ownership_verified' || value === 'valid' || value === 'passed' ? 'success' : value === 'rejected' || value === 'invalid' || value === 'blocked' || value === 'failed' || value === 'revoked' ? 'critical' : ['needs_review', 'under_review', 'running', 'pending', 'submitted', 'ownership_pending'].includes(value) ? 'warning' : 'neutral';
  return <Badge tone={tone}>{value.replaceAll('_', ' ')}</Badge>;
}

function CountUp({ end, duration = 800 }: { end: number; duration?: number }) {
  const [val, setVal] = useState(0);
  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      setVal(end);
      return;
    }
    const startTime = performance.now();
    let id: number;
    const step = (time: number) => {
      const elapsed = time - startTime;
      const progress = Math.min(elapsed / duration, 1);
      const ease = 1 - Math.pow(1 - progress, 3);
      setVal(Math.round(ease * end));
      if (progress < 1) id = requestAnimationFrame(step);
    };
    id = requestAnimationFrame(step);
    return () => cancelAnimationFrame(id);
  }, [end, duration]);
  return <>{val}</>;
}

function ProgressRing({ value, max }: { value: number; max: number }) {
  const r = 18;
  const c = 2 * Math.PI * r;
  const pct = max > 0 ? Math.min(Math.max(value / max, 0), 1) : 0;
  const offset = c * (1 - pct);
  return (
    <div className="stat-progress-ring">
      <svg width="44" height="44" viewBox="0 0 44 44">
        <circle cx="22" cy="22" r={r} fill="none" stroke="rgba(255,255,255,.08)" strokeWidth="3.5" />
        <circle
          cx="22"
          cy="22"
          r={r}
          fill="none"
          stroke="var(--lime)"
          strokeWidth="3.5"
          strokeDasharray={c}
          strokeDashoffset={offset}
          strokeLinecap="round"
          transform="rotate(-90 22 22)"
          style={{ transition: 'stroke-dashoffset 800ms ease' }}
        />
      </svg>
      <span className="mono stat-num-sm">{value} / {max}</span>
    </div>
  );
}

export function DashboardPage() {
  const { user } = useSession();
  const emailVerificationEnabled = (import.meta.env.VITE_EMAIL_VERIFICATION as string | undefined) === 'true';
  const { data, loading, error, reload } = useApi<{ runs: Run[]; reports: Array<{ id: string; run_id: string }>; targetCount: number; plan: Plan; scansUsed: number }>('/dashboard');
  const [verifyDismissed, setVerifyDismissed] = useState(() => sessionStorage.getItem('verify-banner-dismissed') === '1');
  const [verifyMessage, setVerifyMessage] = useState('');
  const [resending, setResending] = useState(false);
  async function resendVerification() {
    setResending(true); setVerifyMessage('');
    try { const result = await api.post<{ message: string }>('/auth/resend-verification', {}); setVerifyMessage(result.message); }
    catch (caught) { setVerifyMessage((caught as Error).message); }
    finally { setResending(false); }
  }
  if (loading) return <LoadingState label="Loading workspace overview" />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  const runs = data?.runs ?? [];
  return <>{emailVerificationEnabled && user && !user.emailVerified && !verifyDismissed && <div className="honesty-banner glass-panel" role="status"><div className="banner-content"><span className="amber-dot" aria-hidden="true" /><span><strong>Verify your email</strong> to start tests.</span>{verifyMessage && <span className="small">{verifyMessage}</span>}</div><div className="hero-actions"><Button variant="quiet" disabled={resending} onClick={() => void resendVerification()}>{resending ? 'Sending…' : 'Resend email'}</Button><button className="banner-dismiss" aria-label="Dismiss email verification reminder" onClick={() => { sessionStorage.setItem('verify-banner-dismissed', '1'); setVerifyDismissed(true); }}>Dismiss</button></div></div>}<PageHeader eyebrow="WORKSPACE / OVERVIEW" title="Dashboard" detail="Your test activity, approved scope, and recent report." action={<Link className="button button-primary" to="/app/targets/new">Start a new security test</Link>} />
    <div className="stats-grid">
      <GlassCard className="stat-card" stagger={0}>
        <div className="stat-icon-wrap"><LucideIcon name="runs" size={18} /></div>
        <div className="stat-meta">
          <span>Test runs</span>
          <strong className="stat-num mono"><CountUp end={runs.length} /></strong>
        </div>
      </GlassCard>
      <GlassCard className="stat-card" stagger={1}>
        <div className="stat-icon-wrap"><LucideIcon name="targets" size={18} /></div>
        <div className="stat-meta">
          <span>Targets</span>
          <strong className="stat-num mono"><CountUp end={data?.targetCount ?? 0} /></strong>
        </div>
      </GlassCard>
      <GlassCard className="stat-card" stagger={2}>
        <div className="stat-icon-wrap"><LucideIcon name="shield" size={18} /></div>
        <div className="stat-meta">
          <span>Current plan</span>
          <strong className="stat-num mono">{data?.plan.name ?? 'Free'}</strong>
        </div>
      </GlassCard>
      <GlassCard className="stat-card" stagger={3}>
        <div className="stat-icon-wrap"><LucideIcon name="layers" size={18} /></div>
        <div className="stat-meta">
          <span>Scans this month</span>
          <ProgressRing value={data?.scansUsed ?? 0} max={data?.plan.scans ?? 2} />
        </div>
      </GlassCard>
    </div>
    <div className="dashboard-grid">
      <GlassCard className="dashboard-panel runs-card glass-panel" stagger={4}>
        <div className="panel-heading">
          <h2>Recent test runs</h2>
          <Link to="/app/runs" className="panel-link">All runs →</Link>
        </div>
        <div className="panel-body">
          {runs.length ? (
            <ul className="inline-list">
              {runs.slice(0, 5).map((run) => (
                <li key={run.id}>
                  <Link to={`/app/runs/${run.id}`}>
                    <span className="mono">{run.id}</span>
                    <span className="small"> · {run.stage}</span>
                  </Link>
                  <StatusBadge value={run.status} />
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState title="No test runs yet." icon={<LucideIcon name="runs" size={24} />}>
              Start your first security test.
            </EmptyState>
          )}
        </div>
      </GlassCard>
      <GlassCard className="dashboard-panel report-card glass-panel" stagger={5}>
        <div className="panel-heading">
          <h2>Latest report</h2>
        </div>
        <div className="panel-body">
          {data?.reports[0] ? (
            <p><Link to={`/app/reports/${data.reports[0].id}`}>Open report for <code>{data.reports[0].run_id}</code></Link></p>
          ) : (
            <EmptyState title="No reports yet." icon={<LucideIcon name="reports" size={24} />}>
              Run a test to generate an audit report.
            </EmptyState>
          )}
        </div>
      </GlassCard>
    </div>
    <GlassCard className="safestart-card glass-panel" stagger={6}>
      <div className="safestart-header">
        <div>
          <span className="section-kicker">SAFE START</span>
          <h2>Permission before activity</h2>
          <p className="small">A test needs an approved target and an approved Rules of Engagement (ROE) document with a scope token. The connected engine is not available in this build.</p>
        </div>
        <div className="hero-actions">
          <Link className="button button-secondary" to="/app/targets">Review targets</Link>
          <Link className="button button-primary" to="/app/roe/new">Submit ROE document</Link>
        </div>
      </div>
      <div className="safe-stepper" aria-label="Safe start process steps">
        <div className="safe-step is-current">
          <div className="step-circle"><span className="step-num">1</span></div>
          <div className="step-content"><strong>ROE</strong><span className="small">Rules of engagement</span></div>
        </div>
        <div className="step-connector" />
        <div className="safe-step">
          <div className="step-circle"><span className="step-num">2</span></div>
          <div className="step-content"><strong>Review</strong><span className="small">Approval check</span></div>
        </div>
        <div className="step-connector" />
        <div className="safe-step">
          <div className="step-circle"><span className="step-num">3</span></div>
          <div className="step-content"><strong>Scope</strong><span className="small">Scope token</span></div>
        </div>
        <div className="step-connector" />
        <div className="safe-step">
          <div className="step-circle"><span className="step-num">4</span></div>
          <div className="step-content"><strong>Report</strong><span className="small">Verified findings</span></div>
        </div>
      </div>
    </GlassCard>
  </>;
}

export function TargetsPage() {
  const { data, loading, error, reload } = useApi<{ targets: Target[] }>('/targets');
  const [url, setUrl] = useState('');
  const [label, setLabel] = useState('');
  const [verificationMethod, setVerificationMethod] = useState<'dns' | 'file' | 'meta'>('dns');
  const [message, setMessage] = useState('');
  const [challenge, setChallenge] = useState<{ method: 'dns'; name: string; value: string } | { method: 'file'; path: string; content: string } | { method: 'meta'; tag: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [deleteId, setDeleteId] = useState('');
  const [deleting, setDeleting] = useState(false);
  async function addTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setMessage(''); setBusy(true);
    try {
      const result = await api.post<{ message: string; instructions: typeof challenge }>('/targets', { url, label, verificationMethod });
      setMessage(result.message);
      setChallenge(result.instructions);
      setUrl('');
      setLabel('');
      reload();
    }
    catch (caught) { setMessage((caught as Error).message); }
    finally { setBusy(false); }
  }
  async function verify(id: string) {
    try { const result = await api.post<{ message: string }>(`/targets/${id}/verify`, {}); setMessage(result.message); reload(); }
    catch (caught) { setMessage((caught as Error).message); }
  }
  async function issue(id: string, method: 'dns' | 'file' | 'meta') {
    try {
      const result = await api.post<{ instructions: typeof challenge; message: string }>(`/targets/${id}/verification`, { method });
      setChallenge(result.instructions);
      setMessage(result.message);
      reload();
    } catch (caught) { setMessage((caught as Error).message); }
  }
  async function removeTarget() {
    if (!deleteId) return;
    setDeleting(true);
    try { await api.delete(`/targets/${deleteId}`); setDeleteId(''); setMessage('Target deleted.'); reload(); }
    catch (caught) { setMessage((caught as Error).message); }
    finally { setDeleting(false); }
  }
  return <><PageHeader eyebrow="WORKSPACE / TARGETS" title="Targets" detail="Register targets you own, prove control, and wait for administrator approval before requesting a test." action={<Link className="button button-secondary" to="/app/roe/new">Upload ROE</Link>} />
    <section className="panel">
      <div className="panel-heading"><h2>Add a target</h2></div>
      <p className="small">Add a website you own or are allowed to test. Choose one ownership proof method; an administrator approves the target before it can be used in an ROE.</p>
      <form className="form-stack" onSubmit={addTarget}>
        <Field label="Target URL" name="target-url" type="url" required hint="Include http:// or https://. Restricted infrastructure is blocked." value={url} onChange={(e) => setUrl(e.target.value)} />
        <Field label="Target label" name="target-label" required value={label} onChange={(e) => setLabel(e.target.value)} />
        <div className="field">
          <label htmlFor="verification-method">Ownership proof</label>
          <select id="verification-method" value={verificationMethod} onChange={(e) => setVerificationMethod(e.target.value as 'dns' | 'file' | 'meta')}>
            <option value="dns">DNS TXT record</option>
            <option value="file">Well-known verification file</option>
            <option value="meta">Homepage meta tag</option>
          </select>
          <p className="field-hint">The server will check for this proof. No proof is sent through the frontend.</p>
        </div>
        <Button type="submit" disabled={busy}>{busy ? 'Adding…' : 'Add target and issue proof'}</Button>
      </form>
      {message && <Alert tone={challenge ? 'neutral' : 'warning'} role="status">{message}</Alert>}
      {challenge?.method === 'dns' && <div className="challenge-record"><span>TXT name</span><code>{challenge.name}</code><span>TXT value</span><code>{challenge.value}</code></div>}
      {challenge?.method === 'file' && <div className="challenge-record"><span>File path</span><code>{challenge.path}</code><span>File content</span><code>{challenge.content}</code></div>}
      {challenge?.method === 'meta' && <div className="challenge-record"><span>Add this tag inside the homepage head</span><code>{challenge.tag}</code></div>}
    </section>
    <section className="section-block">
      <div className="section-heading"><h2>Registered targets</h2></div>
      {loading ? <LoadingState /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.targets.length ? <EmptyState title="No targets registered." /> : <div className="table-wrap"><table className="data-table"><thead><tr><th scope="col">Target</th><th scope="col">Verification</th><th scope="col">Status</th><th scope="col">Action</th></tr></thead><tbody>{data.targets.map((target) => <tr key={target.id}>
        <td data-label="Target"><strong>{target.label}</strong><br /><code>{target.url}</code></td>
        <td data-label="Verification">{target.verification_method}</td>
        <td data-label="Status"><StatusBadge value={target.status} />{target.reject_reason && <div className="small">Reason: {target.reject_reason}</div>}{target.reviewed_at && <div className="small">Reviewed {new Date(target.reviewed_at).toLocaleString()}</div>}</td>
        <td data-label="Action">
          {target.status === 'pending' && <div className="hero-actions">
            <Button variant="quiet" onClick={() => void verify(target.id)}>Re-check proof</Button>
            <Button variant="quiet" onClick={() => void issue(target.id, target.verification_method === 'Well-known file' ? 'file' : target.verification_method === 'Homepage meta' ? 'meta' : 'dns')}>Refresh proof</Button>
          </div>}
          {target.status !== 'verified' && target.status !== 'pending' && <Button variant="danger" onClick={() => setDeleteId(target.id)}>Delete</Button>}
          {target.status === 'verified' && <Button variant="danger" onClick={() => setDeleteId(target.id)}>Delete</Button>}
        </td>
      </tr>)}</tbody></table></div>}
    </section>
    <ConfirmDialog open={Boolean(deleteId)} title="Delete target?" description="The target and any unused ownership proof will be deleted. Targets attached to an ROE, policy, or run cannot be deleted." confirmLabel="Delete target" destructive busy={deleting} onCancel={() => setDeleteId('')} onConfirm={() => void removeTarget()} />
  </>;
}

function dateTimeLocalValue(date: Date): string {
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

export function RoeNewPage() {
  const { data, loading, error, reload } = useApi<{ targets: Target[] }>('/targets/approved');
  const roeList = useApi<{ roes: Roe[] }>('/roe');
  const toolList = useApi<{ tools: string[] }>('/roe/tools');
  const navigate = useNavigate();
  const [file, setFile] = useState<File | null>(null);
  const [targetIds, setTargetIds] = useState<string[]>([]);
  const [allowedTools, setAllowedTools] = useState<string[]>([]);
  const [startTime, setStartTime] = useState(() => dateTimeLocalValue(new Date()));
  const [endTime, setEndTime] = useState(() => dateTimeLocalValue(new Date(Date.now() + 24 * 60 * 60 * 1000)));
  const [attestation, setAttestation] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const firstInvalid = Object.keys(fieldErrors)[0];
    const target = firstInvalid === 'targets' ? document.querySelector<HTMLInputElement>('input[name="targetIds"]') : document.getElementById(firstInvalid) as HTMLInputElement | null;
    target?.focus();
  }, [fieldErrors]);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setErrorMessage(''); setFieldErrors({});
    if (!file) { setFieldErrors({ document: 'Choose a PDF or DOCX document.' }); return; }
    if (!targetIds.length) { setFieldErrors({ targets: 'Choose an approved target.' }); return; }
    if (!allowedTools.length) { setFieldErrors({ allowedTools: 'Choose at least one allowed tool.' }); return; }
    if (!startTime || !endTime || !Number.isFinite(Date.parse(startTime)) || !Number.isFinite(Date.parse(endTime))) {
      setFieldErrors({ startTime: 'Provide a valid authorization window.' });
      return;
    }
    if (!attestation) { setFieldErrors({ attestation: 'Confirm that you have written permission.' }); return; }
    const form = new FormData();
    form.set('document', file);
    form.set('targetIds', targetIds.join(','));
    form.set('allowed_tools', JSON.stringify(allowedTools));
    form.set('start_time', new Date(startTime).toISOString());
    form.set('end_time', new Date(endTime).toISOString());
    form.set('attestation', 'true');
    setBusy(true);
    try { const result = await api.postForm<{ roe: Roe }>('/roe', form); navigate(`/app/roe/${result.roe.id}`); }
    catch (caught) { setErrorMessage((caught as Error).message); }
    finally { setBusy(false); }
  }
  return <><PageHeader eyebrow="WORKSPACE / AUTHORIZATION" title="Upload ROE document" detail="A Rules of Engagement document records written permission and the exact target scope." />
    <div className="alert alert-warning">Parts of this document may be processed by an AI service when connected. Do not include passwords or secret keys. This development build does not send files to an AI provider.</div>
    {loading ? <LoadingState /> : error ? <ErrorState message={error} onRetry={reload} /> : <form className="form-stack section-block" onSubmit={submit} noValidate>
      {errorMessage && <div className="error-summary" role="alert" aria-live="polite">{errorMessage}</div>}
      <div className="field"><label htmlFor="roe-document">ROE document <span className="required-word">required · PDF or DOCX · max 5 MB</span></label><input id="roe-document" name="document" type="file" accept=".pdf,.docx,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document" onChange={(event) => setFile(event.target.files?.[0] ?? null)} aria-describedby={fieldErrors.document ? 'document-error' : undefined} />{fieldErrors.document && <p className="field-error" id="document-error">{fieldErrors.document}</p>}</div>
      <fieldset className="panel"><legend>Approved target <span className="required-word">required</span></legend><p className="small">Only targets an administrator has approved are listed here. Pending and rejected targets cannot be included in an ROE.</p>{!(data?.targets ?? []).length ? <p className="small">No approved targets yet. <Link to="/app/targets">Add a target</Link> and wait for administrator approval.</p> : <div className="field"><label htmlFor="roe-target">Target</label><select id="roe-target" name="targetIds" value={targetIds[0] ?? ''} onChange={(event) => setTargetIds(event.target.value ? [event.target.value] : [])}><option value="">Choose an approved target</option>{(data?.targets ?? []).map((target) => <option key={target.id} value={target.id}>{target.label} — {target.url}</option>)}</select></div>}{fieldErrors.targets && <p className="field-error">{fieldErrors.targets}</p>}</fieldset>
      <fieldset className="panel"><legend>Allowed tools <span className="required-word">required</span></legend>{toolList.loading ? <LoadingState label="Loading engine tools" /> : toolList.error ? <p className="field-error">{toolList.error}</p> : (toolList.data?.tools ?? []).map((tool) => <Checkbox key={tool} name="allowedTools" checked={allowedTools.includes(tool)} onChange={() => setAllowedTools((current) => current.includes(tool) ? current.filter((item) => item !== tool) : [...current, tool])} label={tool} />)}{fieldErrors.allowedTools && <p className="field-error">{fieldErrors.allowedTools}</p>}</fieldset>
      <div className="field"><label htmlFor="startTime">Authorization starts <span className="required-word">required</span></label><input id="startTime" type="datetime-local" required value={startTime} onChange={(event) => setStartTime(event.target.value)} />{fieldErrors.startTime && <p className="field-error">{fieldErrors.startTime}</p>}</div>
      <div className="field"><label htmlFor="endTime">Authorization ends <span className="required-word">required</span></label><input id="endTime" type="datetime-local" required value={endTime} onChange={(event) => setEndTime(event.target.value)} /></div>
      <Checkbox name="attestation" checked={attestation} onChange={(event) => setAttestation(event.target.checked)} error={fieldErrors.attestation} label={<>I own these systems or have written permission to test them, and this document is genuine and unaltered. <strong>required</strong></>} />
      <Button type="submit" disabled={busy || toolList.loading || !toolList.data?.tools.length}>{busy ? 'Uploading…' : 'Upload ROE document'}</Button>
    </form>}
    <section className="section-block"><div className="section-heading"><h2>Your ROE documents</h2></div>{roeList.loading ? <LoadingState label="Loading ROE records" /> : roeList.error ? <ErrorState message={roeList.error} onRetry={roeList.reload} /> : !roeList.data?.roes.length ? <EmptyState title="No ROE documents yet." /> : <ul className="inline-list">{roeList.data.roes.map((roe) => <li key={roe.id}><Link to={`/app/roe/${roe.id}`}><code>{roe.id}</code> · {roe.file_name}</Link><StatusBadge value={roe.status} /></li>)}</ul>}</section>
  </>;
}

function parseJsonArray(value: string | undefined): string[] {
  try {
    const parsed = JSON.parse(value ?? '[]');
    if (Array.isArray(parsed)) return parsed.map(String);
    if (parsed && typeof parsed === 'object' && Array.isArray(parsed.targets)) return parsed.targets.map(String);
    return [];
  } catch { return []; }
}
function roeStep(status: string) {
  if (status === 'draft' || status === 'submitted') return 0;
  if (status === 'rejected' || status === 'ownership_pending') return 1;
  if (status === 'ownership_verified' || status === 'under_review') return 2;
  return 3;
}

function formatPolicyDate(value: string | null | undefined): string {
  if (!value) return 'Not recorded';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

function formatPolicyLimit(limit: ScopePolicyRules['limits'][number]): string {
  const parts: string[] = [];
  if (limit.max_rate !== null) parts.push(`up to ${limit.max_rate} requests/sec`);
  if (limit.max_requests !== null) parts.push(`at most ${limit.max_requests} requests`);
  if (limit.max_duration_seconds !== null) parts.push(`runs no longer than ${limit.max_duration_seconds}s`);
  const flags = limit.allowed_flags.length ? ` (flags: ${limit.allowed_flags.join(' ')})` : '';
  return `${limit.tool} — ${parts.join(', ') || 'no extra limits'}${flags}`;
}

export function RoeStatusPage() {
  const { id = '' } = useParams();
  const { data, loading, error, reload } = useApi<{ roe: Roe }>(`/roe/${id}`);
  const { data: targetData } = useApi<{ targets: Target[] }>('/targets');
  const policies = useApi<{ policies: ScopePolicy[] }>(`/roe/${id}/policies`);
  const roe = data?.roe;
  const scopeJson = roe?.scope_json ?? '[]';
  const scope = parseJsonArray(scopeJson);
  const [selectedTarget, setSelectedTarget] = useState('');
  const [selectedPolicyId, setSelectedPolicyId] = useState('');
  const [runError, setRunError] = useState('');
  const [startingRun, setStartingRun] = useState(false);
  const [resubmitting, setResubmitting] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [actionMessage, setActionMessage] = useState('');
  useEffect(() => {
    if (!scope.length) setSelectedTarget('');
    else if (!scope.includes(selectedTarget)) setSelectedTarget(scope[0] ?? '');
  }, [scopeJson, selectedTarget]);
  useEffect(() => {
    const list = policies.data?.policies ?? [];
    if (!list.length) {
      if (selectedPolicyId) setSelectedPolicyId('');
      return;
    }
    if (list.some((policy) => policy.id === selectedPolicyId)) return;
    const active = list.find((policy) => policy.status === 'active');
    const draft = list.find((policy) => policy.status === 'draft');
    setSelectedPolicyId((active ?? draft ?? list[0])?.id ?? '');
  }, [policies.data, selectedPolicyId]);
  if (loading) return <LoadingState label="Loading authorization status" />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (!roe) return <EmptyState title="This ROE document was not found." />;
  const status = String(roe.status);
  const reasons = parseJsonArray(roe.reasons_json);
  const roeTargetIds = parseJsonArray(roe.target_ids_json);
  const step = roeStep(status);
  const selectedTargetRecord = targetData?.targets.find((target) => roeTargetIds.includes(target.id) && target.url === selectedTarget && target.status === 'approved');
  const selectedPolicy = (policies.data?.policies ?? []).find((policy) => policy.id === selectedPolicyId);
  const selectedPolicyRecord = selectedPolicy && selectedPolicy.status === 'active' && selectedPolicy.target_id === selectedTargetRecord?.id ? selectedPolicy : undefined;
  async function buildPolicy() {
    if (!selectedTargetRecord) {
      setRunError('Choose an approved target attached to this ROE.');
      return;
    }
    setStartingRun(true);
    setRunError('');
    try {
      await api.post(`/roe/${roe!.id}/policy`, { targetId: selectedTargetRecord.id });
      setActionMessage('A draft scope policy was built. Review it and approve it before starting.');
      policies.reload();
    } catch (caught) {
      setRunError((caught as Error).message);
    } finally {
      setStartingRun(false);
    }
  }
  async function approvePolicy(policyId: string) {
    setStartingRun(true);
    setRunError('');
    try {
      await api.post(`/roe/${roe!.id}/policy/${policyId}/approve`, {});
      setSelectedPolicyId(policyId);
      setActionMessage('The scope policy was approved and is now active.');
      policies.reload();
    } catch (caught) {
      setRunError((caught as Error).message);
    } finally {
      setStartingRun(false);
    }
  }
  async function startRun() {
    if (!selectedTargetRecord || !selectedPolicyRecord) {
      setRunError('Choose an approved target and approve its active scope policy.');
      return;
    }
    setStartingRun(true);
    setRunError('');
    try {
      const result = await api.post<{ run: Run }>('/runs', { roeId: roe!.id, targetId: selectedTargetRecord.id, policyId: selectedPolicyRecord.id });
      window.location.assign(`/app/runs/${result.run.id}`);
    } catch (caught) {
      setRunError((caught as Error).message);
      reload();
    } finally {
      setStartingRun(false);
    }
  }
  async function resubmitRoe() {
    setResubmitting(true);
    setActionMessage('');
    try {
      await api.post<{ roe: Roe }>(`/roe/${roe!.id}/submit`, {});
      setActionMessage('The ROE was resubmitted for validation.');
      reload();
    } catch (caught) {
      setActionMessage((caught as Error).message);
    } finally {
      setResubmitting(false);
    }
  }
  async function downloadRoe() {
    setActionMessage('');
    try {
      await api.download(`/roe/${roe!.id}/download`, roe!.file_name);
    } catch (caught) {
      setActionMessage((caught as Error).message);
    }
  }
  async function revokeRoe() {
    setRevoking(true);
    setActionMessage('');
    try {
      await api.post<{ roe: Roe }>(`/roe/${roe!.id}/revoke`, { reason: 'Revoked by the requester.' });
      setRevokeOpen(false);
      setActionMessage('The ROE and any active policies were revoked.');
      reload();
    } catch (caught) {
      setActionMessage((caught as Error).message);
    } finally {
      setRevoking(false);
    }
  }
  const canResubmit = status === 'rejected';
  const canRevoke = !['revoked', 'expired'].includes(status);
  return <><PageHeader eyebrow={`WORKSPACE / ROE / ${roe.id}`} title="Authorization status" detail={roe.file_name} action={<div className="hero-actions"><Button variant="secondary" onClick={() => void downloadRoe()}>Download document</Button>{canResubmit && <Button variant="secondary" disabled={resubmitting} onClick={() => void resubmitRoe()}>{resubmitting ? 'Resubmitting…' : 'Resubmit for validation'}</Button>}{canRevoke && <Button variant="danger" onClick={() => setRevokeOpen(true)}>Revoke ROE</Button>}</div>} />
    {actionMessage && <Alert tone={actionMessage.toLowerCase().includes('revoked') || actionMessage.toLowerCase().includes('could') || actionMessage.toLowerCase().includes('cannot') ? 'warning' : 'success'} role="status">{actionMessage}</Alert>}
    <div className="panel"><div className="panel-heading"><h2>ROE verdict</h2><StatusBadge value={status} /></div><ol className="roe-rail">{['Submitted', 'Automated check', 'Manual review', 'Scope token'].map((label, index) => <li key={label} className={index <= step ? 'is-current' : ''}>{String(index + 1).padStart(2, '0')} · {label}</li>)}</ol>
      <p><strong>Automated decision:</strong> {roe.automated_decision}{roe.confidence !== null && <> · confidence <code>{roe.confidence.toFixed(2)}</code></>}</p>
      {reasons.length > 0 ? <><h3>{status === 'rejected' ? 'Rejection reasons' : 'Automated check reasons'}</h3><ul>{reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul></> : <p className="small">No validation reasons were recorded.</p>}
      {roe.reviewer_id && <div className="section-block"><h3>Manual review</h3><p><strong>Decision:</strong> {roe.decision?.replaceAll('_', ' ')}</p><p><strong>Reviewer:</strong> {roe.reviewer_id === '33333333-3333-4333-8333-333333333333' ? 'Sana Malik' : 'Assigned reviewer'}</p><p><strong>Note:</strong> {roe.note}</p><p className="small">{roe.decided_at ? new Date(roe.decided_at).toLocaleString() : ''}</p></div>}
    </div>
    <section className="panel"><div className="panel-heading"><h2>Approved scope</h2></div>{scope.length ? <ul className="scope-list">{scope.map((target) => <li key={target}><code>{target}</code></li>)}</ul> : <p className="small">No target scope is attached.</p>}
      {roe.scope_token ? <div className="scope-token" style={{ marginTop: 18 }}><strong>Scope token issued</strong><p className="small">Issued {roe.scope_token_issued_at ? new Date(roe.scope_token_issued_at).toLocaleString() : ''}. The displayed value is a stored token hash.</p><code>{roe.scope_token}</code></div> : <div className="scope-none" style={{ marginTop: 18 }}><strong>No token issued</strong><p className="small" style={{ margin: '5px 0 0' }}>No security test can start until this ROE is approved and a scope token is issued.</p></div>}
      {runError && <Alert tone="danger" role="alert">{runError}</Alert>}
      <div className="section-block"><h3>Scope policy</h3><p className="small">Build a draft from the approved ROE, read its rules in plain English, then confirm them before a run can start.</p><label className="field"><span>Target</span><select value={selectedTarget} onChange={(event) => { setSelectedTarget(event.target.value); setSelectedPolicyId(''); setRunError(''); }}>{scope.map((target) => <option key={target} value={target}>{target}</option>)}</select></label>
        {policies.loading ? <LoadingState label="Loading scope policies" /> : policies.error ? <ErrorState message={policies.error} onRetry={policies.reload} /> : (policies.data?.policies ?? []).length === 0 ? <EmptyState title="No scope policies yet." /> : <div className="table-wrap"><table className="data-table"><thead><tr><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Target</th><th scope="col">Action</th></tr></thead><tbody>{(policies.data?.policies ?? []).map((policy) => <tr key={policy.id}><td data-label="Version">v{policy.version}</td><td data-label="Status">{policy.status === 'superseded' ? <Badge tone="neutral">Replaced by newer rules</Badge> : <StatusBadge value={policy.status} />}</td><td data-label="Target"><code>{policy.rules.target ?? '—'}</code></td><td data-label="Action">{policy.id === selectedPolicyId ? <Badge tone="neutral">Reviewing</Badge> : <Button variant="quiet" onClick={() => setSelectedPolicyId(policy.id)}>Review rules</Button>}</td></tr>)}</tbody></table></div>}
        {selectedPolicy && <div className="panel" style={{ marginTop: 16 }}>
          <div className="panel-heading"><h3>Rules for v{selectedPolicy.version}</h3>{selectedPolicy.status === 'superseded' ? <Badge tone="neutral">Replaced by newer rules</Badge> : <StatusBadge value={selectedPolicy.status} />}</div>
          <ul className="scope-list">
            <li><strong>Allowed target</strong> <code>{selectedPolicy.rules.target ?? 'Not recorded'}</code></li>
            <li><strong>Allowed tools</strong> {selectedPolicy.rules.allowed_tools.length ? selectedPolicy.rules.allowed_tools.join(', ') : 'None'}</li>
            <li><strong>Mode</strong> {selectedPolicy.rules.mode === 'passive' ? 'Passive checks only — no attack traffic' : `Active checks permitted (maximum intrusion level: ${selectedPolicy.rules.max_intrusion_level ?? 'unknown'})`}</li>
            <li><strong>Valid from</strong> {formatPolicyDate(selectedPolicy.rules.time_window.start)}</li>
            <li><strong>Valid to</strong> {formatPolicyDate(selectedPolicy.rules.time_window.end)}</li>
            <li><strong>Limits</strong> {selectedPolicy.rules.limits.length ? selectedPolicy.rules.limits.map(formatPolicyLimit).join(' · ') : 'No per-tool limits recorded'}</li>
            <li><strong>Forbidden</strong> {selectedPolicy.rules.forbidden_actions.length ? selectedPolicy.rules.forbidden_actions.map((action) => action.replaceAll('_', ' ')).join(', ') : 'Nothing extra recorded'}</li>
          </ul>
          <details className="section-block"><summary className="small">Technical details</summary><p className="small">Policy hash <code>{selectedPolicy.policy_hash}</code></p><p className="small">Policy ID <code>{selectedPolicy.id}</code> · Target ID <code>{selectedPolicy.target_id}</code></p></details>
          {selectedPolicy.status === 'draft' && <div className="hero-actions" style={{ marginTop: 12 }}><Button disabled={startingRun} onClick={() => void approvePolicy(selectedPolicy.id)}>{startingRun ? 'Working…' : 'Confirm these rules'}</Button></div>}
          {selectedPolicy.status === 'superseded' && <p className="small">A newer policy version is active for this target. This version can no longer start a run.</p>}
          {selectedPolicy.status === 'active' && <p className="small">These are the rules Scope Guard enforces for this target.</p>}
        </div>}
        <div className="hero-actions" style={{ marginTop: 14 }}><Button variant="secondary" disabled={!roe.scope_token || !selectedTargetRecord || status !== 'approved' || startingRun} onClick={() => void buildPolicy()}>{startingRun ? 'Working…' : 'Build draft policy'}</Button></div>
      </div>
      <div className="section-block"><h3>Start security test</h3><p className="small">A run can start only with an active policy that matches this ROE and target.</p><Button disabled={!selectedPolicyRecord || status !== 'approved' || startingRun} aria-describedby="roe-start-reason" onClick={() => void startRun()}>{startingRun ? 'Starting…' : 'Start security test'}</Button><span id="roe-start-reason" className="sr-only">{!selectedPolicyRecord ? 'Approve an active scope policy for the selected target.' : ''}</span></div>
    </section>
    <ConfirmDialog open={revokeOpen} title="Revoke this ROE?" description="Revocation stops this ROE and revokes its active scope policies. This action cannot be undone." confirmLabel="Revoke ROE" destructive busy={revoking} onCancel={() => setRevokeOpen(false)} onConfirm={() => void revokeRoe()} />
  </>;
}

export function RunsPage() {
  const { data, loading, error, reload } = useApi<{ runs: Run[] }>('/runs');
  return <><PageHeader eyebrow="WORKSPACE / ACTIVITY" title="Test runs" detail="Run status and approved scope." action={<Link className="button button-primary" to="/app/targets/new">Start a new security test</Link>} />{loading ? <LoadingState /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.runs.length ? <EmptyState title="No test runs yet. Start your first security test." /> : <div className="table-wrap"><table className="data-table"><thead><tr><th scope="col">Run</th><th scope="col">Status</th><th scope="col">Stage</th><th scope="col">Started</th><th scope="col">Scope</th></tr></thead><tbody>{data.runs.map((run) => <tr key={run.id}><td data-label="Run"><Link to={`/app/runs/${run.id}`}><code>{run.id}</code></Link></td><td data-label="Status"><StatusBadge value={run.status} /></td><td data-label="Stage">{run.stage}</td><td data-label="Started">{new Date(run.started_at).toLocaleString()}</td><td data-label="Scope"><code>{parseJsonArray(run.scope_json).join(', ')}</code></td></tr>)}</tbody></table></div>}</>;
}

export function RunMonitorPage() {
  const { id = '' } = useParams();
  const { data, loading, error, reload } = useApi<{ run: Run; roe: Roe; events: AuditEvent[] }>(`/runs/${id}`);
  const scopeAudit = useApi<{ events: Array<{ id: string; tool: string; args_json: Record<string, unknown>; decision: 'allowed' | 'blocked'; reason: string; created_at: string }> }>(`/runs/${id}/audit`);
  const [clock, setClock] = useState(Date.now());
  const [visibleEvents, setVisibleEvents] = useState(0);
  const [actionError, setActionError] = useState('');
  const [cancelOpen, setCancelOpen] = useState(false);
  useEffect(() => {
    const timer = window.setInterval(() => setClock(Date.now()), 900);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => {
    if (!['queued', 'running'].includes(data?.run.status ?? '')) return;
    const timer = window.setInterval(() => reload(), 3000);
    return () => window.clearInterval(timer);
  }, [data?.run.status]);
  useEffect(() => {
    if (!data?.events.length) return;
    setVisibleEvents((count) => Math.min(data.events.length, Math.max(count, 1)));
    if (data.run.status !== 'running') { setVisibleEvents(data.events.length); return; }
    const timer = window.setInterval(() => setVisibleEvents((count) => Math.min(data.events.length, count + 1)), 900);
    return () => window.clearInterval(timer);
  }, [data?.events.length, data?.run.status]);
  if (loading) return <LoadingState label="Loading run monitor" />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  const run = data?.run;
  const roe = data?.roe;
  if (!run || !roe) return <EmptyState title="This test run was not found." />;
  const elapsed = Math.max(0, Math.floor((clock - new Date(run.started_at).getTime()) / 1000));
  const scope = parseJsonArray(run.scope_json);
  async function stopRun() {
    try { await api.post(`/runs/${run!.id}/stop`, {}); setCancelOpen(false); reload(); }
    catch (caught) { setActionError((caught as Error).message); }
  }
  return <><PageHeader eyebrow={`WORKSPACE / RUNS / ${run.id}`} title="Run monitor" detail={<span>Live engine status · <code>{run.id}</code></span>} action={['queued', 'running'].includes(run.status) ? <Button variant="danger" onClick={() => setCancelOpen(true)}>Cancel run</Button> : <Link className="button button-secondary" to={`/app/findings/${run.id}`}>View findings</Link>} />
    {actionError && <Alert tone="danger" role="alert">{actionError}</Alert>}
    <section className="panel"><div className="panel-heading"><h2>Run state</h2><StatusBadge value={run.status} /></div><div className="stats-grid"><div className="stat"><span>Current stage</span><strong>{run.stage}</strong></div><div className="stat"><span>Elapsed</span><strong>{Math.floor(elapsed / 60)}m {elapsed % 60}s</strong></div><div className="stat"><span>Started</span><strong style={{ fontSize: 16 }}>{new Date(run.started_at).toLocaleTimeString()}</strong></div><div className="stat"><span>Engine</span><strong style={{ fontSize: 16 }}>{run.status === 'queued' ? 'Waiting' : run.status === 'running' ? 'Running' : 'Stopped'}</strong></div></div><div style={{ marginTop: 20 }}><StageTracker current={run.stage} /></div></section>
    <section className="panel"><div className="panel-heading"><h2>Approved scope summary</h2></div><ul className="scope-list">{scope.map((target) => <li key={target}><code>{target}</code></li>)}</ul>{roe.scope_token ? <p className="small" style={{ marginTop: 12 }}>Scope token issued · hash <code>{roe.scope_token.slice(0, 20)}…</code></p> : <div className="scope-none"><strong>No token issued</strong><p>The test cannot start until an administrator approves this scope.</p></div>}</section>
    <section className="section-block"><div className="section-heading"><div><span className="section-kicker">AUDIT TRAIL</span><h2>Scope Guard tool calls</h2></div><Link to={`/app/findings/${run.id}`}>Findings</Link></div>{scopeAudit.loading ? <LoadingState /> : scopeAudit.error ? <ErrorState message={scopeAudit.error} onRetry={scopeAudit.reload} /> : scopeAudit.data?.events.length ? <div className="table-wrap"><table className="data-table"><thead><tr><th>Tool</th><th>Decision</th><th>Reason</th><th>Time</th></tr></thead><tbody>{scopeAudit.data.events.map((event) => <tr key={event.id}><td><code>{event.tool}</code></td><td><StatusBadge value={event.decision} /></td><td>{event.reason}</td><td>{new Date(event.created_at).toLocaleString()}</td></tr>)}</tbody></table></div> : <EmptyState title="No tool-call audit records yet." />}</section>
    <section className="section-block"><div className="section-heading"><div><span className="section-kicker">AUDIT TRAIL</span><h2>Action log</h2></div></div><LogViewer events={(data?.events ?? []).slice(0, visibleEvents)} /></section>
    <ConfirmDialog open={cancelOpen} title="Cancel this run?" description="This stops the engine process and marks the run cancelled. Findings already stored remain available." confirmLabel="Cancel run" destructive busy={false} onCancel={() => setCancelOpen(false)} onConfirm={() => void stopRun()} />
  </>;
}

export function FindingsPage() {
  const { runId = '' } = useParams();
  const { data: runsData, loading: runsLoading, error: runsError, reload: reloadRuns } = useApi<{ runs: Run[] }>('/runs');
  const [selectedRunId, setSelectedRunId] = useState(runId);
  const [statusFilter, setStatusFilter] = useState<'all' | Run['status']>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | Finding['severity']>('all');
  const [toolFilter, setToolFilter] = useState('all');
  useEffect(() => setSelectedRunId(runId), [runId]);
  const matchingRuns = (runsData?.runs ?? []).filter((run) => statusFilter === 'all' || run.status === statusFilter);
  const activeRun = matchingRuns.find((run) => run.id === selectedRunId) ?? matchingRuns[0];
  const activeRunId = activeRun?.id ?? '';
  const { data, loading, error, reload } = useApi<{ findings: Finding[] }>(activeRunId ? `/runs/${encodeURIComponent(activeRunId)}/findings` : '');
  const tools = [...new Set((data?.findings ?? []).map((finding) => finding.type))].sort();
  const findings = (data?.findings ?? []).filter((finding) =>
    (severityFilter === 'all' || finding.severity === severityFilter)
    && (toolFilter === 'all' || finding.type === toolFilter),
  );
  const statuses: Run['status'][] = ['queued', 'running', 'complete', 'failed', 'cancelled', 'stopped'];

  if (runsLoading) return <LoadingState label="Loading your runs" />;
  if (runsError) return <ErrorState message={runsError} onRetry={reloadRuns} />;
  return <><PageHeader eyebrow="WORKSPACE / FINDINGS" title="Findings" detail="Filter findings by run status, run, severity, or tool. Finding content is shown as plain text." action={activeRun ? <Link className="button button-secondary" to={`/app/runs/${activeRun.id}`}>Back to run monitor</Link> : undefined} />
    <section className="panel" aria-label="Finding filters">
      <div className="review-filter-grid">
        <label className="field"><span>Run status</span><select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value as 'all' | Run['status'])}><option value="all">All statuses</option>{statuses.filter((status) => runsData?.runs.some((run) => run.status === status)).map((status) => <option key={status} value={status}>{status}</option>)}</select></label>
        <label className="field"><span>Run</span><select aria-label="Filter by run" value={activeRunId} onChange={(event) => setSelectedRunId(event.target.value)} disabled={!matchingRuns.length}><option value="">Select a run</option>{matchingRuns.map((run) => <option key={run.id} value={run.id}>{run.id} · {run.status}</option>)}</select></label>
        <label className="field"><span>Severity</span><select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value as 'all' | Finding['severity'])}><option value="all">All severities</option>{(['critical', 'high', 'medium', 'low', 'info'] as Finding['severity'][]).map((severity) => <option key={severity} value={severity}>{severity}</option>)}</select></label>
        <label className="field"><span>Tool</span><select value={toolFilter} onChange={(event) => setToolFilter(event.target.value)}><option value="all">All tools</option>{tools.map((tool) => <option key={tool} value={tool}>{tool}</option>)}</select></label>
      </div>
    </section>
    {!matchingRuns.length ? <EmptyState title="No runs match this status." /> : loading ? <LoadingState label="Loading findings" /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.findings.length ? <EmptyState title="No findings for this run." /> : !findings.length ? <EmptyState title="No findings match these filters." /> : <div className="table-wrap"><table className="data-table"><thead><tr><th scope="col">Severity / finding</th><th scope="col">Tool / component</th><th scope="col">Risk score</th><th scope="col">Threat signal</th></tr></thead><tbody>{findings.map((finding) => <tr key={finding.id}><td data-label="Finding"><Badge tone={finding.severity === 'critical' ? 'critical' : finding.severity === 'high' ? 'high' : finding.severity === 'medium' ? 'medium' : 'low'}>{finding.severity}</Badge><strong style={{ display: 'block', marginTop: 8 }}>{finding.title}</strong><details className="finding-details"><summary>Finding details, evidence, and score rationale</summary><p>{finding.plain_language}</p><p><strong>Why this score:</strong> {finding.score_rationale}</p><p><strong>Evidence:</strong> {finding.evidence}</p>{finding.cve_id && <p><strong>CVE:</strong> <code>{finding.cve_id}</code></p>}</details></td><td data-label="Tool / component"><code>{finding.type}</code><br /><code>{finding.component}</code></td><td data-label="Risk score"><RiskScore score={finding.risk_score} /></td><td data-label="Threat signal">{finding.actively_exploited ? <Badge tone="critical">KEV · Actively exploited</Badge> : <Badge>Not flagged KEV</Badge>}</td></tr>)}</tbody></table></div>}
  </>;
}

export function ReportsPage() {
  const { data, loading, error, reload } = useApi<{ reports: Array<{ id: string; run_id: string; generated_at: string }> }>('/reports');
  return <><PageHeader eyebrow="WORKSPACE / REPORTS" title="Reports" detail="Reports saved for your completed runs. Open a report to view its structured findings and download formats." />{loading ? <LoadingState /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.reports.length ? <EmptyState title="No reports yet." /> : <ul className="inline-list">{data.reports.map((report) => <li key={report.id}><Link to={`/app/reports/${report.id}`}>Open report for run <code>{report.run_id}</code></Link><span className="small">{new Date(report.generated_at).toLocaleString()}</span></li>)}</ul>}</>;
}

export function ReportViewPage() {
  const { id = '' } = useParams();
  return <ReportPage reportId={id} />;
}

export function BillingPage() {
  const { data, loading, error, reload } = useApi<{ plan: Plan; scansUsed: number; invoices: unknown[]; planRequests: Array<{ id: string; plan_id: string; status: string }> }>('/billing');
  const [message, setMessage] = useState('');
  async function cancel(id: string) {
    try { const result = await api.post<{ message: string }>(`/billing/plan-requests/${id}/cancel`, {}); setMessage(result.message); reload(); }
    catch (caught) { setMessage((caught as Error).message); }
  }
  if (loading) return <LoadingState label="Loading billing status" />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  return <><PageHeader eyebrow="WORKSPACE / BILLING" title="Billing" detail="Early access plan and usage. Billing is not live; no payment method is collected." action={<Link className="button button-secondary" to="/pricing">View launch plans</Link>} />
    <section className="panel"><div className="panel-heading"><h2>Current plan · {data?.plan.name}</h2><Badge tone="warning">Launch plan</Badge></div><div className="usage-row"><span>Scans used</span><div className="usage-track" aria-label={`${data?.scansUsed ?? 0} of ${data?.plan.scans ?? 0} scans used`}><span style={{ width: `${Math.min(100, (data?.scansUsed ?? 0) / Math.max(1, data?.plan.scans ?? 1) * 100)}%` }} /></div><span>{data?.scansUsed ?? 0} / {data?.plan.scans ?? 0}</span></div><p className="small">Usage counts are based on your recorded runs.</p></section>
    <section className="panel"><div className="panel-heading"><h2>Invoices</h2></div>{data?.invoices.length ? <p>Invoice records available.</p> : <EmptyState title="No invoices — billing is not live." />}</section>
    <section className="panel"><div className="panel-heading"><h2>Plan requests</h2></div>{data?.planRequests.length ? <ul className="inline-list">{data.planRequests.map((request) => <li key={request.id}><span>{request.plan_id} · <StatusBadge value={request.status} /></span>{request.status === 'pending_activation' && <Button variant="quiet" onClick={() => void cancel(request.id)}>Cancel plan request</Button>}</li>)}</ul> : <EmptyState title="No pending plan requests." />}{message && <Alert>{message}</Alert>}</section>
  </>;
}

export function SettingsPage() {
  const { user, refresh, signOut } = useSession();
  const navigate = useNavigate();
  const [displayName, setDisplayName] = useState(user?.displayName ?? '');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setMessage(''); setError('');
    try { await api.put('/me', { displayName }); await refresh(); setMessage('Profile updated.'); }
    catch (caught) { setError((caught as Error).message); }
  }
  async function deleteAccount() {
    if (!window.confirm('Delete your account and data? This action cannot be undone.')) return;
    try { await api.delete('/me'); await signOut().catch(() => undefined); navigate('/'); }
    catch (caught) { setError((caught as Error).message); }
  }
  return <><PageHeader eyebrow="WORKSPACE / SETTINGS" title="Settings" detail="Manage account details and request an export or deletion." />{message && <Alert tone="success">{message}</Alert>}{error && <Alert tone="danger" role="alert">{error}</Alert>}
    <section className="panel"><h2>Profile</h2><form className="form-stack" onSubmit={save}><Field label="Display name" name="displayName" autoComplete="name" required value={displayName} onChange={(e) => setDisplayName(e.target.value)} /><Field label="Email address" name="email" type="email" autoComplete="email" value={user?.email ?? ''} disabled /><p className="small">Multi-factor authentication is not available in this development build.</p><Button type="submit">Save profile</Button></form></section>
    <section className="panel"><h2>Your data</h2><p className="small">Export your account records as JSON. Account deletion removes application data; billing records are not active in early access.</p><div className="hero-actions"><a className="button button-secondary" href="/api/me/export" target="_blank" rel="noreferrer">Download my data</a><Button variant="danger" onClick={() => void deleteAccount()}>Delete my account and data</Button></div></section>
  </>;
}

export function ReviewQueuePage() {
  type ReviewItem = Roe & { owner_id: string; owner_name: string; owner_email: string; lab_mode: boolean };
  const { user } = useSession();
  const { data, loading, error, reload } = useApi<{ queue: ReviewItem[] }>('/review');
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [messages, setMessages] = useState<Record<string, string>>({});
  const [notice, setNotice] = useState('');
  const [search, setSearch] = useState('');
  const [validationFilter, setValidationFilter] = useState('all');
  const [busy, setBusy] = useState('');
  const [labMode, setLabMode] = useState<Record<string, boolean>>({});
  const [rejecting, setRejecting] = useState<ReviewItem | null>(null);
  const queue = (data?.queue ?? []).filter((roe) => roe.owner_id !== user?.id);
  const validationOptions = [...new Set(queue.map((roe) => roe.automated_decision))].sort();
  const query = search.trim().toLowerCase();
  const filteredQueue = queue.filter((roe) =>
    (validationFilter === 'all' || roe.automated_decision === validationFilter)
    && (!query || [roe.file_name, roe.owner_name, roe.owner_email, roe.id].some((value) => value.toLowerCase().includes(query))),
  );

  async function decide(roe: ReviewItem, decision: 'approve' | 'reject') {
    const note = notes[roe.id]?.trim() ?? '';
    if (!note) {
      setMessages((current) => ({ ...current, [roe.id]: 'Provide a reason before submitting this decision.' }));
      setRejecting(null);
      return;
    }
    setBusy(roe.id); setMessages((current) => ({ ...current, [roe.id]: '' })); setNotice('');
    try {
      const payload: { decision: 'approve' | 'reject'; reason: string; lab_mode?: boolean } = { decision, reason: note };
      if (decision === 'approve' && user?.role === 'admin') payload.lab_mode = labMode[roe.id] ?? Boolean(roe.lab_mode);
      await api.post(`/review/${encodeURIComponent(roe.id)}`, payload);
      setNotice(`${roe.file_name}: ${decision} recorded.`);
      setNotes((current) => ({ ...current, [roe.id]: '' }));
      setRejecting(null);
      reload();
    }
    catch (caught) { setMessages((current) => ({ ...current, [roe.id]: (caught as Error).message })); }
    finally { setBusy(''); }
  }
  function requestDecision(roe: ReviewItem, decision: 'approve' | 'reject') {
    if (!notes[roe.id]?.trim()) {
      setMessages((current) => ({ ...current, [roe.id]: 'Provide a reason before submitting this decision.' }));
      return;
    }
    if (decision === 'reject') setRejecting(roe);
    else void decide(roe, decision);
  }

  return <>
    <PageHeader eyebrow="STAFF / ROE REVIEW" title="Review queue" detail="Review ownership-verified authorization documents and the automated validator output." />
    <section className="panel" aria-label="Review queue filters">
      <div className="form-grid">
        <label className="field"><span>Search by file, uploader, or ROE ID</span><input type="search" value={search} onChange={(event) => setSearch(event.target.value)} /></label>
        <label className="field"><span>Validator result</span><select value={validationFilter} onChange={(event) => setValidationFilter(event.target.value)}><option value="all">All results</option>{validationOptions.map((value) => <option key={value} value={value}>{value.replaceAll('_', ' ')}</option>)}</select></label>
      </div>
    </section>
    {notice && <Alert tone="success" role="status">{notice}</Alert>}
    <p className="small">Uploader email notifications are not currently available for review decisions.</p>
    {loading ? <LoadingState label="Loading review queue" /> : error ? <ErrorState message={error} onRetry={reload} /> : !queue.length ? <EmptyState title="No documents need review." /> : !filteredQueue.length ? <EmptyState title="No review items match these filters." /> : filteredQueue.map((roe) => {
      const reasons = parseJsonArray(roe.reasons_json);
      const targets = parseJsonArray(roe.target_ids_json);
      const reasonId = `review-reason-${roe.id}`;
      return <article className="panel" key={roe.id}>
        <div className="panel-heading">
          <div><h2>{roe.file_name}</h2><p className="small">{roe.owner_name} · {roe.owner_email} · <code>{roe.id}</code></p></div>
          <StatusBadge value={roe.status} />
        </div>
        <div className="review-validator-summary">
          <p><strong>Automated validator:</strong> <StatusBadge value={roe.automated_decision} /></p>
          <p><strong>Confidence:</strong> {roe.confidence === null ? 'Not provided' : roe.confidence.toFixed(2)}</p>
          {reasons.length > 0 && <p className="small"><strong>Why:</strong> {reasons.join('; ')}</p>}
        </div>
        <details className="review-dossier">
          <summary>View ROE details and validator output</summary>
          <section>
            <h3>Automated validation output</h3>
            <p><strong>Result:</strong> {roe.automated_decision.replaceAll('_', ' ')}</p>
            <p><strong>Confidence:</strong> {roe.confidence === null ? 'Not provided' : roe.confidence.toFixed(2)}</p>
            <h4>Validator reasons</h4>
            {reasons.length ? <ul>{reasons.map((reason, index) => <li key={`${index}-${reason}`}>{reason}</li>)}</ul> : <p className="small">No validator reasons were recorded.</p>}
            <h3>Submitted ROE details</h3>
            <p><strong>File:</strong> {roe.file_name}</p>
            <p><strong>Targets:</strong></p>
            {targets.length ? <ul>{targets.map((target, index) => <li key={`${index}-${target}`}><code>{target}</code></li>)}</ul> : <p className="small">No target IDs were recorded.</p>}
            <p><strong>Submitted scope:</strong></p>
            <pre className="roe-scope-text">{roe.scope_json || 'No scope details were recorded.'}</pre>
            <p><strong>Requester attestation:</strong> The requester confirms ownership or written permission and that the document is genuine and unaltered.</p>
          </section>
        </details>
        <label className="field" htmlFor={reasonId}><span>Reviewer reason <span className="required-word">required for every decision</span></span>
          <textarea id={reasonId} maxLength={2000} value={notes[roe.id] ?? ''} aria-describedby={`${reasonId}-count`} onChange={(event) => setNotes((current) => ({ ...current, [roe.id]: event.target.value }))} />
        </label>
        <p id={`${reasonId}-count`} className="small">{(notes[roe.id] ?? '').length} / 2000 characters</p>
        {messages[roe.id] && <Alert tone="danger" role="alert">{messages[roe.id]}</Alert>}
        <div className="hero-actions">
          {user?.role === 'admin' && <Checkbox name={`lab-mode-${roe.id}`} checked={labMode[roe.id] ?? Boolean(roe.lab_mode)} onChange={(event) => setLabMode((current) => ({ ...current, [roe.id]: event.target.checked }))} label="Lab mode" />}
          <Button disabled={Boolean(busy)} onClick={() => requestDecision(roe, 'approve')}>Approve</Button>
          <Button variant="danger" disabled={Boolean(busy)} onClick={() => requestDecision(roe, 'reject')}>Reject</Button>
        </div>
      </article>;
    })}
    <ConfirmDialog
      open={Boolean(rejecting)}
      title="Reject this ROE?"
      description={rejecting ? `Reject ${rejecting.file_name}? The requester can resubmit after addressing your reason: ${notes[rejecting.id]?.trim() ?? ''}` : ''}
      confirmLabel="Reject ROE"
      destructive
      busy={Boolean(busy)}
      onCancel={() => setRejecting(null)}
      onConfirm={() => { if (rejecting) void decide(rejecting, 'reject'); }}
    />
  </>;
}

export function AdminTargetRequestsPage() {
  type TargetRequest = Target & { owner_id: string; owner_name: string; owner_email: string; reviewer_name: string | null };
  const [statusFilter, setStatusFilter] = useState('pending');
  const { data, loading, error, reload } = useApi<{ targets: TargetRequest[] }>(`/admin/targets?status=${statusFilter}`);
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [messages, setMessages] = useState<Record<string, string>>({});
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState('');
  const [rejecting, setRejecting] = useState<TargetRequest | null>(null);
  const reviewable = (target: TargetRequest) => target.status === 'pending' || target.status === 'verified';

  async function decide(target: TargetRequest, decision: 'approve' | 'reject') {
    const reason = reasons[target.id]?.trim() ?? '';
    if (decision === 'reject' && !reason) {
      setMessages((current) => ({ ...current, [target.id]: 'Provide a reason before rejecting this target.' }));
      setRejecting(null);
      return;
    }
    setBusy(target.id); setMessages((current) => ({ ...current, [target.id]: '' })); setNotice('');
    try {
      await api.post(`/admin/targets/${encodeURIComponent(target.id)}/${decision}`, decision === 'reject' ? { reason } : {});
      setNotice(`${target.url}: ${decision === 'approve' ? 'approved' : 'rejected'}.`);
      setReasons((current) => ({ ...current, [target.id]: '' }));
      setRejecting(null);
      reload();
    } catch (caught) { setMessages((current) => ({ ...current, [target.id]: (caught as Error).message })); }
    finally { setBusy(''); }
  }
  function requestReject(target: TargetRequest) {
    if (!reasons[target.id]?.trim()) {
      setMessages((current) => ({ ...current, [target.id]: 'Provide a reason before rejecting this target.' }));
      return;
    }
    setRejecting(target);
  }

  return <>
    <PageHeader eyebrow="STAFF / TARGET REQUESTS" title="Target requests" detail="Approve or reject requester targets. Only approved targets can be used in an ROE." />
    <section className="panel" aria-label="Target request filters">
      <label className="field"><span>Status</span><select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}><option value="pending">Pending review</option><option value="verified">Ownership verified</option><option value="approved">Approved</option><option value="rejected">Rejected</option><option value="blocked">Blocked</option><option value="all">All targets</option></select></label>
    </section>
    {notice && <Alert tone="success" role="status">{notice}</Alert>}
    {loading ? <LoadingState label="Loading target requests" /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.targets.length ? <EmptyState title="No targets match this filter." /> : data.targets.map((target) => {
      const reasonId = `target-reject-${target.id}`;
      return <article className="panel" key={target.id}>
        <div className="panel-heading">
          <div><h2>{target.label}</h2><p className="small">{target.owner_name} · {target.owner_email} · <code>{target.url}</code></p></div>
          <StatusBadge value={target.status} />
        </div>
        <p className="small">Ownership proof: {target.verification_method}{target.reviewed_at ? ` · Reviewed ${new Date(target.reviewed_at).toLocaleString()}` : ''}{target.reviewer_name ? ` by ${target.reviewer_name}` : ''}</p>
        {target.reject_reason && <Alert tone="warning">Reason: {target.reject_reason}</Alert>}
        {reviewable(target) && <>
          <label className="field" htmlFor={reasonId}><span>Rejection reason <span className="required-word">required to reject</span></span><textarea id={reasonId} maxLength={1000} value={reasons[target.id] ?? ''} onChange={(event) => setReasons((current) => ({ ...current, [target.id]: event.target.value }))} /></label>
          <div className="hero-actions">
            <Button disabled={Boolean(busy)} onClick={() => void decide(target, 'approve')}>Approve</Button>
            <Button variant="danger" disabled={Boolean(busy)} onClick={() => requestReject(target)}>Reject</Button>
          </div>
        </>}
        {messages[target.id] && <Alert tone="danger" role="alert">{messages[target.id]}</Alert>}
      </article>;
    })}
    <ConfirmDialog
      open={Boolean(rejecting)}
      title="Reject this target?"
      description={rejecting ? `Reject ${rejecting.url}? The requester will see: ${reasons[rejecting.id]?.trim() ?? ''}` : ''}
      confirmLabel="Reject target"
      destructive
      busy={Boolean(busy)}
      onCancel={() => setRejecting(null)}
      onConfirm={() => { if (rejecting) void decide(rejecting, 'reject'); }}
    />
  </>;
}

export function AdminPage({ kind }: { kind: 'users' | 'tools' | 'models' | 'audit-log' | 'plan-requests' | 'scope-policies' | 'roes' }) {
  const endpoint = kind === 'audit-log' ? '/admin/audit-log' : kind === 'plan-requests' ? '/admin/plan-requests' : `/admin/${kind}`;
  const { data, loading, error, reload } = useApi<Record<string, Array<Record<string, unknown>>>>(endpoint);
  const { user: currentUser } = useSession();
  const [toolError, setToolError] = useState('');
  const [labModeError, setLabModeError] = useState('');
  const [busyTool, setBusyTool] = useState('');
  const [confirmDialog, setConfirmDialog] = useState<{ open: boolean; title: string; message: string; busy: boolean; onConfirm: () => void } | null>(null);
  const events = (data?.events ?? []) as unknown as AuditEvent[];
  const titles = { users: 'Users', tools: 'Tools registry', models: 'Model versions', 'audit-log': 'Audit log', 'plan-requests': 'Plan change requests', 'scope-policies': 'Scope policies', roes: 'ROE documents' };

  async function setToolEnabled(name: string, enabled: boolean) {
    setBusyTool(name);
    setToolError('');
    try {
      await api.put(`/admin/tools/${encodeURIComponent(name)}`, { enabled });
      setConfirmDialog(null);
      reload();
    } catch (caught) {
      setToolError((caught as Error).message);
      setConfirmDialog(null);
      reload();
    } finally {
      setBusyTool('');
    }
  }

  function requestToolToggle(name: string, enabled: boolean) {
    setConfirmDialog({
      open: true,
      title: `${enabled ? 'Enable' : 'Disable'} ${name}`,
      message: enabled
        ? `${name} will become available for Scope Guard policy generation. This change is logged.`
        : `${name} will no longer be available for Scope Guard policy generation. This change is logged.`,
      busy: false,
      onConfirm: () => void setToolEnabled(name, enabled),
    });
  }

  function showConfirm(title: string, message: string, onConfirm: () => void) {
    setConfirmDialog({ open: true, title, message, busy: false, onConfirm });
  }

  function requestLabMode(roeId: string, enabled: boolean) {
    showConfirm(
      `${enabled ? 'Enable' : 'Disable'} lab mode`,
      enabled
        ? 'Lab mode skips ownership verification and only allows 127.0.0.1 or localhost targets. This change is logged.'
        : 'Lab mode will be disabled. Ownership verification is required again. This change is logged.',
      async () => {
        setConfirmDialog(null);
        setLabModeError('');
        try {
          await api.post(`/admin/roe/${roeId}/lab-mode`, { lab_mode: enabled });
          reload();
        } catch (caught) {
          setLabModeError((caught as Error).message);
        }
      },
    );
  }

  function handleUserAction(userId: string, action: 'activate' | 'deactivate' | 'role' | 'plan', value: boolean | string) {
    const actionLabels: Record<string, string> = {
      activate: 'activate',
      deactivate: 'deactivate',
      role: `change role to ${value}`,
      plan: `change plan to ${value}`
    };
    showConfirm(
      `Confirm ${actionLabels[action]}`,
      `Are you sure you want to ${actionLabels[action]} this user? This action will be logged.`,
      async () => {
        setConfirmDialog(null);
        try {
          const updates: Record<string, unknown> = {};
          if (action === 'activate' || action === 'deactivate') updates.isActive = value;
          else if (action === 'role') updates.role = value;
          else if (action === 'plan') updates.planId = value;
          await api.put(`/admin/users/${userId}`, updates);
          reload();
        } catch (caught) {
          alert((caught as Error).message);
        }
      }
    );
  }

  async function handlePlanRequestAction(requestId: string, approve: boolean) {
    const reason = prompt(approve ? 'Optional approval reason:' : 'Rejection reason (required):');
    if (!approve && !reason) return;
    try {
      await api.post(`/admin/plan-requests/${requestId}/decide`, { approve, reason: reason || '' });
      reload();
    } catch (caught) {
      alert((caught as Error).message);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="STAFF / ADMINISTRATION"
        title={titles[kind]}
        detail={
          kind === 'audit-log'
            ? 'Every recorded workspace action, newest first.'
            : kind === 'tools'
            ? 'Turn engine tools on or off for policy generation. Changes are logged.'
            : kind === 'scope-policies'
            ? 'Read-only list of versioned Scope Guard policies.'
            : kind === 'roes'
            ? 'All uploaded ROE documents. Lab mode is limited to local lab targets.'
            : kind === 'plan-requests'
            ? 'Review and approve or reject user plan change requests.'
            : 'Read-only operational view. Engine integrations are not connected.'
        }
      />
      {loading ? (
        <LoadingState />
      ) : error ? (
        <ErrorState message={error} onRetry={reload} />
      ) : kind === 'audit-log' ? (
        <LogViewer events={events} />
      ) : kind === 'users' ? (
        <>
          <section className="panel">
            <h2>Users</h2>
            {(data?.users ?? []).map((user: Record<string, unknown>) => (
              <div key={String(user.id)} className="admin-user-row">
                <div className="user-info">
                  <strong>{String(user.display_name ?? user.email)}</strong>
                  <span className="mono small">{String(user.email)}</span>
                </div>
                <div className="user-controls">
                  <select
                    value={String(user.role)}
                    onChange={(e) => handleUserAction(String(user.id), 'role', e.target.value)}
                    disabled={String(user.id) === currentUser?.id}
                    className="small"
                  >
                    <option value="requester">Requester</option>
                    <option value="reviewer">Reviewer</option>
                    <option value="admin">Admin</option>
                  </select>
                  <select
                    value={String(user.plan_id)}
                    onChange={(e) => handleUserAction(String(user.id), 'plan', e.target.value)}
                    disabled={String(user.id) === currentUser?.id}
                    className="small"
                  >
                    <option value="free">Free</option>
                    <option value="starter">Starter</option>
                    <option value="pro">Pro</option>
                    <option value="team">Team</option>
                  </select>
                  <Checkbox
                    checked={Boolean(user.is_active)}
                    onChange={(e) => handleUserAction(String(user.id), e.target.checked ? 'activate' : 'deactivate', e.target.checked)}
                    disabled={String(user.id) === currentUser?.id}
                    label={Boolean(user.is_active) ? 'Active' : 'Inactive'}
                  />
                </div>
              </div>
            ))}
          </section>
          <section className="section-block">
            <div className="section-heading"><h2>Waitlist entries</h2></div>
            <AdminRows kind="waitlist" rows={data?.waitlist ?? []} />
          </section>
        </>
      ) : kind === 'plan-requests' ? (
        <section className="panel">
          <h2>Plan Change Requests</h2>
          {(data?.requests ?? []).map((request: Record<string, unknown>) => (
            <div key={String(request.id)} className="admin-plan-request-row">
              <div className="request-info">
                <strong>{String(request.display_name ?? request.email)}</strong>
                <span className="mono small">{String(request.email)}</span>
                <div className="small">Requested: <strong>{String(request.plan_id)}</strong> · Status: <StatusBadge value={String(request.status)} /></div>
                {request.decision_note ? <div className="small mono">Note: {String(request.decision_note)}</div> : null}
              </div>
              <div className="request-actions">
                {String(request.status) === 'pending_activation' && (
                  <>
                    <Button variant="primary" onClick={() => handlePlanRequestAction(String(request.id), true)}>Approve</Button>
                    <Button variant="danger" onClick={() => handlePlanRequestAction(String(request.id), false)}>Reject</Button>
                  </>
                )}
              </div>
            </div>
          ))}
        </section>
      ) : kind === 'tools' ? (
        <section className="panel">
          <h2>Tool catalog</h2>
          <p className="field-hint">Tools registered by the engine. Only enabled tools can be selected by Scope Guard policy generation. Install status is reported by <code>core/check_tools.py</code>.</p>
          {toolError && <Alert tone="danger" role="alert">{toolError}</Alert>}
          {(data?.tools ?? []).length === 0 ? <EmptyState title="No engine tools are registered." /> : (data?.tools ?? []).map((tool) => (
            <div key={String(tool.name)} className="admin-user-row">
              <div className="user-info">
                <strong className="mono">{String(tool.name)}</strong>
                <span className="small">{Boolean(tool.enabled) ? 'Enabled for policies' : 'Disabled'}</span>
              </div>
              <div className="user-controls">
                <Button
                  variant={Boolean(tool.enabled) ? 'danger' : 'primary'}
                  disabled={busyTool === String(tool.name)}
                  onClick={() => requestToolToggle(String(tool.name), !Boolean(tool.enabled))}
                >
                  {Boolean(tool.enabled) ? 'Disable' : 'Enable'}
                </Button>
              </div>
            </div>
          ))}
        </section>
      ) : kind === 'roes' ? (
        <section className="panel">
          <h2>ROE documents</h2>
          <p className="field-hint">Lab mode skips ownership verification and is limited to 127.0.0.1 or localhost targets.</p>
          {labModeError && <Alert tone="danger" role="alert">{labModeError}</Alert>}
          {(data?.roes ?? []).length === 0 ? <EmptyState title="No ROE documents have been uploaded." /> : (
            <div className="table-wrap">
              <table className="data-table">
                <thead><tr><th scope="col">File</th><th scope="col">Status</th><th scope="col">Owner</th><th scope="col">Target</th><th scope="col">Lab mode</th></tr></thead>
                <tbody>
                  {(data?.roes ?? []).map((roe) => {
                    const status = String(roe.status);
                    const locked = ['approved', 'expired', 'revoked'].includes(status);
                    return (
                      <tr key={String(roe.id)}>
                        <td data-label="File">{String(roe.file_name)}</td>
                        <td data-label="Status"><StatusBadge value={status} /></td>
                        <td data-label="Owner">{String(roe.owner_name ?? roe.owner_email)}<br /><span className="mono small">{String(roe.owner_email)}</span></td>
                        <td data-label="Target" className="mono small">{String(roe.target_urls ?? '—')}</td>
                        <td data-label="Lab mode">
                          <Button
                            variant={Boolean(roe.lab_mode) ? 'danger' : 'secondary'}
                            disabled={locked}
                            onClick={() => requestLabMode(String(roe.id), !Boolean(roe.lab_mode))}
                          >
                            {Boolean(roe.lab_mode) ? 'Disable' : 'Enable'}
                          </Button>
                          {locked && <span className="small"> Locked after review.</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : kind === 'scope-policies' ? (
        <section className="panel">
          <h2>Scope policies</h2>
          {(data?.policies ?? []).length === 0 ? <EmptyState title="No scope policies have been created." /> : (
            <div className="table-wrap">
              <table className="data-table">
                <thead><tr><th scope="col">Version</th><th scope="col">Status</th><th scope="col">ROE</th><th scope="col">Owner</th><th scope="col">Target</th><th scope="col">Hash</th><th scope="col">Created</th><th scope="col">Expires</th></tr></thead>
                <tbody>
                  {(data?.policies ?? []).map((policy) => (
                    <tr key={String(policy.id)}>
                      <td data-label="Version">{String(policy.version)}</td>
                      <td data-label="Status"><StatusBadge value={String(policy.status)} /></td>
                      <td data-label="ROE" className="mono small">{String(policy.roe_id)}</td>
                      <td data-label="Owner" className="mono small">{String(policy.user_id)}</td>
                      <td data-label="Target" className="mono small">{String(policy.target_id)}</td>
                      <td data-label="Hash" className="mono small">{String(policy.policy_hash).slice(0, 16)}</td>
                      <td data-label="Created">{new Date(String(policy.created_at)).toLocaleString()}</td>
                      <td data-label="Expires">{new Date(String(policy.expires_at)).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : (
        <AdminRows kind={kind} rows={data?.[kind] ?? []} />
      )}
      {confirmDialog && (
        <ConfirmDialog
          open={confirmDialog.open}
          title={confirmDialog.title}
          description={confirmDialog.message}
          busy={confirmDialog.busy || (kind === 'tools' && Boolean(busyTool))}
          onConfirm={confirmDialog.onConfirm}
          onCancel={() => setConfirmDialog(null)}
        />
      )}
    </>
  );
}

function AdminRows({ kind, rows }: { kind: string; rows: Array<Record<string, unknown>> }) {
  if (!rows.length) return <EmptyState title={`No ${kind} records are available.`} />;
  const keys = Object.keys(rows[0]);
  return <div className="table-wrap"><table className="data-table"><thead><tr>{keys.map((key) => <th scope="col" key={key}>{key.replaceAll('_', ' ')}</th>)}</tr></thead><tbody>{rows.map((row, index) => <tr key={String(row.id ?? index)}>{keys.map((key) => <td key={key} data-label={key.replaceAll('_', ' ')}>{String(row[key] ?? '—')}</td>)}</tr>)}</tbody></table></div>;
}
