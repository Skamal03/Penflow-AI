import bcrypt from 'bcryptjs';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { lookup } from 'node:dns/promises';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import type { PoolClient } from 'pg';
import { one, query, run, transaction } from '../db/index.js';
import { audit, auditAuth } from '../db/audit.js';
import { plans } from '../seed/plans.js';
import { consumeEmailToken, invalidateEmailTokens, issueEmailToken, newEmailToken, persistEmailToken, sha256 } from '../auth/tokens.js';
import { hitRateLimit } from '../auth/rate-limit.js';
import { requireRole, requireVerified, type SessionUser } from '../auth/deps.js';
import { clearAuthCookies, createSession, listSessions, revokeAllSessions, revokeSession, rotateSession } from '../auth/sessions.js';
import { sendAccountExistsEmail, sendPasswordChangedEmail, sendPasswordResetEmail, sendVerificationEmail } from '../email/sender.js';
import { checkOwnership, listEngineTools, validateRoe } from '../roe/validator-client.js';
import { getActiveModel, isAllowedModel, MODEL_ALLOWLIST, runModelCheck, setActiveModel } from '../models/groq-client.js';
import { buildPolicy } from '../scope-guard/policy-client.js';
import { activeEngineRunCount, cancelEngineRun, startEngineRun } from '../runner/engine-runner.js';

const router = express.Router();
const here = dirname(fileURLToPath(import.meta.url));
const uploadDir = resolve(here, '../data/roe-uploads');
const commonPasswords = new Set(['password1234', 'qwerty123456', 'letmein12345', 'welcome12345', 'adminadmin12']);
const dummyHash = bcrypt.hashSync('penflowai-dummy-password-value', 12);
const hash = sha256;
const newId = () => randomUUID();
const now = () => new Date().toISOString();
const ipOf = (req: Request) => req.ip ?? null;
const agentOf = (req: Request) => req.get('user-agent') ?? null;

function route(handler: (req: Request, res: Response) => Promise<void>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    handler(req, res).catch(next);
  };
}

function safeUser(user: SessionUser) {
  return { id: user.id, email: user.email, displayName: user.display_name, role: user.role, emailVerified: Boolean(user.email_verified), planId: user.plan_id, accountType: user.account_type };
}

function safeRoe(roe: Record<string, unknown>): Record<string, unknown> {
  const safe: Record<string, unknown> = { ...roe, scope_token: typeof roe.scope_token === 'string' ? hash(roe.scope_token) : null };
  // Lab mode is an admin decision: it is never exposed to requester responses.
  delete safe.lab_mode;
  return safe;
}

function validPassword(password: unknown): password is string {
  if (typeof password !== 'string' || password.length < 12 || Buffer.byteLength(password, 'utf8') > 72) return false;
  return !commonPasswords.has(password.toLowerCase());
}

async function requireOwnedRun(runId: string, ownerId: string): Promise<boolean> {
  return Boolean(await one('SELECT id FROM runs WHERE id = $1 AND owner_id = $2', [runId, ownerId]));
}

type StoredRoeScope = {
  targets: string[];
  allowed_tools: string[];
  start_time: string;
  end_time: string;
};

class RoeInputError extends Error {
  constructor(readonly statusCode: number, message: string) {
    super(message);
  }
}

const roeTransitions: Record<string, string[]> = {
  draft: ['submitted', 'revoked'],
  submitted: ['under_review', 'rejected', 'revoked'],
  rejected: ['submitted', 'revoked'],
  ownership_pending: ['ownership_verified', 'under_review', 'rejected', 'expired', 'revoked'],
  ownership_verified: ['under_review', 'rejected', 'expired', 'revoked'],
  under_review: ['approved', 'rejected', 'ownership_pending', 'expired', 'revoked'],
  approved: ['expired', 'revoked'],
  expired: ['revoked'],
  revoked: [],
};

async function changeRoeStatus(client: PoolClient, roeId: string, ownerId: string, nextStatus: string, actor: string, detail: string): Promise<void> {
  const roe = await client.query<{ owner_id: string; status: string }>(
    'SELECT owner_id, status FROM roe_documents WHERE id = $1 AND owner_id = $2 FOR UPDATE',
    [roeId, ownerId],
  );
  const current = roe.rows[0];
  if (!current) throw new Error('ROE not found while changing status.');
  if (!roeTransitions[current.status]?.includes(nextStatus)) {
    throw new Error(`Invalid ROE status transition: ${current.status} -> ${nextStatus}.`);
  }
  await client.query('UPDATE roe_documents SET status = $1 WHERE id = $2 AND owner_id = $3', [nextStatus, roeId, ownerId]);
  await audit(current.owner_id, actor, 'roe_status_changed', roeId, `${current.status} -> ${nextStatus}: ${detail}`, false, null, client);
}

function parseStringList(value: unknown): string[] | null {
  if (Array.isArray(value)) return value.every((item) => typeof item === 'string') ? value.map((item) => item.trim()).filter(Boolean) : null;
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return [];
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (Array.isArray(parsed) && parsed.every((item) => typeof item === 'string')) return parsed.map((item) => item.trim()).filter(Boolean);
  } catch {
    return trimmed.split(',').map((item) => item.trim()).filter(Boolean);
  }
  return null;
}

function parseRoeTargetIds(value: string): string[] {
  const parsed: unknown = JSON.parse(value);
  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === 'string')) throw new Error('Stored ROE targets are invalid.');
  return parsed;
}

function parseStoredRoeScope(value: string): StoredRoeScope | null {
  let parsed: unknown;
  try { parsed = JSON.parse(value); } catch { return null; }
  if (Array.isArray(parsed) && parsed.every((target) => typeof target === 'string')) {
    return { targets: parsed, allowed_tools: [], start_time: '', end_time: '' };
  }
  if (!parsed || typeof parsed !== 'object') return null;
  const scope = parsed as Record<string, unknown>;
  if (!Array.isArray(scope.targets) || !scope.targets.every((target) => typeof target === 'string')
    || !Array.isArray(scope.allowed_tools) || !scope.allowed_tools.every((tool) => typeof tool === 'string')
    || typeof scope.start_time !== 'string' || typeof scope.end_time !== 'string') return null;
  return {
    targets: scope.targets,
    allowed_tools: scope.allowed_tools,
    start_time: scope.start_time,
    end_time: scope.end_time,
  };
}

async function runRoeValidation(roeId: string, ownerId: string, input: Record<string, unknown>, labMode: boolean) {
  let result: Awaited<ReturnType<typeof validateRoe>>;
  try {
    result = await validateRoe(input, labMode);
  } catch (error) {
    await audit(ownerId, 'system', 'roe_validator_call', roeId, 'ROE validation invocation failed.');
    throw error;
  }
  await audit(ownerId, 'system', 'roe_validator_call', roeId, `ROE validation returned ${result.status}.`);
  const score = result.status === 'valid' ? 1 : 0;
  await transaction(async (client) => {
    const current = await client.query<{ lab_mode: boolean }>('SELECT lab_mode FROM roe_documents WHERE id = $1 AND owner_id = $2', [roeId, ownerId]);
    await client.query('UPDATE roe_documents SET automated_decision = $1, reasons_json = $2, confidence = $3, lab_mode = FALSE WHERE id = $4 AND owner_id = $5', [
      result.status,
      JSON.stringify(result.reasons),
      score,
      roeId,
      ownerId,
    ]);
    if (current.rows[0]?.lab_mode) {
      await audit(ownerId, 'system', 'roe_lab_mode_reset', roeId, 'Lab mode reset to false because the ROE returned to review.', false, null, client);
    }
    await changeRoeStatus(client, roeId, ownerId, 'under_review', 'system', `Automated validation: ${result.status}. Awaiting admin review.`);
  });
  return result;
}

async function getOwnerValidationInput(ownerId: string, targetIds: string[], allowedTools: string[], startTime: string, endTime: string) {
  const owner = await one<{ display_name: string; email: string }>('SELECT display_name, email FROM users WHERE id = $1', [ownerId]);
  if (!owner) throw new Error('ROE owner no longer exists.');
  const targets = await query<{ id: string; url: string; owner_id: string; status: string }>(
    'SELECT id, url, owner_id, status FROM targets WHERE id = ANY($1::uuid[])',
    [targetIds],
  );
  if (targets.length !== targetIds.length) {
    throw new RoeInputError(400, 'One or more selected targets do not exist.');
  }
  if (targets.some((target) => target.owner_id !== ownerId)) {
    throw new RoeInputError(403, 'You can only submit an ROE for targets you own.');
  }
  if (targets.some((target) => target.status !== 'approved')) {
    throw new RoeInputError(400, 'Every selected target must be approved by an administrator before you can submit an ROE.');
  }
  return {
    targets: targetIds.map((id) => targets.find((target) => target.id === id)!.url),
    allowed_tools: allowedTools,
    start_time: startTime,
    end_time: endTime,
    owner_name: owner.display_name,
    owner_contact: owner.email,
  };
}

function assertLabModeTargets(targets: string[]): void {
  for (const target of targets) {
    let host: string;
    try {
      host = new URL(target).hostname.toLowerCase();
    } catch {
      throw new RoeInputError(400, 'Lab mode requires valid HTTP or HTTPS targets.');
    }
    if (host !== '127.0.0.1' && host !== 'localhost') {
      throw new RoeInputError(400, 'Lab mode only allows 127.0.0.1 or localhost targets.');
    }
  }
}

function validUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function onlySubsetValid(requested: unknown[], selected: unknown): selected is string[] {
  return Array.isArray(selected)
    && selected.every((item) => typeof item === 'string')
    && requested.every((item) => typeof item === 'string' && (selected as string[]).includes(item));
}

router.get('/plans', (_req, res) => res.json({ plans }));

router.post('/auth/register', route(async (req, res) => {
  if (!await hitRateLimit(`register:${ipOf(req) ?? 'unknown'}`, 3, 60 * 1000)) {
    res.status(429).json({ error: 'Too many requests. Try again later.' });
    return;
  }
  const { email, password, displayName, accountType, acceptedTerms } = req.body ?? {};
  const fields: Record<string, string> = {};
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) fields.email = 'Enter a valid email address.';
  if (!validPassword(password)) fields.password = 'Use at least 12 characters and avoid a common password.';
  if (acceptedTerms !== true) fields.acceptedTerms = 'Confirm that you are 18 or older and accept the linked policies.';
  if (Object.keys(fields).length) {
    res.status(400).json({ error: 'Check the fields below.', fields });
    return;
  }
  const normalizedEmail = email.trim().toLowerCase();
  const existing = await one<{ id: string; email: string }>('SELECT id, email FROM users WHERE LOWER(email) = $1', [normalizedEmail]);
  if (existing) {
    sendAccountExistsEmail(existing.email);
  } else {
    const id = newId();
    const emailVerificationRequired = process.env.EMAIL_VERIFICATION === 'true';
    await run('INSERT INTO users (id, email, password_hash, display_name, account_type, role, email_verified, email_verified_at, plan_id, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)', [
      id,
      normalizedEmail,
      bcrypt.hashSync(password, 12),
      typeof displayName === 'string' && displayName.trim() ? displayName.trim().slice(0, 100) : 'PenflowAI user',
      typeof accountType === 'string' ? accountType.slice(0, 80) : 'business',
      'requester',
      !emailVerificationRequired,
      emailVerificationRequired ? null : now(),
      'free',
      now(),
    ]);
    if (emailVerificationRequired) {
      sendVerificationEmail(normalizedEmail, await issueEmailToken(id, 'verify_email', ipOf(req)));
    }
    await audit(id, 'requester', 'signup', '/api/auth/register', 'Account created. Email verification is pending.');
  }
  res.status(201).json({ message: 'Check your email to continue.' });
}));

router.post('/auth/login', route(async (req, res) => {
  const { email, password } = req.body ?? {};
  const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const generic = { error: 'Email or password is incorrect.' };
  if (!await hitRateLimit(`login:${ipOf(req) ?? 'unknown'}:${normalizedEmail}`, 5, 60 * 1000)) {
    res.status(429).json(generic);
    return;
  }
  const user = await one<SessionUser & { password_hash: string; failed_attempts: number; locked_until: Date | null; is_active: boolean }>(
    'SELECT * FROM users WHERE LOWER(email) = $1',
    [normalizedEmail],
  );
  const passwordMatches = bcrypt.compareSync(typeof password === 'string' ? password : '', user?.password_hash ?? dummyHash);
  const locked = Boolean(user?.locked_until && user.locked_until.getTime() > Date.now());
  if (!user || !user.is_active || !passwordMatches || locked) {
    if (user && user.is_active && !locked) {
      const failed = user.failed_attempts + 1;
      const lockedUntil = failed >= 5 ? new Date(Date.now() + 15 * 60 * 1000) : null;
      await run('UPDATE users SET failed_attempts = $1, locked_until = COALESCE($2, locked_until) WHERE id = $3', [failed, lockedUntil, user.id]);
      await auditAuth(user.id, lockedUntil ? 'account_locked' : 'login_failed', '/api/auth/login', 'Password did not match.', ipOf(req), agentOf(req));
    } else {
      await auditAuth(user?.id ?? null, 'login_failed', '/api/auth/login', 'Unknown, inactive or locked account.', ipOf(req), agentOf(req));
    }
    res.status(401).json(generic);
    return;
  }
  await run('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = $1', [user.id]);
  await createSession(user, { ip: ipOf(req), userAgent: agentOf(req) }, res);
  await auditAuth(user.id, 'login_success', '/api/auth/login', 'Signed in.', ipOf(req), agentOf(req));
  res.json({ user: safeUser(user) });
}));

router.post('/auth/refresh', route(async (req, res) => {
  if (!await hitRateLimit(`refresh:${ipOf(req) ?? 'unknown'}`, 30, 60 * 1000)) {
    res.status(429).json({ error: 'Too many requests. Try again later.' });
    return;
  }
  const token = req.cookies?.pf_refresh;
  if (typeof token !== 'string') {
    res.status(401).json({ error: 'Sign in to continue.' });
    return;
  }
  const result = await rotateSession(token, { ip: ipOf(req), userAgent: agentOf(req) }, res);
  if (result.status === 'reuse') {
    await auditAuth(result.userId, 'refresh_reuse', '/api/auth/refresh', 'Rotated refresh token reused; all sessions revoked.', ipOf(req), agentOf(req));
    clearAuthCookies(res);
    res.status(401).json({ error: 'Sign in to continue.' });
    return;
  }
  if (result.status !== 'rotated') {
    clearAuthCookies(res);
    res.status(401).json({ error: 'Sign in to continue.' });
    return;
  }
  res.json({ ok: true });
}));

router.post('/auth/logout', route(async (req, res) => {
  await revokeSession(req.user!.id, req.sessionId!);
  await auditAuth(req.user!.id, 'logout', '/api/auth/logout', 'Signed out.', ipOf(req), agentOf(req));
  clearAuthCookies(res);
  res.status(204).end();
}));

router.post('/auth/logout-all', route(async (req, res) => {
  const revoked = await revokeAllSessions(req.user!.id);
  await auditAuth(req.user!.id, 'logout_all', '/api/auth/logout-all', `Revoked ${revoked} sessions.`, ipOf(req), agentOf(req));
  clearAuthCookies(res);
  res.status(204).end();
}));

router.get('/auth/me', (req, res) => res.json({ user: safeUser(req.user!) }));

router.get('/auth/sessions', route(async (req, res) => {
  res.json({ sessions: await listSessions(req.user!.id, req.sessionId!) });
}));

router.delete('/auth/sessions/:id', route(async (req, res) => {
  const revoked = await revokeSession(req.user!.id, String(req.params.id));
  if (!revoked) { res.sendStatus(404); return; }
  await auditAuth(req.user!.id, 'session_revoked', '/api/auth/sessions', 'Session revoked by its owner.', ipOf(req), agentOf(req));
  res.status(204).end();
}));

router.post('/auth/forgot-password', route(async (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const message = 'If an account uses that address, a password reset link has been sent.';
  if (!await hitRateLimit(`forgot_password:${ipOf(req) ?? 'unknown'}:${sha256(email)}`, 3, 60 * 60 * 1000)) {
    res.status(429).json({ error: 'Too many reset requests. Try again later.' });
    return;
  }
  const user = email ? await one<{ id: string; email: string }>('SELECT id, email FROM users WHERE LOWER(email) = $1', [email]) : undefined;
  const token = newEmailToken();
  await invalidateEmailTokens(user?.id ?? '', 'reset_password');
  if (user) {
    await persistEmailToken(user.id, 'reset_password', token, ipOf(req));
    sendPasswordResetEmail(user.email, token);
    await audit(user.id, 'requester', 'password_reset_requested', '/api/auth/forgot-password', 'Password reset email queued.');
  }
  res.status(202).json({ message });
}));

router.post('/auth/reset-password', route(async (req, res) => {
  if (!await hitRateLimit(`reset_password:${ipOf(req) ?? 'unknown'}`, 10, 60 * 60 * 1000)) {
    res.status(429).json({ error: 'Too many attempts. Try again later.' });
    return;
  }
  const token = typeof req.body?.token === 'string' ? req.body.token : '';
  const password = req.body?.newPassword ?? req.body?.new_password;
  if (!validPassword(password)) {
    res.status(400).json({ error: 'Choose a password with at least 12 characters and at most 72 bytes.', fields: { password: 'Use at least 12 characters and avoid a common password.' } });
    return;
  }
  const consumed = token ? await consumeEmailToken(token, 'reset_password') : null;
  if (!consumed) {
    res.status(400).json({ error: 'This reset link is invalid, expired, or already used. Request a new one.' });
    return;
  }
  const user = await one<{ email: string; role: SessionUser['role'] }>('SELECT email, role FROM users WHERE id = $1', [consumed.userId]);
  if (!user) {
    res.status(400).json({ error: 'This reset link is invalid, expired, or already used. Request a new one.' });
    return;
  }
  await transaction(async (client) => {
    await client.query('UPDATE users SET password_hash = $1, failed_attempts = 0, locked_until = NULL WHERE id = $2', [bcrypt.hashSync(password, 12), consumed.userId]);
    await client.query('UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL', [new Date(), consumed.userId]);
    await client.query('DELETE FROM login_attempts WHERE email_key = $1', [user.email.toLowerCase()]);
    await audit(consumed.userId, user.role, 'password_reset_completed', '/api/auth/reset-password', 'Password reset completed; all sessions revoked.', false, null, client);
  });
  sendPasswordChangedEmail(user.email);
  res.json({ message: 'Password updated. Sign in with your new password.' });
}));

router.post('/auth/verify-email', route(async (req, res) => {
  if (process.env.EMAIL_VERIFICATION !== 'true') {
    res.json({ message: 'Email verification is disabled for this environment.' });
    return;
  }
  if (!await hitRateLimit(`verify_email:${ipOf(req) ?? 'unknown'}`, 10, 60 * 60 * 1000)) {
    res.status(429).json({ error: 'Too many attempts. Try again later.' });
    return;
  }
  const token = req.body?.token;
  const consumed = typeof token === 'string' ? await consumeEmailToken(token, 'verify_email') : null;
  if (!consumed) {
    res.status(400).json({ error: 'This verification link is invalid, expired, or already used.' });
    return;
  }
  const user = await one<{ role: SessionUser['role'] }>('SELECT role FROM users WHERE id = $1', [consumed.userId]);
  await run('UPDATE users SET email_verified = TRUE, email_verified_at = COALESCE(email_verified_at, $1) WHERE id = $2', [now(), consumed.userId]);
  await audit(consumed.userId, user?.role ?? 'requester', 'email_verified', '/api/auth/verify-email', 'Email address verified.');
  res.json({ message: 'Email verified. You can return to your account.' });
}));

router.post('/auth/resend-verification', route(async (req, res) => {
  if (process.env.EMAIL_VERIFICATION !== 'true') {
    res.json({ message: 'Email verification is disabled for this environment.' });
    return;
  }
  if (req.user!.email_verified) {
    res.json({ message: 'This email address is already verified.' });
    return;
  }
  if (!await hitRateLimit(`resend_verification:${req.user!.id}`, 3, 60 * 60 * 1000)) {
    res.status(429).json({ error: 'Too many verification emails. Try again later.' });
    return;
  }
  sendVerificationEmail(req.user!.email, await issueEmailToken(req.user!.id, 'verify_email', ipOf(req)));
  await audit(req.user!.id, req.user!.role, 'verification_email_sent', '/api/auth/resend-verification', 'Verification email queued.');
  res.status(202).json({ message: 'A new verification link has been sent.' });
}));

router.get('/dashboard', requireRole('requester'), route(async (req, res) => {
  const runs = await query('SELECT * FROM runs WHERE owner_id = $1 ORDER BY started_at DESC', [req.user!.id]);
  const reports = await query('SELECT id, run_id, generated_at FROM reports WHERE owner_id = $1 ORDER BY generated_at DESC LIMIT 5', [req.user!.id]);
  const targets = await one<{ count: number }>('SELECT COUNT(*)::int AS count FROM targets WHERE owner_id = $1', [req.user!.id]);
  const plan = plans.find((item) => item.id === req.user!.plan_id) ?? plans[0];
  const used = await one<{ count: number }>('SELECT COUNT(*)::int AS count FROM runs WHERE owner_id = $1', [req.user!.id]);
  res.json({ runs, reports, targetCount: targets?.count ?? 0, plan, scansUsed: used?.count ?? 0 });
}));

router.get('/targets/approved', requireRole('requester'), route(async (req, res) => {
  res.json({ targets: await query("SELECT id, url, label, status FROM targets WHERE owner_id = $1 AND status = 'approved' ORDER BY label", [req.user!.id]) });
}));

router.get('/targets', requireRole('requester'), route(async (req, res) => {
  res.json({ targets: await query('SELECT * FROM targets WHERE owner_id = $1 ORDER BY created_at DESC', [req.user!.id]) });
}));

router.post('/targets', requireVerified, requireRole('requester'), route(async (req, res) => {
  const { url, label, verificationMethod } = req.body ?? {};
  if (typeof url !== 'string' || typeof label !== 'string' || !/^https?:\/\//i.test(url)) {
    res.status(400).json({ error: 'Enter a complete http or https target URL and a label.' });
    return;
  }
  const method = typeof verificationMethod === 'string' ? verificationMethod : 'dns';
  if (!['dns', 'file', 'meta'].includes(method)) {
    res.status(400).json({ error: 'Choose DNS TXT, well-known file, or homepage meta verification.' });
    return;
  }
  let parsed: URL;
  try { parsed = new URL(url); } catch { res.status(400).json({ error: 'Enter a valid target URL.' }); return; }
  const blockedHost = /(^|\.)(gov|mil|health|bank)\./i.test(parsed.hostname) || /government|military|hospital|banking/i.test(parsed.hostname);
  const id = newId();
  const status = blockedHost ? 'blocked' : 'pending';
  const verificationToken = status === 'pending' ? `penflowai-verification=${randomBytes(16).toString('hex')}` : null;
  await run('INSERT INTO targets (id, owner_id, url, label, verification_method, verification_token, status, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)', [
    id, req.user!.id, parsed.origin, label.slice(0, 120), method === 'dns' ? 'DNS TXT' : method === 'file' ? 'Well-known file' : 'Homepage meta', verificationToken, status, now(),
  ]);
  const target = await one('SELECT * FROM targets WHERE id = $1 AND owner_id = $2', [id, req.user!.id]);
  const instructions = verificationToken ? method === 'dns'
    ? { method: 'dns', name: `_penflowai-challenge.${parsed.hostname}`, value: verificationToken }
    : method === 'file'
      ? { method: 'file', path: '/.well-known/penflow-verify.txt', content: verificationToken }
      : { method: 'meta', tag: `<meta name="penflow-verify" content="${verificationToken}">` }
    : null;
  res.status(201).json({
    target,
    verificationRecord: instructions?.method === 'dns' ? { name: instructions.name, value: instructions.value } : null,
    instructions,
    message: status === 'blocked' ? 'This target is blocked by the early-access safety policy.' : 'Publish the ownership proof, then re-check it.',
  });
}));

router.post('/targets/:id/verification', requireRole('requester'), route(async (req, res) => {
  const target = await one<{ id: string; url: string; status: string }>('SELECT id, url, status FROM targets WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
  if (!target) { res.sendStatus(404); return; }
  if (target.status === 'blocked') { res.status(409).json({ error: 'This target cannot be verified.' }); return; }
  if (['approved', 'rejected'].includes(target.status)) { res.status(409).json({ error: 'This target has already been reviewed. Its ownership proof can no longer be changed.' }); return; }
  if (target.status === 'verified') { res.json({ message: 'Target ownership is already verified.', status: 'verified' }); return; }
  const requestedMethod = req.body?.method;
  if (typeof requestedMethod !== 'string' || !['dns', 'file', 'meta'].includes(requestedMethod)) {
    res.status(400).json({ error: 'Choose dns, file, or meta verification.' });
    return;
  }
  const token = `penflowai-verification=${randomBytes(16).toString('hex')}`;
  const displayMethod = requestedMethod === 'dns' ? 'DNS TXT' : requestedMethod === 'file' ? 'Well-known file' : 'Homepage meta';
  await run('UPDATE targets SET verification_method = $1, verification_token = $2, status = $3 WHERE id = $4 AND owner_id = $5', [
    displayMethod, token, 'pending', target.id, req.user!.id,
  ]);
  const hostname = new URL(target.url).hostname;
  const instructions = requestedMethod === 'dns'
    ? { method: 'dns', name: `_penflowai-challenge.${hostname}`, value: token }
    : requestedMethod === 'file'
      ? { method: 'file', path: '/.well-known/penflow-verify.txt', content: token }
      : { method: 'meta', tag: `<meta name="penflow-verify" content="${token}">` };
  res.status(201).json({ instructions, expiresAt: null, message: 'Publish this proof, then re-check ownership.' });
}));

router.post('/targets/:id/verify', requireRole('requester'), route(async (req, res) => {
  const target = await one<{ id: string; url: string; status: string; verification_token: string | null }>('SELECT * FROM targets WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
  if (!target) { res.sendStatus(404); return; }
  if (target.status === 'blocked') { res.status(409).json({ error: 'This target cannot be verified.' }); return; }
  if (['approved', 'rejected'].includes(target.status)) { res.status(409).json({ error: 'This target has already been reviewed. Its ownership proof can no longer be changed.' }); return; }
  if (target.status === 'verified') { res.json({ message: 'Target ownership is already verified.', status: target.status }); return; }
  if (!target.verification_token) { res.status(409).json({ error: 'Issue a verification proof before re-checking ownership.' }); return; }
  let result: Awaited<ReturnType<typeof checkOwnership>>;
  try {
    result = await checkOwnership(target.url, target.verification_token);
  } catch {
    res.status(409).json({ error: 'Ownership proof could not be verified. Publish the proof and try again.' });
    return;
  }
  if (!result.verified || !result.method) {
    res.status(409).json({ error: result.detail || 'Ownership proof was not found.' });
    return;
  }
  await run('UPDATE targets SET status = $1, verification_method = $2 WHERE id = $3 AND owner_id = $4', [
    'verified',
    result.method === 'dns' ? 'DNS TXT' : result.method === 'file' ? 'Well-known file' : 'Homepage meta',
    target.id,
    req.user!.id,
  ]);
  res.json({ message: 'Target ownership verified.', status: 'verified', method: result.method });
}));

router.delete('/targets/:id', requireRole('requester'), route(async (req, res) => {
  const target = await one<{ id: string }>('SELECT id FROM targets WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
  if (!target) { res.sendStatus(404); return; }
  const referenced = await one<{ count: number }>(`
    SELECT (
      (SELECT COUNT(*) FROM runs WHERE target_id = $1)
      + (SELECT COUNT(*) FROM scope_policies WHERE target_id = $1)
      + (SELECT COUNT(*) FROM roe_documents WHERE owner_id = $2 AND target_ids_json::jsonb @> to_jsonb($1::text))
    )::int AS count`,
    [target.id, req.user!.id],
  );
  if ((referenced?.count ?? 0) > 0) {
    res.status(409).json({ error: 'This target is attached to an ROE, policy, or run and cannot be deleted.' });
    return;
  }
  await run('DELETE FROM targets WHERE id = $1 AND owner_id = $2', [target.id, req.user!.id]);
  await audit(req.user!.id, 'requester', 'target_deleted', target.id, 'Unreferenced target deleted.');
  res.status(204).end();
}));

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 1 } });

router.get('/roe/tools', requireRole('requester'), route(async (_req, res) => {
  res.json({ tools: await listEngineTools() });
}));

router.get('/roe', requireRole('requester'), route(async (req, res) => {
  const roes = await query<Record<string, unknown>>('SELECT * FROM roe_documents WHERE owner_id = $1 ORDER BY uploaded_at DESC', [req.user!.id]);
  res.json({ roes: roes.map(safeRoe) });
}));

router.post('/roe', requireVerified, requireRole('requester'), upload.single('document'), route(async (req, res) => {
  const file = req.file;
  const targetIds: string[] = typeof req.body?.targetIds === 'string' ? req.body.targetIds.split(',').filter(Boolean) : [];
  const allowedTools = parseStringList(req.body?.allowed_tools);
  const startTime = req.body?.start_time;
  const endTime = req.body?.end_time;
  if (!file || !['application/pdf', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'].includes(file.mimetype)) {
    res.status(400).json({ error: 'Choose a PDF or DOCX Rules of Engagement document under 5 MB.' });
    return;
  }
  const isPdf = file.mimetype === 'application/pdf' && file.buffer.subarray(0, 5).toString() === '%PDF-';
  const isDocx = file.mimetype.includes('wordprocessingml') && file.buffer.subarray(0, 2).toString() === 'PK';
  if (!isPdf && !isDocx) { res.status(400).json({ error: 'The document signature does not match its file type.' }); return; }
  if (req.body?.attestation !== 'true' || targetIds.length === 0 || targetIds.some((id) => !validUuid(id))) {
    res.status(400).json({ error: 'Select valid targets and confirm that you have written permission.' });
    return;
  }
  if (new Set(targetIds).size !== targetIds.length) {
    res.status(400).json({ error: 'Choose each target only once.' });
    return;
  }
  if (!allowedTools?.length || typeof startTime !== 'string' || typeof endTime !== 'string') {
    res.status(400).json({ error: 'Choose allowed tools and provide the authorization start and end times.' });
    return;
  }
  const registeredTools = new Set(await listEngineTools());
  const unknownTools = allowedTools.filter((tool) => !registeredTools.has(tool));
  if (unknownTools.length) {
    res.status(400).json({ error: `Unknown engine tools: ${unknownTools.join(', ')}.` });
    return;
  }
  const targets = await query<{ id: string; url: string; status: string; owner_id: string }>(
    'SELECT id, url, status, owner_id FROM targets WHERE id = ANY($1::uuid[])',
    [targetIds],
  );
  if (targets.length !== targetIds.length) {
    res.status(400).json({ error: 'One or more selected targets do not exist.' });
    return;
  }
  if (targets.some((target) => target.owner_id !== req.user!.id)) {
    res.status(403).json({ error: 'You can only submit an ROE for targets you own.' });
    return;
  }
  if (targets.some((target) => target.status !== 'approved')) {
    res.status(400).json({ error: 'Every selected target must be approved by an administrator before you can submit an ROE.' });
    return;
  }
  mkdirSync(uploadDir, { recursive: true });
  const filePath = resolve(uploadDir, `${newId()}${isPdf ? '.pdf' : '.docx'}`);
  writeFileSync(filePath, file.buffer, { flag: 'wx' });
  const id = newId();
  const scope: StoredRoeScope = {
    targets: targetIds.map((targetId) => targets.find((target) => target.id === targetId)!.url),
    allowed_tools: allowedTools,
    start_time: startTime,
    end_time: endTime,
  };
  await run(`INSERT INTO roe_documents (id, owner_id, file_name, target_ids_json, scope_json, attestation, status, automated_decision, confidence, reasons_json, file_path, uploaded_at)
    VALUES ($1, $2, $3, $4, $5, TRUE, 'draft', 'pending', NULL, '[]', $6, $7)`, [
    id,
    req.user!.id,
    file.originalname.replace(/[\\/]/g, '_').slice(0, 160),
    JSON.stringify(targetIds),
    JSON.stringify(scope),
    filePath,
    now(),
  ]);
  await transaction((client) => changeRoeStatus(client, id, req.user!.id, 'submitted', 'requester', 'ROE submitted for automated validation.'));
  const input = await getOwnerValidationInput(req.user!.id, targetIds, allowedTools, startTime, endTime);
  await runRoeValidation(id, req.user!.id, input, false);
  res.status(201).json({ roe: safeRoe(await one<Record<string, unknown>>('SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2', [id, req.user!.id]) as Record<string, unknown>) });
}));

router.post('/roe/:id/submit', requireVerified, requireRole('requester'), route(async (req, res) => {
  const roe = await one<{ id: string; owner_id: string; status: string; target_ids_json: string; scope_json: string; lab_mode: boolean }>(
    'SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2',
    [req.params.id, req.user!.id],
  );
  if (!roe) { res.sendStatus(404); return; }
  if (roe.status !== 'rejected') {
    res.status(409).json({ error: 'Only rejected ROEs can be submitted again.' });
    return;
  }
  const scope = parseStoredRoeScope(roe.scope_json);
  if (!scope) { res.status(409).json({ error: 'The saved ROE scope is invalid.' }); return; }
  const targetIds = parseRoeTargetIds(roe.target_ids_json);
  let input: Awaited<ReturnType<typeof getOwnerValidationInput>>;
  try {
    input = await getOwnerValidationInput(roe.owner_id, targetIds, scope.allowed_tools, scope.start_time, scope.end_time);
    if (roe.lab_mode) assertLabModeTargets(input.targets);
  } catch (error) {
    if (error instanceof RoeInputError) {
      res.status(error.statusCode).json({ error: error.message });
      return;
    }
    throw error;
  }
  await transaction((client) => changeRoeStatus(client, roe.id, req.user!.id, 'submitted', 'requester', 'ROE resubmitted for automated validation.'));
  await runRoeValidation(roe.id, roe.owner_id, input, roe.lab_mode);
  res.json({ roe: safeRoe(await one<Record<string, unknown>>('SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2', [roe.id, req.user!.id]) as Record<string, unknown>) });
}));

router.get('/roe/:id', requireRole('requester'), route(async (req, res) => {
  const roe = await one<Record<string, unknown>>('SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
  if (!roe) { res.sendStatus(404); return; }
  res.json({ roe: safeRoe(roe) });
}));

router.get('/roe/:id/download', requireRole('requester'), route(async (req, res) => {
  const roe = await one<{ file_name: string; file_path: string | null }>(
    'SELECT file_name, file_path FROM roe_documents WHERE id = $1 AND owner_id = $2',
    [req.params.id, req.user!.id],
  );
  if (!roe?.file_path) { res.sendStatus(404); return; }
  const documentPath = resolve(roe.file_path);
  const documentRelativePath = relative(uploadDir, documentPath);
  if (!documentRelativePath || documentRelativePath.startsWith('..') || isAbsolute(documentRelativePath)) {
    res.status(409).json({ error: 'The stored ROE document path is invalid.' });
    return;
  }
  res.download(documentPath, roe.file_name);
}));

router.post('/roe/:id/revoke', requireRole('requester'), route(async (req, res) => {
  const roe = await one<{ id: string; status: string }>(
    'SELECT id, status FROM roe_documents WHERE id = $1 AND owner_id = $2',
    [req.params.id, req.user!.id],
  );
  if (!roe) { res.sendStatus(404); return; }
  if (['revoked', 'expired'].includes(roe.status)) {
    res.status(409).json({ error: 'This ROE is already terminal.' });
    return;
  }
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 2000) : '';
  await transaction(async (client) => {
    await changeRoeStatus(client, roe.id, req.user!.id, 'revoked', 'requester', reason || 'Revoked by the ROE owner.');
    await client.query("UPDATE scope_policies SET status = 'revoked' WHERE roe_id = $1 AND user_id = $2 AND status IN ('draft', 'active')", [roe.id, req.user!.id]);
  });
  res.json({ roe: safeRoe(await one<Record<string, unknown>>('SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2', [roe.id, req.user!.id]) as Record<string, unknown>) });
}));

router.post('/roe/:id/policy', requireVerified, requireRole('requester', 'admin'), route(async (req, res) => {
  const roe = req.user!.role === 'admin'
    ? await one<{ id: string; owner_id: string; status: string; scope_token: string | null; file_path: string | null; target_ids_json: string; scope_json: string; lab_mode: boolean }>(
      'SELECT * FROM roe_documents WHERE id = $1',
      [req.params.id],
    )
    : await one<{ id: string; owner_id: string; status: string; scope_token: string | null; file_path: string | null; target_ids_json: string; scope_json: string; lab_mode: boolean }>(
      'SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2',
      [req.params.id, req.user!.id],
    );
  if (!roe) { res.sendStatus(404); return; }
  // A manual admin approval is the authorisation of record: it overrides whatever the automated validator decided.
  if (roe.status !== 'approved' || !roe.scope_token) {
    res.status(409).json({ error: 'An approved ROE is required to build a scope policy.' });
    return;
  }
  if (typeof req.body?.targetId !== 'string' || !validUuid(req.body.targetId)) {
    res.status(400).json({ error: 'Provide a valid targetId from the approved ROE.' });
    return;
  }
  const targetIds = parseRoeTargetIds(roe.target_ids_json);
  if (!targetIds.includes(req.body.targetId)) { res.sendStatus(404); return; }
  const target = await one<{ id: string; url: string; status: string }>(
    'SELECT id, url, status FROM targets WHERE id = $1 AND owner_id = $2',
    [req.body.targetId, roe.owner_id],
  );
  if (!target) { res.sendStatus(404); return; }
  if (target.status !== 'approved') {
    res.status(409).json({ error: 'The ROE target is no longer approved.' });
    return;
  }
  const scope = parseStoredRoeScope(roe.scope_json);
  if (!scope || !scope.targets.includes(target.url)) {
    res.status(409).json({ error: 'The approved ROE scope is invalid or does not include this target.' });
    return;
  }
  if (!roe.file_path) {
    res.status(409).json({ error: 'The approved ROE document is unavailable.' });
    return;
  }
  const documentPath = resolve(roe.file_path);
  const documentRelativePath = relative(uploadDir, documentPath);
  if (!documentRelativePath || documentRelativePath.startsWith('..') || isAbsolute(documentRelativePath)) {
    res.status(409).json({ error: 'The stored ROE document path is invalid.' });
    return;
  }
  let parsedTarget: URL;
  try { parsedTarget = new URL(target.url); } catch { res.status(409).json({ error: 'The stored target URL is invalid.' }); return; }
  if (!['http:', 'https:'].includes(parsedTarget.protocol) || parsedTarget.username || parsedTarget.password) {
    res.status(409).json({ error: 'The stored target URL is invalid.' });
    return;
  }
  const host = parsedTarget.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const resolvedIps = (await lookup(host, { all: true, verbatim: true })).map((entry) => entry.address);
  // A loopback IP literal is only testable when an admin approved the ROE in lab mode.
  if (!roe.lab_mode && (host === '::1' || host.startsWith('127.'))) {
    res.status(409).json({ error: 'This target is blocked by policy. An admin must approve the ROE in lab mode before a scope policy can be built.' });
    return;
  }
  const enabledTools = (await query<{ tool: string }>(
    'SELECT tool FROM scope_tool_settings WHERE enabled = TRUE ORDER BY tool',
  )).map((item) => item.tool);
  const policy = await buildPolicy({
    document_path: documentPath,
    asked_tools: scope.allowed_tools,
    enabled_tools: enabledTools,
    target: {
      url: target.url,
      host,
      port: parsedTarget.port ? Number(parsedTarget.port) : parsedTarget.protocol === 'https:' ? 443 : 80,
      resolved_ips: [...new Set(resolvedIps)].sort(),
      lab_mode: roe.lab_mode,
    },
    time_window: { start: scope.start_time, end: scope.end_time },
  });
  const policyId = newId();
  const version = await transaction(async (client) => {
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [roe.id]);
    const result = await client.query<{ version: number }>(
      'SELECT COALESCE(MAX(version), 0) + 1 AS version FROM scope_policies WHERE roe_id = $1 AND user_id = $2',
      [roe.id, roe.owner_id],
    );
    const nextVersion = result.rows[0]?.version;
    if (!nextVersion) throw new Error('Could not allocate a scope policy version.');
    await client.query(
      `INSERT INTO scope_policies (id, roe_id, user_id, target_id, version, status, policy_json, policy_hash, created_by, expires_at)
       VALUES ($1, $2, $3, $4, $5, 'draft', $6::jsonb, $7, $8, $9)`,
      [policyId, roe.id, roe.owner_id, target.id, nextVersion, JSON.stringify(policy), policy.policy_hash, req.user!.id, policy.time_window.end],
    );
    await audit(roe.owner_id, req.user!.role, 'scope_policy_created', policyId, `Draft scope policy version ${nextVersion} created for ROE ${roe.id}.`, false, null, client);
    return nextVersion;
  });
  res.status(201).json({ policyId, version, policy, status: 'draft' });
}));

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/** Plain-language view of the stored policy_json, so the UI never has to guess at the rules. */
function readablePolicyRules(policyJson: unknown) {
  const json = (policyJson && typeof policyJson === 'object' ? policyJson : {}) as Record<string, unknown>;
  const target = (json.target && typeof json.target === 'object' ? json.target : {}) as Record<string, unknown>;
  const window = (json.time_window && typeof json.time_window === 'object' ? json.time_window : {}) as Record<string, unknown>;
  const toolLimits = (json.tool_limits && typeof json.tool_limits === 'object' ? json.tool_limits : {}) as Record<string, unknown>;
  const intrusionLevel = typeof json.max_intrusion_level === 'string' ? json.max_intrusion_level : null;
  return {
    target: typeof target.url === 'string' ? target.url : null,
    allowed_tools: Array.isArray(json.selected_tools)
      ? json.selected_tools.filter((tool): tool is string => typeof tool === 'string')
      : [],
    mode: intrusionLevel === 'none' ? ('passive' as const) : ('active' as const),
    max_intrusion_level: intrusionLevel,
    limits: Object.entries(toolLimits).map(([tool, raw]) => {
      const entry = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
      return {
        tool,
        max_rate: numberOrNull(entry.max_rate),
        max_requests: numberOrNull(entry.max_requests),
        max_duration_seconds: numberOrNull(entry.max_duration),
        allowed_flags: Array.isArray(entry.allowed_flags)
          ? entry.allowed_flags.filter((flag): flag is string => typeof flag === 'string')
          : [],
      };
    }),
    forbidden_actions: Array.isArray(json.blocked_actions)
      ? json.blocked_actions.filter((action): action is string => typeof action === 'string')
      : [],
    time_window: {
      start: typeof window.start === 'string' ? window.start : null,
      end: typeof window.end === 'string' ? window.end : null,
    },
  };
}

router.get('/roe/:id/policies', requireRole('requester', 'admin'), route(async (req, res) => {
  const roe = req.user!.role === 'admin'
    ? await one<{ id: string; owner_id: string }>('SELECT id, owner_id FROM roe_documents WHERE id = $1', [req.params.id])
    : await one<{ id: string; owner_id: string }>('SELECT id, owner_id FROM roe_documents WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
  if (!roe) { res.sendStatus(404); return; }
  const policies = await query<Record<string, unknown>>(
    'SELECT id, roe_id, user_id, target_id, version, status, policy_json, policy_hash, created_by, created_at, expires_at FROM scope_policies WHERE roe_id = $1 AND user_id = $2 ORDER BY version DESC',
    [roe.id, roe.owner_id],
  );
  res.json({ policies: policies.map((policy) => ({ ...policy, rules: readablePolicyRules(policy.policy_json) })) });
}));

router.post('/roe/:id/policy/:policyId/approve', requireVerified, requireRole('requester', 'admin'), route(async (req, res) => {
  const roe = req.user!.role === 'admin'
    ? await one<{ id: string; owner_id: string; status: string; scope_token: string | null }>('SELECT id, owner_id, status, scope_token FROM roe_documents WHERE id = $1', [req.params.id])
    : await one<{ id: string; owner_id: string; status: string; scope_token: string | null }>('SELECT id, owner_id, status, scope_token FROM roe_documents WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
  if (!roe) { res.sendStatus(404); return; }
  if (roe.status !== 'approved' || !roe.scope_token) {
    res.status(409).json({ error: 'The approved ROE is no longer valid.' });
    return;
  }
  const policyId = typeof req.params.policyId === 'string' ? req.params.policyId : '';
  if (!validUuid(policyId)) { res.status(400).json({ error: 'Provide a valid policyId.' }); return; }
  const policy = await one<{ id: string; target_id: string; status: string; expires_at: Date; policy_json: { selected_tools?: unknown[]; time_window?: { start?: string; end?: string } } }>(
    'SELECT id, target_id, status, expires_at, policy_json FROM scope_policies WHERE id = $1 AND roe_id = $2 AND user_id = $3',
    [policyId, roe.id, roe.owner_id],
  );
  if (!policy) { res.sendStatus(404); return; }
  if (policy.status !== 'draft') { res.status(409).json({ error: `This scope policy is already ${policy.status}.` }); return; }
  const nowMs = Date.now();
  const start = Date.parse(policy.policy_json.time_window?.start ?? '');
  const end = Date.parse(policy.policy_json.time_window?.end ?? '');
  if (!Number.isFinite(start) || !Number.isFinite(end) || nowMs < start || nowMs >= end || policy.expires_at.getTime() <= nowMs) {
    res.status(409).json({ error: 'The scope policy authorization window is no longer active.' });
    return;
  }
  const superseded = await transaction(async (client) => {
    // Only one active policy per ROE and target: an earlier approved version can no longer start a run.
    const replaced = await client.query(
      "UPDATE scope_policies SET status = 'superseded' WHERE roe_id = $1 AND user_id = $2 AND target_id = $3 AND id <> $4 AND status = 'active' RETURNING id",
      [roe.id, roe.owner_id, policy.target_id, policy.id],
    );
    await client.query("UPDATE scope_policies SET status = 'active' WHERE id = $1 AND roe_id = $2 AND user_id = $3 AND status = 'draft'", [policy.id, roe.id, roe.owner_id]);
    await audit(roe.owner_id, req.user!.role, 'scope_policy_approved', policy.id, `Scope policy ${policy.id} approved by ${req.user!.role}.`, false, null, client);
    return replaced.rowCount ?? 0;
  });
  res.json({ policyId: policy.id, status: 'active', supersededCount: superseded });
}));

router.get('/roe/:id/policy', requireRole('requester', 'admin'), route(async (req, res) => {
  const roe = req.user!.role === 'admin'
    ? await one<{ id: string; owner_id: string }>('SELECT id, owner_id FROM roe_documents WHERE id = $1', [req.params.id])
    : await one<{ id: string; owner_id: string }>('SELECT id, owner_id FROM roe_documents WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
  if (!roe) { res.sendStatus(404); return; }
  const policyId = req.query.policyId;
  if (typeof policyId !== 'string' || !validUuid(policyId)) {
    res.status(400).json({ error: 'Provide a policyId to retrieve one exact policy version.' });
    return;
  }
  const policy = await one<Record<string, unknown>>(
    'SELECT id, roe_id, user_id, target_id, version, status, policy_json, policy_hash, created_by, created_at, expires_at FROM scope_policies WHERE id = $1 AND roe_id = $2 AND user_id = $3',
    [policyId, roe.id, roe.owner_id],
  );
  if (!policy) { res.sendStatus(404); return; }
  res.json({ policy: { ...policy, rules: readablePolicyRules(policy.policy_json) } });
}));

router.post('/roe/:id/policy/revoke', requireRole('admin'), route(async (req, res) => {
  const roe = await one<{ id: string; owner_id: string }>('SELECT id, owner_id FROM roe_documents WHERE id = $1', [req.params.id]);
  if (!roe) { res.sendStatus(404); return; }
  const policyId = req.body?.policyId;
  if (typeof policyId !== 'string' || !validUuid(policyId)) {
    res.status(400).json({ error: 'Provide the exact policyId to revoke.' });
    return;
  }
  const policy = await one<{ id: string; status: string }>(
    'SELECT id, status FROM scope_policies WHERE id = $1 AND roe_id = $2 AND user_id = $3',
    [policyId, roe.id, roe.owner_id],
  );
  if (!policy) { res.sendStatus(404); return; }
  if (policy.status === 'revoked') { res.status(409).json({ error: 'This scope policy is already revoked.' }); return; }
  await transaction(async (client) => {
    await client.query("UPDATE scope_policies SET status = 'revoked' WHERE id = $1 AND roe_id = $2 AND user_id = $3", [policy.id, roe.id, roe.owner_id]);
    await audit(roe.owner_id, 'admin', 'scope_policy_revoked', policy.id, `Scope policy for ROE ${roe.id} revoked by admin.`, false, null, client);
  });
  res.json({ policyId: policy.id, status: 'revoked' });
}));

router.post('/roe/:id/verification', requireRole('requester'), route(async (req, res) => {
  const roe = await one<{ id: string; owner_id: string; status: string; target_ids_json: string; lab_mode: boolean }>(
    'SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2',
    [req.params.id, req.user!.id],
  );
  if (!roe) { res.sendStatus(404); return; }
  if (roe.lab_mode) {
    if (roe.status === 'ownership_pending') {
      await transaction((client) => changeRoeStatus(client, roe.id, roe.owner_id, 'under_review', 'system', 'Lab-mode ROE skips ownership verification.'));
    }
    res.json({ status: 'under_review', message: 'Lab-mode ROE does not require ownership verification.' });
    return;
  }
  if (roe.status !== 'ownership_pending') {
    res.status(409).json({ error: 'This ROE is not waiting for ownership verification.' });
    return;
  }
  const targetIds = parseRoeTargetIds(roe.target_ids_json);
  const targets = await query<{ id: string; url: string; owner_id: string }>(
    'SELECT id, url, owner_id FROM targets WHERE id = ANY($1::uuid[]) AND owner_id = $2',
    [targetIds, req.user!.id],
  );
  if (targets.length !== targetIds.length || targets.some((target) => target.owner_id !== req.user!.id)) {
    res.sendStatus(404);
    return;
  }
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const instructions = targets.map((target) => {
    const token = randomBytes(32).toString('hex');
    return { target: target.url, token };
  });
  await transaction(async (client) => {
    for (const instruction of instructions) {
      await client.query(`INSERT INTO roe_verifications (id, roe_id, target, token, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (roe_id, target) DO UPDATE SET token = EXCLUDED.token, method = NULL, expires_at = EXCLUDED.expires_at, verified_at = NULL`, [
        newId(), roe.id, instruction.target, instruction.token, expiresAt,
      ]);
      await audit(roe.owner_id, 'requester', 'roe_verification_issued', roe.id, `Ownership verification instructions issued for ${instruction.target}.`, false, null, client);
    }
  });
  res.status(201).json({
    instructions: instructions.map(({ target, token }) => {
      const domain = new URL(target).hostname;
      return {
        target,
        token,
        dns: { name: `_penflow-verify.${domain}`, value: token },
        file: { path: '/.well-known/penflow-verify.txt', content: token },
        meta: { tag: `<meta name="penflow-verify" content="${token}">` },
      };
    }),
    expires_at: expiresAt.toISOString(),
  });
}));

router.post('/roe/:id/verify', requireRole('requester'), route(async (req, res) => {
  const roe = await one<{ id: string; owner_id: string; status: string; target_ids_json: string; lab_mode: boolean }>(
    'SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2',
    [req.params.id, req.user!.id],
  );
  if (!roe) { res.sendStatus(404); return; }
  if (roe.lab_mode) {
    if (roe.status === 'ownership_pending') {
      await transaction((client) => changeRoeStatus(client, roe.id, roe.owner_id, 'under_review', 'system', 'Lab-mode ROE skips ownership verification.'));
    }
    res.json({ status: 'under_review', message: 'Lab-mode ROE does not require ownership verification.' });
    return;
  }
  if (roe.status !== 'ownership_pending') {
    res.status(409).json({ error: 'This ROE is not waiting for ownership verification.' });
    return;
  }
  const targetIds = parseRoeTargetIds(roe.target_ids_json);
  const targets = await query<{ id: string; url: string; owner_id: string }>(
    'SELECT id, url, owner_id FROM targets WHERE id = ANY($1::uuid[]) AND owner_id = $2',
    [targetIds, req.user!.id],
  );
  if (targets.length !== targetIds.length || targets.some((target) => target.owner_id !== req.user!.id)) {
    res.sendStatus(404);
    return;
  }
  const verifications = await query<{ target: string; token: string; expires_at: Date; verified_at: Date | null }>(
    'SELECT target, token, expires_at, verified_at FROM roe_verifications WHERE roe_id = $1',
    [roe.id],
  );
  if (verifications.length !== targets.length) {
    await audit(roe.owner_id, 'requester', 'roe_verification_attempt', roe.id, 'Ownership verification attempted before all proof tokens were issued.');
    res.status(409).json({ error: 'Issue verification instructions for every target first.' });
    return;
  }
  const failures: string[] = [];
  for (const verification of verifications) {
    if (verification.verified_at) continue;
    if (verification.expires_at.getTime() <= Date.now()) {
      failures.push(`The verification token for ${verification.target} has expired.`);
      await audit(roe.owner_id, 'requester', 'roe_verification_attempt', roe.id, `Expired ownership token rejected for ${verification.target}.`, true);
      continue;
    }
    let result: Awaited<ReturnType<typeof checkOwnership>>;
    try {
      result = await checkOwnership(verification.target, verification.token);
    } catch (error) {
      await audit(roe.owner_id, 'system', 'roe_validator_call', roe.id, `Ownership validator invocation failed for ${verification.target}.`, true);
      await audit(roe.owner_id, 'requester', 'roe_verification_attempt', roe.id, `Ownership verification failed for ${verification.target}.`, true);
      throw error;
    }
    await audit(roe.owner_id, 'system', 'roe_validator_call', roe.id, `Ownership validator returned ${result.verified ? 'verified' : 'not verified'} for ${verification.target}.`);
    await audit(roe.owner_id, 'requester', 'roe_verification_attempt', roe.id, `Ownership verification ${result.verified ? 'succeeded' : 'failed'} for ${verification.target}.`, !result.verified);
    if (!result.verified || !result.method) {
      failures.push(result.detail || `Ownership proof was not found for ${verification.target}.`);
      continue;
    }
    await run('UPDATE roe_verifications SET method = $1, verified_at = $2 WHERE roe_id = $3 AND target = $4 AND verified_at IS NULL', [
      result.method, now(), roe.id, verification.target,
    ]);
  }
  if (failures.length) {
    res.status(409).json({ error: 'Ownership verification is incomplete.', reasons: failures });
    return;
  }
  await transaction(async (client) => {
    const current = await client.query<{ lab_mode: boolean }>('SELECT lab_mode FROM roe_documents WHERE id = $1 AND owner_id = $2', [roe.id, roe.owner_id]);
    if (current.rows[0]?.lab_mode) {
      await client.query('UPDATE roe_documents SET lab_mode = FALSE WHERE id = $1 AND owner_id = $2', [roe.id, roe.owner_id]);
      await audit(roe.owner_id, 'system', 'roe_lab_mode_reset', roe.id, 'Lab mode reset to false because the ROE returned to review.', false, null, client);
    }
    await changeRoeStatus(client, roe.id, roe.owner_id, 'ownership_verified', 'system', 'All target ownership proofs were verified.');
    await changeRoeStatus(client, roe.id, roe.owner_id, 'under_review', 'system', 'Ownership verification completed.');
  });
  res.json({ status: 'under_review', message: 'All targets were verified. The ROE is waiting for review.' });
}));

router.get('/review', requireRole('reviewer', 'admin'), route(async (_req, res) => {
  res.json({ queue: await query(`SELECT r.*, u.display_name AS owner_name, u.email AS owner_email FROM roe_documents r JOIN users u ON u.id = r.owner_id WHERE r.status = 'under_review' ORDER BY r.uploaded_at`) });
}));

router.post('/review/:id', requireRole('reviewer', 'admin'), route(async (req, res) => {
  const { decision, reason } = req.body ?? {};
  const labModeInput = req.body?.lab_mode;
  if (labModeInput !== undefined && req.user!.role !== 'admin') {
    res.status(403).json({ error: 'Only an admin can set lab mode.' });
    return;
  }
  if (labModeInput !== undefined && typeof labModeInput !== 'boolean') {
    res.status(400).json({ error: 'lab_mode must be a boolean.' });
    return;
  }
  if (!['approve', 'reject'].includes(decision)) {
    res.status(400).json({ error: 'Choose approve or reject.' });
    return;
  }
  const note = typeof reason === 'string' ? reason.trim().slice(0, 2000) : '';
  if (decision === 'reject' && !note) {
    res.status(400).json({ error: 'Provide a reason before rejecting an ROE.' });
    return;
  }
  const roe = await one<{ id: string; owner_id: string; status: string; lab_mode: boolean; scope_json: string }>('SELECT id, owner_id, status, lab_mode, scope_json FROM roe_documents WHERE id = $1 AND status = $2', [req.params.id, 'under_review']);
  if (!roe) { res.sendStatus(404); return; }
  if (roe.owner_id === req.user!.id) { res.status(403).json({ error: 'Reviewers cannot decide their own ROE.' }); return; }
  if (decision === 'reject' && req.user!.role !== 'admin') {
    res.status(403).json({ error: 'Only an admin can reject an ROE.' });
    return;
  }
  const nextLabMode = decision === 'approve'
    ? (typeof labModeInput === 'boolean' ? labModeInput : roe.lab_mode)
    : false;
  if (nextLabMode) {
    try {
      assertLabModeTargets(parseStoredRoeScope(roe.scope_json)?.targets ?? []);
    } catch (error) {
      if (error instanceof RoeInputError) { res.status(error.statusCode).json({ error: error.message }); return; }
      throw error;
    }
  }
  const nextStatus = decision === 'approve' ? 'approved' : 'rejected';
  const scopeToken = decision === 'approve' ? randomBytes(32).toString('hex') : null;
  const storedNote = note || 'Approved without a note.';
  await transaction(async (client) => {
    await changeRoeStatus(client, roe.id, roe.owner_id, nextStatus, req.user!.role, note ? `${decision}: ${note}` : `${decision}: no note provided`);
    await client.query('UPDATE roe_documents SET reviewer_id = $1, decision = $2, note = $3, reasons_json = $4, decided_at = $5, scope_token = $6, scope_token_issued_at = $7, lab_mode = $8 WHERE id = $9', [
      req.user!.id, decision, storedNote, decision === 'reject' ? JSON.stringify([note]) : '[]', now(), scopeToken, scopeToken ? now() : null, nextLabMode, roe.id,
    ]);
    if (nextLabMode !== roe.lab_mode) {
      await audit(roe.owner_id, req.user!.role, 'roe_lab_mode_changed', roe.id, `Lab mode set to ${nextLabMode} at ${decision}.`, false, null, client);
    }
  });
  res.json({ roe: safeRoe(await one<Record<string, unknown>>('SELECT * FROM roe_documents WHERE id = $1', [roe.id]) as Record<string, unknown>) });
}));

router.get('/runs', requireRole('requester'), route(async (req, res) => {
  res.json({ runs: await query('SELECT * FROM runs WHERE owner_id = $1 ORDER BY started_at DESC', [req.user!.id]) });
}));

router.post('/runs', requireVerified, requireRole('requester'), route(async (req, res) => {
  const roeId = req.body?.roeId;
  const targetId = req.body?.targetId;
  const policyId = req.body?.policyId;
  const roe = typeof roeId === 'string' ? await one<{ id: string; owner_id: string; scope_json: string; status: string; scope_token: string | null; target_ids_json: string; lab_mode: boolean }>(
    'SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2',
    [roeId, req.user!.id],
  ) : undefined;
  if (!roe) { res.sendStatus(404); return; }
  if (roe.status !== 'approved' || !roe.scope_token) {
    res.status(409).json({ error: 'An approved Rules of Engagement document is required before a test can start.' });
    return;
  }
  if (typeof policyId !== 'string' || !validUuid(policyId)) {
    res.status(409).json({ error: 'An active scope policy is required before a test can start.' });
    return;
  }
  if (typeof targetId !== 'string' || !validUuid(targetId)) {
    res.status(400).json({ error: 'Choose a verified target from the approved ROE.' });
    return;
  }
  const scope = parseStoredRoeScope(roe.scope_json);
  if (!scope || !scope.start_time || !scope.end_time) {
    res.status(409).json({ error: 'The approved ROE does not contain a valid authorization window.' });
    return;
  }
  const startTime = Date.parse(scope.start_time);
  const endTime = Date.parse(scope.end_time);
  const currentTime = Date.now();
  if (!Number.isFinite(startTime) || !Number.isFinite(endTime) || currentTime < startTime) {
    res.status(409).json({ error: 'The ROE authorization window has not started or is invalid.' });
    return;
  }
  if (currentTime >= endTime) {
    await transaction((client) => changeRoeStatus(client, roe.id, roe.owner_id, 'expired', 'system', 'Authorization window ended before the run started.'));
    res.status(409).json({ error: 'The ROE authorization window has ended; the ROE was marked expired.' });
    return;
  }
  const targetIds = parseRoeTargetIds(roe.target_ids_json);
  if (!targetIds.includes(targetId)) { res.sendStatus(404); return; }
  const roeTargets = await query<{ id: string; url: string; owner_id: string; status: string }>(
    'SELECT id, url, owner_id, status FROM targets WHERE id = $1 AND owner_id = $2',
    [targetId, req.user!.id],
  );
  const selectedTarget = roeTargets[0];
  if (!selectedTarget) { res.sendStatus(404); return; }
  if (!scope.targets.includes(selectedTarget.url)) {
    res.status(409).json({ error: 'Choose a target included in this ROE.' });
    return;
  }
  if (selectedTarget.status !== 'approved') {
    res.status(409).json({ error: 'The selected target is not an approved target in this ROE.' });
    return;
  }
  const policy = await one<{ id: string; target_id: string; status: string; expires_at: Date; policy_json: { selected_tools?: unknown[]; time_window?: { start?: string; end?: string }; target?: { lab_mode?: boolean } } }>(
    'SELECT id, target_id, status, expires_at, policy_json FROM scope_policies WHERE id = $1 AND roe_id = $2 AND user_id = $3',
    [policyId, roe.id, req.user!.id],
  );
  if (!policy) { res.sendStatus(404); return; }
  if (policy.status !== 'active' || policy.expires_at.getTime() <= currentTime) {
    res.status(409).json({ error: 'The scope policy is revoked or expired.' });
    return;
  }
  const policyStart = Date.parse(policy.policy_json.time_window?.start ?? '');
  const policyEnd = Date.parse(policy.policy_json.time_window?.end ?? '');
  if (!Number.isFinite(policyStart) || !Number.isFinite(policyEnd) || currentTime < policyStart || currentTime >= policyEnd) {
    res.status(409).json({ error: 'The scope policy authorization window is invalid or inactive.' });
    return;
  }
  if (policy.target_id !== selectedTarget.id) {
    res.status(409).json({ error: 'The selected target does not match the active scope policy.' });
    return;
  }
  if ((policy.policy_json.target?.lab_mode === true) !== roe.lab_mode) {
    res.status(409).json({ error: 'The scope policy does not match the ROE lab setting. Build and approve a new policy.' });
    return;
  }
  const approvedTargets = await query<{ id: string }>(
    "SELECT id FROM targets WHERE id = ANY($1::uuid[]) AND owner_id = $2 AND status = 'approved'",
    [targetIds, req.user!.id],
  );
  if (approvedTargets.length !== targetIds.length) {
    res.status(409).json({ error: 'Every target in the ROE must be an approved target before a run can start.' });
    return;
  }
  if (activeEngineRunCount() >= 2) {
    res.status(429).json({ error: 'Two engine runs are already active. Cancel or wait for an active run to finish.' });
    return;
  }
  const allowedOptions = req.body?.only;
  let only: string[] = [];
  if (allowedOptions !== undefined) {
    if (!Array.isArray(allowedOptions) || !allowedOptions.every((item) => typeof item === 'string')) {
      res.status(400).json({ error: 'only must be a list of policy-selected tool names.' });
      return;
    }
    const selected = policy.policy_json.selected_tools;
    if (!onlySubsetValid(allowedOptions, selected)) {
      res.status(400).json({ error: 'only may contain only tools selected by the active scope policy.' });
      return;
    }
    only = [...new Set(allowedOptions)];
  }
  if (req.body?.dryRun === true) {
    res.status(409).json({ error: 'Dry-run mode is not available to requester accounts.' });
    return;
  }
  if (req.body?.noAi !== undefined && typeof req.body.noAi !== 'boolean') {
    res.status(400).json({ error: 'noAi must be a boolean.' });
    return;
  }
  if (req.body?.refreshAi !== undefined && typeof req.body.refreshAi !== 'boolean') {
    res.status(400).json({ error: 'refreshAi must be a boolean.' });
    return;
  }
  if (req.body?.dryRun !== undefined && typeof req.body.dryRun !== 'boolean') {
    res.status(400).json({ error: 'dryRun must be a boolean.' });
    return;
  }
  const noAi = req.body?.noAi === true;
  const refreshAi = req.body?.refreshAi === true;
  const id = newId();
  await run('INSERT INTO runs (id, owner_id, roe_id, policy_id, target_id, status, stage, started_at, scope_json) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)', [id, req.user!.id, roe.id, policy.id, selectedTarget.id, 'queued', 'recon', now(), JSON.stringify([selectedTarget.url])]);
  await audit(req.user!.id, 'requester', 'run_started', id, `Run started against ${selectedTarget.url} within the approved ROE scope.`, false, id);
  startEngineRun({ runId: id, targetUrl: selectedTarget.url, only, noAi, refreshAi, dryRun: false, model: await getActiveModel() });
  res.status(201).json({ run: await one('SELECT * FROM runs WHERE id = $1 AND owner_id = $2', [id, req.user!.id]) });
}));

router.get('/runs/:id', requireRole('requester'), route(async (req, res) => {
  const run = await one<{ roe_id: string }>('SELECT * FROM runs WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
  if (!run) { res.sendStatus(404); return; }
  const roe = await one<Record<string, unknown>>('SELECT * FROM roe_documents WHERE id = $1 AND owner_id = $2', [run.roe_id, req.user!.id]);
  const events = await query('SELECT * FROM audit_events WHERE run_id = $1 AND owner_id = $2 ORDER BY created_at', [req.params.id, req.user!.id]);
  res.json({ run, roe: safeRoe(roe as Record<string, unknown>), events });
}));

router.post('/runs/:id/stop', requireRole('requester'), route(async (req, res) => {
  const runId = typeof req.params.id === 'string' ? req.params.id : '';
  const activeRun = await one<{ id: string }>('SELECT id FROM runs WHERE id = $1 AND owner_id = $2 AND status IN ($3, $4)', [runId, req.user!.id, 'queued', 'running']);
  if (!activeRun) { res.sendStatus(404); return; }
  cancelEngineRun(runId);
  await run('UPDATE runs SET status = $1, finished_at = $2 WHERE id = $3 AND owner_id = $4', ['cancelled', now(), runId, req.user!.id]);
  await audit(req.user!.id, 'requester', 'run_stopped', runId, 'Run stop requested.', false, runId);
  res.json({ message: 'The run has been cancelled.', status: 'cancelled' });
}));

router.get('/runs/:id/log', requireRole('requester'), route(async (req, res) => {
  const runId = typeof req.params.id === 'string' ? req.params.id : '';
  if (!await requireOwnedRun(runId, req.user!.id)) { res.sendStatus(404); return; }
  res.json({ events: await query('SELECT * FROM audit_events WHERE run_id = $1 AND owner_id = $2 ORDER BY created_at', [runId, req.user!.id]) });
}));

router.get('/runs/:id/audit', requireRole('requester'), route(async (req, res) => {
  const runId = typeof req.params.id === 'string' ? req.params.id : '';
  if (!await requireOwnedRun(runId, req.user!.id)) { res.sendStatus(404); return; }
  res.json({
    events: await query(
      'SELECT id, run_id, policy_id, tool, args_json, decision, reason, created_at FROM scope_audit_log WHERE run_id = $1 AND user_id = $2 ORDER BY created_at',
      [runId, req.user!.id],
    ),
  });
}));

const findingsOrder = `ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, type, component`;

router.get('/runs/:id/findings', requireRole('requester'), route(async (req, res) => {
  const runId = typeof req.params.id === 'string' ? req.params.id : '';
  if (!await requireOwnedRun(runId, req.user!.id)) { res.sendStatus(404); return; }
  res.json({ findings: await query(`SELECT * FROM findings WHERE run_id = $1 ${findingsOrder}`, [runId]) });
}));

router.get('/findings', requireRole('requester'), route(async (req, res) => {
  const runId = typeof req.query.runId === 'string' ? req.query.runId : '';
  if (!await requireOwnedRun(runId, req.user!.id)) { res.sendStatus(404); return; }
  res.json({ findings: await query(`SELECT * FROM findings WHERE run_id = $1 ${findingsOrder}`, [runId]) });
}));

router.get('/reports', requireRole('requester'), route(async (req, res) => {
  res.json({ reports: await query('SELECT id, run_id, generated_at FROM reports WHERE owner_id = $1 ORDER BY generated_at DESC', [req.user!.id]) });
}));

router.get('/reports/:id', requireRole('requester'), route(async (req, res) => {
  const report = await one(
    'SELECT id, run_id, owner_id, target, overall_severity, counts, report_json, report_html, started_at, finished_at, generated_at FROM reports WHERE id = $1 AND owner_id = $2',
    [req.params.id, req.user!.id],
  );
  if (!report) { res.sendStatus(404); return; }
  res.json({ report });
}));

router.get('/audit', requireRole('requester'), route(async (req, res) => {
  const actor = typeof req.query.actor === 'string' ? req.query.actor : '';
  const blockedOnly = req.query.blocked === 'true';
  const clauses = ['owner_id = $1'];
  const params: (string | number)[] = [req.user!.id];
  if (actor) { params.push(actor); clauses.push(`actor = $${params.length}`); }
  if (blockedOnly) clauses.push('blocked = TRUE');
  res.json({ events: await query(`SELECT * FROM audit_events WHERE ${clauses.join(' AND ')} ORDER BY created_at DESC`, params) });
}));

router.get('/billing', requireRole('requester'), route(async (req, res) => {
  const plan = plans.find((item) => item.id === req.user!.plan_id) ?? plans[0];
  const used = await one<{ count: number }>('SELECT COUNT(*)::int AS count FROM runs WHERE owner_id = $1', [req.user!.id]);
  const requests = await query('SELECT * FROM plan_change_requests WHERE user_id = $1 ORDER BY created_at DESC', [req.user!.id]);
  res.json({ plan, scansUsed: used?.count ?? 0, invoices: [], planRequests: requests });
}));

router.post('/billing/plan-requests', requireRole('requester'), route(async (req, res) => {
  const planId = req.body?.planId;
  if (typeof planId !== 'string' || !plans.some((plan) => plan.id === planId)) { res.status(400).json({ error: 'Choose a listed plan.' }); return; }
  const id = newId();
  await run('INSERT INTO plan_change_requests (id, user_id, plan_id, status, created_at) VALUES ($1, $2, $3, $4, $5)', [id, req.user!.id, planId, 'pending_activation', now()]);
  await audit(req.user!.id, req.user!.role, 'plan_change_requested', planId, 'Billing is not live; plan request recorded as pending activation.');
  res.status(201).json({ request: await one('SELECT * FROM plan_change_requests WHERE id = $1', [id]), message: 'Billing is not live during early access. Your plan request is recorded and we will email you at launch.' });
}));

router.post('/billing/plan-requests/:id/cancel', requireRole('requester'), route(async (req, res) => {
  const requestId = typeof req.params.id === 'string' ? req.params.id : '';
  const changed = await run(`UPDATE plan_change_requests SET status = 'cancelled', cancelled_at = $1 WHERE id = $2 AND user_id = $3 AND status = 'pending_activation'`, [now(), requestId, req.user!.id]);
  if (changed === 0) { res.sendStatus(404); return; }
  await audit(req.user!.id, req.user!.role, 'plan_change_cancelled', requestId, 'Pending plan request cancelled.');
  res.json({ message: 'Plan request cancelled.' });
}));

router.get('/me/export', route(async (req, res) => {
  const ownerId = req.user!.id;
  res.json({
    user: safeUser(req.user!),
    targets: await query('SELECT * FROM targets WHERE owner_id = $1', [ownerId]),
    roes: await query('SELECT id, file_name, status, uploaded_at FROM roe_documents WHERE owner_id = $1', [ownerId]),
    runs: await query('SELECT * FROM runs WHERE owner_id = $1', [ownerId]),
    reports: await query('SELECT * FROM reports WHERE owner_id = $1', [ownerId]),
  });
}));

router.delete('/me', route(async (req, res) => {
  await run('DELETE FROM users WHERE id = $1', [req.user!.id]);
  clearAuthCookies(res);
  res.status(204).end();
}));

router.put('/me', route(async (req, res) => {
  const displayName = typeof req.body?.displayName === 'string' ? req.body.displayName.trim().slice(0, 100) : '';
  if (!displayName) { res.status(400).json({ error: 'Enter a display name.' }); return; }
  await run('UPDATE users SET display_name = $1 WHERE id = $2', [displayName, req.user!.id]);
  const user = await one<SessionUser>('SELECT * FROM users WHERE id = $1', [req.user!.id]);
  res.json({ user: safeUser(user as SessionUser) });
}));

router.post('/waitlist', route(async (req, res) => {
  const { email, name, role, updatesOptIn } = req.body ?? {};
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { res.status(400).json({ error: 'Enter a valid email address.', fields: { email: 'Enter a valid email address.' } }); return; }
  try {
    await run('INSERT INTO waitlist (id, email, name, role_description, updates_opt_in, created_at) VALUES ($1, $2, $3, $4, $5, $6)', [
      newId(), email.trim().toLowerCase(), typeof name === 'string' ? (name.trim().slice(0, 100) || null) : null, typeof role === 'string' ? role.slice(0, 100) : null, updatesOptIn === true, now(),
    ]);
  } catch {
    res.status(400).json({ error: 'This email cannot be added to the waitlist.' });
    return;
  }
  res.status(201).json({ message: 'You are on the early access waitlist.' });
}));

router.post('/dev/role-switch', route(async (req, res) => {
  if (process.env.NODE_ENV === 'production' || process.env.VITE_DEV_ROLE_SWITCH !== 'true') { res.sendStatus(404); return; }
  const role = req.body?.role;
  const emails: Record<string, string> = { requester: 'requester@penflow.test', reviewer: 'reviewer@penflow.test', admin: 'admin@penflow.test' };
  if (typeof role !== 'string' || !emails[role]) { res.status(400).json({ error: 'Choose a seeded role.' }); return; }
  const nextUser = await one<SessionUser>('SELECT * FROM users WHERE LOWER(email) = $1', [emails[role]]);
  if (!nextUser) { res.sendStatus(404); return; }
  await revokeSession(req.user!.id, req.sessionId!);
  await createSession(nextUser, { ip: ipOf(req), userAgent: agentOf(req) }, res);
  await audit(req.user!.id, req.user!.role, 'development_role_switch', role, 'Development control re-issued the session for a seeded account.');
  res.json({ user: safeUser(nextUser) });
}));

const targetReviewStatuses = ['pending', 'verified', 'approved', 'rejected', 'blocked', 'all'] as const;

async function loadReviewableTarget(id: string): Promise<{ id: string; url: string; owner_id: string; status: string } | null> {
  return (await one<{ id: string; url: string; owner_id: string; status: string }>('SELECT id, url, owner_id, status FROM targets WHERE id = $1', [id])) ?? null;
}

router.get('/admin/targets', requireRole('admin'), route(async (req, res) => {
  const requested = typeof req.query.status === 'string' ? req.query.status : 'pending';
  if (!(targetReviewStatuses as readonly string[]).includes(requested)) {
    res.status(400).json({ error: `status must be one of: ${targetReviewStatuses.join(', ')}.` });
    return;
  }
  res.json({
    targets: await query(`SELECT t.id, t.owner_id, t.url, t.label, t.status, t.verification_method, t.created_at,
        t.reviewed_by, t.reviewed_at, t.reject_reason,
        u.display_name AS owner_name, u.email AS owner_email, r.display_name AS reviewer_name
      FROM targets t
      JOIN users u ON u.id = t.owner_id
      LEFT JOIN users r ON r.id = t.reviewed_by
      WHERE ($1 = 'all' OR t.status = $1)
      ORDER BY t.created_at DESC`, [requested]),
  });
}));

router.post('/admin/targets/:id/approve', requireRole('admin'), route(async (req, res) => {
  const target = await loadReviewableTarget(typeof req.params.id === 'string' ? req.params.id : '');
  if (!target) { res.sendStatus(404); return; }
  if (!['pending', 'verified'].includes(target.status)) {
    res.status(409).json({ error: `This target is already ${target.status}. Only targets awaiting review can be approved.` });
    return;
  }
  const changed = await run(
    "UPDATE targets SET status = 'approved', reviewed_by = $1, reviewed_at = $2, reject_reason = NULL WHERE id = $3 AND status IN ('pending', 'verified')",
    [req.user!.id, now(), target.id],
  );
  if (!changed) { res.status(409).json({ error: 'This target was reviewed by another administrator. Reload the list.' }); return; }
  await audit(target.owner_id, 'admin', 'target_approved', target.id, `Target ${target.url} approved for ROE scope.`);
  res.json({ target: await one('SELECT id, owner_id, url, label, status, verification_method, reviewed_by, reviewed_at, reject_reason, created_at FROM targets WHERE id = $1', [target.id]) });
}));

router.post('/admin/targets/:id/reject', requireRole('admin'), route(async (req, res) => {
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 1000) : '';
  if (!reason) { res.status(400).json({ error: 'Provide a reason so the requester knows why the target was rejected.' }); return; }
  const target = await loadReviewableTarget(typeof req.params.id === 'string' ? req.params.id : '');
  if (!target) { res.sendStatus(404); return; }
  if (!['pending', 'verified'].includes(target.status)) {
    res.status(409).json({ error: `This target is already ${target.status}. Only targets awaiting review can be rejected.` });
    return;
  }
  const changed = await run(
    "UPDATE targets SET status = 'rejected', reviewed_by = $1, reviewed_at = $2, reject_reason = $3 WHERE id = $4 AND status IN ('pending', 'verified')",
    [req.user!.id, now(), reason, target.id],
  );
  if (!changed) { res.status(409).json({ error: 'This target was reviewed by another administrator. Reload the list.' }); return; }
  await audit(target.owner_id, 'admin', 'target_rejected', target.id, `Target ${target.url} rejected: ${reason}`);
  res.json({ target: await one('SELECT id, owner_id, url, label, status, verification_method, reviewed_by, reviewed_at, reject_reason, created_at FROM targets WHERE id = $1', [target.id]) });
}));

router.get('/admin/users', requireRole('admin'), route(async (_req, res) => {
  res.json({
    users: await query('SELECT id, email, display_name, role, email_verified, is_active, plan_id, created_at FROM users ORDER BY created_at'),
    waitlist: await query('SELECT id, email, name, role_description, updates_opt_in, created_at FROM waitlist ORDER BY created_at'),
  });
}));

router.get('/admin/tools', requireRole('admin'), route(async (_req, res) => {
  const names = await listEngineTools();
  const settings = await query<{ tool: string; enabled: boolean }>('SELECT tool, enabled FROM scope_tool_settings');
  const enabled = new Map(settings.map((setting) => [setting.tool, setting.enabled]));
  res.json({ tools: names.map((name) => ({ name, enabled: enabled.get(name) ?? false })) });
}));
router.put('/admin/tools/:name', requireRole('admin'), route(async (req, res) => {
  const name = typeof req.params.name === 'string' ? req.params.name : '';
  const enabled = req.body?.enabled;
  if (typeof enabled !== 'boolean') {
    res.status(400).json({ error: 'enabled must be a boolean.' });
    return;
  }
  if (!(await listEngineTools()).includes(name)) { res.sendStatus(404); return; }
  const changed = await run(
    'UPDATE scope_tool_settings SET enabled = $1, updated_by = $2, updated_at = $3 WHERE tool = $4',
    [enabled, req.user!.id, now(), name],
  );
  if (!changed) { res.sendStatus(404); return; }
  await audit(req.user!.id, 'admin', 'scope_tool_toggled', name, `Tool enabled set to ${enabled}.`);
  res.json({ tool: { name, enabled } });
}));
router.get('/admin/roes', requireRole('admin'), route(async (_req, res) => {
  res.json({
    roes: await query(`SELECT r.id, r.file_name, r.status, r.lab_mode, r.automated_decision, r.uploaded_at, r.decided_at,
        u.display_name AS owner_name, u.email AS owner_email,
        (SELECT string_agg(t.url, ', ' ORDER BY t.url) FROM targets t WHERE t.id::text IN (SELECT jsonb_array_elements_text(r.target_ids_json::jsonb))) AS target_urls
      FROM roe_documents r
      JOIN users u ON u.id = r.owner_id
      ORDER BY r.uploaded_at DESC`),
  });
}));

router.get('/admin/scope-policies', requireRole('admin'), route(async (_req, res) => {
  res.json({ policies: await query('SELECT id, roe_id, user_id, target_id, version, status, policy_json, policy_hash, created_by, created_at, expires_at FROM scope_policies ORDER BY created_at DESC') });
}));
router.get('/admin/models', requireRole('admin'), route(async (_req, res) => {
  const active = await getActiveModel();
  res.json({
    active,
    allowlist: MODEL_ALLOWLIST,
    health: await runModelCheck(active),
  });
}));

router.put('/admin/models', requireRole('admin'), route(async (req, res) => {
  const model = req.body?.model;
  if (typeof model !== 'string' || !isAllowedModel(model)) {
    res.status(400).json({ error: 'Choose a model from the allowlist.' });
    return;
  }
  await setActiveModel(model, req.user!.id);
  await audit(req.user!.id, 'admin', 'model_changed', model, `Active LLM model set to ${model}.`);
  res.json({ active: model, allowlist: MODEL_ALLOWLIST, health: await runModelCheck(model) });
}));
router.get('/admin/audit-log', requireRole('admin'), route(async (_req, res) => { res.json({ events: await query('SELECT * FROM audit_events ORDER BY created_at DESC') }); }));

router.post('/admin/roe/:id/lab-mode', requireRole('admin'), route(async (req, res) => {
  const labMode = req.body?.lab_mode;
  if (typeof labMode !== 'boolean') {
    res.status(400).json({ error: 'lab_mode must be a boolean.' });
    return;
  }
  const roe = await one<{ id: string; owner_id: string; status: string; lab_mode: boolean }>(
    'SELECT id, owner_id, status, lab_mode FROM roe_documents WHERE id = $1',
    [req.params.id],
  );
  if (!roe) { res.sendStatus(404); return; }
  if (['approved', 'expired', 'revoked'].includes(roe.status)) {
    res.status(409).json({ error: 'Lab mode cannot be changed after review is complete.' });
    return;
  }
  await transaction(async (client) => {
    await client.query('UPDATE roe_documents SET lab_mode = $1 WHERE id = $2', [labMode, roe.id]);
    await audit(roe.owner_id, 'admin', 'roe_lab_mode_changed', roe.id, `Lab mode set to ${labMode}.`, false, null, client);
    if (labMode && roe.status === 'ownership_pending') {
      await changeRoeStatus(client, roe.id, roe.owner_id, 'under_review', 'admin', 'Lab-mode ROE skips ownership verification.');
    } else if (!labMode && roe.status === 'under_review') {
      await changeRoeStatus(client, roe.id, roe.owner_id, 'ownership_pending', 'admin', 'Lab mode disabled; ownership verification is required.');
    }
  });
  res.json({ roe: safeRoe(await one<Record<string, unknown>>('SELECT * FROM roe_documents WHERE id = $1', [roe.id]) as Record<string, unknown>) });
}));

router.post('/admin/roe/:id/revoke', requireRole('admin'), route(async (req, res) => {
  const roe = await one<{ id: string; owner_id: string; status: string }>('SELECT id, owner_id, status FROM roe_documents WHERE id = $1', [req.params.id]);
  if (!roe) { res.sendStatus(404); return; }
  if (roe.status === 'revoked') { res.status(409).json({ error: 'This ROE is already revoked.' }); return; }
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 2000) : '';
  await transaction(async (client) => {
    await changeRoeStatus(client, roe.id, roe.owner_id, 'revoked', 'admin', reason || 'Revoked by admin.');
    await client.query("UPDATE scope_policies SET status = 'revoked' WHERE roe_id = $1 AND user_id = $2 AND status = 'active'", [roe.id, roe.owner_id]);
  });
  res.json({ roe: safeRoe(await one<Record<string, unknown>>('SELECT * FROM roe_documents WHERE id = $1', [roe.id]) as Record<string, unknown>) });
}));

// Admin: user management (activate/deactivate, role, plan)
router.put('/admin/users/:id', requireRole('admin'), route(async (req, res) => {
  const userId = req.params.id;
  const user = await one<{ id: string; role: string; is_active: boolean; plan_id: string }>('SELECT id, role, is_active, plan_id FROM users WHERE id = $1', [userId]);
  if (!user) { res.sendStatus(404); return; }
  if (user.id === req.user!.id) { res.status(400).json({ error: 'Cannot modify your own account.' }); return; }

  const { isActive, role, planId } = req.body ?? {};
  const updates: string[] = [];
  const values: unknown[] = [];
  let paramIndex = 1;

  if (typeof isActive === 'boolean') {
    updates.push(`is_active = $${paramIndex++}`);
    values.push(isActive);
  }
  if (typeof role === 'string' && ['requester', 'reviewer', 'admin'].includes(role)) {
    updates.push(`role = $${paramIndex++}`);
    values.push(role);
  }
  if (typeof planId === 'string' && plans.some((p) => p.id === planId)) {
    updates.push(`plan_id = $${paramIndex++}`);
    values.push(planId);
  }

  if (updates.length === 0) { res.status(400).json({ error: 'No valid fields to update.' }); return; }

  values.push(userId);
  await run(`UPDATE users SET ${updates.join(', ')} WHERE id = $${paramIndex}`, values);

  const action = isActive === false ? 'user_deactivated' : isActive === true ? 'user_activated' : role ? 'user_role_changed' : 'user_plan_changed';
  const detail = isActive !== undefined ? `Account ${isActive ? 'activated' : 'deactivated'}` : role ? `Role changed to ${role}` : `Plan changed to ${planId}`;
  await audit(req.user!.id, 'admin', action, String(userId), detail);

  const updated = await one<{ id: string; email: string; display_name: string; role: string; email_verified: boolean; is_active: boolean; plan_id: string; created_at: string }>(
    'SELECT id, email, display_name, role, email_verified, is_active, plan_id, created_at FROM users WHERE id = $1', [userId]);
  res.json({ user: updated });
}));

// Admin: list all plan change requests
router.get('/admin/plan-requests', requireRole('admin'), route(async (_req, res) => {
  const requests = await query(
    'SELECT pcr.*, u.email, u.display_name FROM plan_change_requests pcr JOIN users u ON u.id = pcr.user_id ORDER BY pcr.created_at DESC'
  );
  res.json({ requests });
}));

// Admin: approve/reject plan change request
router.post('/admin/plan-requests/:id/decide', requireRole('admin'), route(async (req, res) => {
  const requestId = req.params.id;
  const { approve, reason } = req.body ?? {};
  if (typeof approve !== 'boolean') { res.status(400).json({ error: 'approve must be a boolean.' }); return; }

  const request = await one<{ id: string; user_id: string; plan_id: string; status: string }>(
    'SELECT id, user_id, plan_id, status FROM plan_change_requests WHERE id = $1', [requestId]);
  if (!request) { res.sendStatus(404); return; }
  if (request.status !== 'pending_activation') { res.status(409).json({ error: 'Request is not pending.' }); return; }

  await transaction(async (client) => {
    if (approve) {
      await client.query('UPDATE users SET plan_id = $1 WHERE id = $2', [request.plan_id, request.user_id]);
      await client.query("UPDATE plan_change_requests SET status = 'approved', decided_at = $1, decided_by = $2, decision_note = $3 WHERE id = $4",
        [now(), req.user!.id, reason || '', requestId]);
      await audit(request.user_id, 'admin', 'plan_change_approved', String(requestId), `Plan change approved. ${reason || ''}`); 
    } else {
      await client.query("UPDATE plan_change_requests SET status = 'rejected', decided_at = $1, decided_by = $2, decision_note = $3 WHERE id = $4",
        [now(), req.user!.id, reason || '', requestId]);
      await audit(request.user_id, 'admin', 'plan_change_rejected', String(requestId), `Plan change rejected. ${reason || ''}`);
    }
  });

  const updated = await one('SELECT * FROM plan_change_requests WHERE id = $1', [requestId]);
  res.json({ request: updated });
}));

export default router;
