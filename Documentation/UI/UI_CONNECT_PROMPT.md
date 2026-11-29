You are continuing PenflowAI. Read AGENTS.md fully first (esp. Next Task, Rules for AI Agents, Decisions).

GOAL
Connect web/frontend to backend so EVERY backend feature, flag and option is usable from a clean, easy UI, split by role (requester / reviewer / admin). Remove mock data, simulated widgets and anything not backed by a real endpoint or not allowed for that role. Move features to the correct role/route where needed.

HARD RULES (do not break)
1. Do NOT change core/scope_guard, core/roe_validator, core/reporting, core/tools, or any existing migration. Do not change Scope Guard logic.
2. Backend changes only when a needed endpoint is missing: minimal, role-checked, owner-checked, with a test. List missing items first and wait for my OK.
3. Frontend NEVER sends scope, tool lists, or rules as authority. It sends IDs (target_id, roe_id, policy_id) and allowed options only; backend decides and re-validates everything.
4. Every endpoint call goes through lib/api.ts (base URL from env, cookies included, x-requested-with/CSRF header, global 401 -> login, typed errors). No raw fetch in pages. No tokens in localStorage.
5. Scan evidence, finding text, ROE text and target data are UNTRUSTED: render as plain text only, never dangerouslySetInnerHTML.
6. No secrets in code/logs. No dead code, no debug prints, no commented-out code, no new UI libraries. Keep existing design tokens/components (ui.tsx), IBM Plex, strict TypeScript.
7. Keep diffs small and per-phase. Do not refactor unrelated files. Do not run git commands.
8. After each phase: run backend typecheck + tests, frontend `tsc --noEmit` and `vite build`; fix errors; then append a short entry to AGENTS.md STATUS (what changed, files, next, new issues). Then STOP and wait for me to say the next phase.

ROLES & WORKFLOW (follow exactly)
requester: add target -> verify ownership (DNS / well-known file / homepage meta) -> upload ROE (tools, authorization window, scope) -> automated validation -> manual review by reviewer/admin -> approved ROE -> scope policy built from ROE (versioned, owner/admin access, user approval step) -> start run (target_id + roe_id + policy_id, only options allowed) -> monitor run -> findings -> report -> billing/plan/settings.
reviewer: review queue, ROE detail, approve/reject with reason, nothing else.
admin: everything reviewer can + users (activate/deactivate, role, plan), plan-change requests, tool catalog on/off (mirror core/check_tools.py output), AI model view/change, lab mode (admin-only), ROE revocation/override, scope policies view, audit log, waitlist.
No user-facing tool toggles: Scope Guard decides tools; admin controls the catalog.

UX REQUIREMENTS
- Role-based sidebar showing only that role's pages; route guards match backend roles (RoleGate); unauthorized -> friendly page.
- Plain-language labels, short help text/tooltips for every flag/option (what it does, who can use it).
- Every page: loading, empty, error, and success states. Confirm dialogs for destructive actions (delete, revoke, deactivate, reject).
- Status badges with consistent colors (pending, validating, approved, rejected, expired, revoked, running, complete, failed).
- Forms: client validation mirroring backend rules, server errors shown per field.
- Guided "New scan" wizard: 1 Target -> 2 ROE -> 3 Policy -> 4 Review summary -> 5 Start. Block each step until the previous is valid/approved, explain why when blocked.
- Accessible: labels, focus states, keyboard usable, aria for status/live updates.

PHASES (do ONLY the one I name)
Phase 0 AUDIT (no code changes): read backend/routes/api.ts, routes/internal.ts, app.ts, db/migrations, tests, and all web/frontend pages/router/lib. Output: (a) table Feature | Role | Endpoint(method+path) | Request fields/flags/options | Response | Frontend page today (exists/mock/missing). (b) list of missing endpoints/fields needed for full UI. (c) UI items to remove/move (mock, simulated, wrong role). (d) contradictions between AGENTS.md and code. (e) how a run is created and what is needed to launch core/main.py from the backend. Wait for my approval.
Phase 1 FOUNDATION: api.ts client, types synced to backend, session/role handling, router + role-based nav, shared components (status badge, empty/error/loading, confirm dialog, toast, form field), env config. Email verification: use an EMAIL_VERIFICATION env flag (off for MVP) respected by backend + UI.
Phase 2 TARGETS: menu section to add/list/delete targets, ownership verification flow (all three methods, show token/instructions, re-check button, status).
Phase 3 ROE: upload (file + tools selection + authorization window + scope), validation result display, status timeline, resubmit, revoke, download/view own ROE. Never mix one ROE's data with another.
Phase 4 SCOPE POLICY: build/view policy per approved ROE (read-only rules: allowed tools, flags, limits, time window, hash, version), approve step, owner/admin access only.
Phase 5 RUN BRIDGE + MONITOR: backend endpoint starts run: verify approved ROE + owner + active policy + target match, create run UUID, spawn core/main.py with child_process.execFile (args array, no shell), env PENFLOW_SERVICE_TOKEN/PENFLOW_API_URL/PENFLOW_RUN_ID, max 1-2 concurrent runs, timeout, kill/cancel endpoint, status updates (queued/running/complete/failed/cancelled), capture engine stderr WITHOUT secrets, parse the "[*] report saved:" path for the report folder, then call ingestReport(runId, folder). Do not edit core/. Expose only run options the backend allows by role (e.g. --only subset of policy tools; --no-ai/--refresh-ai/--dry-run admin or lab-mode only). UI: run list, run monitor (poll every 3s, stop when terminal), live status/steps, cancel button, tool-call audit view from Scope Guard audit rows.
Phase 6 FINDINGS + REPORTS: findings list with filters (severity, tool, run, status) and detail; reports list from /run-reports; ReportPage loads real report.json from backend (delete mock sample-report import); download HTML/MD/PDF(print). Plain-language and technical views kept.
Phase 7 REVIEWER: queue, filters, ROE detail with validator output, approve/reject with required reason, notification to uploader if supported by backend.
Phase 8 ADMIN: users (activate/deactivate, role, plan), plan requests, tool catalog toggles (mirror check_tools output), AI model view/change, lab mode, ROE revoke/override, scope policies view, audit log with filters, waitlist.
Phase 9 CLEANUP + QA: remove all mock/simulated code and unused routes/components/styles, verify every role's navigation, run all tests/typechecks/build, produce a manual test checklist per role (requester end-to-end scan, reviewer approval, admin actions, forbidden-access attempts like requester opening another user's ROE/run/report).

START NOW with Phase 0 only.