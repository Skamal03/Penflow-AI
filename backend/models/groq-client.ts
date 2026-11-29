import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { one, run } from '../db/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const rootEnvPath = resolve(here, '../../.env');
const groqUrl = 'https://api.groq.com/openai/v1/chat/completions';
const requestTimeoutMs = 10_000;

export const DEFAULT_MODEL = 'openai/gpt-oss-120b';

export const MODEL_ALLOWLIST = [
  { id: 'openai/gpt-oss-120b', label: 'GPT-OSS 120B (default)' },
  { id: 'openai/gpt-oss-20b', label: 'GPT-OSS 20B' },
  { id: 'llama-3.3-70b-versatile', label: 'Llama 3.3 70B' },
  { id: 'llama-3.1-8b-instant', label: 'Llama 3.1 8B' },
] as const;

export type ModelHealth = {
  status: 'connected' | 'not_connected';
  model: string;
  checkedAt: string;
  error: string | null;
  latencyMs: number | null;
};

export async function getActiveModel(): Promise<string> {
  const row = await one<{ model: string }>('SELECT model FROM model_settings WHERE id = $1', ['active']);
  return row?.model ?? process.env.PENFLOW_LLM_MODEL ?? DEFAULT_MODEL;
}

export async function setActiveModel(model: string, updatedBy: string): Promise<void> {
  await run(
    `INSERT INTO model_settings (id, model, updated_by, updated_at) VALUES ('active', $1, $2, NOW())
     ON CONFLICT (id) DO UPDATE SET model = EXCLUDED.model, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
    [model, updatedBy],
  );
}

export function isAllowedModel(model: string): boolean {
  return MODEL_ALLOWLIST.some((entry) => entry.id === model);
}

type ModelChecker = (model: string) => Promise<ModelHealth>;
let injectedChecker: ModelChecker | null = null;

export function setModelChecker(checker: ModelChecker | null): void {
  injectedChecker = checker;
}

export async function runModelCheck(model: string): Promise<ModelHealth> {
  return (injectedChecker ?? checkModel)(model);
}

function rootEnvValue(name: string): string {
  try {
    const line = readFileSync(rootEnvPath, 'utf8').split(/\r?\n/).find((entry) => entry.trim().startsWith(`${name}=`));
    if (!line) return '';
    return line.slice(line.indexOf('=') + 1).trim().replace(/^["']|["']$/g, '');
  } catch {
    return '';
  }
}

function groqApiKey(): string {
  return process.env.GROQ_API_KEY || rootEnvValue('GROQ_API_KEY');
}

export async function checkModel(model: string): Promise<ModelHealth> {
  const checkedAt = new Date().toISOString();
  const apiKey = groqApiKey();
  if (!apiKey) {
    return { status: 'not_connected', model, checkedAt, error: 'GROQ_API_KEY is not configured on the server.', latencyMs: null };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), requestTimeoutMs);
  const started = Date.now();
  try {
    const response = await fetch(groqUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({
        model,
        messages: [{ role: 'user', content: 'Reply with OK.' }],
        max_tokens: 5,
        temperature: 0,
      }),
      signal: controller.signal,
    });
    const body: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = typeof body === 'object' && body !== null
        ? (body as { error?: { message?: unknown } }).error?.message
        : undefined;
      const message = typeof detail === 'string' ? detail.slice(0, 300) : `Groq returned HTTP ${response.status}.`;
      return { status: 'not_connected', model, checkedAt, error: message, latencyMs: Date.now() - started };
    }
    return { status: 'connected', model, checkedAt, error: null, latencyMs: Date.now() - started };
  } catch (error) {
    const message = error instanceof Error && error.name === 'AbortError'
      ? 'The Groq request timed out.'
      : 'The Groq request failed.';
    return { status: 'not_connected', model, checkedAt, error: message, latencyMs: null };
  } finally {
    clearTimeout(timer);
  }
}
