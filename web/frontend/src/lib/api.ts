type ApiErrorBody = { error?: string; fields?: Record<string, string> };

export class ApiError extends Error {
  status: number;
  fields: Record<string, string>;

  constructor(message: string, status: number, fields: Record<string, string> = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.fields = fields;
  }
}

const refreshExempt = new Set(['/auth/login', '/auth/register', '/auth/refresh']);
const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, '') || '/api';

async function request<T>(path: string, init: RequestInit = {}, retried = false): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  const headers = new Headers(init.headers);
  headers.set('x-requested-with', 'fetch');
  if (init.body !== undefined && !(init.body instanceof FormData)) headers.set('content-type', 'application/json');
  const response = await fetch(`${apiBaseUrl}${path}`, { ...init, method, headers, credentials: 'include' });
  if (response.status === 401 && !retried && !refreshExempt.has(path)) {
    const refreshed = await fetch(`${apiBaseUrl}/auth/refresh`, { method: 'POST', headers: { 'x-requested-with': 'fetch' }, credentials: 'include' });
    if (refreshed.ok) return request<T>(path, init, true);
  }
  if (response.status === 204) return undefined as T;
  const body = await response.json().catch(() => ({})) as ApiErrorBody & T;
  if (!response.ok) throw new ApiError(body.error ?? 'The request could not be completed.', response.status, body.fields ?? {});
  return body;
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) => request<T>(path, { method: 'POST', body: JSON.stringify(body ?? {}) }),
  put: <T>(path: string, body: unknown) => request<T>(path, { method: 'PUT', body: JSON.stringify(body) }),
  delete: <T>(path: string) => request<T>(path, { method: 'DELETE' }),
  postForm: <T>(path: string, body: FormData) => request<T>(path, { method: 'POST', body }),
  download: async (path: string, fileName: string): Promise<void> => {
    const response = await fetch(`${apiBaseUrl}${path}`, {
      method: 'GET',
      headers: { 'x-requested-with': 'fetch' },
      credentials: 'include',
    });
    if (!response.ok) {
      const body = await response.json().catch(() => ({ error: 'The download could not be completed.' })) as ApiErrorBody;
      throw new ApiError(body.error ?? 'The download could not be completed.', response.status, body.fields ?? {});
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    document.body.append(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  },
};
