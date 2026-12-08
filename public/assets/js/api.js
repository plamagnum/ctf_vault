// Thin wrapper over fetch() for the ctf-vault REST API.

const BASE = '/api';

// Every state-changing request carries this header; the backend rejects those without it (CSRF guard).
export const CSRF_HEADER = { 'X-Requested-With': 'ctf-vault' };

export class ApiError extends Error {
  constructor(status, message, details = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.details = details;
  }

  /** Field-level validation errors, if any: { field: message } */
  get fields() {
    return this.details?.fields ?? {};
  }
}

function buildUrl(path, query) {
  const url = new URL(BASE + path, window.location.origin);
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
    }
  }
  return url.pathname + url.search;
}

async function request(method, path, { query, body } = {}) {
  const headers = { Accept: 'application/json' };
  const init = { method, headers, credentials: 'same-origin' };
  if (method !== 'GET') Object.assign(headers, CSRF_HEADER);
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }

  let res;
  try {
    res = await fetch(buildUrl(path, query), init);
  } catch (e) {
    throw new ApiError(0, 'Сервер недоступний: ' + e.message);
  }
  if (res.status === 204) return null;

  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      throw new ApiError(res.status, `Неочікувана відповідь сервера (${res.status})`);
    }
  }
  if (!res.ok) {
    const { error, ...details } = data ?? {};
    throw new ApiError(res.status, error || `HTTP ${res.status}`, details);
  }
  return data;
}

export const api = {
  health: () => request('GET', '/health'),

  // Targets
  listTargets: (filters = {}) => request('GET', '/targets', { query: filters }).then((r) => r.data),
  getTarget: (id) => request('GET', `/targets/${id}`).then((r) => r.data),
  createTarget: (data) => request('POST', '/targets', { body: data }).then((r) => r.data),
  updateTarget: (id, data) => request('PATCH', `/targets/${id}`, { body: data }).then((r) => r.data),
  deleteTarget: (id) => request('DELETE', `/targets/${id}`),

  // Target items: entity = attacks | credentials | flags | links
  createItem: (entity, targetId, data) =>
    request('POST', `/targets/${targetId}/${entity}`, { body: data }).then((r) => r.data),
  updateItem: (entity, id, data) => request('PATCH', `/${entity}/${id}`, { body: data }).then((r) => r.data),
  deleteItem: (entity, id) => request('DELETE', `/${entity}/${id}`),

  // Global links / knowledge base
  listLinks: (params = {}) => request('GET', '/links', { query: params }),
  createLink: (data) => request('POST', '/links', { body: data }).then((r) => r.data),

  // Search & export
  search: (q, scope = 'all') => request('GET', '/search', { query: { q, scope } }),
  exportUrl: (id, redact) => buildUrl(`/targets/${id}/export`, { format: 'md', redact: redact ? 1 : 0 }),
  importUrl: (id) => buildUrl(`/targets/${id}/import`),
};
