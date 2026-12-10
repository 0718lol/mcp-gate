import type {
  EventRecord,
  OverviewStats,
  PendingApproval,
  SnapshotWithDiff,
  ToolPinRecord,
} from './types';

const TOKEN_STORAGE_KEY = 'mcp_gate_auth_token';

/**
 * Extracts the per-launch session token from `?token=...` once, removes it from the
 * address bar (preventing accidental leaks in screenshots/history), and caches it in sessionStorage.
 */
export function initAuthToken(): string {
  const url = new URL(window.location.href);
  const fromQuery = url.searchParams.get('token');
  if (fromQuery) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, fromQuery);
    url.searchParams.delete('token');
    window.history.replaceState({}, '', url.pathname + url.search + url.hash);
    return fromQuery;
  }
  return sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? '';
}

export function getAuthToken(): string {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? '';
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getAuthToken();
  const headers = new Headers(init?.headers);
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText);
    throw new Error(`HTTP ${res.status}: ${text}`);
  }
  return (await res.json()) as T;
}

export const api = {
  overview: () => apiFetch<OverviewStats>('/api/overview'),
  events: (decision?: string, search?: string) => {
    const params = new URLSearchParams({ limit: '150' });
    if (decision && decision !== 'all') params.set('decision', decision);
    if (search) params.set('q', search);
    return apiFetch<EventRecord[]>(`/api/events?${params.toString()}`);
  },
  approvals: () => apiFetch<PendingApproval[]>('/api/approvals'),
  decideApproval: (
    id: string,
    decision: 'allow_once' | 'allow_session' | 'deny',
    reason?: string
  ) =>
    apiFetch<{ ok: boolean }>(`/api/approvals/${encodeURIComponent(id)}/decide`, {
      method: 'POST',
      body: JSON.stringify({ decision, reason }),
    }),
  tools: () => apiFetch<ToolPinRecord[]>('/api/tools'),
  trustTool: (serverName: string, toolName: string) =>
    apiFetch<{ ok: boolean }>(
      `/api/tools/${encodeURIComponent(serverName)}/${encodeURIComponent(toolName)}/trust`,
      { method: 'POST' }
    ),
  snapshots: () => apiFetch<SnapshotWithDiff[]>('/api/snapshots?limit=100'),
  rollbackSnapshot: (id: string) =>
    apiFetch<{ ok: boolean; file_path: string }>(
      `/api/snapshots/${encodeURIComponent(id)}/rollback`,
      { method: 'POST' }
    ),
};

export function createWsUrl(): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const token = encodeURIComponent(getAuthToken());
  return `${proto}//${window.location.host}/api/ws?token=${token}`;
}
