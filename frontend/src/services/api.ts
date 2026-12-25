import type {
  AuditComparison,
  AuditDetail,
  AuthResponse,
  DashboardMetrics,
  DemoStatus,
  FixtureInfo,
  PaginatedAudits,
  PaginatedFindings,
  ProviderStatus,
  RuleInfo,
  User,
} from '../types/api';

const BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');
const TOKEN_STORAGE_KEY = 'cloudguard_access_token';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota / privacy mode errors
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!(init.body instanceof FormData) && init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  let response: Response;
  try {
    response = await fetch(`${BASE_URL}${path}`, {
      ...init,
      headers,
      credentials: 'include',
    });
  } catch {
    throw new ApiError(
      'Unable to reach the CloudGuard Audit API. Ensure the backend server is running.',
      0
    );
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await response.json() : null;

  if (!response.ok) {
    let message = 'Request failed.';
    if (data && typeof data.detail === 'string') {
      message = data.detail;
    } else if (data && Array.isArray(data.detail) && data.detail[0]?.msg) {
      message = data.detail[0].msg;
    }
    throw new ApiError(message, response.status);
  }

  return data as T;
}

export const api = {
  // Auth
  demoStatus: () => request<DemoStatus>('/api/auth/demo-status'),
  me: () => request<User>('/api/auth/me'),
  login: (email: string, password: string, remember_me: boolean) =>
    request<AuthResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password, remember_me }),
    }),
  register: (full_name: string, email: string, password: string, confirm_password: string) =>
    request<AuthResponse>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ full_name, email, password, confirm_password }),
    }),
  logout: () => request<{ message: string }>('/api/auth/logout', { method: 'POST' }),
  changePassword: (current_password: string, new_password: string, confirm_password: string) =>
    request<{ message: string }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password, confirm_password }),
    }),

  // Metadata
  health: () => request<{ status: string; version: string }>('/api/health'),
  dashboardMetrics: () => request<DashboardMetrics>('/api/dashboard/metrics'),
  rules: () => request<RuleInfo[]>('/api/rules'),
  providers: () => request<ProviderStatus[]>('/api/providers'),
  fixtures: () => request<FixtureInfo[]>('/api/fixtures'),

  // Audits
  listAudits: (page = 1, pageSize = 10, provider = 'all') => {
    const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (provider && provider !== 'all') params.set('provider', provider);
    return request<PaginatedAudits>(`/api/audits?${params.toString()}`);
  },
  getAudit: (auditId: string) => request<AuditDetail>(`/api/audits/${auditId}`),
  deleteAudit: (auditId: string) =>
    request<void>(`/api/audits/${auditId}`, { method: 'DELETE' }),
  runDemoFixture: (fixtureId: string, auditName?: string) =>
    request<AuditDetail>('/api/audits/demo', {
      method: 'POST',
      body: JSON.stringify({ fixture_id: fixtureId, audit_name: auditName || undefined }),
    }),
  uploadAudit: (file: File, provider: string, auditName: string) => {
    const form = new FormData();
    form.append('file', file);
    form.append('provider', provider);
    form.append('audit_name', auditName);
    return request<AuditDetail>('/api/audits', {
      method: 'POST',
      body: form,
    });
  },
  getFindings: (
    auditId: string,
    filters: {
      severity?: string;
      category?: string;
      provider?: string;
      status?: string;
      search?: string;
      page?: number;
      pageSize?: number;
    }
  ) => {
    const params = new URLSearchParams();
    if (filters.severity && filters.severity !== 'ALL') params.set('severity', filters.severity);
    if (filters.category && filters.category !== 'all') params.set('category', filters.category);
    if (filters.provider && filters.provider !== 'all') params.set('provider', filters.provider);
    if (filters.status && filters.status !== 'all') params.set('status', filters.status);
    if (filters.search?.trim()) params.set('search', filters.search.trim());
    params.set('page', String(filters.page || 1));
    params.set('page_size', String(filters.pageSize || 50));
    return request<PaginatedFindings>(`/api/audits/${auditId}/findings?${params.toString()}`);
  },
  compareAudits: (baselineId: string, currentId: string) =>
    request<AuditComparison>(
      `/api/audits/compare?baseline_id=${encodeURIComponent(baselineId)}&current_id=${encodeURIComponent(currentId)}`
    ),
  downloadExport: async (auditId: string, format: 'json' | 'csv' | 'html') => {
    const token = getStoredToken();
    const headers = new Headers();
    if (token) headers.set('Authorization', `Bearer ${token}`);
    const res = await fetch(`${BASE_URL}/api/audits/${auditId}/export?format=${format}`, {
      headers,
      credentials: 'include',
    });
    if (!res.ok) {
      throw new ApiError('Failed to export audit report.', res.status);
    }
    const blob = await res.blob();
    const cd = res.headers.get('content-disposition') || '';
    const match = cd.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : `cloudguard_report.${format}`;
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  },
};
