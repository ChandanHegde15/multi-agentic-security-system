const API_BASE = import.meta.env.VITE_API_BASE_URL || '';

let unauthorizedHandler = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

async function parseError(res) {
  try {
    const data = await res.json();
    if (data && typeof data.detail === 'string') return data.detail;
  } catch {
    // ignore non-json responses
  }
  return `Request failed with HTTP ${res.status}`;
}

async function apiFetch(path, options = {}, { skipAuthRedirect = false } = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    ...options,
  });
  if (res.status === 401 && !skipAuthRedirect && typeof unauthorizedHandler === 'function') {
    unauthorizedHandler();
  }
  if (!res.ok) {
    const msg = await parseError(res);
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

export function fetchHealth() {
  return apiFetch('/api/health', {}, { skipAuthRedirect: true });
}

// --------------------------------------------------------------------------- Auth & Profile

export function fetchMe() {
  return apiFetch('/api/auth/me', {}, { skipAuthRedirect: true });
}

export function signupUser(payload) {
  return apiFetch(
    '/api/auth/signup',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
    { skipAuthRedirect: true }
  );
}

export function loginUser(payload) {
  return apiFetch(
    '/api/auth/login',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
    { skipAuthRedirect: true }
  );
}

export function logoutUser() {
  return apiFetch('/api/auth/logout', { method: 'POST' }, { skipAuthRedirect: true });
}

export function updateUserProfile(payload) {
  return apiFetch('/api/auth/profile', {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateUserPassword(payload) {
  return apiFetch('/api/auth/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// --------------------------------------------------------------------------- Scans

export function fetchScans({ limit = 50, status = '', variant = '', registryMode = '', search = '' } = {}) {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  if (status && status !== 'all') params.set('status', status);
  if (variant && variant !== 'all') params.set('variant', variant);
  if (registryMode && registryMode !== 'all') params.set('registry_mode', registryMode);
  if (search && search.trim()) params.set('search', search.trim());
  return apiFetch(`/api/scans?${params.toString()}`);
}

export function submitScan({ projectName, files, text, gitUrl, variant, registryMode }) {
  const form = new FormData();
  if (projectName) form.append('project_name', projectName);
  if (files && files.length > 0) {
    for (const file of files) {
      form.append('files', file, file.name);
    }
  }
  if (text && text.trim()) form.append('text', text);
  if (gitUrl && gitUrl.trim()) form.append('git_url', gitUrl.trim());
  form.append('variant', variant || 'R0');
  form.append('registry_mode', registryMode || 'snapshot');

  return apiFetch('/api/scans', {
    method: 'POST',
    body: form,
  });
}

export function fetchScanDetail(scanId) {
  return apiFetch(`/api/scans/${encodeURIComponent(scanId)}`);
}

export function deleteScanRecord(scanId) {
  return apiFetch(`/api/scans/${encodeURIComponent(scanId)}`, { method: 'DELETE' });
}

export function getExportUrl(scanId) {
  return `${API_BASE}/api/scans/${encodeURIComponent(scanId)}/export`;
}
