// Shared authenticated API client. Every page calls the backend through here so
// tenant, authentication and CSRF headers are applied the same way everywhere.

export type Credentials =
  | { mode: 'bff'; tenant: string; csrf: string }
  | { mode: 'manual'; tenant: string; token: string }

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

type Options = { method?: string; body?: unknown; ifMatch?: number; query?: Record<string, string | number | undefined> }

export function tenantPath(credentials: Credentials, rest: string) {
  return `/api/v1/tenants/${encodeURIComponent(credentials.tenant)}${rest}`
}

export async function apiRequest<T>(credentials: Credentials, path: string, options: Options = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json', 'X-Tenant-ID': credentials.tenant }
  if (credentials.mode === 'bff') headers['X-CSRF-Token'] = credentials.csrf
  else headers.Authorization = `Bearer ${credentials.token}`
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'
  if (options.ifMatch !== undefined) headers['If-Match'] = `"${options.ifMatch}"`
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(options.query ?? {})) {
    if (value !== undefined && value !== '') query.set(key, String(value))
  }
  const queryString = query.toString()
  const url = queryString ? `${path}?${queryString}` : path
  let response: Response
  try {
    response = await fetch(url, {
      method: options.method ?? 'GET', headers, cache: 'no-store', redirect: 'error', credentials: 'same-origin',
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    })
  } catch {
    throw new ApiError(0, 'The SENTINEL AI API is unreachable.')
  }
  const data = await response.json().catch(() => null)
  if (!response.ok) throw new ApiError(response.status, describeError(data, response.status))
  return data as T
}

function describeError(data: unknown, status: number) {
  const detail = (data as { detail?: unknown } | null)?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail.map(item => {
      const entry = item as { loc?: unknown[]; msg?: string }
      const field = Array.isArray(entry.loc) ? entry.loc.filter(part => part !== 'body').join('.') : ''
      return field ? `${field}: ${entry.msg}` : String(entry.msg ?? 'Invalid request')
    }).join('; ')
  }
  if (status === 401) return 'Your session has expired. Please sign in again.'
  if (status === 403) return 'You do not have permission to do this.'
  return `Request failed (${status}).`
}
