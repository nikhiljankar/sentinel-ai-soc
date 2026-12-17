// One sign-in layer for the whole dashboard.
// - "bff": the backend's Keycloak browser session (secure HttpOnly cookie + CSRF token).
// - "manual": a pasted bearer token for local development; kept in memory only.
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react'
import { apiRequest, ApiError, type Credentials } from './api'
import { Panel } from './components/Panel'

type Mode = 'checking' | 'bff' | 'manual' | 'unavailable'
type Session = { credentials: Credentials; userId: string; permissions: string[] }
type AuthValue = {
  mode: Mode
  session: Session | null
  can: (permission: string) => boolean
  connectManual: (tenant: string, token: string) => Promise<void>
  signIn: (tenant: string) => void
  signOut: () => Promise<void>
  expire: () => void
}

const AuthContext = createContext<AuthValue | null>(null)
const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/

function parseIdentity(data: unknown) {
  const value = data as { user_id?: unknown; tenant_id?: unknown; permissions?: unknown; csrf_token?: unknown }
  if (typeof value?.user_id !== 'string' || typeof value.tenant_id !== 'string' || !Array.isArray(value.permissions)) {
    throw new Error('Invalid identity response')
  }
  return { userId: value.user_id, tenant: value.tenant_id, permissions: value.permissions.map(String), csrf: value.csrf_token }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [mode, setMode] = useState<Mode>('checking')
  const [session, setSession] = useState<Session | null>(null)

  useEffect(() => {
    let active = true
    async function detect() {
      try {
        const status = await fetch('/api/v1/browser-auth/status', { cache: 'no-store' })
        if (status.status === 404) { if (active) setMode('manual'); return }
        if (!status.ok) throw new Error('unavailable')
        if (active) setMode('bff')
        const response = await fetch('/api/v1/browser-auth/session', { cache: 'no-store' })
        if (response.status === 401) return
        if (!response.ok) throw new Error('unavailable')
        const identity = parseIdentity(await response.json())
        if (typeof identity.csrf !== 'string') throw new Error('Invalid session response')
        if (active) setSession({
          credentials: { mode: 'bff', tenant: identity.tenant, csrf: identity.csrf },
          userId: identity.userId, permissions: identity.permissions,
        })
      } catch { if (active) setMode('unavailable') }
    }
    void detect()
    return () => { active = false }
  }, [])

  const connectManual = useCallback(async (tenant: string, token: string) => {
    const credentials: Credentials = { mode: 'manual', tenant: tenant.trim(), token: token.trim() }
    const identity = parseIdentity(await apiRequest(credentials, '/api/v1/me'))
    if (identity.tenant !== credentials.tenant) throw new Error('The token does not belong to this tenant.')
    setSession({ credentials, userId: identity.userId, permissions: identity.permissions })
  }, [])

  const signIn = useCallback((tenant: string) => {
    window.location.assign(`/api/v1/browser-auth/start?tenant=${encodeURIComponent(tenant.trim())}`)
  }, [])

  const signOut = useCallback(async () => {
    if (session?.credentials.mode === 'bff') {
      const response = await fetch('/api/v1/browser-auth/logout', {
        method: 'POST', headers: { 'X-CSRF-Token': session.credentials.csrf }, cache: 'no-store',
      })
      if (!response.ok) throw new Error('Sign-out failed')
    }
    setSession(null)
  }, [session])

  const value = useMemo<AuthValue>(() => ({
    mode, session, connectManual, signIn, signOut,
    can: permission => !!session?.permissions.includes(permission),
    expire: () => setSession(null),
  }), [mode, session, connectManual, signIn, signOut])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const value = useContext(AuthContext)
  if (!value) throw new Error('useAuth must be used inside AuthProvider')
  return value
}

/** Runs an API call and signs the user out when the backend reports an expired session. */
export function useApiErrorHandler() {
  const { expire } = useAuth()
  return useCallback((cause: unknown) => {
    if (cause instanceof ApiError && cause.status === 401) expire()
    return cause instanceof Error ? cause.message : 'Something went wrong.'
  }, [expire])
}

export function SignInPanel() {
  const { mode, connectManual, signIn } = useAuth()
  const [tenant, setTenant] = useState('')
  const [token, setToken] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setError('')
    if (!TENANT.test(tenant.trim())) { setError('Enter a valid tenant ID.'); return }
    if (!window.isSecureContext) { setError('Use HTTPS or a localhost connection to sign in.'); return }
    if (mode === 'bff') { signIn(tenant); return }
    if (!token.trim()) { setError('Enter an access token.'); return }
    setBusy(true)
    try { await connectManual(tenant, token) } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Sign-in failed.')
    } finally { setBusy(false) }
  }

  return <div className="page-content signin-page">
    <Panel title="Sign in to SENTINEL AI" eyebrow={mode === 'bff' ? 'SECURE BROWSER SESSION' : 'DEVELOPMENT ACCESS'}>
      {mode === 'checking' && <p>Checking sign-in options…</p>}
      {mode === 'unavailable' && <p role="alert">Sign-in is unavailable. Check that the API is running.</p>}
      {(mode === 'bff' || mode === 'manual') && <form className="form-grid" onSubmit={submit}>
        {mode === 'manual' && <p className="form-note">Paste an access token issued for this tenant. It is kept in this page’s memory only and is cleared when you reload or close the page.</p>}
        <label className="field">Tenant ID<input name="tenant" value={tenant} onChange={event => setTenant(event.target.value)} autoComplete="off" disabled={busy} /></label>
        {mode === 'manual' && <label className="field">Access token<input name="token" type="password" value={token} onChange={event => setToken(event.target.value)} autoComplete="off" disabled={busy} /></label>}
        <div className="form-actions"><button className="button button-primary" type="submit" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button></div>
        {error && <p className="form-error" role="alert">{error}</p>}
      </form>}
    </Panel>
  </div>
}
