import { useState } from 'react'
import { useAuth } from '../auth'

export function Topbar({ title, onMenu }: { title: string; onMenu: () => void }) {
  const { session, signOut } = useAuth()
  const [error, setError] = useState('')
  return <header className="topbar">
    <button className="mobile-menu icon-button" aria-label="Open navigation" onClick={onMenu}>☰</button>
    <div className="breadcrumb"><span>Workspace</span><span className="crumb-slash">/</span><strong>{title}</strong></div>
    {session && <div className="topbar-session">
      <span className="session-identity"><strong>{session.userId}</strong><small>Tenant {session.credentials.tenant}</small></span>
      <button className="button button-secondary" onClick={() => { setError(''); signOut().catch(() => setError('Sign-out failed')) }}>Sign out</button>
      {error && <span className="form-error" role="alert">{error}</span>}
    </div>}
  </header>
}
