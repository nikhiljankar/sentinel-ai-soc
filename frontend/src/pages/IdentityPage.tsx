import { useCallback, useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'

type IdentityEvent = {
  event_id: string; event_time?: string | null; ingested_at?: string
  payload: { category?: string; activity?: string; outcome?: string; summary?: string; extensions?: { source_fields?: Record<string, unknown> } }
}
type Alert = { alert_id: string; rule: { rule_id: string }; severity: string; status: string; detected_at: string
  rationale: { title?: string }; evidence: { source?: { product?: string } } }

const IDENTITY_RULES = new Set(['drl_sentinel_iam_privileged_role_granted', 'drl_sentinel_iam_mfa_removed', 'drl_sentinel_auth_account_multi_source'])
const tone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : value === 'low' ? 'blue' : 'neutral'
const field = (event: IdentityEvent, name: string) => {
  const value = event.payload.extensions?.source_fields?.[name]
  return value === undefined || value === null || value === '' ? undefined : String(value)
}
const when = (event: IdentityEvent) => event.event_time ?? event.ingested_at ?? ''

export function IdentityPage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [events, setEvents] = useState<IdentityEvent[] | null>(null)
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    if (!session) return
    setError('')
    try {
      const since = new Date(Date.now() - 7 * 24 * 3600 * 1000).toISOString()
      const [eventData, alertData] = await Promise.all([
        apiRequest<{ events: IdentityEvent[] }>(session.credentials, tenantPath(session.credentials, '/events'), { query: { source_id: 'keycloak', since, limit: 100 } }),
        can('alerts:read') ? apiRequest<{ alerts: Alert[] }>(session.credentials, tenantPath(session.credentials, '/alerts'), { query: { limit: 200 } }) : Promise.resolve({ alerts: [] }),
      ])
      setEvents(eventData.events)
      setAlerts(alertData.alerts.filter(alert => IDENTITY_RULES.has(alert.rule.rule_id) || alert.evidence.source?.product === 'keycloak'))
    } catch (cause) { setEvents([]); setError(handleError(cause)) }
  }, [session, can, handleError])

  useEffect(() => { void load() }, [load])

  if (!can('events:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view identity events.</p></div>
  const logins = (events ?? []).filter(event => event.payload.category === 'authentication' && event.payload.activity === 'login')
  const failed = logins.filter(event => event.payload.outcome === 'failure')
  const locked = new Set(failed.filter(event => field(event, 'idp.error') === 'user_temporarily_disabled').map(event => field(event, 'user.name')))
  const byUser = new Map<string, { failures: number; sources: Set<string> }>()
  for (const event of failed) {
    const user = field(event, 'user.name') ?? '(unknown)'
    const entry = byUser.get(user) ?? { failures: 0, sources: new Set<string>() }
    entry.failures += 1
    const ip = field(event, 'source.ip'); if (ip) entry.sources.add(ip)
    byUser.set(user, entry)
  }
  const ranked = [...byUser.entries()].sort((a, b) => b[1].failures - a[1].failures).slice(0, 10)
  const changes = (events ?? []).filter(event => event.payload.category === 'iam')
  // Per-failure 'info' alerts are noise here; the behavior rules summarize them.
  const openAlerts = alerts.filter(alert => alert.status !== 'resolved' && alert.severity !== 'info')

  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">IDENTITY &amp; ACCESS SECURITY</div><h1>Identity</h1>
      <p>Keycloak sign-ins, credential and role changes from the last 7 days. Attacks on accounts and privilege grants raise alerts.</p></div>
      <button className="button button-secondary" onClick={() => void load()}>Refresh</button></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    <Panel title="Overview" eyebrow="LAST 7 DAYS">
      <div className="badge-row">
        <Badge tone="green">{logins.length - failed.length} successful sign-ins</Badge>
        <Badge tone={failed.length ? 'red' : 'neutral'}>{failed.length} failed sign-ins</Badge>
        <Badge tone={locked.size ? 'amber' : 'neutral'}>{locked.size} accounts locked by Keycloak</Badge>
        <Badge tone={changes.length ? 'blue' : 'neutral'}>{changes.length} credential / role changes</Badge>
        <Badge tone={openAlerts.length ? 'red' : 'neutral'}>{openAlerts.length} open identity alerts</Badge>
      </div>
    </Panel>
    <Panel title="Identity alerts" eyebrow={`${openAlerts.length} OPEN`}>
      {openAlerts.length > 0 ? <div className="table-wrap"><table><thead><tr><th>Severity</th><th>Alert</th><th>Status</th><th>Detected</th></tr></thead><tbody>
        {openAlerts.map(alert => <tr key={alert.alert_id}><td><Badge tone={tone(alert.severity)}>{alert.severity}</Badge></td>
          <td>{alert.rationale.title ?? alert.rule.rule_id}</td><td>{alert.status}</td><td>{new Date(alert.detected_at).toLocaleString()}</td></tr>)}
      </tbody></table></div> : <p className="empty-state">No open identity alerts. Triage them on the Threat Detection page.</p>}
    </Panel>
    <Panel title="Failed sign-ins by account" eyebrow={`${byUser.size} ACCOUNTS`}>
      {ranked.length > 0 ? <div className="table-wrap"><table><thead><tr><th>Account</th><th>Failures</th><th>Source IPs</th><th>Locked</th></tr></thead><tbody>
        {ranked.map(([user, entry]) => <tr key={user}><td>{user}</td><td>{entry.failures}</td><td className="mono-cell">{[...entry.sources].join(', ') || '—'}</td>
          <td>{locked.has(user) ? <Badge tone="amber">locked</Badge> : '—'}</td></tr>)}
      </tbody></table></div> : <p className="empty-state">No failed sign-ins.</p>}
    </Panel>
    <Panel title="Recent identity events" eyebrow="LIVE DATA" action={<span className="record-count">{events ? `${events.length} events` : 'Loading…'}</span>}>
      {events && events.length > 0 && <div className="table-wrap"><table><thead><tr><th>Time</th><th>Account</th><th>Event</th><th>Result</th><th>Source IP</th><th>Details</th></tr></thead><tbody>
        {events.map(event => <tr key={event.event_id}>
          <td>{when(event) ? new Date(when(event)).toLocaleString() : '—'}</td>
          <td>{field(event, 'user.name') ?? field(event, 'iam.target_user_id') ?? '—'}</td>
          <td>{(event.payload.activity ?? '').replaceAll('_', ' ')}</td>
          <td><Badge tone={event.payload.outcome === 'failure' ? 'red' : event.payload.category === 'iam' ? 'blue' : 'green'}>{event.payload.outcome}</Badge></td>
          <td className="mono-cell">{field(event, 'source.ip') ?? '—'}</td>
          <td>{event.payload.summary}</td></tr>)}
      </tbody></table></div>}
      {events && events.length === 0 && !error && <p className="empty-state">No Keycloak events yet. Start the Keycloak collector (see docs/ops/IDENTITY_KEYCLOAK.md).</p>}
    </Panel>
  </div>
}
