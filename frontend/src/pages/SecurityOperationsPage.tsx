import { useCallback, useEffect, useState } from 'react'
import { KeyFacts } from '../components/KeyFacts'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'
import { SentiqlSearch } from './AnalystSearchPage'

export type SecurityEvent = {
  event_id: string
  event_time: string | null
  ingested_at: string
  source: { source_id: string; source_instance_id: string; product: string }
  payload: {
    summary?: string
    category?: string
    activity?: string
    outcome?: string
    severity?: { source_value?: string | number | null; normalized?: number | null } | null
    extensions?: { source_fields?: Record<string, unknown> }
  }
}

const RANGES: [string, number][] = [['Last hour', 1], ['Last 24 hours', 24], ['Last 7 days', 168], ['Last 30 days', 720]]
const PAGE = 50
const outcomeTone = (value?: string) => value === 'failure' ? 'red' : value === 'success' ? 'green' : 'neutral'
const severityTone = (value?: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : 'neutral'
const when = (event: SecurityEvent) => new Date(event.event_time ?? event.ingested_at).toLocaleString()
const sourceFields = (event: SecurityEvent) => event.payload.extensions?.source_fields ?? {}
const text = (value: unknown) => value === undefined || value === null || value === '' ? '—' : String(value)
const user = (event: SecurityEvent) => text(sourceFields(event)['ssh.user'] ?? sourceFields(event)['user.name'])
const sourceIp = (event: SecurityEvent) => text(sourceFields(event)['source.ip'])
const outcome = (event: SecurityEvent) => event.payload.outcome ?? 'unknown'
const severity = (event: SecurityEvent) => {
  const value = event.payload.severity?.source_value ?? event.payload.severity?.normalized
  return value === undefined || value === null ? 'unknown' : String(value)
}

export function EventDetail({ event, onClose }: { event: SecurityEvent; onClose: () => void }) {
  const fields = Object.entries(sourceFields(event))
  return <div className="drawer-layer" role="dialog" aria-modal="true" aria-label="Event details" onClick={click => { if (click.target === click.currentTarget) onClose() }}>
    <aside className="asset-drawer">
      <header className="drawer-header"><div className="drawer-heading"><h2>{event.payload.summary ?? 'Security event'}</h2><span className="drawer-id">{event.event_id}</span></div>
        <button className="drawer-close icon-button" aria-label="Close" onClick={onClose}>×</button></header>
      <div className="drawer-content">
        <section className="drawer-section"><div className="badge-row">
          <Badge tone={outcomeTone(outcome(event))}>{outcome(event)}</Badge>
          <Badge tone={severityTone(severity(event))}>{severity(event)} severity</Badge></div>
          <dl className="fact-list">
            <div><dt>Event time</dt><dd>{event.event_time ?? 'not provided'}</dd></div><div><dt>Received</dt><dd>{event.ingested_at}</dd></div>
            <div><dt>Category</dt><dd>{event.payload.category ?? '—'}</dd></div><div><dt>Activity</dt><dd>{event.payload.activity ?? '—'}</dd></div>
            <div><dt>Source</dt><dd>{event.source.product} · {event.source.source_id}</dd></div><div><dt>Instance</dt><dd>{event.source.source_instance_id}</dd></div>
          </dl></section>
        <KeyFacts eventId={event.event_id} />
        <section className="drawer-section"><h3>Source fields</h3>{fields.length ? <dl className="fact-list">{fields.map(([name, value]) =>
          <div key={name}><dt>{name}</dt><dd>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</dd></div>)}</dl> : <p className="empty-state">None.</p>}</section>
      </div>
    </aside>
  </div>
}

export function SecurityOperationsPage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [hours, setHours] = useState(24)
  const [events, setEvents] = useState<SecurityEvent[] | null>(null)
  const [more, setMore] = useState(false)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<SecurityEvent | null>(null)

  const load = useCallback(async (offset = 0) => {
    if (!session) return
    setError('')
    try {
      const since = new Date(Date.now() - hours * 3600_000).toISOString().replace(/\.\d{3}Z$/, 'Z')
      const data = await apiRequest<{ events: SecurityEvent[] }>(session.credentials, tenantPath(session.credentials, '/events'), { query: { since, limit: PAGE, offset } })
      setEvents(previous => offset ? [...(previous ?? []), ...data.events] : data.events)
      setMore(data.events.length === PAGE)
    } catch (cause) { setEvents(previous => previous ?? []); setError(handleError(cause)) }
  }, [session, hours, handleError])

  useEffect(() => { setEvents(null); void load(0) }, [load])

  if (!can('events:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view security events.</p></div>
  const failures = events?.filter(event => outcome(event) === 'failure').length ?? 0
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">SIEM / SECURITY OPERATIONS</div><h1>Security events</h1><p>Authenticated telemetry received from this tenant’s collectors.</p></div></div>
    <Panel title="Event feed" eyebrow="LIVE DATA" action={<span className="record-count">{events ? `${events.length}${more ? '+' : ''} events · ${failures} failures` : 'Loading…'}</span>}>
      <div className="filter-bar">
        <select aria-label="Time range" value={hours} onChange={change => setHours(Number(change.target.value))}>{RANGES.map(([name, value]) => <option key={value} value={value}>{name}</option>)}</select>
        <button className="button button-secondary" onClick={() => { setEvents(null); void load(0) }}>Refresh</button>
      </div>
      {error && <p className="form-error" role="alert">{error}</p>}
      {events && events.length > 0 && <div className="table-wrap"><table><thead><tr><th>Time</th><th>Summary</th><th>Outcome</th><th>Severity</th><th>User</th><th>Source IP</th><th>Source</th></tr></thead><tbody>
        {events.map(event => <tr key={event.event_id} className="asset-row" tabIndex={0} onClick={() => setSelected(event)} onKeyDown={key => { if (key.key === 'Enter') setSelected(event) }}>
          <td>{when(event)}</td><td>{event.payload.summary ?? '—'}</td>
          <td><Badge tone={outcomeTone(outcome(event))}>{outcome(event)}</Badge></td>
          <td><Badge tone={severityTone(severity(event))}>{severity(event)}</Badge></td>
          <td>{user(event)}</td><td>{sourceIp(event)}</td><td>{event.source.product}</td></tr>)}
      </tbody></table></div>}
      {events && events.length === 0 && !error && <p className="empty-state">No events in this time range. Start a collector to send events.</p>}
      {more && <div className="form-actions"><button className="button button-secondary" onClick={() => void load(events?.length ?? 0)}>Load more</button></div>}
    </Panel>
    <SentiqlSearch />
    {selected && <EventDetail event={selected} onClose={() => setSelected(null)} />}
  </div>
}
