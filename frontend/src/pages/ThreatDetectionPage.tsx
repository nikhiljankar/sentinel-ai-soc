import { useCallback, useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'
import { openCaseFromAlert } from './IncidentResponsePage'
import { AiExplain, type Evidence } from '../components/AiExplain'
import { KeyFacts } from '../components/KeyFacts'
import { EventDetail, type SecurityEvent } from './SecurityOperationsPage'

type Clause = { field: string; op: string; expected: unknown; observed: unknown }
type Alert = {
  alert_id: string
  rule: { rule_id: string; version: number }
  severity: string
  status: 'new' | 'acknowledged' | 'resolved'
  detected_at: string
  rationale: { title?: string; rule_description?: string; detection_rationale?: string; matched_conditions?: Clause[] }
  evidence: { event_id?: string; event_time?: string | null; source?: { product?: string; source_instance_id?: string } }
  finding_refs?: unknown[]
}
type Transition = { from_status: string | null; to_status: string; actor_id?: string; reason?: string; occurred_at: string }
type Rule = { rule_id: string; title: string; alert_severity: string; description: string }

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const severityTone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : value === 'low' ? 'blue' : 'neutral'
const statusTone = (value: string) => value === 'new' ? 'red' : value === 'acknowledged' ? 'amber' : 'green'
const STORY_FIELDS: Record<string, string> = { source_ip: 'sequence.attacker_ip', user: 'sequence.user' }
const behavior = (alert: Alert, name: string) => alert.rationale.matched_conditions?.find(clause =>
  clause.field === `behavior.${name}` || clause.field === STORY_FIELDS[name])?.observed
  ?? (name === 'source_ip' ? alert.rationale.matched_conditions?.find(clause => clause.field === 'intel.source.ip')?.observed : undefined)
const text = (value: unknown) => value === undefined || value === null || value === '' ? '—' : String(value)
const ACTIONS: Record<Alert['status'], { label: string; path: string }> = {
  new: { label: 'Acknowledge', path: 'acknowledge' },
  acknowledged: { label: 'Resolve', path: 'resolve' },
  resolved: { label: 'Reopen', path: 'reopen' },
}

function AlertDrawer({ alert, onClose, onChanged }: { alert: Alert; onClose: () => void; onChanged: () => void }) {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [history, setHistory] = useState<Transition[] | null>(null)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [openEvent, setOpenEvent] = useState<SecurityEvent | null>(null)

  async function showEvent(eventId: string) {
    if (!session) return
    try {
      setOpenEvent(await apiRequest<SecurityEvent>(session.credentials, tenantPath(session.credentials, `/events/${encodeURIComponent(eventId)}`)))
    } catch (cause) { setError(handleError(cause)) }
  }

  useEffect(() => {
    if (!session) return
    let active = true
    apiRequest<{ transitions: Transition[] }>(session.credentials, tenantPath(session.credentials, `/alerts/${encodeURIComponent(alert.alert_id)}/history`))
      .then(data => { if (active) setHistory(data.transitions) })
      .catch(cause => { if (active) { setHistory([]); setError(handleError(cause)) } })
    return () => { active = false }
  }, [session, alert.alert_id, alert.status, handleError])

  async function act() {
    if (!session || !reason.trim()) { setError('Enter a reason for this decision.'); return }
    setBusy(true); setError('')
    try {
      await apiRequest(session.credentials, tenantPath(session.credentials, `/alerts/${encodeURIComponent(alert.alert_id)}/${ACTIONS[alert.status].path}`), { method: 'POST', body: { reason: reason.trim() } })
      setReason('')
      onChanged()
    } catch (cause) { setError(handleError(cause)) } finally { setBusy(false) }
  }

  async function openCase() {
    if (!session) return
    setBusy(true); setError('')
    try {
      const ip = behavior(alert, 'source_ip')
      await openCaseFromAlert(session.credentials, alert.alert_id, `${alert.rationale.title ?? 'Alert'}${ip ? ` from ${String(ip)}` : ''}`.slice(0, 200))
      window.location.hash = 'incident-response'
    } catch (cause) { setError(handleError(cause)) } finally { setBusy(false) }
  }

  const clauses = alert.rationale.matched_conditions ?? []
  const evidence: Evidence[] = [
    { evidence_id: 'alert', observed_at: alert.detected_at,
      observation: `Alert "${alert.rationale.title ?? alert.rule.rule_id}" severity ${alert.severity}, status ${alert.status}. Rule: ${alert.rationale.rule_description ?? ''} ${alert.rationale.detection_rationale ?? ''}`.slice(0, 4000) },
    ...clauses.map((clause, index) => ({ evidence_id: `condition-${index + 1}`, observed_at: alert.detected_at,
      observation: `${clause.field} ${clause.op} ${text(clause.expected)}; observed ${text(clause.observed)}` })),
    ...(alert.evidence.event_id ? [{ evidence_id: 'triggering-event', observed_at: alert.evidence.event_time ?? alert.detected_at,
      observation: `Triggering event ${alert.evidence.event_id} from ${alert.evidence.source?.product ?? 'unknown source'} (${alert.evidence.source?.source_instance_id ?? 'unknown host'})` }] : []),
  ]
  return <div className="drawer-layer" role="dialog" aria-modal="true" aria-label="Alert details" onClick={click => { if (click.target === click.currentTarget) onClose() }}>
    <aside className="asset-drawer">
      <header className="drawer-header"><div className="drawer-heading"><h2>{alert.rationale.title ?? alert.rule.rule_id}</h2><span className="drawer-id">{alert.alert_id}</span></div>
        <button className="drawer-close icon-button" aria-label="Close" onClick={onClose}>×</button></header>
      <div className="drawer-content">
        {error && <p className="form-error" role="alert">{error}</p>}
        <section className="drawer-section"><div className="badge-row"><Badge tone={severityTone(alert.severity)}>{alert.severity}</Badge><Badge tone={statusTone(alert.status)}>{alert.status}</Badge></div>
          <p>{alert.rationale.rule_description}</p><p className="form-note">{alert.rationale.detection_rationale}</p>
          <dl className="fact-list"><div><dt>Detected</dt><dd>{new Date(alert.detected_at).toLocaleString()}</dd></div><div><dt>Source IP</dt><dd>{text(behavior(alert, 'source_ip'))}</dd></div>
            <div><dt>User</dt><dd>{text(behavior(alert, 'user'))}</dd></div><div><dt>Event count</dt><dd>{text(behavior(alert, 'count'))}</dd></div>
            {(alert.finding_refs?.length ?? 0) > 1 && <div><dt>Occurrences</dt><dd>{alert.finding_refs?.length} <span className="form-note">(repeats grouped into this alert)</span></dd></div>}
            <div><dt>Rule</dt><dd>{alert.rule.rule_id} v{alert.rule.version}</dd></div><div><dt>Triggering event</dt><dd>{alert.evidence.event_id && can('events:read')
              ? <button type="button" className="link-button mono-cell" title="Open the full event" onClick={() => void showEvent(alert.evidence.event_id as string)}>{alert.evidence.event_id}</button>
              : text(alert.evidence.event_id)}</dd></div></dl></section>
        <KeyFacts alertId={alert.alert_id} />
        <section className="drawer-section"><h3>Why it fired</h3><ul className="plain-list">{clauses.map((clause, index) =>
          <li key={index}><strong>{clause.field}</strong> {clause.op} {text(clause.expected)} (observed {text(clause.observed)})</li>)}</ul></section>
        <section className="drawer-section"><h3>History</h3>{history === null ? <p>Loading…</p> : <ul className="plain-list">{history.map((item, index) =>
          <li key={index}>{new Date(item.occurred_at).toLocaleString()}: {item.from_status ?? 'opened'} → <strong>{item.to_status}</strong>{item.actor_id ? ` by ${item.actor_id}` : ''}{item.reason ? ` — ${item.reason}` : ''}</li>)}</ul>}</section>
        <AiExplain evidence={evidence} prompt="Explain what this alert means, how serious it is, and what an analyst should check next. Use only the evidence." />
        {can('cases:create') && can('cases:link') && can('cases:transition') && <section className="drawer-section"><h3>Investigate</h3>
          <p className="form-note">Open an incident case linked to this alert.</p>
          <div className="form-actions"><button className="button button-secondary" disabled={busy} onClick={() => void openCase()}>Open a case</button></div></section>}
        {can('alerts:manage') && <section className="drawer-section"><h3>Decision</h3>
          <label className="field">Reason (recorded in the audit trail)<textarea name="reason" rows={2} value={reason} disabled={busy} onChange={change => setReason(change.target.value)} /></label>
          <div className="form-actions"><button className="button button-primary" disabled={busy} onClick={() => void act()}>{busy ? 'Saving…' : ACTIONS[alert.status].label}</button></div></section>}
      </div>
    </aside>
    {openEvent && <EventDetail event={openEvent} onClose={() => setOpenEvent(null)} />}
  </div>
}

export function ThreatDetectionPage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [alerts, setAlerts] = useState<Alert[] | null>(null)
  const [rules, setRules] = useState<Rule[]>([])
  const [status, setStatus] = useState('open')
  const [severity, setSeverity] = useState('')
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<Alert | null>(null)

  const load = useCallback(async () => {
    if (!session) return
    setError('')
    try {
      const query = { status: status === 'open' ? undefined : status, severity: severity || undefined, limit: 200 }
      const data = await apiRequest<{ alerts: Alert[] }>(session.credentials, tenantPath(session.credentials, '/alerts'), { query })
      const shown = status === 'open' ? data.alerts.filter(alert => alert.status !== 'resolved') : data.alerts
      shown.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || b.detected_at.localeCompare(a.detected_at))
      setAlerts(shown)
      setSelected(previous => previous ? shown.find(alert => alert.alert_id === previous.alert_id) ?? data.alerts.find(alert => alert.alert_id === previous.alert_id) ?? null : null)
    } catch (cause) { setAlerts([]); setError(handleError(cause)) }
  }, [session, status, severity, handleError])

  useEffect(() => { void load() }, [load])
  useEffect(() => {
    if (!session || !can('alerts:read')) return
    apiRequest<{ rules: Rule[] }>(session.credentials, tenantPath(session.credentials, '/detection-rules')).then(data => setRules(data.rules)).catch(() => setRules([]))
  }, [session, can])

  if (!can('alerts:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view alerts.</p></div>
  const counts = SEVERITY_ORDER.map(level => [level, alerts?.filter(alert => alert.severity === level).length ?? 0] as const).filter(([, count]) => count > 0)
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">DETECTION &amp; CORRELATION</div><h1>Alerts</h1><p>Detections raised from this tenant’s security events. Every decision is recorded with a reason.</p></div></div>
    <Panel title="Alert queue" eyebrow="LIVE DATA" action={<span className="record-count">{alerts ? `${alerts.length} alerts` : 'Loading…'}</span>}>
      <div className="filter-bar">
        <select aria-label="Status" value={status} onChange={change => setStatus(change.target.value)}><option value="open">Open (new + acknowledged)</option><option value="new">New</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option></select>
        <select aria-label="Severity" value={severity} onChange={change => setSeverity(change.target.value)}><option value="">All severities</option>{SEVERITY_ORDER.map(level => <option key={level} value={level}>{level}</option>)}</select>
        <button className="button button-secondary" onClick={() => void load()}>Refresh</button>
        <span className="badge-row">{counts.map(([level, count]) => <Badge key={level} tone={severityTone(level)}>{count} {level}</Badge>)}</span>
      </div>
      {error && <p className="form-error" role="alert">{error}</p>}
      {alerts && alerts.length > 0 && <div className="table-wrap"><table><thead><tr><th>Severity</th><th>Alert</th><th>Source IP</th><th>User</th><th>Status</th><th>Detected</th></tr></thead><tbody>
        {alerts.map(alert => <tr key={alert.alert_id} className="asset-row" tabIndex={0} onClick={() => setSelected(alert)} onKeyDown={key => { if (key.key === 'Enter') setSelected(alert) }}>
          <td><Badge tone={severityTone(alert.severity)}>{alert.severity}</Badge></td><td>{alert.rationale.title ?? alert.rule.rule_id}</td>
          <td>{text(behavior(alert, 'source_ip'))}</td><td>{text(behavior(alert, 'user'))}</td>
          <td><Badge tone={statusTone(alert.status)}>{alert.status}</Badge></td><td>{new Date(alert.detected_at).toLocaleString()}</td></tr>)}
      </tbody></table></div>}
      {alerts && alerts.length === 0 && !error && <p className="empty-state">No alerts match. New detections appear here automatically.</p>}
    </Panel>
    <Panel title="Active detection rules" eyebrow={`${rules.length} RULES`}>
      <div className="table-wrap"><table><thead><tr><th>Rule</th><th>Severity</th><th>What it detects</th></tr></thead><tbody>
        {rules.map(rule => <tr key={rule.rule_id}><td>{rule.title}</td><td><Badge tone={severityTone(rule.alert_severity)}>{rule.alert_severity}</Badge></td><td>{rule.description}</td></tr>)}
      </tbody></table></div>
    </Panel>
    {selected && <AlertDrawer alert={selected} onClose={() => setSelected(null)} onChanged={() => void load()} />}
  </div>
}
