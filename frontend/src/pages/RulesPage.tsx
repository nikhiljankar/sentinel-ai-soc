import { useCallback, useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'

type Setting = { enabled: boolean; severity: string | null; threshold: number | null; window_seconds: number | null
  suppress_fields: string[]; suppress_window_seconds: number | null; revision: number; updated_by: string; updated_at: string; reason: string }
type Rule = { rule_id: string; title: string; description: string; default_severity: string; protected: boolean; mitre?: string[]; origin?: string | null
  behavior: null | { kind: string; threshold: number; window_seconds: number; tunable: boolean }
  setting: Setting | null; effective: { enabled: boolean; severity: string }; active_exceptions: number
  default_grouping?: null | { fields: string[]; window_seconds: number } }
type Catalog = { rules: Rule[]; all_rule_exceptions: number; tunable_fields: string[]; severities: string[] }
type Exception = { exception_id: string; rule_id: string; field: string; match_type: string; value: string; reason: string
  created_by: string; expires_at: string; active: boolean }
type TuningRequest = { request_id: string; rule_id: string; change: Partial<Setting>; reason: string; requested_by: string
  requested_at: string; expires_at: string; expired: boolean; you_requested: boolean }
type Outcome = { alerts: number; excepted: number; suppressed: number }
type Backtest = { events_scanned: number; truncated: boolean; current: Outcome; proposed: Outcome; top_sources: { source: string; alerts: number }[]; note: string | null }
type History = { revision: number; changed_by: string; changed_at: string; reason: string; after: Record<string, unknown> }

const tone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : value === 'low' ? 'blue' : 'neutral'
const minutes = (seconds: number | null | undefined) => seconds ? `${Math.round(seconds / 60)} min` : '—'
const describe = (change: Partial<Setting>) => [change.enabled === false ? 'disable' : null, change.severity ? `severity → ${change.severity}` : null,
  change.threshold ? `threshold → ${change.threshold}` : null, change.window_seconds ? `window → ${minutes(change.window_seconds)}` : null].filter(Boolean).join(', ') || 'settings change'

function RuleEditor({ rule, fields, severities, onClose, onSaved }: { rule: Rule; fields: string[]; severities: string[]; onClose: () => void; onSaved: (message: string) => void }) {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const s = rule.setting
  const [enabled, setEnabled] = useState(s?.enabled ?? true)
  const [severity, setSeverity] = useState(s?.severity ?? '')
  const [threshold, setThreshold] = useState(s?.threshold ? String(s.threshold) : '')
  const [windowMinutes, setWindowMinutes] = useState(s?.window_seconds ? String(s.window_seconds / 60) : '')
  const [suppress, setSuppress] = useState<string[]>(s?.suppress_fields ?? [])
  const [suppressMinutes, setSuppressMinutes] = useState(s?.suppress_window_seconds ? String(s.suppress_window_seconds / 60) : '')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [test, setTest] = useState<Backtest | null>(null)
  const [history, setHistory] = useState<History[]>([])
  const manage = can('detections:tune')

  useEffect(() => {
    if (!session) return
    apiRequest<{ history: History[] }>(session.credentials, tenantPath(session.credentials, `/detection-tuning/rules/${rule.rule_id}/history`))
      .then(data => setHistory(data.history)).catch(() => setHistory([]))
  }, [session, rule.rule_id])

  const body = () => ({
    enabled, severity: severity || null,
    threshold: threshold ? Number(threshold) : null, window_seconds: windowMinutes ? Math.round(Number(windowMinutes) * 60) : null,
    suppress_fields: suppress, suppress_window_seconds: suppress.length && suppressMinutes ? Math.round(Number(suppressMinutes) * 60) : null,
  })

  async function backtest() {
    if (!session) return
    setBusy('test'); setError(''); setTest(null)
    try {
      setTest(await apiRequest<Backtest>(session.credentials, tenantPath(session.credentials, `/detection-tuning/rules/${rule.rule_id}/backtest`),
        { method: 'POST', body: { ...body(), days: 7 } }))
    } catch (cause) { setError(handleError(cause)) } finally { setBusy('') }
  }

  async function save() {
    if (!session) return
    if (reason.trim().length < 10) { setError('Explain the change (at least 10 characters); it is kept in the history.'); return }
    setBusy('save'); setError('')
    try {
      const result = await apiRequest<{ status: string; needs_approval_because?: string; revision?: number }>(session.credentials,
        tenantPath(session.credentials, `/detection-tuning/rules/${rule.rule_id}`),
        { method: 'PUT', body: { ...body(), reason: reason.trim(), revision: s?.revision ?? 0 } })
      onSaved(result.status === 'pending_approval'
        ? `Sent for approval (${result.needs_approval_because}). A second person must approve it within 24 hours.`
        : `Saved ${rule.title} (revision ${result.revision}).`)
    } catch (cause) { setError(handleError(cause)) } finally { setBusy('') }
  }

  return <div className="drawer-layer" role="dialog" aria-modal="true" aria-label="Rule settings" onClick={click => { if (click.target === click.currentTarget) onClose() }}>
    <aside className="asset-drawer">
      <header className="drawer-header"><div className="drawer-heading"><h2>{rule.title}</h2><span className="drawer-id">{rule.rule_id}</span></div>
        <button className="drawer-close icon-button" aria-label="Close" onClick={onClose}>×</button></header>
      <div className="drawer-content">
        {error && <p className="form-error" role="alert">{error}</p>}
        <section className="drawer-section"><p>{rule.description}</p>
          <div className="badge-row"><Badge tone={tone(rule.default_severity)}>default {rule.default_severity}</Badge>
            {rule.protected && <Badge tone="amber">protected: weakening needs a second person</Badge>}
            {(rule.mitre || []).map(id => <Badge key={id} tone="blue">MITRE {id}</Badge>)}
            {rule.origin && <Badge tone="neutral">imported</Badge>}</div>
          {rule.origin && (() => { const cut = rule.origin.lastIndexOf(' - https://'); return <p className="form-note">Source: {cut >= 0 ? rule.origin.slice(0, cut) : rule.origin}
            {cut >= 0 && <> · <a className="text-button" href={rule.origin.slice(cut + 3)} target="_blank" rel="noreferrer noopener">rule file ↗</a></>}</p> })()}
          {rule.default_grouping && !rule.setting?.suppress_fields?.length && <p className="form-note">Grouped by default: repeats with the same {rule.default_grouping.fields.join(' + ')} within {Math.round(rule.default_grouping.window_seconds / 60)} min join the open alert. Set your own grouping below to replace it.</p>}</section>
        <section className="drawer-section"><h3>Settings</h3><div className="form-grid">
          <label className="field"><span><input type="checkbox" name="enabled" checked={enabled} disabled={!manage} onChange={e => setEnabled(e.target.checked)} /> Rule enabled</span></label>
          <label className="field">Severity<select name="severity" value={severity} disabled={!manage} onChange={e => setSeverity(e.target.value)}>
            <option value="">Platform default ({rule.default_severity})</option>{severities.map(v => <option key={v} value={v}>{v}</option>)}</select></label>
          {rule.behavior?.tunable && <>
            <label className="field">Threshold (default {rule.behavior.threshold})<input name="threshold" type="number" min={2} max={1000} value={threshold} disabled={!manage} onChange={e => setThreshold(e.target.value)} /></label>
            <label className="field">Window in minutes (default {minutes(rule.behavior.window_seconds)})<input name="window" type="number" min={1} max={1440} value={windowMinutes} disabled={!manage} onChange={e => setWindowMinutes(e.target.value)} /></label></>}
          <fieldset className="field"><legend>Suppress repeats with the same</legend>{fields.map(name =>
            <label key={name} className="form-note"><input type="checkbox" checked={suppress.includes(name)} disabled={!manage}
              onChange={e => setSuppress(prev => e.target.checked ? [...prev, name].slice(0, 4) : prev.filter(x => x !== name))} /> {name} </label>)}</fieldset>
          {suppress.length > 0 && <label className="field">Suppression window in minutes<input name="suppress-window" type="number" min={1} max={1440} value={suppressMinutes} disabled={!manage} onChange={e => setSuppressMinutes(e.target.value)} /></label>}
          {manage && <label className="field">Reason (kept in the history)<textarea name="reason" rows={2} value={reason} onChange={e => setReason(e.target.value)} /></label>}
        </div>
        {manage && <div className="form-actions">
          <button className="button button-secondary" disabled={busy !== ''} onClick={() => void backtest()}>{busy === 'test' ? 'Replaying…' : 'Backtest last 7 days'}</button>
          <button className="button button-primary" disabled={busy !== ''} onClick={() => void save()}>{busy === 'save' ? 'Saving…' : 'Save'}</button></div>}
        {test && <div aria-label="Backtest result"><h3>Backtest: {test.events_scanned} events{test.truncated ? ' (first 20,000)' : ''}</h3>
          <dl className="fact-list"><div><dt>Today's settings</dt><dd>{test.current.alerts} alerts · {test.current.suppressed} suppressed · {test.current.excepted} excepted</dd></div>
            <div><dt>Your change</dt><dd><strong>{test.proposed.alerts} alerts</strong> · {test.proposed.suppressed} suppressed · {test.proposed.excepted} excepted</dd></div></dl>
          {test.top_sources.length > 0 && <p className="form-note">Top sources with your change: {test.top_sources.map(t => `${t.source} (${t.alerts})`).join(', ')}</p>}
          {test.note && <p className="form-note">{test.note}</p>}</div>}
        </section>
        <section className="drawer-section"><h3>History</h3>{history.length === 0 ? <p className="form-note">Never changed: platform defaults.</p> :
          <ul className="plain-list">{history.map(h => <li key={h.revision}>r{h.revision} · {new Date(h.changed_at).toLocaleString()} · {h.changed_by}
            {h.after.approved_by ? ` (approved by ${String(h.after.approved_by)})` : ''} — {h.reason}</li>)}</ul>}</section>
      </div>
    </aside>
  </div>
}

export function RulesPage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [catalog, setCatalog] = useState<Catalog | null>(null)
  const [exceptions, setExceptions] = useState<Exception[]>([])
  const [requests, setRequests] = useState<TuningRequest[]>([])
  const [selected, setSelected] = useState<Rule | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [draft, setDraft] = useState({ rule_id: '*', field: 'source.ip', match_type: 'eq', value: '', reason: '', expires_in_days: '30' })
  const manage = can('detections:tune')

  const load = useCallback(async () => {
    if (!session) return
    try {
      const [rules, list, pending] = await Promise.all([
        apiRequest<Catalog>(session.credentials, tenantPath(session.credentials, '/detection-tuning/rules')),
        apiRequest<{ exceptions: Exception[] }>(session.credentials, tenantPath(session.credentials, '/detection-tuning/exceptions')),
        apiRequest<{ requests: TuningRequest[] }>(session.credentials, tenantPath(session.credentials, '/detection-tuning/requests')),
      ])
      setCatalog(rules); setExceptions(list.exceptions); setRequests(pending.requests)
    } catch (cause) { setError(handleError(cause)) }
  }, [session, handleError])
  useEffect(() => { void load() }, [load])

  async function decide(item: TuningRequest, verb: 'approve' | 'reject') {
    if (!session) return
    const reason = window.prompt(`${verb === 'approve' ? 'Approve' : 'Reject'}: ${describe(item.change)} for ${item.rule_id}. Reason (kept in the audit trail):`)
    if (!reason || reason.trim().length < 10) { if (reason !== null) setError('A reason of at least 10 characters is required.'); return }
    try {
      await apiRequest(session.credentials, tenantPath(session.credentials, `/detection-tuning/requests/${item.request_id}/${verb}`), { method: 'POST', body: { reason: reason.trim() } })
      await load(); setError(''); setNotice(verb === 'approve' ? 'Approved and applied.' : 'Rejected.')
    } catch (cause) { setError(handleError(cause)) }
  }

  async function addException() {
    if (!session) return
    setError(''); setNotice('')
    try {
      await apiRequest(session.credentials, tenantPath(session.credentials, '/detection-tuning/exceptions'), { method: 'POST',
        body: { ...draft, value: draft.value.trim(), reason: draft.reason.trim(), expires_in_days: Number(draft.expires_in_days) } })
      setDraft(d => ({ ...d, value: '', reason: '' })); await load(); setNotice('Exception added.')
    } catch (cause) { setError(handleError(cause)) }
  }

  async function revoke(item: Exception) {
    if (!session) return
    const reason = window.prompt(`Revoke the exception ${item.field} ${item.match_type} ${item.value}? Reason:`)
    if (!reason || reason.trim().length < 10) return
    try {
      await apiRequest(session.credentials, tenantPath(session.credentials, `/detection-tuning/exceptions/${item.exception_id}/revoke`), { method: 'POST', body: { reason: reason.trim() } })
      await load(); setNotice('Exception revoked.')
    } catch (cause) { setError(handleError(cause)) }
  }

  if (!can('alerts:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view detection rules.</p></div>
  const title = (id: string) => id === '*' ? 'All rules' : catalog?.rules.find(r => r.rule_id === id)?.title ?? id
  const open = requests.filter(r => !r.expired)
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">DETECTION ENGINEERING</div><h1>Detection rules</h1>
      <p>Tune rules for this tenant. Every change needs a reason and is kept in the history; weakening a high or critical rule needs a second person.</p></div></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {notice && <p className="form-note" role="status">{notice}</p>}
    {open.length > 0 && <Panel title="Waiting for approval" eyebrow={`${open.length} PENDING`}>
      <div className="table-wrap"><table><thead><tr><th>Rule</th><th>Change</th><th>Reason</th><th>Requested</th><th /></tr></thead><tbody>
        {open.map(item => <tr key={item.request_id}><td>{title(item.rule_id)}</td><td>{describe(item.change)}</td><td>{item.reason}</td>
          <td>{item.requested_by} · {new Date(item.requested_at).toLocaleString()}</td>
          <td>{item.you_requested ? <span className="form-note">needs someone else</span> : manage && <span className="badge-row">
            <button className="button button-primary" onClick={() => void decide(item, 'approve')}>Approve</button>
            <button className="button button-secondary" onClick={() => void decide(item, 'reject')}>Reject</button></span>}</td></tr>)}
      </tbody></table></div></Panel>}
    <Panel title="Rules" eyebrow={catalog ? `${catalog.rules.length} RULES` : 'LOADING'}>
      <div className="table-wrap"><table><thead><tr><th>Rule</th><th>Severity</th><th>Status</th><th>Threshold / window</th><th>Suppression</th><th>Exceptions</th></tr></thead><tbody>
        {catalog?.rules.map(rule => <tr key={rule.rule_id} className="asset-row" tabIndex={0} onClick={() => setSelected(rule)} onKeyDown={k => { if (k.key === 'Enter') setSelected(rule) }}>
          <td>{rule.title}{rule.setting && <div className="form-note">tuned r{rule.setting.revision}</div>}</td>
          <td><Badge tone={tone(rule.effective.severity)}>{rule.effective.severity}</Badge>{rule.effective.severity !== rule.default_severity && <span className="form-note"> (default {rule.default_severity})</span>}</td>
          <td><Badge tone={rule.effective.enabled ? 'green' : 'neutral'}>{rule.effective.enabled ? 'enabled' : 'disabled'}</Badge></td>
          <td>{rule.behavior?.tunable ? `${rule.setting?.threshold ?? rule.behavior.threshold} in ${minutes(rule.setting?.window_seconds ?? rule.behavior.window_seconds)}` : '—'}</td>
          <td>{rule.setting?.suppress_fields?.length ? `${rule.setting.suppress_fields.join(', ')} · ${minutes(rule.setting.suppress_window_seconds)}` : '—'}</td>
          <td>{rule.active_exceptions || '—'}</td></tr>)}
      </tbody></table></div></Panel>
    <Panel title="Exceptions" eyebrow={`${exceptions.length} ACTIVE`}>
      {exceptions.length > 0 ? <div className="table-wrap"><table><thead><tr><th>Rule</th><th>Match</th><th>Reason</th><th>Expires</th><th>By</th>{manage && <th />}</tr></thead><tbody>
        {exceptions.map(item => <tr key={item.exception_id}><td>{title(item.rule_id)}</td><td className="mono-cell">{item.field} {item.match_type === 'cidr' ? 'in' : '='} {item.value}</td>
          <td>{item.reason}</td><td>{new Date(item.expires_at).toLocaleDateString()}</td><td>{item.created_by}</td>
          {manage && <td><button className="button button-secondary" onClick={() => void revoke(item)}>Revoke</button></td>}</tr>)}
      </tbody></table></div> : <p className="empty-state">No active exceptions.</p>}
      {manage && catalog && <div className="filter-bar" aria-label="New exception">
        <select aria-label="Exception rule" value={draft.rule_id} onChange={e => setDraft({ ...draft, rule_id: e.target.value, match_type: e.target.value === '*' ? 'eq' : draft.match_type })}>
          <option value="*">All rules</option>{catalog.rules.map(r => <option key={r.rule_id} value={r.rule_id}>{r.title}</option>)}</select>
        <select aria-label="Exception field" value={draft.field} onChange={e => setDraft({ ...draft, field: e.target.value })}>{catalog.tunable_fields.map(f => <option key={f}>{f}</option>)}</select>
        <select aria-label="Exception match" value={draft.match_type} onChange={e => setDraft({ ...draft, match_type: e.target.value })}>
          <option value="eq">equals</option>{draft.rule_id !== '*' && <option value="cidr">in network (CIDR)</option>}</select>
        <input aria-label="Exception value" placeholder="value, e.g. 198.51.100.7" value={draft.value} onChange={e => setDraft({ ...draft, value: e.target.value })} />
        <input aria-label="Exception reason" placeholder="reason (10+ characters)" value={draft.reason} onChange={e => setDraft({ ...draft, reason: e.target.value })} />
        <select aria-label="Exception expiry" value={draft.expires_in_days} onChange={e => setDraft({ ...draft, expires_in_days: e.target.value })}>
          {['1', '7', '30', '90'].map(d => <option key={d} value={d}>{d} days</option>)}</select>
        <button className="button button-primary" disabled={!draft.value.trim() || draft.reason.trim().length < 10} onClick={() => void addException()}>Add exception</button></div>}
    </Panel>
    {selected && catalog && <RuleEditor rule={selected} fields={catalog.tunable_fields} severities={catalog.severities}
      onClose={() => setSelected(null)} onSaved={message => { setSelected(null); void load().then(() => setNotice(message)) }} />}
  </div>
}
