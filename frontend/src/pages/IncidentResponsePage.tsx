import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { apiRequest, tenantPath, type Credentials } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'
import { AiExplain, type Evidence } from '../components/AiExplain'

export type InvestigationCase = { case_id: string; title: string; status: 'draft' | 'open' | 'closed' | 'cancelled'; revision: number; created_by: string; created_at: string; updated_at: string }
type CaseAlertLink = { alert_id: string; linked_by: string; linked_at: string }
type AlertSummary = { alert_id: string; severity: string; status: string; rationale: { title?: string } }
type Recommendation = { recommendation_id: string; recommendation: string; recommended_by: string; recommended_at: string; approval: { approved_by: string; approved_at: string; reason: string } | null }

const TRANSITIONS: Record<InvestigationCase['status'], { to: 'open' | 'closed' | 'cancelled'; label: string }[]> = {
  draft: [{ to: 'open', label: 'Open case' }, { to: 'cancelled', label: 'Cancel' }],
  open: [{ to: 'closed', label: 'Close case' }, { to: 'cancelled', label: 'Cancel' }],
  closed: [{ to: 'open', label: 'Reopen' }],
  cancelled: [],
}
const statusTone = (value: string) => value === 'open' ? 'red' : value === 'draft' ? 'amber' : value === 'closed' ? 'green' : 'neutral'
const severityTone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : 'blue'
const casePath = (credentials: Credentials, caseId: string, rest = '') => tenantPath(credentials, `/cases/${encodeURIComponent(caseId)}${rest}`)

/** Creates a case, links the alert and opens the case: used from the alert drawer. */
export async function openCaseFromAlert(credentials: Credentials, alertId: string, title: string) {
  const draft = await apiRequest<InvestigationCase>(credentials, tenantPath(credentials, '/cases'), { method: 'POST', body: { title } })
  await apiRequest(credentials, casePath(credentials, draft.case_id, `/alerts/${encodeURIComponent(alertId)}`), { method: 'PUT', body: { reason: 'Opened from alert triage' } })
  return apiRequest<InvestigationCase>(credentials, casePath(credentials, draft.case_id, '/transitions'), { method: 'POST', body: { status: 'open', revision: draft.revision, reason: 'Investigation started from alert' } })
}

function CaseDrawer({ item, onClose, onChanged }: { item: InvestigationCase; onClose: () => void; onChanged: () => void }) {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [alerts, setAlerts] = useState<(CaseAlertLink & { detail?: AlertSummary })[] | null>(null)
  const [recommendations, setRecommendations] = useState<Recommendation[] | null>(null)
  const [reason, setReason] = useState('')
  const [proposal, setProposal] = useState('')
  const [approvalReason, setApprovalReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    if (!session) return
    try {
      const links = can('alerts:read') ? await apiRequest<CaseAlertLink[]>(session.credentials, casePath(session.credentials, item.case_id, '/alerts')) : []
      const detailed = await Promise.all(links.map(async link => ({ ...link,
        detail: await apiRequest<AlertSummary>(session.credentials, tenantPath(session.credentials, `/alerts/${encodeURIComponent(link.alert_id)}`)).catch(() => undefined) })))
      setAlerts(detailed)
      setRecommendations(await apiRequest<Recommendation[]>(session.credentials, casePath(session.credentials, item.case_id, '/recommendations')))
    } catch (cause) { setError(handleError(cause)); setAlerts(previous => previous ?? []); setRecommendations(previous => previous ?? []) }
  }, [session, can, item.case_id, handleError])

  useEffect(() => { void load() }, [load])

  async function run(action: () => Promise<unknown>, after: () => void) {
    setBusy(true); setError('')
    try { await action(); after(); onChanged(); await load() } catch (cause) { setError(handleError(cause)) } finally { setBusy(false) }
  }
  function transition(to: 'open' | 'closed' | 'cancelled') {
    if (!session) return
    if (!reason.trim()) { setError('Enter a reason for this change.'); return }
    void run(() => apiRequest(session.credentials, casePath(session.credentials, item.case_id, '/transitions'), { method: 'POST', body: { status: to, revision: item.revision, reason: reason.trim() } }), () => setReason(''))
  }
  function recommend(event: FormEvent) {
    event.preventDefault()
    if (!session || !proposal.trim()) { setError('Describe the recommended action.'); return }
    void run(() => apiRequest(session.credentials, casePath(session.credentials, item.case_id, '/recommendations'), { method: 'POST', body: { recommendation: proposal.trim() } }), () => setProposal(''))
  }
  function approve(id: string) {
    if (!session || !approvalReason.trim()) { setError('Enter an approval reason.'); return }
    void run(() => apiRequest(session.credentials, casePath(session.credentials, item.case_id, `/recommendations/${encodeURIComponent(id)}/approval`), { method: 'POST', body: { reason: approvalReason.trim() } }), () => setApprovalReason(''))
  }

  const evidence: Evidence[] = [
    { evidence_id: 'case', observed_at: item.updated_at, observation: `Case "${item.title}" status ${item.status}, created by ${item.created_by}` },
    ...(alerts ?? []).filter(link => link.detail).map(link => ({ evidence_id: `alert-${link.alert_id}`.slice(0, 120), observed_at: link.linked_at,
      observation: `Linked alert "${link.detail?.rationale.title ?? link.alert_id}" severity ${link.detail?.severity}, status ${link.detail?.status}` })),
    ...(recommendations ?? []).map(rec => ({ evidence_id: `rec-${rec.recommendation_id}`.slice(0, 120), observed_at: rec.recommended_at,
      observation: `Recommendation by ${rec.recommended_by}: ${rec.recommendation}. ${rec.approval ? `Approved by ${rec.approval.approved_by}` : 'Not yet approved'}` })),
  ]
  return <div className="drawer-layer" role="dialog" aria-modal="true" aria-label="Case details" onClick={click => { if (click.target === click.currentTarget) onClose() }}>
    <aside className="asset-drawer">
      <header className="drawer-header"><div className="drawer-heading"><h2>{item.title}</h2><span className="drawer-id">{item.case_id}</span></div>
        <button className="drawer-close icon-button" aria-label="Close" onClick={onClose}>×</button></header>
      <div className="drawer-content">
        {error && <p className="form-error" role="alert">{error}</p>}
        <section className="drawer-section"><div className="badge-row"><Badge tone={statusTone(item.status)}>{item.status}</Badge></div>
          <dl className="fact-list"><div><dt>Created by</dt><dd>{item.created_by}</dd></div><div><dt>Created</dt><dd>{new Date(item.created_at).toLocaleString()}</dd></div>
            <div><dt>Last change</dt><dd>{new Date(item.updated_at).toLocaleString()}</dd></div><div><dt>Revision</dt><dd>{item.revision}</dd></div></dl></section>
        <section className="drawer-section"><h3>Linked alerts</h3>{alerts === null ? <p>Loading…</p> : alerts.length ? <ul className="plain-list">{alerts.map(link =>
          <li key={link.alert_id}>{link.detail ? <><Badge tone={severityTone(link.detail.severity)}>{link.detail.severity}</Badge> {link.detail.rationale.title ?? link.alert_id} ({link.detail.status})</> : link.alert_id}</li>)}</ul> : <p className="empty-state">No alerts linked.</p>}</section>
        {can('cases:transition') && TRANSITIONS[item.status].length > 0 && <section className="drawer-section"><h3>Case status</h3>
          <label className="field">Reason (recorded in the audit trail)<textarea name="case-reason" rows={2} value={reason} disabled={busy} onChange={change => setReason(change.target.value)} /></label>
          <div className="form-actions">{TRANSITIONS[item.status].map(option => <button key={option.to} className={`button ${option.to === 'cancelled' ? 'button-secondary danger' : 'button-primary'}`} disabled={busy} onClick={() => transition(option.to)}>{option.label}</button>)}</div></section>}
        <AiExplain evidence={evidence} prompt="Summarize this incident case, assess the likely impact, and list what is still unknown. Use only the evidence." label="Summarize case with AI" />
        <section className="drawer-section"><h3>Response recommendations</h3>
          {recommendations === null ? <p>Loading…</p> : recommendations.length === 0 ? <p className="empty-state">No recommendations yet.</p> : <ul className="plain-list">{recommendations.map(rec => <li key={rec.recommendation_id}>
            <strong>{rec.recommendation}</strong> — proposed by {rec.recommended_by}{' '}
            {rec.approval ? <Badge tone="green">approved by {rec.approval.approved_by}</Badge> : <Badge tone="amber">awaiting approval</Badge>}
            {!rec.approval && can('response:approve') && session?.userId !== rec.recommended_by && <div className="form-actions">
              <input aria-label="Approval reason" className="filter-search" placeholder="Approval reason" value={approvalReason} disabled={busy} onChange={change => setApprovalReason(change.target.value)} />
              <button className="button button-primary" disabled={busy} onClick={() => approve(rec.recommendation_id)}>Approve</button></div>}
            {!rec.approval && session?.userId === rec.recommended_by && <p className="form-note">A different person must approve this (two-person rule).</p>}
          </li>)}</ul>}
          {can('response:recommend') && item.status === 'open' && <form onSubmit={recommend}><label className="field">Recommend an action<textarea name="recommendation" rows={2} value={proposal} disabled={busy} onChange={change => setProposal(change.target.value)} placeholder="e.g. Block 203.0.113.66 at the firewall and reset the root password" /></label>
            <div className="form-actions"><button className="button button-secondary" type="submit" disabled={busy}>Submit recommendation</button></div></form>}
        </section>
      </div>
    </aside>
  </div>
}

export function IncidentResponsePage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [cases, setCases] = useState<InvestigationCase[] | null>(null)
  const [filter, setFilter] = useState('active')
  const [title, setTitle] = useState('')
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<InvestigationCase | null>(null)

  const load = useCallback(async () => {
    if (!session) return
    try {
      const data = await apiRequest<InvestigationCase[]>(session.credentials, tenantPath(session.credentials, '/cases'), { query: { limit: 200 } })
      setCases(data)
      setSelected(previous => previous ? data.find(item => item.case_id === previous.case_id) ?? null : null)
    } catch (cause) { setCases([]); setError(handleError(cause)) }
  }, [session, handleError])

  useEffect(() => { void load() }, [load])

  async function create(event: FormEvent) {
    event.preventDefault()
    if (!session || !title.trim()) return
    try {
      await apiRequest(session.credentials, tenantPath(session.credentials, '/cases'), { method: 'POST', body: { title: title.trim() } })
      setTitle(''); await load()
    } catch (cause) { setError(handleError(cause)) }
  }

  if (!can('cases:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view cases.</p></div>
  const shown = (cases ?? []).filter(item => filter === 'all' || (filter === 'active' ? item.status === 'draft' || item.status === 'open' : item.status === filter))
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">INCIDENT RESPONSE</div><h1>Cases</h1><p>Investigations opened from alerts. Recommended actions need approval by a second person.</p></div></div>
    {can('cases:create') && <Panel title="New case" eyebrow="CREATE"><form className="filter-bar" onSubmit={create}>
      <input className="filter-search" aria-label="Case title" placeholder="Case title" value={title} onChange={change => setTitle(change.target.value)} maxLength={200} />
      <button className="button button-primary" type="submit" disabled={!title.trim()}>Create draft</button></form></Panel>}
    <Panel title="Case list" eyebrow="LIVE DATA" action={<span className="record-count">{cases ? `${shown.length} cases` : 'Loading…'}</span>}>
      <div className="filter-bar"><select aria-label="Case status" value={filter} onChange={change => setFilter(change.target.value)}>
        <option value="active">Active (draft + open)</option><option value="open">Open</option><option value="closed">Closed</option><option value="cancelled">Cancelled</option><option value="all">All</option></select>
        <button className="button button-secondary" onClick={() => void load()}>Refresh</button></div>
      {error && <p className="form-error" role="alert">{error}</p>}
      {shown.length > 0 && <div className="table-wrap"><table><thead><tr><th>Case</th><th>Status</th><th>Created by</th><th>Last change</th></tr></thead><tbody>
        {shown.map(item => <tr key={item.case_id} className="asset-row" tabIndex={0} onClick={() => setSelected(item)} onKeyDown={key => { if (key.key === 'Enter') setSelected(item) }}>
          <td><strong>{item.title}</strong></td><td><Badge tone={statusTone(item.status)}>{item.status}</Badge></td><td>{item.created_by}</td><td>{new Date(item.updated_at).toLocaleString()}</td></tr>)}
      </tbody></table></div>}
      {cases && shown.length === 0 && !error && <p className="empty-state">No cases. Open one from an alert on the Threat Detection page.</p>}
    </Panel>
    {selected && <CaseDrawer item={selected} onClose={() => setSelected(null)} onChanged={() => void load()} />}
  </div>
}
