import { useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useAuth } from '../auth'
import { AiExplain, type Evidence } from '../components/AiExplain'
import { Panel } from '../components/Panel'

type EventRow = { event_id: string; event_time: string | null; ingested_at: string; payload: { summary?: string; outcome?: string } }
type AlertRow = { alert_id: string; severity: string; status: string; detected_at: string; rationale: { title?: string } }

export function AiAnalystPage() {
  const { session, can } = useAuth()
  const [question, setQuestion] = useState('What suspicious activity happened in the last 24 hours, and what should I check first?')
  const [evidence, setEvidence] = useState<Evidence[] | null>(null)

  useEffect(() => {
    if (!session) return
    let active = true
    async function load() {
      const items: Evidence[] = []
      const since = new Date(Date.now() - 24 * 3600_000).toISOString().replace(/\.\d{3}Z$/, 'Z')
      if (can('alerts:read')) {
        const data = await apiRequest<{ alerts: AlertRow[] }>(session!.credentials, tenantPath(session!.credentials, '/alerts'), { query: { limit: 15 } }).catch(() => ({ alerts: [] }))
        data.alerts.filter(alert => alert.status !== 'resolved').forEach(alert => items.push({ evidence_id: `alert-${alert.alert_id}`.slice(0, 120), observed_at: alert.detected_at,
          observation: `Alert "${alert.rationale.title ?? 'alert'}" severity ${alert.severity}, status ${alert.status}` }))
      }
      if (can('events:read')) {
        const data = await apiRequest<{ events: EventRow[] }>(session!.credentials, tenantPath(session!.credentials, '/events'), { query: { since, limit: 25 } }).catch(() => ({ events: [] }))
        data.events.forEach(event => items.push({ evidence_id: `event-${event.event_id}`.slice(0, 120), observed_at: event.event_time ?? event.ingested_at,
          observation: `${event.payload.summary ?? 'event'} (outcome ${event.payload.outcome ?? 'unknown'})` }))
      }
      if (active) setEvidence(items.slice(0, 40))
    }
    void load()
    return () => { active = false }
  }, [session, can])

  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">AI ANALYST</div><h1>Ask about your security data</h1>
      <p>A local model reads only the evidence listed below and gives advice with confidence and uncertainty. It cannot take any action.</p></div></div>
    <Panel title="Question" eyebrow="EVIDENCE-GROUNDED">
      <textarea aria-label="Question" className="query-input" rows={3} value={question} maxLength={2000} onChange={change => setQuestion(change.target.value)} />
      {evidence === null ? <p>Loading evidence…</p> : evidence.length === 0
        ? <p className="empty-state">No recent events or open alerts to analyze.</p>
        : <AiExplain evidence={evidence} prompt={question} label="Ask AI" />}
    </Panel>
    <Panel title="Evidence sent to the model" eyebrow={`${evidence?.length ?? 0} ITEMS`}>
      <div className="table-wrap"><table><thead><tr><th>ID</th><th>Time</th><th>Observation</th></tr></thead><tbody>
        {(evidence ?? []).map(item => <tr key={item.evidence_id}><td>{item.evidence_id.slice(0, 18)}…</td><td>{new Date(item.observed_at).toLocaleString()}</td><td>{item.observation}</td></tr>)}
      </tbody></table></div>
    </Panel>
    <Panel title="Enable the local model (operator)" eyebrow="SETUP">
      <p className="form-note">Install Ollama, pull a small model (for example qwen2.5:3b), then add SENTINEL_AI_MODEL_ROUTES and SENTINEL_AI_TENANT_MODELS to the service settings. See docs/ai/LOCAL_MODEL.md.</p>
    </Panel>
  </div>
}
