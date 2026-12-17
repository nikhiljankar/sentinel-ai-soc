import { useCallback, useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'

type RuleRef = { rule_id: string; title: string; severity: string; enabled: boolean; alerts: number }
type Technique = { id: string; name: string; status: 'detected' | 'covered' | 'gap'; rules: RuleRef[]; sub_techniques: string[]; ids_signature_hits: number }
type Coverage = {
  days: number
  tactics: { id: string; name: string; techniques: Technique[] }[]
  summary: { reference_techniques: number; covered: number; detected: number; rules_mapped: number; rules_total: number; additional_covered?: number }
}

const STATUS = {
  detected: { label: 'detected (fired)', tone: 'green' as const, cls: 'coverage-detected' },
  covered: { label: 'covered (rule ready)', tone: 'blue' as const, cls: 'coverage-covered' },
  gap: { label: 'gap (no rule yet)', tone: 'neutral' as const, cls: 'coverage-gap' },
}
const severityTone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : value === 'low' ? 'blue' : 'neutral'

/** MITRE ATT&CK coverage: which attacker techniques SENTINEL detects, which rules cover them, and the gaps. */
export function CoveragePage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [days, setDays] = useState(30)
  const [data, setData] = useState<Coverage | null>(null)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<Technique | null>(null)

  const load = useCallback(async () => {
    if (!session) return
    setError('')
    try { setData(await apiRequest<Coverage>(session.credentials, tenantPath(session.credentials, '/detection-coverage'), { query: { days } })) }
    catch (cause) { setData(null); setError(handleError(cause)) }
  }, [session, days, handleError])
  useEffect(() => { void load() }, [load])

  if (!can('alerts:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view detection coverage.</p></div>
  const pct = data ? Math.round(100 * data.summary.covered / data.summary.reference_techniques) : 0
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">DETECTION ENGINEERING · MITRE ATT&amp;CK</div><h1>ATT&amp;CK coverage</h1>
      <p>Attacker techniques (MITRE ATT&amp;CK Enterprise) by tactic: which ones SENTINEL detects, which rules cover them, whether they fired, and where the gaps are.</p></div>
      <div className="filter-bar" style={{ border: 0, padding: 0 }}><select aria-label="Period" value={days} onChange={change => setDays(Number(change.target.value))}>
        {[7, 30, 90].map(value => <option key={value} value={value}>Alerts in the last {value} days</option>)}</select></div></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {!data ? !error && <p>Loading…</p> : <>
      <div className="metrics-grid" aria-label="Coverage summary">
        {[['Techniques covered', `${data.summary.covered} / ${data.summary.reference_techniques}`, `${pct}% of the core set${data.summary.additional_covered ? ` · +${data.summary.additional_covered} more techniques` : ''}`],
          ['Detected (fired)', String(data.summary.detected), `alerts or signatures in ${data.days} days`],
          ['Rules mapped to ATT&CK', `${data.summary.rules_mapped} / ${data.summary.rules_total}`, 'the rest are data-quality or per-signature'],
          ['Gaps in the core set', String(data.summary.reference_techniques - data.summary.covered), 'candidates for new rules']].map(([label, value, detail]) =>
          <div className="metric-card" key={label}><div className="metric-top"><span>{label}</span></div><div className="metric-value">{value}</div>
            <div className="metric-bottom"><span className="metric-detail">{detail}</span></div></div>)}
      </div>
      <div className="badge-row" style={{ marginBottom: 12 }}>{Object.values(STATUS).map(s => <Badge key={s.label} tone={s.tone}>{s.label}</Badge>)}</div>
      <div className="coverage-matrix" role="table" aria-label="ATT&CK matrix">
        {data.tactics.map(tactic => <div className="coverage-column" role="rowgroup" key={tactic.id}>
          <div className="coverage-tactic" role="columnheader"><strong>{tactic.name}</strong><small>{tactic.id}</small></div>
          {tactic.techniques.map(technique => <button key={tactic.id + technique.id} role="cell"
            className={`coverage-cell ${STATUS[technique.status].cls} ${selected?.id === technique.id ? 'coverage-selected' : ''}`}
            title={`${technique.id} ${technique.name}: ${STATUS[technique.status].label}`} onClick={() => setSelected(technique)}>
            <span className="coverage-id">{technique.id}</span><span>{technique.name}</span>
            {technique.rules.length > 0 && <small>{technique.rules.length} rule{technique.rules.length > 1 ? 's' : ''}</small>}</button>)}
        </div>)}
      </div>
      {selected && <Panel title={`${selected.id} ${selected.name}`} eyebrow={STATUS[selected.status].label.toUpperCase()}
        action={<a className="text-button" href={`https://attack.mitre.org/techniques/${selected.id}/`} target="_blank" rel="noreferrer noopener">ATT&amp;CK page ↗</a>}>
        {selected.sub_techniques.length > 0 && <p className="form-note">Sub-techniques mapped: {selected.sub_techniques.join(', ')}</p>}
        {selected.ids_signature_hits > 0 && <p className="form-note">Seen {selected.ids_signature_hits}× in network-signature alerts (Suricata rule metadata).</p>}
        {selected.rules.length ? <div className="table-wrap"><table><thead><tr><th>Rule</th><th>Severity</th><th>Alerts ({data.days} d)</th></tr></thead><tbody>
          {selected.rules.map(rule => <tr key={rule.rule_id}><td>{rule.title}{!rule.enabled && <> <Badge tone="neutral">disabled</Badge></>}</td>
            <td><Badge tone={severityTone(rule.severity)}>{rule.severity}</Badge></td><td>{rule.alerts}</td></tr>)}</tbody></table></div>
          : <p className="form-note">No SENTINEL rule detects this technique yet: a candidate for new detection content (for example from the Sigma community rules).</p>}
      </Panel>}
    </>}
  </div>
}
