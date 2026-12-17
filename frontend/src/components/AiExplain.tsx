import { useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from './Badge'

export type Evidence = { evidence_id: string; observed_at: string; observation: string }
type Model = { model_id: string; provider: string; available: boolean }
type Claim = { statement: string; evidence_ids: string[]; confidence: number; uncertainty: string }
type Analysis = { model: string; provider: string; result: { summary: string; summary_evidence_ids: string[]; summary_confidence: number; summary_uncertainty: string; claims: Claim[]; limitations: string[] } }

const percent = (value: number) => `${Math.round(value * 100)}%`

/** Sends only the supplied evidence to the tenant-approved model and shows advice, never actions. */
export function AiExplain({ evidence, prompt, label = 'Explain with AI' }: { evidence: Evidence[]; prompt: string; label?: string }) {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [models, setModels] = useState<Model[] | null>(null)
  const [analysis, setAnalysis] = useState<Analysis | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!session || !can('assets:read')) return
    let active = true
    apiRequest<{ models: Model[] }>(session.credentials, tenantPath(session.credentials, '/ai/models'))
      .then(data => { if (active) setModels(data.models.filter(model => model.available)) })
      .catch(() => { if (active) setModels([]) })
    return () => { active = false }
  }, [session, can])

  async function explain() {
    if (!session || !models?.length) return
    setBusy(true); setError(''); setAnalysis(null)
    try {
      const body = { model_id: models[0].model_id, prompt, evidence: evidence.slice(0, 40) }
      setAnalysis(await apiRequest<Analysis>(session.credentials, tenantPath(session.credentials, '/ai/analyze'), { method: 'POST', body }))
    } catch (cause) { setError(handleError(cause)) } finally { setBusy(false) }
  }

  if (!can('assets:read')) return null
  return <section className="drawer-section ai-panel">
    <h3>AI Analyst <Badge tone="blue">advice only</Badge></h3>
    {models === null && <p>Checking AI availability…</p>}
    {models && models.length === 0 && <p className="form-note">No AI model is enabled for this tenant. An operator can enable a local model (see the AI Analyst page).</p>}
    {models && models.length > 0 && <div className="form-actions"><button className="button button-secondary" disabled={busy || evidence.length === 0} onClick={() => void explain()}>
      {busy ? 'Analyzing… (a local model can take a few minutes)' : label}</button>
      <span className="form-note">Model: {models[0].model_id} ({models[0].provider}) · uses only the {Math.min(evidence.length, 40)} evidence items shown</span></div>}
    {error && <p className="form-error" role="alert">{error}</p>}
    {analysis && <div className="ai-result" aria-label="AI analysis">
      <p><strong>{analysis.result.summary}</strong></p>
      <p className="form-note">Confidence {percent(analysis.result.summary_confidence)} · {analysis.result.summary_uncertainty} · evidence: {analysis.result.summary_evidence_ids.join(', ')}</p>
      {analysis.result.claims.length > 0 && <ul className="plain-list">{analysis.result.claims.map((claim, index) =>
        <li key={index}>{claim.statement} <span className="form-note">({percent(claim.confidence)}; {claim.uncertainty}; evidence {claim.evidence_ids.join(', ')})</span></li>)}</ul>}
      {analysis.result.limitations.length > 0 && <p className="form-note">Limitations: {analysis.result.limitations.join(' · ')}</p>}
      <p className="form-note">AI-generated inference from the listed evidence. Verify before acting; a person makes every decision.</p>
    </div>}
  </section>
}
