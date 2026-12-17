import { useCallback, useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'

type Indicator = {
  indicator_id: string; indicator_type: string; value: string; source: string; verdict: string
  confidence: number; tags: string[]; status: 'active' | 'revoked'; last_seen: string; expires_at: string
}
type Run = { run_id: string; feed_id: string; status: 'succeeded' | 'failed'; stored: number; rejected: number; error: string | null; finished_at: string }
type Feed = { feed_id: string; name: string; description: string; indicator_types: string[] }
type Summary = { active: { indicator_type: string; source: string; n: number }[]; recent_runs: Run[]; feeds: Feed[] }

const TYPES = ['ip', 'domain', 'url', 'sha256', 'sha1', 'md5']
const LINE = /^(ip|domain|url|sha256|sha1|md5)\s+(\S+)$/

/** "type value" per line → indicators; returns the lines that could not be read. */
export function parseIndicatorLines(text: string) {
  const indicators: { type: string; value: string }[] = []
  const invalid: string[] = []
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    const match = LINE.exec(line)
    if (match) indicators.push({ type: match[1], value: match[2] })
    else invalid.push(line)
  }
  return { indicators, invalid }
}

export function ThreatIntelligencePage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [summary, setSummary] = useState<Summary | null>(null)
  const [items, setItems] = useState<Indicator[] | null>(null)
  const [total, setTotal] = useState(0)
  const [type, setType] = useState('')
  const [status, setStatus] = useState('active')
  const [query, setQuery] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')
  const [source, setSource] = useState('analyst')
  const [importText, setImportText] = useState('')
  const [mode, setMode] = useState<'lines' | 'misp'>('lines')

  const load = useCallback(async () => {
    if (!session) return
    setError('')
    try {
      const [sum, list] = await Promise.all([
        apiRequest<Summary>(session.credentials, tenantPath(session.credentials, '/threat-intel/summary')),
        apiRequest<{ items: Indicator[]; total: number }>(session.credentials, tenantPath(session.credentials, '/threat-intel/indicators'),
          { query: { type: type || undefined, status: status || undefined, q: query.trim() || undefined, limit: 100 } }),
      ])
      setSummary(sum); setItems(list.items); setTotal(list.total)
    } catch (cause) { setItems([]); setError(handleError(cause)) }
  }, [session, type, status, query, handleError])

  useEffect(() => { void load() }, [load])

  async function sync(feed: Feed) {
    if (!session) return
    setBusy(feed.feed_id); setError(''); setNotice('')
    try {
      const run = await apiRequest<Run & { error: string | null }>(session.credentials,
        tenantPath(session.credentials, `/threat-intel/feeds/${encodeURIComponent(feed.feed_id)}/sync`), { method: 'POST' })
      if (run.status === 'succeeded') setNotice(`${feed.name}: ${run.stored} indicators stored, ${run.rejected} rejected.`)
      else setError(`${feed.name}: ${run.error ?? 'sync failed'}`)
      await load()
    } catch (cause) { setError(handleError(cause)) } finally { setBusy('') }
  }

  async function runImport() {
    if (!session) return
    setError(''); setNotice('')
    let body: Record<string, unknown>
    if (mode === 'misp') {
      try { body = { source, misp_event: JSON.parse(importText) } } catch { setError('The MISP event is not valid JSON.'); return }
    } else {
      const { indicators, invalid } = parseIndicatorLines(importText)
      if (invalid.length) { setError(`Cannot read ${invalid.length} line(s), e.g. "${invalid[0].slice(0, 60)}". Use: type value`); return }
      if (!indicators.length) { setError('Enter at least one indicator.'); return }
      body = { source, indicators }
    }
    setBusy('import')
    try {
      const result = await apiRequest<{ stored: number; rejected: number }>(session.credentials,
        tenantPath(session.credentials, '/threat-intel/indicators/import'), { method: 'POST', body })
      setNotice(`Imported ${result.stored} indicators (${result.rejected} rejected as invalid).`)
      setImportText('')
      await load()
    } catch (cause) { setError(handleError(cause)) } finally { setBusy('') }
  }

  async function revoke(item: Indicator) {
    if (!session) return
    const reason = window.prompt(`Revoke ${item.value}? Enter a reason (recorded in the audit trail):`)
    if (!reason?.trim()) return
    setBusy(item.indicator_id); setError(''); setNotice('')
    try {
      await apiRequest(session.credentials, tenantPath(session.credentials, `/threat-intel/indicators/${item.indicator_id}/revoke`),
        { method: 'POST', body: { reason: reason.trim().slice(0, 200) } })
      await load()
      setNotice(`Revoked ${item.value}. It no longer raises alerts.`)
    } catch (cause) { setError(handleError(cause)) } finally { setBusy('') }
  }

  if (!can('threat_intel:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view threat intelligence.</p></div>
  const manage = can('threat_intel:manage')
  const activeTotal = summary?.active.reduce((sum, row) => sum + row.n, 0) ?? 0
  const lastRun = (feedId: string) => summary?.recent_runs.find(run => run.feed_id === feedId)
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">THREAT INTELLIGENCE</div><h1>Indicators</h1>
      <p>Known-bad IPs, domains, URLs and file hashes. Every new event is checked against active indicators; a match raises a high-severity alert.</p></div></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {notice && <p className="form-note" role="status">{notice}</p>}
    <Panel title="Feeds" eyebrow={`${activeTotal} ACTIVE INDICATORS`}>
      <div className="table-wrap"><table><thead><tr><th>Feed</th><th>Provides</th><th>Last sync</th>{manage && <th />}</tr></thead><tbody>
        {summary?.feeds.map(feed => { const run = lastRun(feed.feed_id); return <tr key={feed.feed_id}>
          <td><strong>{feed.name}</strong><div className="form-note">{feed.description}</div></td>
          <td>{feed.indicator_types.join(', ')}</td>
          <td>{run ? <><Badge tone={run.status === 'succeeded' ? 'green' : 'red'}>{run.status}</Badge> {new Date(run.finished_at).toLocaleString()}{run.status === 'succeeded' ? ` · ${run.stored} stored` : ''}</> : 'Never'}</td>
          {manage && <td><button className="button button-secondary" disabled={busy !== ''} onClick={() => void sync(feed)}>{busy === feed.feed_id ? 'Syncing…' : 'Sync now'}</button></td>}
        </tr> })}
      </tbody></table></div>
      {summary && summary.active.length > 0 && <div className="badge-row">{summary.active.map(row =>
        <Badge key={row.indicator_type + row.source} tone="blue">{row.n} {row.indicator_type} · {row.source}</Badge>)}</div>}
    </Panel>
    {manage && <Panel title="Import indicators" eyebrow="ANALYST / MISP">
      <div className="filter-bar">
        <select aria-label="Import format" value={mode} onChange={change => setMode(change.target.value as 'lines' | 'misp')}><option value="lines">List: one "type value" per line</option><option value="misp">MISP event (JSON)</option></select>
        <label className="field">Source name<input name="source" value={source} maxLength={64} onChange={change => setSource(change.target.value)} /></label>
      </div>
      <label className="field">{mode === 'lines' ? 'Indicators (e.g. "ip 203.0.113.7")' : 'MISP event JSON'}
        <textarea name="indicators" rows={5} value={importText} onChange={change => setImportText(change.target.value)} /></label>
      <div className="form-actions"><button className="button button-primary" disabled={busy !== '' || !importText.trim()} onClick={() => void runImport()}>{busy === 'import' ? 'Importing…' : 'Import'}</button></div>
    </Panel>}
    <Panel title="Indicator list" eyebrow="LIVE DATA" action={<span className="record-count">{items ? `${items.length} of ${total}` : 'Loading…'}</span>}>
      <div className="filter-bar">
        <select aria-label="Type" value={type} onChange={change => setType(change.target.value)}><option value="">All types</option>{TYPES.map(t => <option key={t} value={t}>{t}</option>)}</select>
        <select aria-label="Status" value={status} onChange={change => setStatus(change.target.value)}><option value="active">Active</option><option value="revoked">Revoked</option><option value="">All</option></select>
        <span className="filter-search"><span>⌕</span><input aria-label="Search value" placeholder="Search value…" value={query} maxLength={200} onChange={change => setQuery(change.target.value)} /></span>
      </div>
      {items && items.length > 0 && <div className="table-wrap"><table><thead><tr><th>Type</th><th>Value</th><th>Source</th><th>Confidence</th><th>Tags</th><th>Status</th><th>Expires</th>{manage && <th />}</tr></thead><tbody>
        {items.map(item => <tr key={item.indicator_id}>
          <td>{item.indicator_type}</td><td className="mono-cell">{item.value}</td><td>{item.source}</td><td>{item.confidence}</td>
          <td>{item.tags.join(', ') || '—'}</td>
          <td><Badge tone={item.status === 'active' ? 'red' : 'neutral'}>{item.status}</Badge></td>
          <td>{new Date(item.expires_at).toLocaleDateString()}</td>
          {manage && <td>{item.status === 'active' && <button className="button button-secondary" disabled={busy !== ''} onClick={() => void revoke(item)}>Revoke</button>}</td>}
        </tr>)}
      </tbody></table></div>}
      {items && items.length === 0 && !error && <p className="empty-state">No indicators yet. Sync a feed or import a list.</p>}
    </Panel>
  </div>
}
