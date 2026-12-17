import { useCallback, useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'

type Finding = {
  finding_id: string; asset_id: string; asset_name: string; cve_id: string; package: string
  installed_version: string; fixed_version: string; severity: string; cvss: number | null
  title: string; status: 'open' | 'fixed'; kev: boolean; last_seen: string; fixed_at: string | null
}
type AssetRisk = { asset_id: string; asset_name: string; criticality: string; risk: number; open: number; kev: number; by_severity: Record<string, number> }
type Run = { run_id: string; kind: 'scan' | 'kev_sync'; asset_id: string | null; status: 'succeeded' | 'failed'; total: number; opened: number; fixed: number; error: string | null; finished_at: string }
type Summary = { open_by_severity: Record<string, number>; open_total: number; open_kev: number; kev_catalog_size: number; recent_runs: Run[]; kev_feed: { name: string; description: string } }
type AssetOption = { id: string; name: string }

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown']
const tone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : value === 'low' ? 'blue' : 'neutral'

export function VulnerabilitiesPage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [summary, setSummary] = useState<Summary | null>(null)
  const [ranking, setRanking] = useState<AssetRisk[]>([])
  const [items, setItems] = useState<Finding[] | null>(null)
  const [total, setTotal] = useState(0)
  const [assets, setAssets] = useState<AssetOption[]>([])
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('open')
  const [kevOnly, setKevOnly] = useState(false)
  const [query, setQuery] = useState('')
  const [assetId, setAssetId] = useState('')
  const [report, setReport] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const manage = can('vulnerabilities:manage')

  const load = useCallback(async () => {
    if (!session) return
    setError('')
    try {
      const [sum, risk, list] = await Promise.all([
        apiRequest<Summary>(session.credentials, tenantPath(session.credentials, '/vulnerabilities/summary')),
        apiRequest<{ assets: AssetRisk[] }>(session.credentials, tenantPath(session.credentials, '/vulnerabilities/assets')),
        apiRequest<{ items: Finding[]; total: number }>(session.credentials, tenantPath(session.credentials, '/vulnerabilities'),
          { query: { severity: severity || undefined, status: status || undefined, kev: kevOnly ? 'true' : undefined, q: query.trim() || undefined, limit: 100 } }),
      ])
      setSummary(sum); setRanking(risk.assets); setItems(list.items); setTotal(list.total)
    } catch (cause) { setItems([]); setError(handleError(cause)) }
  }, [session, severity, status, kevOnly, query, handleError])

  useEffect(() => { void load() }, [load])
  useEffect(() => {
    if (!session || !manage) return
    apiRequest<{ assets: AssetOption[] }>(session.credentials, tenantPath(session.credentials, '/assets'), { query: { limit: 100 } })
      .then(data => { setAssets(data.assets); setAssetId(previous => previous || data.assets[0]?.id || '') })
      .catch(() => setAssets([]))
  }, [session, manage])

  async function syncKev() {
    if (!session) return
    setBusy('kev'); setError(''); setNotice('')
    try {
      const run = await apiRequest<{ status: string; stored: number; error: string | null }>(session.credentials,
        tenantPath(session.credentials, '/vulnerabilities/kev/sync'), { method: 'POST' })
      await load()
      if (run.status === 'succeeded') setNotice(`CISA KEV synced: ${run.stored} known exploited CVEs.`)
      else setError(`CISA KEV sync failed: ${run.error ?? 'unknown error'}`)
    } catch (cause) { setError(handleError(cause)) } finally { setBusy('') }
  }

  async function importScan() {
    if (!session) return
    setError(''); setNotice('')
    if (!assetId) { setError('Choose the asset this scan belongs to.'); return }
    let parsed: unknown
    try { parsed = JSON.parse(report) } catch { setError('The scan is not valid JSON. Paste the output of: trivy image --format json …'); return }
    setBusy('import')
    try {
      const result = await apiRequest<{ total: number; new: number; fixed: number; rejected: number }>(session.credentials,
        tenantPath(session.credentials, '/vulnerabilities/import'), { method: 'POST', body: { asset_id: assetId, scanner: 'trivy', report: parsed } })
      setReport('')
      await load()
      setNotice(`Scan imported: ${result.total} vulnerabilities (${result.new} new, ${result.fixed} fixed since last scan, ${result.rejected} skipped).`)
    } catch (cause) { setError(handleError(cause)) } finally { setBusy('') }
  }

  if (!can('vulnerabilities:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view vulnerabilities.</p></div>
  const lastKev = summary?.recent_runs.find(run => run.kind === 'kev_sync')
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">VULNERABILITY &amp; PATCH MANAGEMENT</div><h1>Vulnerabilities</h1>
      <p>Scanner findings per asset. CVEs on the CISA Known Exploited list are ranked first; a new scan closes what was patched.</p></div></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {notice && <p className="form-note" role="status">{notice}</p>}
    <Panel title="Open vulnerabilities" eyebrow={summary ? `${summary.open_total} OPEN · ${summary.open_kev} KNOWN EXPLOITED` : 'LOADING'}>
      <div className="badge-row">{SEVERITIES.map(level => <Badge key={level} tone={tone(level)}>{summary?.open_by_severity[level] ?? 0} {level}</Badge>)}
        <Badge tone="red">{summary?.open_kev ?? 0} known exploited</Badge></div>
      <p className="form-note">{summary?.kev_feed.name}: {summary?.kev_catalog_size ?? 0} CVEs in catalog · last sync {lastKev ? `${lastKev.status} ${new Date(lastKev.finished_at).toLocaleString()}` : 'never'}</p>
      {manage && <div className="form-actions"><button className="button button-secondary" disabled={busy !== ''} onClick={() => void syncKev()}>{busy === 'kev' ? 'Syncing…' : 'Sync CISA KEV'}</button></div>}
    </Panel>
    {manage && <Panel title="Import a scan" eyebrow="TRIVY JSON">
      <div className="filter-bar">
        <select aria-label="Asset" value={assetId} onChange={change => setAssetId(change.target.value)}>
          {assets.length === 0 && <option value="">No assets — add one on the Assets page</option>}
          {assets.map(asset => <option key={asset.id} value={asset.id}>{asset.name}</option>)}</select>
      </div>
      <label className="field">Trivy report (JSON)<textarea name="report" rows={5} value={report} onChange={change => setReport(change.target.value)} /></label>
      <div className="form-actions"><button className="button button-primary" disabled={busy !== '' || !report.trim()} onClick={() => void importScan()}>{busy === 'import' ? 'Importing…' : 'Import scan'}</button></div>
    </Panel>}
    <Panel title="Assets by risk" eyebrow={`${ranking.length} AFFECTED`}>
      {ranking.length > 0 ? <div className="table-wrap"><table><thead><tr><th>Asset</th><th>Risk</th><th>Criticality</th><th>Open</th><th>Known exploited</th><th>By severity</th></tr></thead><tbody>
        {ranking.map(asset => <tr key={asset.asset_id}><td>{asset.asset_name}</td><td><strong>{asset.risk.toFixed(1)}</strong></td><td>{asset.criticality}</td>
          <td>{asset.open}</td><td>{asset.kev > 0 ? <Badge tone="red">{asset.kev}</Badge> : '0'}</td>
          <td>{SEVERITIES.filter(level => asset.by_severity[level]).map(level => `${asset.by_severity[level]} ${level}`).join(', ')}</td></tr>)}
      </tbody></table></div> : <p className="empty-state">No open vulnerabilities. Import a scan to see risk per asset.</p>}
    </Panel>
    <Panel title="Findings" eyebrow="LIVE DATA" action={<span className="record-count">{items ? `${items.length} of ${total}` : 'Loading…'}</span>}>
      <div className="filter-bar">
        <select aria-label="Status" value={status} onChange={change => setStatus(change.target.value)}><option value="open">Open</option><option value="fixed">Fixed</option></select>
        <select aria-label="Severity" value={severity} onChange={change => setSeverity(change.target.value)}><option value="">All severities</option>{SEVERITIES.map(level => <option key={level} value={level}>{level}</option>)}</select>
        <label className="form-note"><input type="checkbox" checked={kevOnly} onChange={change => setKevOnly(change.target.checked)} /> Known exploited only</label>
        <span className="filter-search"><span>⌕</span><input aria-label="Search CVE or package" placeholder="Search CVE or package…" value={query} maxLength={200} onChange={change => setQuery(change.target.value)} /></span>
      </div>
      {items && items.length > 0 && <div className="table-wrap"><table><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Asset</th><th>Package</th><th>Fix</th><th>Status</th></tr></thead><tbody>
        {items.map(item => <tr key={item.finding_id}>
          <td className="mono-cell">{item.cve_id}{item.kev && <> <Badge tone="red">KEV</Badge></>}</td>
          <td><Badge tone={tone(item.severity)}>{item.severity}</Badge></td><td>{item.cvss ?? '—'}</td><td>{item.asset_name}</td>
          <td>{item.package} {item.installed_version}</td><td>{item.fixed_version || 'no fix yet'}</td>
          <td>{item.status === 'fixed' && item.fixed_at ? `fixed ${new Date(item.fixed_at).toLocaleDateString()}` : item.status}</td></tr>)}
      </tbody></table></div>}
      {items && items.length === 0 && !error && <p className="empty-state">No findings match.</p>}
    </Panel>
  </div>
}
