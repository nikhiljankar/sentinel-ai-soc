import { useCallback, useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'

type Top = { value: string; count: number }
type Overview = {
  hours: number; events: number; truncated: boolean
  activity: Record<string, number>
  top_signatures: Top[]; top_attackers: Top[]; top_domains: Top[]; top_tls_sites: Top[]
  scans: { event_id: string; time: string; source: string; kind: string; ports: number; hosts: number; answered: string | null }[]
  beacons: { event_id: string; time: string; source: string; destination: string; port: number; interval_seconds: number; connections: number }[]
  admin_connections: { source: string; destination: string; service: string; count: number }[]
  alerts: null | { rule_id: string; severity: string; count: number; open: number }[]
}

const RANGES: [string, number][] = [['Last hour', 1], ['Last 24 hours', 24], ['Last 7 days', 168]]
const RULE_TITLES: Record<string, string> = {
  drl_sentinel_net_ids_high: 'Network attack signature (severe)', drl_sentinel_net_ids_medium: 'Network attack signature',
  drl_sentinel_net_ids_low: 'Network signature (informational)', drl_sentinel_net_port_scan: 'Port scan or host sweep',
  drl_sentinel_net_beaconing: 'Possible beaconing', drl_sentinel_net_lateral_admin_fanout: 'Admin connections to many machines',
}
const tone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : value === 'low' ? 'blue' : 'neutral'
const time = (value: string) => new Date(value).toLocaleString()

function TopList({ items, empty, mono = true }: { items: Top[]; empty: string; mono?: boolean }) {
  if (!items.length) return <p className="form-note">{empty}</p>
  return <div className="table-wrap"><table><tbody>{items.map(item =>
    <tr key={item.value}><td className={mono ? 'mono-cell' : undefined}>{item.value}</td><td style={{ textAlign: 'right' }}>{item.count}</td></tr>)}</tbody></table></div>
}

/** Network Security: what the network sensor (Suricata) saw - signatures, scans, lateral movement, beaconing, DNS, TLS. */
export function NetworkPage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [hours, setHours] = useState(24)
  const [data, setData] = useState<Overview | null>(null)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    if (!session) return
    setError('')
    try {
      setData(await apiRequest<Overview>(session.credentials, tenantPath(session.credentials, '/network/overview'), { query: { hours } }))
    } catch (cause) { setData(null); setError(handleError(cause)) }
  }, [session, hours, handleError])
  useEffect(() => { void load() }, [load])

  if (!can('events:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view network events.</p></div>
  const count = (kind: string) => data?.activity[kind] ?? 0
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">NETWORK SECURITY</div><h1>Network</h1>
      <p>What the network sensor saw: attack signatures, scans, admin connections between your machines, regular call-home traffic, domains and encrypted sites.</p></div>
      <div className="filter-bar" style={{ border: 0, padding: 0 }}>
        <select aria-label="Time range" value={hours} onChange={change => setHours(Number(change.target.value))}>
          {RANGES.map(([label, value]) => <option key={value} value={value}>{label}</option>)}</select>
        <button className="button button-secondary" onClick={() => void load()}>Refresh</button></div></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {!data ? !error && <p>Loading…</p> : <>
      <div className="metrics-grid" aria-label="Network activity">
        {[['Signature alerts', count('ids_alert'), 'tone-amber', '◎'], ['Scans', count('port_scan'), 'tone-purple', '⌖'],
          ['Admin connections', count('admin_connection'), 'tone-blue', '⇄'], ['Possible beacons', count('beacon_suspected'), 'tone-amber', '◷']].map(([label, value, cls, icon]) =>
          <div className="metric-card" key={label as string}><div className="metric-top"><span>{label}</span><span className={`metric-icon ${cls}`}>{icon}</span></div>
            <div className="metric-value">{value}</div>
            <div className="metric-bottom"><span className="metric-detail">{data.events} sensor events{data.truncated ? ' (most recent only)' : ''}</span></div></div>)}
      </div>
      {data.events === 0 && <p className="form-note">No network-sensor events in this period. The sensor is set up with tools/ops/suricata_setup.sh.</p>}
      {data.alerts && <div style={{ marginTop: 14 }} />}
      {data.alerts && <Panel title="Network alerts" eyebrow="BY RULE">
        {data.alerts.length ? <div className="table-wrap"><table><thead><tr><th>Rule</th><th>Severity</th><th>Alerts</th><th>Open</th></tr></thead><tbody>
          {data.alerts.map(alert => <tr key={alert.rule_id + alert.severity}><td>{RULE_TITLES[alert.rule_id] ?? alert.rule_id}</td>
            <td><Badge tone={tone(alert.severity)}>{alert.severity}</Badge></td><td>{alert.count}</td><td>{alert.open}</td></tr>)}</tbody></table></div>
          : <p className="form-note">No network alerts in this period.</p>}</Panel>}
      <div className="dashboard-grid" style={{ marginTop: 14 }}>
        <Panel title="Top attack signatures" eyebrow="IDS"><TopList items={data.top_signatures} empty="No signature matched." mono={false} /></Panel>
        <Panel title="Source addresses in signature alerts" eyebrow="ATTACKER, OR A VICTIM ANSWERING"><TopList items={data.top_attackers} empty="None." /></Panel>
      </div>
      <div style={{ marginTop: 14 }} />
      <Panel title="Scans" eyebrow="RECONNAISSANCE · T1046" className="activity-panel">
        {data.scans.length ? <div className="table-wrap"><table><thead><tr><th>Time</th><th>Source</th><th>Kind</th><th>Ports</th><th>Hosts</th><th>Answered</th></tr></thead><tbody>
          {data.scans.map(scan => <tr key={scan.event_id}><td>{time(scan.time)}</td><td className="mono-cell">{scan.source}</td><td>{scan.kind}</td>
            <td>{scan.ports}</td><td>{scan.hosts}</td><td className="mono-cell">{scan.answered ?? '—'}</td></tr>)}</tbody></table></div>
          : <p className="form-note">No scans seen.</p>}</Panel>
      <div className="dashboard-grid" style={{ marginTop: 14 }}>
        <Panel title="Admin connections between internal machines" eyebrow="LATERAL MOVEMENT · T1021">
          {data.admin_connections.length ? <div className="table-wrap"><table><thead><tr><th>From</th><th>To</th><th>Service</th><th>Sessions</th></tr></thead><tbody>
            {data.admin_connections.map(item => <tr key={item.source + item.destination + item.service}><td className="mono-cell">{item.source}</td>
              <td className="mono-cell">{item.destination}</td><td><Badge tone="amber">{item.service}</Badge></td><td>{item.count}</td></tr>)}</tbody></table></div>
            : <p className="form-note">None seen.</p>}</Panel>
        <Panel title="Possible beaconing" eyebrow="COMMAND AND CONTROL · T1071">
          {data.beacons.length ? <div className="table-wrap"><table><thead><tr><th>Machine</th><th>Calls</th><th>Every</th></tr></thead><tbody>
            {data.beacons.map(item => <tr key={item.event_id}><td className="mono-cell">{item.source}</td><td className="mono-cell">{item.destination}:{item.port}</td>
              <td>{item.interval_seconds}s ×{item.connections}</td></tr>)}</tbody></table></div>
            : <p className="form-note">No regular call-home traffic.</p>}</Panel>
      </div>
      <div className="dashboard-grid" style={{ marginTop: 14 }}>
        <Panel title="Most looked-up domains" eyebrow="DNS"><TopList items={data.top_domains} empty="No DNS lookups seen." /></Panel>
        <Panel title="Encrypted sites" eyebrow="TLS SERVER NAMES"><TopList items={data.top_tls_sites} empty="No TLS connections seen." /></Panel>
      </div>
    </>}
  </div>
}
