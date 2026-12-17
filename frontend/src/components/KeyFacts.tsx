import { useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from './Badge'

type Geo = { country_code?: string; country?: string; region?: string; city?: string; asn?: number; as_organization?: string; attribution: string }
type Asset = { id: string; name: string; asset_type: string; criticality: string; environment: string | null; owner_team: string | null }
type Context = {
  who: null | { user: string | null; user_id: string | null; privileged_account: boolean; account_unknown: boolean | null
    seen_before_24h: boolean | null; idp_roles: { role: string; privileged: boolean }[] }
  source: null | { ip: string; scope: string | null; port?: number | null; workstation?: string | null; new_source: boolean; first_seen: string | null
    last_24h: { events: number; failures: number; successes: number; distinct_users: number }
    geo?: Geo | null; asset?: Asset | null; threat_intel?: { value: string; source: string; confidence: number; verdict: string }[] }
  destination: null | { ip: string | null; port: number | null; scope: string | null; geo?: Geo | null }
  host: null | { name: string; role?: string; asset?: Asset | null; vulnerabilities?: { open: number; known_exploited: number; critical_or_high: number } }
  how: { category?: string; activity?: string; outcome?: string; method: string | null; failure_reason: string | null; product: string; elevated?: boolean | null }
  process?: null | { name: string | null; executable: string | null; command_line: string | null; pid?: number | null
    working_directory: string | null; user: string | null; effective_user: string | null; ran_as_other_user: boolean | null
    from_temp_folder: boolean | null; file?: string | null; integrity?: string | null; sha256?: string | null
    decoded_command?: null | { text: string; truncated: boolean; encoding: string; warnings: string[] }
    parent: null | { name: string | null; pid?: number | null; executable: string | null; command_line: string | null } }
  network?: null | { transport: string | null; protocol: string | null; sensor: string | null; dns: string | null; service?: string | null
    beacon?: null | { interval_seconds: number; jitter_percent: number; connections: number }
    ids: null | { signature: string; signature_id?: number | null; category: string | null; severity?: number | null; action: string | null
      mitre_technique: string | null; mitre_technique_name: string | null; mitre_tactic: string | null }
    http: null | { method: string | null; url: string | null; status?: number | null; user_agent: string | null }
    tls: null | { server_name: string | null; version: string | null }
    scan: null | { kind: string | null; ports?: number | null; hosts?: number | null; targets: string | null; answered: string | null; sample_ports: string | null; seconds?: number | null } }
  timeline: { event_id: string; time: string; summary?: string; outcome?: string; user: string | null; ip: string | null; this_event: boolean }[]
  related_alerts: null | { alert_id: string; title: string | null; rule_id: string; severity: string; status: string; same_event: boolean }[]
}

const scopeTone = (scope: string | null) => scope === 'public' ? 'red' : scope === 'private' || scope === 'loopback' ? 'blue' : 'neutral'
const criticalityTone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : 'neutral'
const severityTone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : value === 'low' ? 'blue' : 'neutral'
const place = (geo: Geo) => [[geo.city, geo.region, geo.country].filter(Boolean).join(', '), geo.asn ? `AS${geo.asn} ${geo.as_organization ?? ''}`.trim() : ''].filter(Boolean).join(' · ')
const time = (value: string | null) => value ? new Date(value).toLocaleString() : '—'

function AssetLine({ asset }: { asset: Asset }) {
  return <>{asset.name} <Badge tone={criticalityTone(asset.criticality)}>{asset.criticality}</Badge>
    {asset.environment ? ` · ${asset.environment}` : ''}{asset.owner_team ? ` · ${asset.owner_team}` : ''}</>
}

/** Key facts for an alert or event: who, from where, which machine, how, what else happened. */
export function KeyFacts({ alertId, eventId }: { alertId?: string; eventId?: string }) {
  const { session } = useAuth()
  const handleError = useApiErrorHandler()
  const [facts, setFacts] = useState<Context | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!session || (!alertId && !eventId)) return
    let active = true
    setFacts(null); setError('')
    const path = alertId ? `/context/alerts/${encodeURIComponent(alertId)}` : `/context/events/${encodeURIComponent(eventId ?? '')}`
    apiRequest<Context>(session.credentials, tenantPath(session.credentials, path))
      .then(data => { if (active) setFacts(data) })
      .catch(cause => { if (active) setError(handleError(cause)) })
    return () => { active = false }
  }, [session, alertId, eventId, handleError])

  if (error) return <section className="drawer-section"><h3>Key facts</h3><p className="form-error" role="alert">{error}</p></section>
  if (!facts) return <section className="drawer-section"><h3>Key facts</h3><p>Loading…</p></section>
  const { who, source, destination, host, how, process, network } = facts
  const order = ['critical', 'high', 'medium', 'low']
  const groups = new Map<string, { rule_id: string; title: string; severity: string; count: number; open: number; includesThis: boolean }>()
  let infoCount = 0
  for (const alert of facts.related_alerts ?? []) {
    if (alert.severity === 'info') { infoCount += 1; continue }
    const group = groups.get(alert.rule_id) ?? { rule_id: alert.rule_id, title: alert.title ?? alert.rule_id, severity: alert.severity, count: 0, open: 0, includesThis: false }
    group.count += 1
    if (alert.status !== 'resolved') group.open += 1
    group.includesThis ||= alert.same_event
    groups.set(alert.rule_id, group)
  }
  const grouped = [...groups.values()].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity) || b.count - a.count)
  return <section className="drawer-section" aria-label="Key facts"><h3>Key facts</h3>
    <dl className="fact-list">
      {who && <div><dt>Who</dt><dd>{who.user ?? who.user_id}
        {' '}{who.privileged_account && <Badge tone="red">privileged</Badge>}
        {who.account_unknown && <Badge tone="amber">account does not exist</Badge>}
        {who.seen_before_24h === false && <Badge tone="amber">first seen</Badge>}
        {who.idp_roles.length > 0 && <div className="form-note">Roles: {who.idp_roles.map(r => r.role + (r.privileged ? ' (admin)' : '')).join(', ')}</div>}</dd></div>}
      {source && <div><dt>From</dt><dd><span className="mono-cell">{source.ip}{source.port ? `:${source.port}` : ''}</span>
        {' '}<Badge tone={scopeTone(source.scope)}>{source.scope ?? 'unknown'}</Badge>
        {source.new_source && <> <Badge tone="amber">new source</Badge></>}
        {source.workstation && <div className="form-note">Computer name: <span className="mono-cell">{source.workstation}</span></div>}
        {source.threat_intel?.map(hit => <span key={hit.value}> <Badge tone="red">threat intel: {hit.source} {hit.confidence}%</Badge></span>)}
        {source.geo && <div className="form-note">Location: {place(source.geo)}</div>}
        <div className="form-note">Last 24 h: {source.last_24h.events} events · {source.last_24h.failures} failed · {source.last_24h.successes} succeeded · {source.last_24h.distinct_users} users · first seen {time(source.first_seen)}</div>
        {source.asset && <div className="form-note">Known asset: <AssetLine asset={source.asset} /></div>}</dd></div>}
      {destination && <div><dt>To</dt><dd><span className="mono-cell">{destination.ip ?? '—'}{destination.port ? `:${destination.port}` : ''}</span>
        {destination.scope && <> <Badge tone={scopeTone(destination.scope)}>{destination.scope}</Badge></>}
        {destination.geo && <div className="form-note">Location: {place(destination.geo)}</div>}</dd></div>}
      {host && <div><dt>{host.role === 'target' ? 'Target machine' : 'Machine'}</dt><dd>{host.name}
        {host.asset ? <div className="form-note">Asset: <AssetLine asset={host.asset} /></div> : host.asset === null && <div className="form-note">Not in the asset inventory</div>}
        {host.vulnerabilities && host.vulnerabilities.open > 0 && <div className="form-note">{host.vulnerabilities.open} open vulnerabilities
          {host.vulnerabilities.critical_or_high > 0 && <> · <Badge tone="red">{host.vulnerabilities.critical_or_high} critical/high</Badge></>}
          {host.vulnerabilities.known_exploited > 0 && <> · <Badge tone="red">{host.vulnerabilities.known_exploited} known exploited</Badge></>}</div>}</dd></div>}
      {process && <div><dt>Program</dt><dd><span className="mono-cell">{process.command_line ?? process.executable ?? process.name}</span>
        {process.from_temp_folder && <> <Badge tone="red">runs from a temporary folder</Badge></>}
        {process.ran_as_other_user && <> <Badge tone="amber">as {process.effective_user}</Badge></>}
        {(process.integrity === 'high' || process.integrity === 'system') && <> <Badge tone="amber">elevated ({process.integrity})</Badge></>}
        {process.executable && <div className="form-note">File: <span className="mono-cell">{process.executable}</span>{process.pid ? ` · pid ${process.pid}` : ''}</div>}
        {process.parent && <div className="form-note">Started by: <span className="mono-cell">{process.parent.command_line ?? process.parent.name}</span>{process.parent.pid ? ` (pid ${process.parent.pid})` : ''}</div>}
        {process.decoded_command && <div className="form-note">Decoded command <span className="form-note">({process.decoded_command.encoding}; decoded as text, never run)</span>
          {process.decoded_command.warnings.map(warning => <span key={warning}> <Badge tone="red">{warning}</Badge></span>)}
          <pre className="decoded-command" aria-label="Decoded command">{process.decoded_command.text}{process.decoded_command.truncated ? ' …' : ''}</pre></div>}
        {process.sha256 && <div className="form-note">SHA-256: <span className="mono-cell">{process.sha256}</span></div>}
        {process.working_directory && <div className="form-note">Folder: <span className="mono-cell">{process.working_directory}</span></div>}
        {process.file && <div className="form-note">Changed file: <span className="mono-cell">{process.file}</span></div>}</dd></div>}
      {network && <div><dt>Network</dt><dd>
        {[network.protocol, network.transport].filter(Boolean).join(' over ').toUpperCase() || 'network'}{network.sensor ? <span className="form-note"> · seen by sensor {network.sensor}</span> : null}
        {network.ids && <div className="form-note">Signature: <strong>{network.ids.signature}</strong>{network.ids.signature_id ? ` (SID ${network.ids.signature_id})` : ''}
          {network.ids.category && <> · {network.ids.category}</>}
          {network.ids.mitre_technique && <> <Badge tone="blue">MITRE {network.ids.mitre_technique}{network.ids.mitre_technique_name ? ' ' + network.ids.mitre_technique_name.replace(/_/g, ' ') : ''}</Badge></>}
          {network.ids.action === 'blocked' && <> <Badge tone="green">blocked</Badge></>}</div>}
        {network.scan && <div className="form-note"><Badge tone="amber">{network.scan.kind}</Badge> {network.scan.ports} ports on {network.scan.hosts} host(s) in {network.scan.seconds}s
          {network.scan.targets && <div>Targets: <span className="mono-cell">{network.scan.targets}</span></div>}
          {network.scan.answered ? <div>Answered (open) ports: <span className="mono-cell">{network.scan.answered}</span></div> : <div>No port answered</div>}</div>}
        {network.service && <div className="form-note">Admin service: <Badge tone="amber">{network.service}</Badge> between internal machines</div>}
        {network.beacon && <div className="form-note"><Badge tone="amber">regular call-home</Badge> every {network.beacon.interval_seconds}s (±{network.beacon.jitter_percent}%), {network.beacon.connections} times</div>}
        {network.dns && <div className="form-note">Domain looked up: <span className="mono-cell">{network.dns}</span></div>}
        {network.http?.url && <div className="form-note">Web request: <span className="mono-cell">{[network.http.method, network.http.url].filter(Boolean).join(' ')}</span>{network.http.status ? ` → ${network.http.status}` : ''}</div>}
        {network.http?.user_agent && <div className="form-note">User agent: <span className="mono-cell">{network.http.user_agent}</span></div>}
        {network.tls && <div className="form-note">Encrypted connection to <span className="mono-cell">{network.tls.server_name ?? 'unnamed server'}</span>{network.tls.version ? ` (${network.tls.version})` : ''}</div>}</dd></div>}
      <div><dt>How</dt><dd>{[how.activity, how.method && `via ${how.method}`].filter(Boolean).join(' ')}
        {how.elevated && <> <Badge tone="amber">administrator rights</Badge></>}
        {' '}{how.outcome && <Badge tone={how.outcome === 'failure' ? 'red' : how.outcome === 'success' ? 'green' : 'neutral'}>{how.outcome}</Badge>}
        {how.failure_reason && <div className="form-note">Reason: {how.failure_reason}</div>}</dd></div>
    </dl>
    {grouped.length > 0 && <><h3>Related alerts (24 h)</h3><ul className="plain-list">
      {grouped.map(group => <li key={group.rule_id}><Badge tone={severityTone(group.severity)}>{group.severity}</Badge> {group.title}
        {group.count > 1 ? ` ×${group.count}` : ''}{group.open ? ` · ${group.open} open` : ''}{group.includesThis ? ' · includes this event' : ''}</li>)}
      {infoCount > 0 && <li className="form-note">+ {infoCount} informational alerts</li>}</ul></>}
    {facts.timeline.length > 0 && <><h3>Timeline (±15 min, same user, IP or machine)</h3><ul className="plain-list">
      {facts.timeline.map(item => <li key={item.event_id}>{item.this_event ? <strong>{time(item.time)} · {item.summary}</strong> : <>{time(item.time)} · {item.summary}</>}
        {item.outcome === 'failure' && <> <Badge tone="red">failed</Badge></>}</li>)}</ul></>}
    {(source?.geo || destination?.geo) && <p className="form-note">{(source?.geo ?? destination?.geo)?.attribution}</p>}
  </section>
}
