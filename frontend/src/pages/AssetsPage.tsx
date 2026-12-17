import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'
import type { Asset } from '../types'

const TYPES = ['server', 'endpoint', 'laptop', 'desktop', 'network_device', 'application', 'database', 'cloud_resource', 'cloud_instance', 'identity', 'software', 'ot_ics', 'other']
const LIFECYCLE = ['discovered', 'active', 'inactive', 'under_maintenance', 'decommissioned']
const NEXT_STATES: Record<string, string[]> = {
  discovered: ['active', 'inactive'], active: ['inactive', 'under_maintenance'],
  inactive: ['active', 'under_maintenance'], under_maintenance: ['active', 'inactive'], decommissioned: [],
}
const CRITICALITY = ['unknown', 'low', 'medium', 'high', 'critical']
const label = (value: string) => value.replace(/_/g, ' ')
const tone = (value: string) => value === 'critical' || value === 'high' ? 'red' : value === 'medium' ? 'amber' : value === 'low' ? 'green' : 'neutral'

type Draft = { name: string; asset_type: string; criticality: string; environment: string; hostname: string; operating_system: string; owner_team: string; description: string; tags: string }
const emptyDraft: Draft = { name: '', asset_type: 'server', criticality: 'unknown', environment: '', hostname: '', operating_system: '', owner_team: '', description: '', tags: '' }

function payloadFrom(draft: Draft, includeType: boolean) {
  const optional = (value: string) => value.trim() || null
  const body: Record<string, unknown> = {
    name: draft.name.trim(), criticality: draft.criticality, environment: optional(draft.environment),
    hostname: optional(draft.hostname), operating_system: optional(draft.operating_system),
    owner_team: optional(draft.owner_team), description: optional(draft.description),
    tags: draft.tags.split(',').map(tag => tag.trim()).filter(Boolean),
  }
  if (includeType) body.asset_type = draft.asset_type
  return body
}

function AssetForm({ draft, setDraft, showType, busy }: { draft: Draft; setDraft: (draft: Draft) => void; showType: boolean; busy: boolean }) {
  const field = (key: keyof Draft, text: string, extra: Record<string, unknown> = {}) =>
    <label className="field">{text}<input name={key} value={draft[key]} disabled={busy} onChange={event => setDraft({ ...draft, [key]: event.target.value })} {...extra} /></label>
  return <div className="form-grid two-columns">
    {field('name', 'Name', { required: true, minLength: 2, maxLength: 200 })}
    {showType && <label className="field">Type<select name="asset_type" value={draft.asset_type} disabled={busy} onChange={event => setDraft({ ...draft, asset_type: event.target.value })}>{TYPES.map(item => <option key={item} value={item}>{label(item)}</option>)}</select></label>}
    <label className="field">Criticality<select name="criticality" value={draft.criticality} disabled={busy} onChange={event => setDraft({ ...draft, criticality: event.target.value })}>{CRITICALITY.map(item => <option key={item} value={item}>{item}</option>)}</select></label>
    {field('environment', 'Environment', { placeholder: 'production' })}
    {field('hostname', 'Hostname', { placeholder: 'web-01.example.com' })}
    {field('operating_system', 'Operating system', { placeholder: 'Ubuntu 26.04' })}
    {field('owner_team', 'Owner team')}
    {field('tags', 'Tags (comma separated)')}
    <label className="field full-width">Description<textarea name="description" rows={3} value={draft.description} disabled={busy} onChange={event => setDraft({ ...draft, description: event.target.value })} /></label>
  </div>
}

function AssetDrawer({ asset, onClose, onChanged }: { asset: Asset; onClose: () => void; onChanged: (asset: Asset | null) => void }) {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState<Draft>(emptyDraft)
  const [lifecycle, setLifecycle] = useState('')
  const [relationships, setRelationships] = useState<Record<string, unknown>[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!session) return
    let active = true
    apiRequest<Record<string, unknown>[] | { relationships: Record<string, unknown>[] }>(session.credentials, tenantPath(session.credentials, `/assets/${encodeURIComponent(asset.id)}/relationships`))
      .then(data => { if (active) setRelationships(Array.isArray(data) ? data : data.relationships ?? []) })
      .catch(cause => { if (active) { setRelationships([]); setError(handleError(cause)) } })
    return () => { active = false }
  }, [session, asset.id, handleError])

  function startEdit() {
    setDraft({ name: asset.name, asset_type: asset.asset_type, criticality: asset.criticality, environment: asset.environment ?? '',
      hostname: asset.hostname ?? '', operating_system: asset.operating_system ?? '', owner_team: asset.owner_team ?? '',
      description: asset.description ?? '', tags: asset.tags.join(', ') })
    setLifecycle('')
    setEditing(true)
  }

  async function save(event: FormEvent) {
    event.preventDefault()
    if (!session) return
    setBusy(true); setError('')
    try {
      const body = payloadFrom(draft, false)
      if (lifecycle) body.lifecycle_state = lifecycle
      const updated = await apiRequest<Asset>(session.credentials, tenantPath(session.credentials, `/assets/${encodeURIComponent(asset.id)}`), { method: 'PATCH', body, ifMatch: asset.version })
      setEditing(false)
      onChanged(updated)
    } catch (cause) { setError(handleError(cause)) } finally { setBusy(false) }
  }

  async function retire() {
    if (!session || !window.confirm(`Retire ${asset.name}? It will be marked decommissioned.`)) return
    setBusy(true); setError('')
    try {
      const updated = await apiRequest<Asset>(session.credentials, tenantPath(session.credentials, `/assets/${encodeURIComponent(asset.id)}/retire`), { method: 'POST', ifMatch: asset.version })
      onChanged(updated)
    } catch (cause) { setError(handleError(cause)) } finally { setBusy(false) }
  }

  const facts: [string, string | null][] = [
    ['Type', label(asset.asset_type)], ['Lifecycle', label(asset.lifecycle_state)], ['Environment', asset.environment],
    ['Hostname', asset.hostname], ['Operating system', asset.operating_system], ['Software version', asset.software_version],
    ['Owner team', asset.owner_team], ['Owner user', asset.owner_user_id], ['Version', String(asset.version)],
    ['Updated', asset.updated_at ?? null], ['Description', asset.description],
  ]
  const retired = asset.lifecycle_state === 'decommissioned'
  return <div className="drawer-layer" role="dialog" aria-modal="true" aria-label={`Asset ${asset.name}`} onClick={event => { if (event.target === event.currentTarget) onClose() }}>
    <aside className="asset-drawer">
      <header className="drawer-header"><div className="drawer-heading"><h2>{asset.name}</h2><span className="drawer-id">{asset.id}</span></div>
        <button className="drawer-close icon-button" aria-label="Close" onClick={onClose}>×</button></header>
      <div className="drawer-content">
        {error && <p className="form-error" role="alert">{error}</p>}
        {editing ? <form onSubmit={save}>
          <AssetForm draft={draft} setDraft={setDraft} showType={false} busy={busy} />
          {(NEXT_STATES[asset.lifecycle_state] ?? []).length > 0 && <label className="field">Change lifecycle<select name="lifecycle_state" value={lifecycle} disabled={busy} onChange={event => setLifecycle(event.target.value)}>
            <option value="">Keep {label(asset.lifecycle_state)}</option>{NEXT_STATES[asset.lifecycle_state].map(item => <option key={item} value={item}>{label(item)}</option>)}</select></label>}
          <div className="form-actions"><button className="button button-primary" type="submit" disabled={busy}>{busy ? 'Saving…' : 'Save changes'}</button>
            <button className="button button-secondary" type="button" disabled={busy} onClick={() => setEditing(false)}>Cancel</button></div>
        </form> : <>
          <section className="drawer-section"><div className="badge-row"><Badge tone={tone(asset.criticality)}>{asset.criticality} criticality</Badge>{asset.tags.map(tag => <Badge key={tag} tone="blue">{tag}</Badge>)}</div>
            <dl className="fact-list">{facts.filter(([, value]) => value).map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl></section>
          <section className="drawer-section"><h3>Identifiers</h3>{asset.identifiers.length ? <ul className="plain-list">{asset.identifiers.map(item => <li key={`${item.type}:${item.value}`}><strong>{label(item.type)}</strong> {item.value}</li>)}</ul> : <p className="empty-state">No identifiers.</p>}</section>
          <section className="drawer-section"><h3>Relationships</h3>{relationships === null ? <p>Loading…</p> : relationships.length ? <ul className="plain-list">{relationships.map((item, index) => <li key={index}>{label(String(item.relationship_type ?? ''))} → {String(item.target_asset_id ?? '')}</li>)}</ul> : <p className="empty-state">No relationships.</p>}</section>
        </>}
      </div>
      {!editing && <footer className="drawer-footer">
        {can('assets:update') && !retired && <button className="button button-secondary" disabled={busy} onClick={startEdit}>Edit</button>}
        {can('assets:retire') && !retired && <button className="button button-secondary danger" disabled={busy} onClick={() => void retire()}>Retire</button>}
      </footer>}
    </aside>
  </div>
}

export function AssetsPage() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [assets, setAssets] = useState<Asset[] | null>(null)
  const [filters, setFilters] = useState({ search: '', asset_type: '', lifecycle_state: '', criticality: '' })
  const [applied, setApplied] = useState(filters)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<Asset | null>(null)
  const [creating, setCreating] = useState(false)
  const [draft, setDraft] = useState<Draft>(emptyDraft)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    if (!session) return
    setError('')
    try {
      const data = await apiRequest<{ assets: Asset[] }>(session.credentials, tenantPath(session.credentials, '/assets'), { query: { ...applied, limit: 100 } })
      setAssets(data.assets)
    } catch (cause) { setAssets([]); setError(handleError(cause)) }
  }, [session, applied, handleError])

  useEffect(() => { void load() }, [load])

  async function create(event: FormEvent) {
    event.preventDefault()
    if (!session) return
    setBusy(true); setError('')
    try {
      await apiRequest<Asset>(session.credentials, tenantPath(session.credentials, '/assets'), { method: 'POST', body: payloadFrom(draft, true) })
      setCreating(false); setDraft(emptyDraft)
      await load()
    } catch (cause) { setError(handleError(cause)) } finally { setBusy(false) }
  }

  if (!can('assets:read')) return <div className="page-content"><p className="form-error" role="alert">This account does not have permission to view assets.</p></div>
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">ASSET MANAGEMENT</div><h1>Asset inventory</h1><p>Every system, application and identity this tenant protects.</p></div>
      {can('assets:create') && <button className="button button-primary" onClick={() => { setCreating(!creating); setError('') }}>{creating ? 'Close form' : 'Add asset'}</button>}</div>
    {creating && <Panel title="New asset" eyebrow="CREATE"><form onSubmit={create}><AssetForm draft={draft} setDraft={setDraft} showType busy={busy} />
      <div className="form-actions"><button className="button button-primary" type="submit" disabled={busy}>{busy ? 'Creating…' : 'Create asset'}</button></div></form></Panel>}
    <Panel title="Inventory" eyebrow="LIVE DATA" action={<span className="record-count">{assets ? `${assets.length}${assets.length === 100 ? '+' : ''} ${assets.length === 1 ? 'asset' : 'assets'}` : 'Loading…'}</span>}>
      <form className="filter-bar" onSubmit={event => { event.preventDefault(); setApplied(filters) }}>
        <input className="filter-search" aria-label="Search assets" placeholder="Search name or hostname" value={filters.search} onChange={event => setFilters({ ...filters, search: event.target.value })} />
        <select aria-label="Type" value={filters.asset_type} onChange={event => setFilters({ ...filters, asset_type: event.target.value })}><option value="">All types</option>{TYPES.map(item => <option key={item} value={item}>{label(item)}</option>)}</select>
        <select aria-label="Lifecycle" value={filters.lifecycle_state} onChange={event => setFilters({ ...filters, lifecycle_state: event.target.value })}><option value="">All states</option>{LIFECYCLE.map(item => <option key={item} value={item}>{label(item)}</option>)}</select>
        <select aria-label="Criticality" value={filters.criticality} onChange={event => setFilters({ ...filters, criticality: event.target.value })}><option value="">All criticality</option>{CRITICALITY.map(item => <option key={item} value={item}>{item}</option>)}</select>
        <button className="button button-secondary" type="submit">Apply</button>
      </form>
      {error && <p className="form-error" role="alert">{error}</p>}
      {assets && assets.length > 0 && <div className="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Criticality</th><th>Environment</th><th>Hostname</th><th>Lifecycle</th></tr></thead><tbody>
        {assets.map(asset => <tr key={asset.id} className="asset-row" tabIndex={0} onClick={() => setSelected(asset)} onKeyDown={event => { if (event.key === 'Enter') setSelected(asset) }}>
          <td><strong>{asset.name}</strong></td><td>{label(asset.asset_type)}</td><td><Badge tone={tone(asset.criticality)}>{asset.criticality}</Badge></td>
          <td>{asset.environment ?? '—'}</td><td>{asset.hostname ?? '—'}</td><td>{label(asset.lifecycle_state)}</td></tr>)}
      </tbody></table></div>}
      {assets && assets.length === 0 && !error && <p className="empty-state">No assets match. {can('assets:create') ? 'Use “Add asset” to register one.' : ''}</p>}
    </Panel>
    {selected && <AssetDrawer asset={selected} onClose={() => setSelected(null)} onChanged={updated => { setSelected(updated); void load() }} />}
  </div>
}
