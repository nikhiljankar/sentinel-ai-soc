import { useEffect, useState } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Badge } from '../components/Badge'
import { Panel } from '../components/Panel'
import { PAGES, type PageId } from '../types'

export function OverviewPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [assetCount, setAssetCount] = useState<string>('—')

  useEffect(() => {
    if (!session || !can('assets:read')) return
    let active = true
    apiRequest<{ count: number }>(session.credentials, tenantPath(session.credentials, '/assets'), { query: { limit: 100 } })
      .then(data => { if (active) setAssetCount(data.count >= 100 ? '100+' : String(data.count)) })
      .catch(cause => { handleError(cause); if (active) setAssetCount('unavailable') })
    return () => { active = false }
  }, [session, can, handleError])

  if (!session) return null
  return <div className="page-content">
    <div className="page-heading"><div><div className="eyebrow">TENANT {session.credentials.tenant.toUpperCase()}</div><h1>Overview</h1>
      <p>Signed in as {session.userId} with {session.permissions.length} permissions.</p></div></div>
    <Panel title="Security domains" eyebrow="LIVE STATUS">
      <div className="table-wrap"><table><thead><tr><th>Domain</th><th>Status</th><th>Summary</th></tr></thead><tbody>
        {PAGES.filter(item => item.id !== 'overview').map(item => <tr key={item.id} className="asset-row" tabIndex={0}
          onClick={() => onNavigate(item.id)} onKeyDown={event => { if (event.key === 'Enter') onNavigate(item.id) }}>
          <td>{item.icon} {item.title}</td>
          <td>{item.milestone ? <Badge tone="amber">In development · {item.milestone}</Badge> : <Badge tone="green">Live</Badge>}</td>
          <td>{item.id === 'assets' ? `${assetCount} assets` : item.id === 'security-operations' ? 'Live event feed' : '—'}</td>
        </tr>)}
      </tbody></table></div>
    </Panel>
  </div>
}
