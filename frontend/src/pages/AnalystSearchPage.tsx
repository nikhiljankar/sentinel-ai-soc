import { useState, type FormEvent } from 'react'
import { apiRequest, tenantPath } from '../api'
import { useApiErrorHandler, useAuth } from '../auth'
import { Panel } from '../components/Panel'

type Result = {
  events?: Record<string, unknown>[]
  rows?: Record<string, unknown>[]
  columns?: { name: string }[]
  result_type?: string
  count_exact?: boolean
  rows_truncated?: boolean
  next_cursor?: string | null
  reference_time?: string
  result_limit_reached?: boolean
  execution?: { complete?: boolean }
}

const defaultQuery = 'SecurityEvents | where Timestamp > ago(24h) | summarize TotalEvents = count() by Username | sort by TotalEvents desc | take 20'

function validResult(data: Result | null) {
  if (!data || typeof data !== 'object') return false
  return data.result_type === 'aggregation'
    ? Array.isArray(data.rows) && Array.isArray(data.columns) && data.count_exact === true && data.execution?.complete === true
    : Array.isArray(data.events)
}

export function SentiqlSearch() {
  const { session, can } = useAuth()
  const handleError = useApiErrorHandler()
  const [query, setQuery] = useState(defaultQuery)
  const [result, setResult] = useState<Result | null>(null)
  const [submitted, setSubmitted] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function run(continuation = false) {
    if (!session) return
    if (!can('events:read')) { setError('This account does not have permission to search events.'); return }
    if (!query.trim()) { setError('Enter a query.'); return }
    setBusy(true)
    setError('')
    if (!continuation) setResult(null)
    try {
      const body: Record<string, string> = { query: continuation ? submitted : query }
      if (continuation && result?.next_cursor && result.reference_time) {
        body.cursor = result.next_cursor
        body.reference_time = result.reference_time
      }
      const data = await apiRequest<Result>(session.credentials, tenantPath(session.credentials, '/search/events/sentiql'), { method: 'POST', body })
      if (!validResult(data)) throw new Error('The server returned an invalid search response.')
      setResult(data)
      setSubmitted(body.query)
    } catch (cause) { setError(handleError(cause)) } finally { setBusy(false) }
  }

  const rows = result?.result_type === 'aggregation' ? result.rows ?? [] : result?.events ?? []
  const columns = result?.columns?.map(column => column.name) ?? Array.from(new Set(rows.flatMap(row => Object.keys(row))))
  return <>
    <Panel title="SentiQL search" eyebrow="ADVANCED QUERY · REQUIRES THE SEARCH SERVICE">
      <form onSubmit={(event: FormEvent) => { event.preventDefault(); void run() }}>
        <textarea id="sentiql-query" aria-label="SentiQL query" rows={5} className="query-input" disabled={busy} value={query} onChange={event => { setQuery(event.target.value); setResult(null) }} />
        <div className="form-actions"><button className="button button-primary" type="submit" disabled={busy}>{busy ? 'Searching…' : 'Run search'}</button></div>
      </form>
      {error && <p className="form-error" role="alert">{error}</p>}
    </Panel>
    {result && <Panel title="Results" eyebrow={result.result_type === 'aggregation' ? 'AGGREGATION' : 'EVENTS'}>
      {result.rows_truncated && <p>Rows were limited after aggregation. Narrow the query or adjust take.</p>}
      {result.result_limit_reached && <p>The search result limit was reached.</p>}
      <div className="table-wrap"><table><thead><tr>{columns.map(column => <th key={column}>{column}</th>)}</tr></thead><tbody>
        {rows.map((row, index) => <tr key={index}>{columns.map(column => <td key={column}>{row[column] == null ? '—' : typeof row[column] === 'object' ? JSON.stringify(row[column]) : String(row[column])}</td>)}</tr>)}
      </tbody></table></div>
      {rows.length === 0 && <p className="empty-state">No results.</p>}
      {result.next_cursor && <div className="form-actions"><button className="button button-secondary" disabled={busy} onClick={() => void run(true)}>Next page</button></div>}
    </Panel>}
  </>
}
