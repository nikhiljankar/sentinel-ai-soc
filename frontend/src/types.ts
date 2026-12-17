export type PageId =
  | 'overview'
  | 'security-operations'
  | 'threat-detection'
  | 'network'
  | 'rules'
  | 'coverage'
  | 'threat-intelligence'
  | 'vulnerabilities'
  | 'identity'
  | 'incident-response'
  | 'assets'
  | 'ai-analyst'

export const PAGES: { id: PageId; title: string; icon: string; milestone?: string }[] = [
  { id: 'overview', title: 'Overview', icon: '◫' },
  { id: 'security-operations', title: 'Security Operations', icon: '⌁' },
  { id: 'threat-detection', title: 'Threat Detection', icon: '◎' },
  { id: 'rules', title: 'Detection Rules', icon: '⚙' },
  { id: 'coverage', title: 'ATT&CK Coverage', icon: '▦' },
  { id: 'network', title: 'Network', icon: '⇄' },
  { id: 'threat-intelligence', title: 'Threat Intelligence', icon: '⚑' },
  { id: 'vulnerabilities', title: 'Vulnerabilities', icon: '⚠' },
  { id: 'identity', title: 'Identity', icon: '⚿' },
  { id: 'incident-response', title: 'Incident Response', icon: '↗' },
  { id: 'assets', title: 'Assets', icon: '▤' },
  { id: 'ai-analyst', title: 'AI Analyst', icon: '✳' },
]

export function pageFromHash(hash: string): PageId {
  const id = hash.replace(/^#/, '')
  return PAGES.some(page => page.id === id) ? (id as PageId) : 'overview'
}

export interface Asset {
  id: string
  tenant_id: string
  asset_type: string
  name: string
  description: string | null
  criticality: string
  environment: string | null
  owner_user_id: string | null
  owner_team: string | null
  operating_system: string | null
  software_version: string | null
  hostname: string | null
  lifecycle_state: string
  version: number
  created_at?: string
  updated_at?: string
  identifiers: { type: string; value: string; source?: string }[]
  tags: string[]
}
