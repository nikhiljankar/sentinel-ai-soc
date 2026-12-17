import { useEffect, useState } from 'react'
import { AuthProvider, SignInPanel, useAuth } from './auth'
import { Sidebar } from './components/Sidebar'
import { Topbar } from './components/Topbar'
import { SecurityOperationsPage } from './pages/SecurityOperationsPage'
import { ThreatDetectionPage } from './pages/ThreatDetectionPage'
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage'
import { RulesPage } from './pages/RulesPage'
import { NetworkPage } from './pages/NetworkPage'
import { CoveragePage } from './pages/CoveragePage'
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage'
import { IdentityPage } from './pages/IdentityPage'
import { IncidentResponsePage } from './pages/IncidentResponsePage'
import { AiAnalystPage } from './pages/AiAnalystPage'
import { AssetsPage } from './pages/AssetsPage'
import { ComingSoonPage } from './pages/ComingSoonPage'
import { OverviewPage } from './pages/OverviewPage'
import { PAGES, pageFromHash, type PageId } from './types'

function Shell() {
  const { session } = useAuth()
  const [page, setPage] = useState<PageId>(() => pageFromHash(window.location.hash))
  const [sidebarOpen, setSidebarOpen] = useState(false)

  useEffect(() => {
    const onHash = () => setPage(pageFromHash(window.location.hash))
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  function navigate(next: PageId) {
    window.location.hash = next
    setPage(next)
  }

  const meta = PAGES.find(item => item.id === page) ?? PAGES[0]
  let content
  if (!session) content = <SignInPanel />
  else if (page === 'overview') content = <OverviewPage onNavigate={navigate} />
  else if (page === 'security-operations') content = <SecurityOperationsPage />
  else if (page === 'assets') content = <AssetsPage />
  else if (page === 'threat-detection') content = <ThreatDetectionPage />
  else if (page === 'threat-intelligence') content = <ThreatIntelligencePage />
  else if (page === 'rules') content = <RulesPage />
  else if (page === 'network') content = <NetworkPage />
  else if (page === 'coverage') content = <CoveragePage />
  else if (page === 'vulnerabilities') content = <VulnerabilitiesPage />
  else if (page === 'identity') content = <IdentityPage />
  else if (page === 'incident-response') content = <IncidentResponsePage />
  else if (page === 'ai-analyst') content = <AiAnalystPage />
  else content = <ComingSoonPage title={meta.title} milestone={meta.milestone} />

  return <div className="app-shell">
    <Sidebar active={page} onNavigate={navigate} open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
    <main className="main-area"><Topbar title={meta.title} onMenu={() => setSidebarOpen(true)} />{content}</main>
  </div>
}

export default function App() {
  return <AuthProvider><Shell /></AuthProvider>
}
