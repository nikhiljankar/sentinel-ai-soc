import { PAGES, type PageId } from '../types'

export function Sidebar({ active, onNavigate, open, onClose }: { active: PageId; onNavigate: (page: PageId) => void; open: boolean; onClose: () => void }) {
  return <>
    {open && <button className="sidebar-scrim" aria-label="Close navigation" onClick={onClose} />}
    <aside className={`sidebar ${open ? 'sidebar-open' : ''}`}>
      <a className="brand" href="#overview" onClick={event => { event.preventDefault(); onNavigate('overview') }}>
        <span className="brand-mark"><span /></span><span className="brand-name">SENTINEL<span>AI</span><small>SECURITY PLATFORM</small></span>
      </a>
      <nav aria-label="Main navigation">
        <div className="nav-group"><div className="nav-label">SECURITY DOMAINS</div>
          {PAGES.map(item => <button key={item.id} className={`nav-item ${active === item.id ? 'active' : ''}`} onClick={() => { onNavigate(item.id); onClose() }}>
            <span className="nav-icon">{item.icon}</span><span>{item.title}</span>
          </button>)}
        </div>
      </nav>
      <div className="sidebar-bottom"><div className="sidebar-foot">SENTINEL AI <span>DEVELOPMENT</span></div></div>
    </aside>
  </>
}
