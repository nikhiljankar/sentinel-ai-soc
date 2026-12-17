export function ComingSoonPage({ title, milestone }: { title: string; milestone?: string }) {
  return <div className="page-content coming-page">
    <div className="page-heading"><div><div className="eyebrow">SENTINEL AI PLATFORM</div><h1>{title}</h1></div></div>
    <section className="coming-card"><span className="coming-icon">◈</span><div className="coming-label">IN DEVELOPMENT{milestone ? ` · ${milestone}` : ''}</div>
      <h2>{title} is being connected</h2><p>This page will use live, authenticated platform data. Nothing on this screen is simulated.</p></section>
  </div>
}
