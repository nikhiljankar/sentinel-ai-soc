import type { ReactNode } from 'react'

type Tone = 'green' | 'amber' | 'red' | 'blue' | 'neutral'

export function Badge({ children, tone = 'neutral' }: { children: ReactNode; tone?: Tone }) {
  return <span className={`badge badge-${tone}`}><span className="badge-dot" />{children}</span>
}
