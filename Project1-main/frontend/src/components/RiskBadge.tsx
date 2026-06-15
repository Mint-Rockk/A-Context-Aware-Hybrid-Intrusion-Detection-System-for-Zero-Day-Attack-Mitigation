import type { RiskLevel } from '../lib/types'

interface Props {
  level: RiskLevel
}

export function RiskBadge({ level }: Props) {
  const classes = {
    Low: 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-400/30',
    Medium: 'bg-yellow-400/15 text-yellow-200 ring-1 ring-yellow-300/30',
    High: 'bg-red-500/20 text-red-300 ring-1 ring-red-400/40',
  }

  return <span className={`rounded-full px-3 py-1 text-xs font-semibold ${classes[level]}`}>{level}</span>
}
