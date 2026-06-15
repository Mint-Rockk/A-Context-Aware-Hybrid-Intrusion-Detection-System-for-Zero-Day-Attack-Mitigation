import React, { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Navbar } from '../components/Navbar'
import { RiskBadge } from '../components/RiskBadge'
import { alertsStreamUrl, clearAlerts, fetchAlerts } from '../lib/api'
import type { Alert, RiskLevel } from '../lib/types'

export function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [riskFilter, setRiskFilter] = useState<'All' | RiskLevel>('All')
  const [minutesFilter, setMinutesFilter] = useState<number>(0)
  const [referenceTime, setReferenceTime] = useState<number>(() => Date.now())
  const [clearing, setClearing] = useState<boolean>(false)

  useEffect(() => {
    let mounted = true
    const load = () => {
      fetchAlerts()
        .then((rows) => {
          if (mounted) setAlerts(rows)
        })
        .catch(() => {
          if (mounted) setAlerts([])
        })
    }

    load()
    const timer = window.setInterval(load, 10_000)

    const stream = new EventSource(alertsStreamUrl())
    stream.onmessage = () => {
      load()
    }
    stream.onerror = () => {
      stream.close()
    }

    return () => {
      mounted = false
      window.clearInterval(timer)
      stream.close()
    }
  }, [])

  useEffect(() => {
    const timer = window.setInterval(() => {
      setReferenceTime(Date.now())
    }, 60_000)
    return () => window.clearInterval(timer)
  }, [])

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      const matchRisk = riskFilter === 'All' || a.risk_level === riskFilter
      const matchTime =
        minutesFilter === 0 ||
        referenceTime - new Date(a.timestamp).getTime() <= minutesFilter * 60 * 1000
      return matchRisk && matchTime
    })
  }, [alerts, riskFilter, minutesFilter, referenceTime])

  async function handleClearAlerts() {
    const ok = window.confirm('Clear all alerts? This will delete existing alert history.')
    if (!ok) return

    try {
      setClearing(true)
      const result = await clearAlerts()
      setAlerts([])
      window.alert(`Cleared ${result.deleted} alerts.`)
    } catch (err: any) {
      window.alert(err?.response?.data?.detail || 'Failed to clear alerts')
    } finally {
      setClearing(false)
    }
  }

  return (
    <div>
      <Navbar title="Alerts Feed" subtitle="Prioritized incidents with contextual filtering" />

      <div className="panel mb-5 flex flex-wrap items-center gap-3">
        <select
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value as 'All' | RiskLevel)}
          className="rounded-md border border-cyan-800/60 bg-slate-900 px-3 py-2 text-sm text-slate-100"
        >
          <option>All</option>
          <option>Low</option>
          <option>Medium</option>
          <option>High</option>
        </select>

        <select
          value={minutesFilter}
          onChange={(e) => setMinutesFilter(Number(e.target.value))}
          className="rounded-md border border-cyan-800/60 bg-slate-900 px-3 py-2 text-sm text-slate-100"
        >
          <option value={0}>All time</option>
          <option value={5}>Last 5 minutes</option>
          <option value={15}>Last 15 minutes</option>
          <option value={60}>Last 1 hour</option>
        </select>

        <button
          onClick={handleClearAlerts}
          disabled={clearing}
          className="ml-auto rounded-md border border-red-500/40 bg-red-600/80 px-3 py-2 text-xs font-bold tracking-wider text-white transition hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {clearing ? 'CLEARING...' : 'CLEAR ALERTS'}
        </button>
      </div>

      <div className="panel overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-700/60 text-slate-400">
            <tr>
              <th className="px-3 py-2">Timestamp</th>
              <th className="px-3 py-2">IP</th>
              <th className="px-3 py-2">Protocol</th>
              <th className="px-3 py-2">Risk</th>
              <th className="px-3 py-2">Score</th>
              <th className="px-3 py-2">Detail</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((alert) => (
              <tr key={alert.id} className="border-b border-slate-800/80 text-slate-200">
                <td className="px-3 py-2">
                  {(() => {
                    const date = new Date(
                      alert.timestamp.endsWith('Z') || alert.timestamp.includes('+')
                        ? alert.timestamp
                        : alert.timestamp + 'Z',
                    )
                    return date.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', hour12: true })
                  })()}
                </td>
                <td className="px-3 py-2">{alert.ip_address}</td>
                <td className="px-3 py-2">{alert.protocol}</td>
                <td className="px-3 py-2">
                  <RiskBadge level={alert.risk_level} />
                </td>
                <td className="px-3 py-2">{alert.risk_score.toFixed(3)}</td>
                <td className="px-3 py-2">
                  <Link className="text-cyan-300 underline" to={`/alerts/${alert.id}`}>
                    View
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
