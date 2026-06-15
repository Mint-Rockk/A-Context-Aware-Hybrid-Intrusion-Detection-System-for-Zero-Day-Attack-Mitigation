import { useEffect, useMemo, useState } from 'react'
import { useParams } from 'react-router-dom'
import { Navbar } from '../components/Navbar'
import { RiskBadge } from '../components/RiskBadge'
import { fetchAlerts } from '../lib/api'
import type { Alert } from '../lib/types'

export function AlertDetailPage() {
  const { id } = useParams()
  const [alerts, setAlerts] = useState<Alert[]>([])

  useEffect(() => {
    fetchAlerts().then(setAlerts).catch(() => setAlerts([]))
  }, [])

  const alert = useMemo(() => alerts.find((a) => String(a.id) === id), [alerts, id])

  if (!alert) {
    return (
      <div>
        <Navbar title="Alert Detail" subtitle="Detailed explanation and response guidance" />
        <div className="panel text-slate-300">Alert not found.</div>
      </div>
    )
  }

  return (
    <div>
      <Navbar title={`Alert #${alert.id}`} subtitle="Model outputs and risk decomposition" />
      <div className="grid gap-4 md:grid-cols-2">
        <div className="panel space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="panel-title">Risk Level</h3>
            <RiskBadge level={alert.risk_level} />
          </div>
          <p className="text-sm text-slate-300">Risk Score: {alert.risk_score.toFixed(3)}</p>
          <p className="text-sm text-slate-300">Anomaly Score: {alert.anomaly_score.toFixed(3)}</p>
          <p className="text-sm text-slate-300">Attack Probability: {alert.attack_probability.toFixed(3)}</p>
        </div>

        <div className="panel space-y-2">
          <h3 className="panel-title">Flow Context</h3>
          <p className="text-sm text-slate-300">IP Address: {alert.ip_address}</p>
          <p className="text-sm text-slate-300">Protocol: {alert.protocol}</p>
          <p className="text-sm text-slate-300">Destination Port: {alert.destination_port}</p>
          <p className="text-sm text-slate-300">Timestamp: {new Date(alert.timestamp).toLocaleString()}</p>
        </div>
      </div>

      <div className="panel mt-4 space-y-2">
        <h3 className="panel-title">Explanation</h3>
        <p className="text-slate-300">{alert.explanation}</p>
        <h3 className="panel-title mt-2">Suggested Action</h3>
        <p className="text-slate-300">{alert.suggested_action}</p>
      </div>
    </div>
  )
}
