import React, { useEffect, useMemo, useState } from 'react'
import { Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Navbar } from '../components/Navbar'
import { alertsStreamUrl, analyzePayload, fetchAlerts, fetchAgentStatus } from '../lib/api'
import type { Alert, AnalyzeRequest } from '../lib/types'

const riskColors = {
  Low: '#22c55e',
  Medium: '#facc15',
  High: '#ef4444',
}

export function DashboardPage() {
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [agentOnline, setAgentOnline] = useState<boolean>(false)
  const [simulatingSpike, setSimulatingSpike] = useState<boolean>(false)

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

      fetchAgentStatus()
        .then((status) => {
          if (mounted) {
            const isAnyOnline = Object.values(status).some((s) => s.online)
            setAgentOnline(isAnyOnline)
          }
        })
        .catch(() => setAgentOnline(false))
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

  const stats = useMemo(() => {
    const total = alerts.length
    const high = alerts.filter((a) => a.risk_level === 'High').length
    const medium = alerts.filter((a) => a.risk_level === 'Medium').length
    const low = alerts.filter((a) => a.risk_level === 'Low').length
    return { total, high, medium, low }
  }, [alerts])

  const lineData = useMemo(() => {
    return alerts
      .slice(0, 20)
      .reverse()
      .map((a) => {
        const date = new Date(a.timestamp.endsWith('Z') || a.timestamp.includes('+') ? a.timestamp : a.timestamp + 'Z')
        return {
          time: date.toLocaleTimeString('en-IN', { timeZone: 'Asia/Kolkata', hour12: true }),
          score: Number(a.risk_score.toFixed(3)),
        }
      })
  }, [alerts])

  const pieData = [
    { name: 'Low', value: stats.low },
    { name: 'Medium', value: stats.medium },
    { name: 'High', value: stats.high },
  ]

  async function simulateTrafficSpike() {
    try {
      setSimulatingSpike(true)

      const basePayload: Omit<AnalyzeRequest, 'destination_port' | 'port' | 'ip_address'> = {
        flow_duration: 8,
        total_fwd_packets: 3000,
        total_backward_packets: 1800,
        flow_bytes_per_s: 3_000_000,
        flow_packets_per_s: 2200,
        protocol: 'TCP',
        asset_value: 5,
        traffic_spike: true,
      }

      const burstPayloads: AnalyzeRequest[] = [
        { ...basePayload, port: 22, destination_port: 22, ip_address: '10.77.0.10' },
        { ...basePayload, port: 3306, destination_port: 3306, ip_address: '10.77.0.10' },
        { ...basePayload, port: 5432, destination_port: 5432, ip_address: '10.77.0.10' },
        { ...basePayload, port: 3389, destination_port: 3389, ip_address: '10.77.0.10' },
      ]

      const responses = await Promise.all(burstPayloads.map((p) => analyzePayload(p)))
      const high = responses.filter((r) => r.risk_level === 'High').length
      const medium = responses.filter((r) => r.risk_level === 'Medium').length
      const low = responses.filter((r) => r.risk_level === 'Low').length
      const maxRisk = Math.max(...responses.map((r) => r.risk_score))

      window.alert(
        `Spike simulation completed. High: ${high}, Medium: ${medium}, Low: ${low}, Max score: ${maxRisk.toFixed(3)}`,
      )
    } catch (err: any) {
      window.alert(err?.response?.data?.detail || 'Spike simulation failed')
    } finally {
      setSimulatingSpike(false)
    }
  }

  return (
    <div className="pb-10">
      <Navbar title="Security Operations Center" subtitle="Network behavior and risk intelligence" />
      <section className="mb-4">
        <div className="panel flex flex-wrap items-center justify-between gap-3 border-cyan-500/30 bg-cyan-900/10">
          <div>
            <p className="text-xs uppercase tracking-[0.22em] text-cyan-300">Test Utility</p>
            <p className="mt-1 text-sm text-slate-300">
              Simulate a burst of suspicious traffic (`traffic_spike=true`) to quickly test alert escalation.
            </p>
          </div>
          <button
            onClick={simulateTrafficSpike}
            disabled={simulatingSpike}
            className="rounded bg-cyan-600 px-4 py-2 text-xs font-bold tracking-widest text-white transition hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {simulatingSpike ? 'SIMULATING...' : 'SIMULATE TRAFFIC SPIKE'}
          </button>
        </div>
      </section>

      <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-5">
        <Card title="Total Alerts" value={stats.total.toString()} accent="text-cyan-300" />
        <Card title="High Risk" value={stats.high.toString()} accent="text-red-300" />
        <Card title="Medium Risk" value={stats.medium.toString()} accent="text-yellow-300" />
        <Card title="Low Risk" value={stats.low.toString()} accent="text-emerald-300" />
        <article className="panel animate-rise border-l-4 border-cyan-500 shadow-lg shadow-cyan-900/10">
          <p className="text-[10px] items-center flex gap-1 uppercase tracking-[0.25em] text-slate-400">
            <span className={`inline-block h-1.5 w-1.5 rounded-full ${agentOnline ? 'animate-pulse bg-emerald-500' : 'bg-slate-600'}`} />
            Sniffer Node
          </p>
          <div className="mt-2 text-2xl font-black italic tracking-tighter">
            <p className={agentOnline ? 'text-emerald-400' : 'text-slate-500'}>
              {agentOnline ? 'LIVE' : 'OFFLINE'}
            </p>
          </div>
        </article>
      </section>

      <section className="mt-6 grid gap-5 xl:grid-cols-2">
        <div className="panel h-80">
          <h3 className="panel-title">Risk Trajectory</h3>
          <ResponsiveContainer width="100%" height="88%">
            <LineChart data={lineData}>
              <XAxis dataKey="time" stroke="#7dd3fc" tick={{ fontSize: 11 }} />
              <YAxis stroke="#7dd3fc" tick={{ fontSize: 11 }} domain={[0, 1]} />
              <Tooltip contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #1e293b' }} />
              <Line type="monotone" dataKey="score" stroke="#38bdf8" strokeWidth={3} dot={false} animationDuration={1500} />
            </LineChart>
          </ResponsiveContainer>
        </div>

        <div className="panel h-80">
          <h3 className="panel-title">Composition</h3>
          <ResponsiveContainer width="100%" height="88%">
            <PieChart>
              <Pie data={pieData} dataKey="value" nameKey="name" outerRadius={90} innerRadius={50} animationBegin={0} animationDuration={1000}>
                {pieData.map((entry) => (
                  <Cell key={entry.name} fill={riskColors[entry.name as keyof typeof riskColors]} stroke="none" />
                ))}
              </Pie>
              <Tooltip contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #1e293b' }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </section>
    </div>
  )
}

function Card({ title, value, accent }: { title: string; value: string; accent: string }) {
  return (
    <article className="panel animate-rise">
      <p className="text-xs uppercase tracking-[0.22em] text-slate-400">{title}</p>
      <p className={`mt-2 text-3xl font-bold ${accent}`}>{value}</p>
    </article>
  )
}

