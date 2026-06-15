import { useState } from 'react'
import { Navbar } from '../components/Navbar'
import { RiskBadge } from '../components/RiskBadge'
import { analyzePayload } from '../lib/api'
import type { AnalyzeRequest, AnalyzeResponse } from '../lib/types'

const defaultPayload: AnalyzeRequest = {
  flow_duration: 123,
  total_fwd_packets: 10,
  total_backward_packets: 5,
  flow_bytes_per_s: 900,
  flow_packets_per_s: 7,
  protocol: 'TCP',
  port: 443,
  destination_port: 443,
  ip_address: '10.0.0.10',
  asset_value: 2,
  traffic_spike: false,
}

export function AnalyzePage() {
  const [form, setForm] = useState<AnalyzeRequest>(defaultPayload)
  const [result, setResult] = useState<AnalyzeResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  function update<K extends keyof AnalyzeRequest>(key: K, value: AnalyzeRequest[K]) {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  async function submitAnalyze() {
    setError('')
    setLoading(true)
    try {
      const response = await analyzePayload(form)
      setResult(response)
    } catch {
      setResult(null)
      setError('Analyze request failed. Check backend availability and input values.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div>
      <Navbar
        title="Live Analyze"
        subtitle="Send full CICIDS-style feature payloads to model inference"
      />

      <section className="grid gap-4 lg:grid-cols-2">
        <div className="panel space-y-3">
          <h3 className="panel-title">Flow Features</h3>
          <NumberInput label="Flow Duration" value={form.flow_duration} onChange={(v) => update('flow_duration', v)} />
          <NumberInput
            label="Total Fwd Packets"
            value={form.total_fwd_packets}
            onChange={(v) => update('total_fwd_packets', v)}
          />
          <NumberInput
            label="Total Backward Packets"
            value={form.total_backward_packets}
            onChange={(v) => update('total_backward_packets', v)}
          />
          <NumberInput
            label="Flow Bytes/s"
            value={form.flow_bytes_per_s}
            onChange={(v) => update('flow_bytes_per_s', v)}
          />
          <NumberInput
            label="Flow Packets/s"
            value={form.flow_packets_per_s}
            onChange={(v) => update('flow_packets_per_s', v)}
          />
          <div className="grid gap-3 sm:grid-cols-2">
            <TextInput label="Protocol" value={form.protocol} onChange={(v) => update('protocol', v.toUpperCase())} />
            <TextInput label="IP Address" value={form.ip_address} onChange={(v) => update('ip_address', v)} />
          </div>
        </div>

        <div className="panel space-y-3">
          <h3 className="panel-title">Context Fields</h3>
          <NumberInput label="Port" value={form.port} onChange={(v) => update('port', v)} />
          <NumberInput
            label="Destination Port"
            value={form.destination_port ?? form.port}
            onChange={(v) => update('destination_port', v)}
          />
          <NumberInput
            label="Asset Value (0.1-5.0)"
            value={form.asset_value}
            step={0.1}
            onChange={(v) => update('asset_value', v)}
          />

          <label className="flex items-center gap-2 text-sm text-slate-200">
            <input
              type="checkbox"
              checked={form.traffic_spike}
              onChange={(e) => update('traffic_spike', e.target.checked)}
              className="h-4 w-4 accent-cyan-400"
            />
            Traffic Spike
          </label>

          <button
            onClick={submitAnalyze}
            disabled={loading}
            className="mt-2 rounded-md bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60"
          >
            {loading ? 'Analyzing...' : 'Run Analyze'}
          </button>

          {error && <p className="text-sm text-red-300">{error}</p>}
        </div>
      </section>

      <section className="panel mt-5">
        <h3 className="panel-title">Analyze Result</h3>
        {!result && <p className="text-sm text-slate-400">Submit a request to view model outputs.</p>}
        {result && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Metric label="Anomaly Score" value={result.anomaly_score.toFixed(4)} />
            <Metric label="Attack Probability" value={result.attack_probability.toFixed(4)} />
            <Metric label="Risk Score" value={result.risk_score.toFixed(4)} />
            <div className="rounded-md border border-cyan-800/40 bg-slate-900/70 p-3">
              <p className="text-xs uppercase tracking-[0.2em] text-slate-400">Risk Level</p>
              <div className="mt-2">
                <RiskBadge level={result.risk_level} />
              </div>
            </div>
            <Metric label="Explanation" value={result.explanation} wide />
            <Metric label="Suggested Action" value={result.suggested_action} wide />
          </div>
        )}
      </section>
    </div>
  )
}

function NumberInput({
  label,
  value,
  onChange,
  step = 1,
}: {
  label: string
  value: number
  onChange: (v: number) => void
  step?: number
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs uppercase tracking-[0.2em] text-slate-400">{label}</span>
      <input
        type="number"
        value={Number.isFinite(value) ? value : 0}
        step={step}
        onChange={(e) => onChange(Number(e.target.value))}
        className="w-full rounded-md border border-cyan-800/60 bg-slate-900 px-3 py-2 text-sm text-slate-100"
      />
    </label>
  )
}

function TextInput({
  label,
  value,
  onChange,
}: {
  label: string
  value: string
  onChange: (v: string) => void
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs uppercase tracking-[0.2em] text-slate-400">{label}</span>
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-md border border-cyan-800/60 bg-slate-900 px-3 py-2 text-sm text-slate-100"
      />
    </label>
  )
}

function Metric({ label, value, wide = false }: { label: string; value: string; wide?: boolean }) {
  return (
    <div className={`rounded-md border border-cyan-800/40 bg-slate-900/70 p-3 ${wide ? 'sm:col-span-2' : ''}`}>
      <p className="text-xs uppercase tracking-[0.2em] text-slate-400">{label}</p>
      <p className="mt-2 text-sm text-slate-100">{value}</p>
    </div>
  )
}
