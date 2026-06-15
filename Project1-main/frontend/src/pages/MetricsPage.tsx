import React, { useEffect, useState } from 'react'
import { Navbar } from '../components/Navbar'
import { fetchModelMetrics, getModelPlotUrl } from '../lib/api'

export function MetricsPage() {
  const [metrics, setMetrics] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    fetchModelMetrics()
      .then((data) => {
        setMetrics(data)
        setLoading(false)
      })
      .catch((err) => {
        setError(err?.response?.data?.detail || 'Failed to load model metrics.')
        setLoading(false)
      })
  }, [])

  return (
    <div>
      <Navbar title="Model Metrics" subtitle="Performance analysis of the Hybrid IDS Engine" />

      {loading && <div className="text-slate-300">Loading metrics...</div>}
      {error && <div className="text-red-400">{error}</div>}

      {!loading && !error && metrics && (
        <div className="space-y-6">
          <div className="panel grid grid-cols-1 gap-6 md:grid-cols-2 lg:grid-cols-4">
            <div className="flex flex-col">
              <span className="text-sm font-bold text-slate-400">Total Evaluated Rows</span>
              <span className="text-2xl text-cyan-300">{metrics.test_rows?.toLocaleString() ?? 0}</span>
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-bold text-slate-400">Hybrid Accuracy</span>
              <span className="text-2xl text-cyan-300">{(metrics.hybrid.accuracy * 100).toFixed(2)}%</span>
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-bold text-slate-400">Hybrid Precision</span>
              <span className="text-2xl text-cyan-300">{(metrics.hybrid.precision * 100).toFixed(2)}%</span>
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-bold text-slate-400">Autoencoder ROC AUC</span>
              <span className="text-2xl text-cyan-300">{(metrics.auc * 100).toFixed(2)}%</span>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
            <div className="panel flex flex-col items-center justify-center">
              <h3 className="mb-4 text-lg font-bold text-slate-200">Model Performance Comparison</h3>
              <img
                src={getModelPlotUrl('model_metrics_comparison.png')}
                alt="Model Metrics Comparison"
                className="max-h-[400px] w-auto max-w-full rounded-md border border-slate-700 object-contain shadow-md"
              />
            </div>
            <div className="panel flex flex-col items-center justify-center">
              <h3 className="mb-4 text-lg font-bold text-slate-200">Autoencoder ROC Curve</h3>
              <img
                src={getModelPlotUrl('roc_curve.png')}
                alt="ROC Curve"
                className="max-h-[400px] w-auto max-w-full rounded-md border border-slate-700 object-contain shadow-md"
              />
            </div>
            <div className="panel flex flex-col items-center justify-center xl:col-span-2">
              <h3 className="mb-4 text-lg font-bold text-slate-200">Autoencoder Training Loss</h3>
              <img
                src={getModelPlotUrl('loss_curve.png')}
                alt="Loss Curve"
                className="max-h-[400px] w-auto max-w-full rounded-md border border-slate-700 object-contain shadow-md"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
