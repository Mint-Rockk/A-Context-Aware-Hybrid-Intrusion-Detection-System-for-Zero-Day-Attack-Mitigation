import { useState } from 'react'
import { Navbar } from '../components/Navbar'
import { uploadDataset } from '../lib/api'

export function UploadPage() {
  const [file, setFile] = useState<File | null>(null)
  const [status, setStatus] = useState<string>('')
  const [error, setError] = useState<string>('')

  async function onUpload() {
    if (!file) {
      setError('Please select a CSV file.')
      return
    }

    setError('')
    setStatus('Uploading...')
    try {
      const res = await uploadDataset(file)
      setStatus(`${res.message} Rows: ${res.rows}`)
    } catch {
      setStatus('')
      setError('Upload failed. Ensure CSV format and required fields are present.')
    }
  }

  return (
    <div>
      <Navbar title="Dataset Upload" subtitle="Drag-drop CSV and strict validation feedback" />
      <div className="panel max-w-2xl">
        <label
          htmlFor="csv"
          className="block cursor-pointer rounded-lg border-2 border-dashed border-cyan-700/60 bg-slate-900/60 p-10 text-center text-slate-300"
        >
          <p className="text-lg font-medium text-cyan-200">Drop CSV here or click to select</p>
          <p className="mt-2 text-xs text-slate-400">Required: CICIDS2017 columns with Label field.</p>
          <input
            id="csv"
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        </label>

        {file && <p className="mt-4 text-sm text-cyan-300">Selected: {file.name}</p>}

        <button
          onClick={onUpload}
          className="mt-4 rounded-md bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
        >
          Upload Dataset
        </button>

        {status && <p className="mt-3 text-sm text-emerald-300">{status}</p>}
        {error && <p className="mt-3 text-sm text-red-300">{error}</p>}
      </div>
    </div>
  )
}
