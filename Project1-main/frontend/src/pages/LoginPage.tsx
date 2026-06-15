import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { login } from '../lib/api'
import { setAuth } from '../lib/auth'

export function LoginPage() {
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('admin123')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const navigate = useNavigate()

  async function handleLogin() {
    setError('')
    setLoading(true)
    try {
      const result = await login(username, password)
      setAuth(result.access_token, result.role)
      navigate('/', { replace: true })
    } catch {
      setError('Login failed. Check credentials.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen cyber-bg flex items-center justify-center p-6">
      <div className="panel w-full max-w-md">
        <h1 className="font-['Orbitron'] text-xl text-cyan-200">Vigilix Login</h1>
        <p className="mt-2 text-sm text-slate-400">Authenticate to access dashboard and APIs.</p>

        <label className="mt-4 block">
          <span className="mb-1 block text-xs uppercase tracking-[0.2em] text-slate-400">Username</span>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="w-full rounded-md border border-cyan-800/60 bg-slate-900 px-3 py-2 text-sm text-slate-100"
          />
        </label>

        <label className="mt-3 block">
          <span className="mb-1 block text-xs uppercase tracking-[0.2em] text-slate-400">Password</span>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded-md border border-cyan-800/60 bg-slate-900 px-3 py-2 text-sm text-slate-100"
          />
        </label>

        <button
          onClick={handleLogin}
          disabled={loading}
          className="mt-4 rounded-md bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60"
        >
          {loading ? 'Signing in...' : 'Sign In'}
        </button>

        {error && <p className="mt-3 text-sm text-red-300">{error}</p>}
      </div>
    </div>
  )
}
