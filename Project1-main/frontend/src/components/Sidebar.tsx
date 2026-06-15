import { NavLink } from 'react-router-dom'
import { clearAuth, getRole } from '../lib/auth'

const links = [
  { to: '/', label: 'Dashboard' },
  { to: '/analyze', label: 'Analyze' },
  { to: '/alerts', label: 'Alerts' },
  { to: '/metrics', label: 'Model Metrics' },
]

export function Sidebar() {
  const role = getRole()
  return (
    <aside className="w-full border-b border-cyan-900/40 bg-slate-950/80 p-4 lg:h-screen lg:w-64 lg:border-b-0 lg:border-r">
      <h1 className="font-['Oxanium'] text-2xl font-bold tracking-widest text-cyan-300">VIGILIX</h1>
      <p className="mt-1 text-xs uppercase tracking-[0.22em] text-cyan-500">Hybrid IDS</p>
      <p className="mt-1 text-xs text-slate-400">Role: {role}</p>
      <nav className="mt-8 flex gap-2 lg:flex-col">
        {links.map((link) => (
          <NavLink
            key={link.to}
            to={link.to}
            className={({ isActive }) =>
              `rounded-md px-4 py-2 text-sm transition ${
                isActive
                  ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-400/40'
                  : 'text-slate-300 hover:bg-slate-800/70 hover:text-cyan-200'
              }`
            }
          >
            {link.label}
          </NavLink>
        ))}
      </nav>
      <button
        onClick={() => {
          clearAuth()
          window.location.href = '/login'
        }}
        className="mt-6 rounded-md border border-cyan-700/40 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800/70"
      >
        Logout
      </button>
    </aside>
  )
}
