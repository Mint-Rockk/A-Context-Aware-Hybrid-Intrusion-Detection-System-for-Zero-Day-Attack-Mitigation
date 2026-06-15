interface Props {
  title: string
  subtitle: string
}

export function Navbar({ title, subtitle }: Props) {
  return (
    <header className="mb-6 rounded-xl border border-cyan-900/30 bg-slate-900/60 px-6 py-4 backdrop-blur-sm">
      <h2 className="font-['Orbitron'] text-xl font-semibold text-cyan-100">{title}</h2>
      <p className="text-sm text-slate-400">{subtitle}</p>
    </header>
  )
}
