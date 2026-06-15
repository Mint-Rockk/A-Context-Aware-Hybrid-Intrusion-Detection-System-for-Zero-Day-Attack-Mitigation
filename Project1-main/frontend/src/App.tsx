import { Suspense, lazy, type ReactNode } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { Sidebar } from './components/Sidebar'

const DashboardPage = lazy(() => import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })))
const AnalyzePage = lazy(() => import('./pages/AnalyzePage').then((m) => ({ default: m.AnalyzePage })))
const AlertsPage = lazy(() => import('./pages/AlertsPage').then((m) => ({ default: m.AlertsPage })))
const AlertDetailPage = lazy(() =>
  import('./pages/AlertDetailPage').then((m) => ({ default: m.AlertDetailPage })),
)
const MetricsPage = lazy(() => import('./pages/MetricsPage').then((m) => ({ default: m.MetricsPage })))
// Upload page removed from UI
const LoginPage = lazy(() => import('./pages/LoginPage').then((m) => ({ default: m.LoginPage })))

function RequireAuth({ children }: { children: ReactNode }) {
  // Auth disabled for demo
  return <>{children}</>
}

function App() {
  return (
    <Suspense fallback={<div className="panel text-slate-300">Loading module...</div>}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="*"
          element={
            <RequireAuth>
              <div className="min-h-screen cyber-bg text-slate-100">
                <div className="mx-auto flex max-w-[1500px] flex-col lg:flex-row">
                  <Sidebar />
                  <main className="w-full p-4 md:p-6 lg:p-8">
                    <Routes>
                      <Route path="/" element={<DashboardPage />} />
                      <Route path="/analyze" element={<AnalyzePage />} />
                      <Route path="/alerts" element={<AlertsPage />} />
                      <Route path="/alerts/:id" element={<AlertDetailPage />} />
                      <Route path="/metrics" element={<MetricsPage />} />
                      {/* Upload page removed from UI */}
                      <Route path="*" element={<Navigate to="/" replace />} />
                    </Routes>
                  </main>
                </div>
              </div>
            </RequireAuth>
          }
        />
      </Routes>
    </Suspense>
  )
}

export default App
