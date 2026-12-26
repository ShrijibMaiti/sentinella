import { createBrowserRouter, Navigate, RouterProvider } from 'react-router'
import Landing from './pages/Landing.jsx'

// The console loads on demand, so the landing page ships without it.
const page = (load) => async () => ({ Component: (await load()).default })

const router = createBrowserRouter([
  { path: '/', element: <Landing /> },
  { path: '/login', lazy: page(() => import('./pages/Login.jsx')) },
  { path: '/request-scan', lazy: page(() => import('./pages/RequestScan.jsx')) },
  {
    path: '/app',
    lazy: page(() => import('./console/ConsoleApp.jsx')),
    children: [
      { index: true, lazy: page(() => import('./console/pages/Overview.jsx')) },
      { path: 'estate', lazy: page(() => import('./console/pages/Estate.jsx')) },
      { path: 'inventory', lazy: page(() => import('./console/pages/Inventory.jsx')) },
      { path: 'remediation', lazy: page(() => import('./console/pages/Remediation.jsx')) },
      { path: 'ledger', lazy: page(() => import('./console/pages/Ledger.jsx')) },
      { path: 'requests', lazy: page(() => import('./console/pages/Requests.jsx')) },
      { path: '*', element: <Navigate to="/app" replace /> },
    ],
  },
])

export default function App() {
  return <RouterProvider router={router} />
}
