import { createBrowserRouter, RouterProvider } from 'react-router'
import Landing from './pages/Landing.jsx'

// Console routes (/app/*) join here, lazy-loaded so the landing page ships without them.
const router = createBrowserRouter([{ path: '/', element: <Landing /> }])

export default function App() {
  return <RouterProvider router={router} />
}
