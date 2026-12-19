import { Routes, Route } from 'react-router-dom'
import { Landing } from './pages/Landing'
import { Overview } from './pages/Overview'
import { Findings } from './pages/Findings'
import { Scans } from './pages/Scans'
import { Reports } from './pages/Reports'
import { Assistant } from './pages/Assistant'

function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/dashboard" element={<Overview />} />
      <Route path="/findings" element={<Findings />} />
      <Route path="/scans" element={<Scans />} />
      <Route path="/reports" element={<Reports />} />
      <Route path="/assistant" element={<Assistant />} />
    </Routes>
  )
}

export default App
