import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { createApi, dataMode } from './api'
import type { Scan } from './schema'

interface Store {
  scans: Scan[]
  loading: boolean
  error: string | null
  mode: string
}

const ScanContext = createContext<Store>({
  scans: [],
  loading: true,
  error: null,
  mode: dataMode,
})

export function ScanProvider({ children }: { children: ReactNode }) {
  const [scans, setScans] = useState<Scan[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    const api = createApi()
    api
      .listScans(controller.signal)
      .then((s) => setScans(s))
      .catch((e) => setError(e instanceof Error ? e.message : 'Failed to load scans'))
      .finally(() => setLoading(false))
    return () => controller.abort()
  }, [])

  return (
    <ScanContext.Provider value={{ scans, loading, error, mode: dataMode }}>
      {children}
    </ScanContext.Provider>
  )
}

export function useScans() {
  return useContext(ScanContext)
}
