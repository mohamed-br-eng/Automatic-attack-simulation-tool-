import { useMemo, useState } from 'react'
import { Search } from 'lucide-react'
import { useScans } from '../data/store'
import { AppShell } from '../components/AppShell'
import { SeverityBadge } from '../components/Badges'
import { SEVERITY_ORDER } from '../lib/ui'
import analystImg from '../assets/isep/squirrel-analyst-cut.png'
import type { Finding, Severity } from '../data/schema'

export function Findings() {
  const { scans, loading } = useScans()
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState<Severity | 'ALL'>('ALL')

  const all: Finding[] = useMemo(
    () => scans.flatMap((s) => s.report.findings),
    [scans],
  )

  const filtered = useMemo(() => {
    return all
      .filter((f) => (severity === 'ALL' ? true : f.severity === severity))
      .filter((f) =>
        query
          ? (f.title + f.category + f.target + f.plugin)
              .toLowerCase()
              .includes(query.toLowerCase())
          : true,
      )
      .sort((a, b) => b.cvss_score - a.cvss_score)
  }, [all, query, severity])

  return (
    <AppShell
      title="Findings"
      subtitle="Every vulnerability detected across your scans"
      theme="findings"
    >
      {loading ? (
        <div className="text-secondary">Loading...</div>
      ) : (
        <div className="card border-0 shadow-sm isep-rise">
          <div className="card-header bg-white d-flex flex-wrap gap-3 align-items-center py-3">
            <div style={{ position: 'relative', maxWidth: 300, flex: '1 1 220px' }}>
              <Search
                size={15}
                style={{
                  position: 'absolute',
                  left: 11,
                  top: '50%',
                  transform: 'translateY(-50%)',
                  color: '#8a9aa7',
                  pointerEvents: 'none',
                }}
              />
              <input
                className="form-control"
                style={{ paddingLeft: 34 }}
                placeholder="Search findings..."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <label className="d-flex align-items-center gap-2 ms-auto mb-0">
              <span className="small text-secondary">Severity</span>
              <select
                className="form-select"
                style={{ width: 'auto' }}
                value={severity}
                onChange={(e) => setSeverity(e.target.value as Severity | 'ALL')}
              >
                <option value="ALL">All</option>
                {SEVERITY_ORDER.map((sev) => (
                  <option key={sev} value={sev}>{sev}</option>
                ))}
              </select>
            </label>
          </div>
          <div className="table-responsive">
            <table className="table table-hover align-middle mb-0">
              <thead>
                <tr>
                  <th style={{ width: 110 }}>Severity</th>
                  <th>Finding</th>
                  <th>Target</th>
                  <th className="text-end">CVSS</th>
                  <th className="text-end">EPSS</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((f) => (
                  <tr key={f.id}>
                    <td><SeverityBadge sev={f.severity} /></td>
                    <td>
                      <div className="fw-semibold">{f.title}</div>
                      <div className="small text-secondary">{f.category} · {f.plugin}</div>
                    </td>
                    <td className="small text-break" style={{ maxWidth: 240 }}>{f.target}</td>
                    <td className="text-end fw-semibold">{f.cvss_score.toFixed(1)}</td>
                    <td className="text-end small text-secondary">
                      {f.epss != null ? `${(f.epss * 100).toFixed(0)}%` : '-'}
                    </td>
                  </tr>
                ))}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={5} className="text-center text-secondary py-5">
                      <img src={analystImg} alt="" style={{ height: 120, opacity: .85 }} className="mb-3 d-block mx-auto" />
                      No findings match the current filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="card-footer bg-white small text-secondary">
            {filtered.length} finding{filtered.length === 1 ? '' : 's'}
          </div>
        </div>
      )}
    </AppShell>
  )
}
