import { useState } from 'react'
import { Play } from 'lucide-react'
import { useScans } from '../data/store'
import { AppShell } from '../components/AppShell'
import { StatusBadge } from '../components/Badges'
import { formatDate, SEVERITY_COLOR, SEVERITY_ORDER, ISEP } from '../lib/ui'
import devImg from '../assets/isep/squirrel-dev-cut.png'

export function Scans() {
  const { scans, loading } = useScans()
  const [target, setTarget] = useState('http://127.0.0.1:3000')
  const [authorized, setAuthorized] = useState(false)

  return (
    <AppShell
      title="Scans"
      subtitle="Launch and follow your attack simulations"
      theme="scans"
    >
      <div className="row g-3 isep-rise">
        {/* Launch form */}
        <div className="col-lg-4">
          <div className="card border-0 shadow-sm">
            <div className="card-header bg-white fw-semibold" style={{ color: 'var(--isep-blue-dark)' }}>
              New scan
            </div>
            <div className="card-body">
              <img src={devImg} alt="" className="d-block mx-auto mb-3" style={{ height: 110 }} />
              <label className="form-label small fw-semibold">Target URL</label>
              <input
                className="form-control mb-3"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="http://127.0.0.1:3000"
              />
              <div className="form-check mb-3">
                <input
                  className="form-check-input"
                  type="checkbox"
                  id="authz"
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                />
                <label className="form-check-label small" htmlFor="authz">
                  I am authorized to scan this target
                </label>
              </div>
              <button className="btn btn-primary w-100 d-flex align-items-center justify-content-center gap-2" disabled={!authorized}>
                <Play size={16} /> Launch scan
              </button>
              <p className="small text-secondary mt-3 mb-0">
                Ethics gate: the scan runs only against private lab targets with explicit authorization.
              </p>
            </div>
          </div>
        </div>

        {/* Scan list */}
        <div className="col-lg-8">
          {loading ? (
            <div className="text-secondary">Loading...</div>
          ) : (
            <div className="d-flex flex-column gap-3">
              {scans.map((s) => {
                const sev = s.report.summary.by_severity
                return (
                  <div key={s.id} className="card shadow-sm">
                    <div className="card-body">
                      <div className="d-flex justify-content-between align-items-start mb-2">
                        <div>
                          <h2 className="h6 mb-1">{s.name}</h2>
                          <div className="small text-secondary">{s.target}</div>
                        </div>
                        <StatusBadge status={s.status} />
                      </div>

                      {s.status === 'running' && s.progress != null && (
                        <div className="progress mb-2" style={{ height: 6 }}>
                          <div
                            className="progress-bar"
                            style={{ width: `${s.progress}%`, background: 'var(--isep-blue)' }}
                          />
                        </div>
                      )}

                      {s.error && (
                        <div
                          className="py-2 px-3 small mb-2 rounded-1"
                          style={{
                            background: '#f2f5f8',
                            borderLeft: `3px solid ${ISEP.navy}`,
                            color: ISEP.ink,
                          }}
                        >
                          {s.error}
                        </div>
                      )}

                      <div className="d-flex flex-wrap gap-3 align-items-center">
                        <span className="small text-secondary">{formatDate(s.startedAt)}</span>
                        <span className="small">
                          <strong>{s.report.summary.total}</strong> findings
                        </span>
                        {SEVERITY_ORDER.map((k) => (
                          <span
                            key={k}
                            className="small d-inline-flex align-items-center gap-1"
                            style={{ color: ISEP.ink }}
                            title={k}
                          >
                            <span
                              aria-hidden="true"
                              style={{
                                width: 8,
                                height: 8,
                                borderRadius: 2,
                                background: SEVERITY_COLOR[k],
                                display: 'inline-block',
                              }}
                            />
                            {k.charAt(0)} {sev[k]}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </div>
    </AppShell>
  )
}
