import { useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { useScans } from '../data/store'
import { AppShell } from '../components/AppShell'
import { SEVERITY_COLOR, SEVERITY_ORDER, formatDate, ISEP } from '../lib/ui'
import teamImg from '../assets/isep/squirrel-team-cut.png'

export function Reports() {
  const { scans, loading } = useScans()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [openId, setOpenId] = useState<string | null>(null)

  const withFindings = scans.filter((s) => s.report.summary.total > 0)
  const current = scans.find((s) => s.id === selectedId) ?? withFindings[0] ?? scans[0]

  if (loading) {
    return (
      <AppShell title="Reports" subtitle="Executive and technical scan reports" theme="reports">
        <div className="text-secondary">Loading...</div>
      </AppShell>
    )
  }

  if (!current) {
    return (
      <AppShell title="Reports" subtitle="Executive and technical scan reports" theme="reports">
        <div className="card border-0 shadow-sm text-center py-5 isep-rise">
          <img src={teamImg} alt="" className="d-block mx-auto mb-3" style={{ height: 140 }} />
          <div className="text-secondary">No reports yet. Run a scan to generate one.</div>
        </div>
      </AppShell>
    )
  }

  const { meta, summary, findings } = current.report

  return (
    <AppShell title="Reports" subtitle="Executive and technical scan reports" theme="reports">
      <div className="row g-3 isep-rise">
        {/* Scan selector */}
        <div className="col-lg-3">
          <div className="card border-0 shadow-sm">
            <div
              className="card-header bg-white fw-semibold"
              style={{ color: ISEP.blueDark, fontSize: '.85rem' }}
            >
              Scans
            </div>
            <div className="list-group list-group-flush">
              {scans.map((s) => {
                const active = s.id === current.id
                return (
                  <button
                    key={s.id}
                    type="button"
                    className="list-group-item list-group-item-action border-0 py-2 px-3"
                    style={{
                      background: active ? '#eef4f9' : 'transparent',
                      borderLeft: `3px solid ${active ? ISEP.blue : 'transparent'}`,
                      color: ISEP.ink,
                    }}
                    onClick={() => {
                      setSelectedId(s.id)
                      setOpenId(null)
                    }}
                  >
                    <div className="fw-semibold small">{s.name}</div>
                    <div className="small text-secondary">
                      {s.report.summary.total} findings
                    </div>
                  </button>
                )
              })}
            </div>
          </div>
        </div>

        {/* Report */}
        <div className="col-lg-9">
          {/* Report header: plain facts, no coloured banner */}
          <div className="card border-0 shadow-sm mb-3">
            <div className="card-body">
              <div className="d-flex flex-wrap justify-content-between align-items-start gap-2 mb-3">
                <div>
                  <div className="fw-semibold" style={{ color: ISEP.blueDark, fontSize: '1.05rem' }}>
                    {current.name}
                  </div>
                  <div className="small text-secondary">Report {meta.scan_id}</div>
                </div>
                <div className="d-flex align-items-center gap-2">
                  <span className="small text-secondary">Posture</span>
                  <span
                    aria-hidden="true"
                    style={{
                      width: 10,
                      height: 10,
                      borderRadius: 2,
                      background: SEVERITY_COLOR[summary.posture],
                      display: 'inline-block',
                    }}
                  />
                  <span className="fw-semibold small" style={{ color: ISEP.ink }}>
                    {summary.posture}
                  </span>
                </div>
              </div>

              <dl className="row small mb-3 g-0">
                <dt className="col-sm-3 text-secondary fw-normal py-1">Target</dt>
                <dd className="col-sm-9 py-1 mb-0 text-break">{meta.target}</dd>
                <dt className="col-sm-3 text-secondary fw-normal py-1">Generated</dt>
                <dd className="col-sm-9 py-1 mb-0">{formatDate(meta.generated_at)}</dd>
                <dt className="col-sm-3 text-secondary fw-normal py-1">Findings</dt>
                <dd className="col-sm-9 py-1 mb-0">{summary.total}</dd>
              </dl>

              <div className="d-flex flex-wrap gap-4 pt-3" style={{ borderTop: '1px solid #edf1f4' }}>
                {SEVERITY_ORDER.map((sev) => (
                  <div key={sev} className="d-flex align-items-center gap-2">
                    <span
                      aria-hidden="true"
                      style={{
                        width: 10,
                        height: 10,
                        borderRadius: 2,
                        background: SEVERITY_COLOR[sev],
                        display: 'inline-block',
                      }}
                    />
                    <span className="small text-secondary">{sev}</span>
                    <span className="small fw-semibold" style={{ color: ISEP.ink }}>
                      {summary.by_severity[sev]}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Findings list */}
          <div className="card border-0 shadow-sm">
            <div
              className="card-header bg-white fw-semibold"
              style={{ color: ISEP.blueDark, fontSize: '.85rem' }}
            >
              Findings
            </div>

            {findings.length === 0 ? (
              <div className="card-body text-secondary small">
                This scan produced no findings.
              </div>
            ) : (
              <div>
                {findings.map((f) => {
                  const open = openId === f.id
                  return (
                    <div key={f.id} style={{ borderTop: '1px solid #edf1f4' }}>
                      <button
                        type="button"
                        className="btn w-100 text-start d-flex align-items-center gap-3 px-3 py-3"
                        style={{ borderRadius: 0, background: open ? '#f7fafc' : 'transparent' }}
                        onClick={() => setOpenId(open ? null : f.id)}
                        aria-expanded={open}
                      >
                        <span
                          aria-hidden="true"
                          style={{
                            width: 10,
                            height: 10,
                            borderRadius: 2,
                            background: SEVERITY_COLOR[f.severity],
                            display: 'inline-block',
                            flexShrink: 0,
                          }}
                        />
                        <span
                          className="small fw-medium text-secondary"
                          style={{ width: 72, flexShrink: 0 }}
                        >
                          {f.severity}
                        </span>
                        <span
                          className="fw-semibold flex-grow-1"
                          style={{ color: ISEP.ink, fontSize: '.92rem', minWidth: 0 }}
                        >
                          {f.title}
                        </span>
                        <span className="small text-secondary flex-shrink-0">
                          CVSS {f.cvss_score.toFixed(1)}
                        </span>
                        <ChevronDown
                          size={16}
                          className="flex-shrink-0 text-secondary"
                          style={{
                            transform: open ? 'rotate(180deg)' : 'none',
                            transition: 'transform .18s ease',
                          }}
                        />
                      </button>

                      {open && (
                        <div className="px-3 pb-3" style={{ background: '#f7fafc' }}>
                          <div className="small text-secondary mb-3">
                            {f.category} · {f.plugin} · {f.target}
                          </div>
                          <div className="small mb-3">
                            <div className="fw-semibold mb-1" style={{ color: ISEP.blueDark }}>
                              Evidence
                            </div>
                            <div style={{ color: ISEP.ink }}>{f.evidence}</div>
                          </div>
                          <div className="small mb-3">
                            <div className="fw-semibold mb-1" style={{ color: ISEP.blueDark }}>
                              Recommendation
                            </div>
                            <div style={{ color: ISEP.ink }}>{f.recommendation}</div>
                          </div>
                          {f.cvss_vector && (
                            <code
                              className="small d-block text-break p-2 rounded-1"
                              style={{ background: '#eef2f6', color: ISEP.blueDark }}
                            >
                              {f.cvss_vector}
                            </code>
                          )}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </AppShell>
  )
}
