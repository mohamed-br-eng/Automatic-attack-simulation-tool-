import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import {
  PieChart, Pie, Cell, ResponsiveContainer, Tooltip,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from 'recharts'
import { ShieldAlert, Radar, AlertTriangle, Activity } from 'lucide-react'
import { useScans } from '../data/store'
import { AppShell } from '../components/AppShell'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import { SEVERITY_COLOR, SEVERITY_ORDER, formatDate, ISEP } from '../lib/ui'
import type { Finding, Severity } from '../data/schema'

export function Overview() {
  const { scans, loading } = useScans()

  const stats = useMemo(() => {
    const findings: Finding[] = scans.flatMap((s) => s.report.findings)
    const bySeverity = SEVERITY_ORDER.map((sev) => ({
      name: sev,
      value: findings.filter((f) => f.severity === sev).length,
    }))
    const byCategory = Object.entries(
      findings.reduce<Record<string, number>>((acc, f) => {
        const key = f.category.split(' ').slice(1).join(' ') || f.category
        acc[key] = (acc[key] ?? 0) + 1
        return acc
      }, {}),
    )
      .map(([name, value]) => ({ name, value }))
      .sort((a, b) => b.value - a.value)
    const topRisks = [...findings]
      .sort((a, b) => b.cvss_score - a.cvss_score)
      .slice(0, 5)
    const criticalHigh = findings.filter(
      (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
    ).length
    return { findings, bySeverity, byCategory, topRisks, criticalHigh }
  }, [scans])

  // ISEP blues only. Weight is carried by the depth of the navy, never by red.
  const cards = [
    { label: 'Total findings', value: stats.findings.length, icon: ShieldAlert, accent: ISEP.blue },
    { label: 'Critical + High', value: stats.criticalHigh, icon: AlertTriangle, accent: ISEP.navy },
    { label: 'Scans', value: scans.length, icon: Radar, accent: ISEP.blueDark },
    { label: 'Active now', value: scans.filter((s) => s.status === 'running').length, icon: Activity, accent: ISEP.blueMid },
  ]

  return (
    <AppShell
      title="Overview"
      subtitle="Security posture across all simulated attacks"
      theme="overview"
    >
      {loading ? (
        <div className="text-secondary">Loading...</div>
      ) : (
        <>
          {/* Stat cards */}
          <div className="row g-3 mb-4 isep-rise">
            {cards.map((c) => (
              <div className="col-6 col-xl-3" key={c.label}>
                <div className="card border-0 shadow-sm h-100">
                  <div className="card-body d-flex align-items-center gap-3">
                    <div
                      className="d-flex align-items-center justify-content-center rounded-3"
                      style={{
                        width: 46,
                        height: 46,
                        background: `${c.accent}14`,
                        color: c.accent,
                        flexShrink: 0,
                      }}
                    >
                      <c.icon size={22} strokeWidth={2} />
                    </div>
                    <div>
                      <div className="fs-3 fw-bold lh-1" style={{ color: 'var(--isep-blue-dark)' }}>
                        {c.value}
                      </div>
                      <div className="small text-secondary">{c.label}</div>
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>

          <div className="row g-3 mb-4 isep-rise isep-rise-2">
            {/* Severity donut */}
            <div className="col-lg-5">
              <div className="card shadow-sm h-100">
                <div className="card-header bg-white fw-semibold" style={{ color: 'var(--isep-blue-dark)' }}>
                  Findings by severity
                </div>
                <div className="card-body">
                  <ResponsiveContainer width="100%" height={240}>
                    <PieChart>
                      <Pie
                        data={stats.bySeverity.filter((d) => d.value > 0)}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={60}
                        outerRadius={95}
                        paddingAngle={2}
                      >
                        {stats.bySeverity
                          .filter((d) => d.value > 0)
                          .map((d) => (
                            <Cell key={d.name} fill={SEVERITY_COLOR[d.name as Severity]} />
                          ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="d-flex flex-wrap justify-content-center gap-3 mt-2">
                    {stats.bySeverity.map((d) => (
                      <span key={d.name} className="small d-flex align-items-center gap-1">
                        <span className="d-inline-block rounded-circle" style={{ width: 10, height: 10, background: SEVERITY_COLOR[d.name as Severity] }} />
                        {d.name} <strong>{d.value}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* Category bar chart */}
            <div className="col-lg-7">
              <div className="card shadow-sm h-100">
                <div className="card-header bg-white fw-semibold" style={{ color: 'var(--isep-blue-dark)' }}>
                  Findings by OWASP category
                </div>
                <div className="card-body">
                  <ResponsiveContainer width="100%" height={260}>
                    <BarChart data={stats.byCategory} layout="vertical" margin={{ left: 20, right: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" horizontal={false} />
                      <XAxis type="number" allowDecimals={false} fontSize={12} />
                      <YAxis type="category" dataKey="name" width={150} fontSize={11} />
                      <Tooltip />
                      <Bar dataKey="value" fill="#0062A3" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          </div>

          <div className="row g-3 isep-rise isep-rise-3">
            {/* Top risks */}
            <div className="col-lg-7">
              <div className="card shadow-sm h-100">
                <div className="card-header bg-white fw-semibold d-flex justify-content-between align-items-center" style={{ color: 'var(--isep-blue-dark)' }}>
                  Top risks
                  <Link to="/findings" className="small">View all</Link>
                </div>
                <div className="table-responsive">
                  <table className="table table-hover align-middle mb-0">
                    <thead>
                      <tr className="small text-secondary">
                        <th>Finding</th><th>Severity</th><th className="text-end">CVSS</th>
                      </tr>
                    </thead>
                    <tbody>
                      {stats.topRisks.map((f) => (
                        <tr key={f.id}>
                          <td>
                            <div className="fw-semibold">{f.title}</div>
                            <div className="small text-secondary">{f.category}</div>
                          </td>
                          <td><SeverityBadge sev={f.severity} /></td>
                          <td className="text-end fw-semibold">{f.cvss_score.toFixed(1)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            {/* Recent scans */}
            <div className="col-lg-5">
              <div className="card shadow-sm h-100">
                <div className="card-header bg-white fw-semibold d-flex justify-content-between align-items-center" style={{ color: 'var(--isep-blue-dark)' }}>
                  Recent scans
                  <Link to="/scans" className="small">View all</Link>
                </div>
                <ul className="list-group list-group-flush">
                  {scans.map((s) => (
                    <li key={s.id} className="list-group-item">
                      <div className="d-flex justify-content-between align-items-start">
                        <div>
                          <div className="fw-semibold">{s.name}</div>
                          <div className="small text-secondary">{s.target}</div>
                        </div>
                        <StatusBadge status={s.status} />
                      </div>
                      <div className="small text-secondary mt-1">{formatDate(s.startedAt)}</div>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </>
      )}
    </AppShell>
  )
}
