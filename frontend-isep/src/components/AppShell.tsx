import { NavLink, Link } from 'react-router-dom'
import type { ReactNode } from 'react'
import {
  LayoutDashboard,
  ShieldAlert,
  Radar,
  FileText,
  MessageSquare,
} from 'lucide-react'
import { useScans } from '../data/store'
import logoColor from '../assets/isep/isep-logo-color.png'
import defenderImg from '../assets/isep/squirrel-defender-cut.png'
import analystImg from '../assets/isep/squirrel-analyst-cut.png'
import devImg from '../assets/isep/squirrel-dev-cut.png'
import teamImg from '../assets/isep/squirrel-team-cut.png'
import buildingImg from '../assets/isep/squirrel-building.png'
import bannerImg from '../assets/isep/isep-cyber-banner.png'

const NAV = [
  { to: '/dashboard', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/findings', label: 'Findings', icon: ShieldAlert, end: false },
  { to: '/scans', label: 'Scans', icon: Radar, end: false },
  { to: '/reports', label: 'Reports', icon: FileText, end: false },
  { to: '/assistant', label: 'Assistant', icon: MessageSquare, end: false },
]

export type ThemeKey = 'overview' | 'findings' | 'scans' | 'reports' | 'assistant'

// Each page gets its own photo banner and its own mascot. The photo lives only
// in the header band, so it stays clearly visible and never sits underneath the
// data below it. The ISEP gold rule closes the band.
const ISEP_GOLD = '#F59D00'

const THEMES: Record<ThemeKey, { mascot: string; image: string; overlay: string }> = {
  overview: {
    mascot: analystImg,
    image: buildingImg,
    overlay:
      'linear-gradient(100deg, rgba(0,45,75,.95) 0%, rgba(0,77,128,.86) 48%, rgba(0,98,163,.52) 100%)',
  },
  findings: {
    mascot: defenderImg,
    image: bannerImg,
    overlay:
      'linear-gradient(100deg, rgba(0,57,94,.95) 0%, rgba(0,86,142,.84) 50%, rgba(0,112,175,.50) 100%)',
  },
  scans: {
    mascot: devImg,
    image: buildingImg,
    overlay:
      'linear-gradient(80deg, rgba(0,50,83,.95) 0%, rgba(0,80,132,.86) 52%, rgba(0,105,172,.48) 100%)',
  },
  reports: {
    mascot: teamImg,
    image: bannerImg,
    overlay:
      'linear-gradient(110deg, rgba(0,48,79,.95) 0%, rgba(0,90,148,.84) 50%, rgba(0,118,186,.48) 100%)',
  },
  assistant: {
    mascot: defenderImg,
    image: buildingImg,
    overlay:
      'linear-gradient(95deg, rgba(0,40,67,.96) 0%, rgba(0,72,120,.88) 50%, rgba(0,100,165,.52) 100%)',
  },
}

export function AppShell({
  title,
  subtitle,
  theme = 'overview',
  children,
}: {
  title: string
  subtitle?: string
  theme?: ThemeKey
  children: ReactNode
}) {
  const { mode } = useScans()
  const t = THEMES[theme]

  return (
    <div
      className="d-flex min-vh-100"
      style={{
        // Keeps the white sidebar column running the full height of the page,
        // however long the content gets.
        background: 'linear-gradient(to right, #ffffff 0, #ffffff 248px, #f4f7fa 248px)',
      }}
    >
      {/* Sidebar: white, so the blue ISEP logo reads at full strength */}
      <aside
        className="d-none d-lg-flex flex-column flex-shrink-0"
        style={{
          width: 248,
          background: '#ffffff',
          borderRight: '1px solid #e2e8ee',
          position: 'sticky',
          top: 0,
          height: '100vh',
        }}
      >
        <Link to="/" className="d-block text-decoration-none px-4 pt-4 pb-3">
          <img src={logoColor} alt="ISEP" style={{ height: 44 }} />
          <div className="mt-3 fs-5 fw-semibold lh-1" style={{ color: '#00395E' }}>
            Sentinel
          </div>
          <div style={{ fontSize: '.75rem', color: '#8a9aa7' }}>
            Attacks Simulation Tool
          </div>
        </Link>

        <div className="mx-4 mb-2" style={{ height: 1, background: '#e9eef3' }} />

        <nav className="nav flex-column px-2 gap-1">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className="nav-link isep-nav-link d-flex align-items-center gap-3 px-3 py-2"
            >
              <Icon size={17} strokeWidth={1.9} />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="mt-auto px-4 pb-4">
          <span style={{ fontSize: '.72rem', color: '#9aa8b4' }}>ISEP Cybersecurity</span>
        </div>
      </aside>

      {/* Main */}
      <div className="flex-grow-1 d-flex flex-column" style={{ minWidth: 0 }}>
        <main className="px-4 py-4 flex-grow-1">
          <div className="mx-auto w-100" style={{ maxWidth: 1280 }}>
            {/* Page banner: photo background, large mascot, ISEP gold rule */}
            <div
              className="d-flex align-items-end justify-content-between gap-4 mb-4 px-4 rounded-2 overflow-hidden isep-rise"
              style={{
                backgroundImage: `${t.overlay}, url(${t.image})`,
                backgroundSize: 'cover',
                backgroundPosition: 'center',
                borderBottom: `4px solid ${ISEP_GOLD}`,
                minHeight: 210,
              }}
            >
              <div className="py-4">
                <h1 className="h2 mb-2 fw-bold text-white">{title}</h1>
                {subtitle && (
                  <p className="mb-3" style={{ color: 'rgba(255,255,255,.82)', fontSize: '.95rem' }}>
                    {subtitle}
                  </p>
                )}
                <div className="d-flex align-items-center gap-3">
                  <Link to="/scans" className="btn btn-light btn-sm fw-semibold">
                    Launch scan
                  </Link>
                  <span
                    className="px-2 py-1 rounded-1"
                    style={{
                      fontSize: '.72rem',
                      color: 'rgba(255,255,255,.85)',
                      border: '1px solid rgba(255,255,255,.4)',
                    }}
                  >
                    data: {mode}
                  </span>
                </div>
              </div>

              <img
                src={t.mascot}
                alt=""
                aria-hidden="true"
                className="d-none d-md-block flex-shrink-0"
                style={{ height: 210, objectFit: 'contain', marginBottom: -4 }}
              />
            </div>

            {children}
          </div>
        </main>
      </div>
    </div>
  )
}
