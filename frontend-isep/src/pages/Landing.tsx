import { Link } from 'react-router-dom'
import { ShieldCheck, KeyRound, Lock, Bug, Radar, ArrowRight } from 'lucide-react'
import logoWhite from '../assets/isep/isep-logo-white-cut.png'
import squirrel from '../assets/isep/squirrel-defender.png'
import building from '../assets/isep/squirrel-building.png'

const MODULES = [
  { icon: KeyRound, title: 'Authentication', desc: 'Brute force, HTTP Basic and Digest, JWT forgery.', tag: 'A07:2025' },
  { icon: Lock, title: 'Access control', desc: 'IDOR, SSRF, open redirect, path traversal.', tag: 'A01:2025' },
  { icon: Bug, title: 'Injection', desc: 'SQL injection and reflected XSS, inert canaries.', tag: 'A05:2025' },
  { icon: Radar, title: 'Reconnaissance', desc: 'Crawling, security headers, CORS, fingerprinting.', tag: 'A02:2025' },
]

export function Landing() {
  return (
    <div className="d-flex flex-column min-vh-100 bg-white">
      {/* Nav */}
      <header style={{ background: 'var(--isep-blue)' }}>
        <div className="container py-3 d-flex align-items-center justify-content-between gap-3">
          <Link to="/" className="d-flex align-items-center gap-3 text-decoration-none">
            <img src={logoWhite} alt="ISEP" height={42} />
            <span className="fw-semibold text-white fs-5">Sentinel</span>
          </Link>
          <Link to="/dashboard" className="btn btn-light fw-semibold">
            Open dashboard
          </Link>
        </div>
      </header>

      {/* Hero */}
      <section className="container py-5 my-md-4">
        <div className="row align-items-center g-5">
          <div className="col-lg-6">
            <span className="badge rounded-1 mb-3 px-3 py-2" style={{ background: 'var(--isep-blue-light)', color: 'var(--isep-blue-dark)' }}>
              ISEP Cybersecurity
            </span>
            <h1 className="fw-bold mb-4" style={{ color: 'var(--isep-blue-dark)', fontSize: 'clamp(2.2rem, 5vw, 3.4rem)', lineHeight: 1.1 }}>
              Simulate the attacks.<br />Read the risk clearly.
            </h1>
            <p className="fs-5 text-secondary mb-4" style={{ maxWidth: 460 }}>
              15 attack modules against a target you own. Every finding scored
              with CVSS 4.0 and explained in plain language.
            </p>
            <div className="d-flex flex-wrap gap-3">
              <Link to="/dashboard" className="btn btn-primary btn-lg px-4 d-inline-flex align-items-center gap-2">
                Open dashboard <ArrowRight size={18} />
              </Link>
              <Link to="/assistant" className="btn btn-outline-primary btn-lg px-4">Ask the assistant</Link>
            </div>
          </div>
          <div className="col-lg-6 text-center">
            <img src={squirrel} alt="ISEP mascot defending a network" className="img-fluid" style={{ maxHeight: 380 }} />
          </div>
        </div>
      </section>

      {/* Modules */}
      <section className="container pb-5">
        <div className="text-center mb-5">
          <h2 className="fw-bold mb-2" style={{ color: 'var(--isep-blue-dark)' }}>What Sentinel tests</h2>
          <p className="text-secondary">Mapped to the OWASP Top 10 2025.</p>
        </div>
        <div className="row g-4">
          {MODULES.map((m) => (
            <div className="col-md-6 col-xl-3" key={m.title}>
              <div className="h-100 p-4 rounded-1 border bg-white">
                <div className="d-inline-flex align-items-center justify-content-center rounded-1 mb-3"
                  style={{ width: 52, height: 52, background: 'var(--isep-blue-light)', color: 'var(--isep-blue)' }}>
                  <m.icon size={26} />
                </div>
                <div className="d-flex align-items-center justify-content-between mb-2">
                  <h3 className="h6 mb-0 fw-semibold">{m.title}</h3>
                  <span className="small text-secondary">{m.tag}</span>
                </div>
                <p className="small text-secondary mb-0">{m.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Stats band over the ISEP photo */}
      <section
        className="position-relative text-white py-5"
        style={{
          backgroundImage: `linear-gradient(rgba(0,77,128,.88), rgba(0,98,163,.88)), url(${building})`,
          backgroundSize: 'cover',
          backgroundPosition: 'center',
        }}
      >
        <div className="container py-4">
          <div className="row text-center g-4">
            {[
              ['15', 'Attack modules'],
              ['CVSS 4.0', 'Risk scoring'],
              ['EPSS', 'Exploit prediction'],
              ['100%', 'From scratch'],
            ].map(([n, l]) => (
              <div className="col-6 col-lg-3" key={l}>
                <div className="display-6 fw-bold">{n}</div>
                <div className="text-white-50">{l}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="container py-5 text-center">
        <ShieldCheck size={40} style={{ color: 'var(--isep-blue)' }} className="mb-3" />
        <h2 className="fw-bold mb-4" style={{ color: 'var(--isep-blue-dark)' }}>Ready to run a scan?</h2>
        <Link to="/dashboard" className="btn btn-primary btn-lg px-5">Enter Sentinel</Link>
      </section>

      {/* Footer */}
      <footer className="mt-auto text-white" style={{ background: 'var(--isep-blue)' }}>
        <div className="container py-4 d-flex flex-wrap align-items-center justify-content-between gap-3">
          <img src={logoWhite} alt="ISEP" height={44} />
          <span className="small text-white-50">Sentinel - Automatic Attacks Simulation Tool - ISEP</span>
        </div>
      </footer>
    </div>
  )
}
