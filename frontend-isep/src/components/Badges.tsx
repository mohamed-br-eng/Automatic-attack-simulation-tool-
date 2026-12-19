import { SEVERITY_COLOR, STATUS_META, ISEP } from '../lib/ui'
import type { Severity } from '../data/schema'

// Sober, documentary severity marker: a small square swatch plus the label.
// No rounded pill, no tinted bubble - it reads cleanly inside a normal table.
export function SeverityBadge({ sev }: { sev: Severity }) {
  return (
    <span className="d-inline-flex align-items-center gap-2" style={{ whiteSpace: 'nowrap' }}>
      <span
        aria-hidden="true"
        style={{
          width: 10,
          height: 10,
          background: SEVERITY_COLOR[sev],
          display: 'inline-block',
          borderRadius: 2,
          flexShrink: 0,
        }}
      />
      <span className="small fw-medium" style={{ color: ISEP.ink }}>
        {sev}
      </span>
    </span>
  )
}

export function StatusBadge({ status }: { status: string }) {
  const meta = STATUS_META[status] ?? { label: status, color: ISEP.blueSoft }
  return (
    <span className="d-inline-flex align-items-center gap-2" style={{ whiteSpace: 'nowrap' }}>
      <span
        aria-hidden="true"
        style={{
          width: 8,
          height: 8,
          background: meta.color,
          display: 'inline-block',
          borderRadius: '50%',
          flexShrink: 0,
        }}
      />
      <span className="small fw-medium" style={{ color: ISEP.ink }}>
        {meta.label}
      </span>
    </span>
  )
}
