import type { Severity } from '../data/schema'

// ISEP-only palette. No red, no pink, no orange.
// Severity is encoded by BLUE INTENSITY: the deeper the navy, the more severe.
// This is a standard sequential encoding and keeps the whole product on the
// ISEP identity instead of the usual red/amber/green security cliche.
export const ISEP = {
  navy: '#00304F',
  blueDark: '#004D80',
  blue: '#0062A3',
  blueMid: '#5E9AC4',
  blueSoft: '#A3B8C6',
  blueLight: '#D4E7F2',
  greyLight: '#E3E2E2',
  ink: '#1F2D3A',
}

export const SEVERITY_COLOR: Record<Severity, string> = {
  CRITICAL: ISEP.navy,
  HIGH: ISEP.blueDark,
  MEDIUM: ISEP.blue,
  LOW: ISEP.blueMid,
  INFO: ISEP.blueSoft,
}

export const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

function hexToRgb(hex: string) {
  const n = parseInt(hex.slice(1), 16)
  return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 }
}

// Subtle tinted label, used where a plain swatch is not enough (report counts).
export function severitySoft(sev: Severity) {
  const { r, g, b } = hexToRgb(SEVERITY_COLOR[sev])
  return {
    backgroundColor: `rgba(${r}, ${g}, ${b}, 0.10)`,
    color: SEVERITY_COLOR[sev],
    border: `1px solid rgba(${r}, ${g}, ${b}, 0.22)`,
  }
}

export function formatDate(iso: string | null): string {
  if (!iso) return '-'
  const d = new Date(iso)
  return d.toLocaleString('en-GB', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

// Status also stays inside the ISEP blue family. The written label carries the
// meaning, so the color stays decorative and never turns red.
export const STATUS_META: Record<string, { label: string; color: string }> = {
  completed: { label: 'Completed', color: ISEP.blue },
  running: { label: 'Running', color: ISEP.blueMid },
  failed: { label: 'Failed', color: ISEP.navy },
  queued: { label: 'Queued', color: ISEP.blueSoft },
  snapshot: { label: 'Snapshot', color: ISEP.blueDark },
}
