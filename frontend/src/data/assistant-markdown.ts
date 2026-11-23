// Mirrors canonical-markdown-v1. Presentation validation is independent of grounding.
export interface Presentation {
  version: 'canonical-markdown-v1' | 'canonical-markdown-v2'
  focus: 'definition' | 'remediation' | 'verification' | 'overview'
  detail: 'concise' | 'standard' | 'detailed'
  code_requested: boolean
}
interface Claim {
  text: string
  source_ids: string[]
}
interface Content {
  status: string
  answer_text: string
  citations: { id: string }[]
  sections: {
    description: Claim[]
    remediation: Claim[]
    verification: Claim[]
  }
}
export const defaultPresentation: Presentation = {
  version: 'canonical-markdown-v2',
  focus: 'overview',
  detail: 'standard',
  code_requested: false,
}
export function escapeMarkdown(value: string) {
  return value
    .replace(/([\\`*{}_[\]()#+.!|>~-])/g, '\\$1')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
}
function claimMarkdown(value: string) {
  const tokens = /(^```([a-zA-Z0-9_+-]*)\n[\s\S]*?\n```(?=\n|$))|(`[^`\n]+`)/gm
  let result = '',
    offset = 0
  for (const match of value.matchAll(tokens)) {
    result += escapeMarkdown(value.slice(offset, match.index)) + match[0]
    offset = match.index + match[0].length
  }
  return result + escapeMarkdown(value.slice(offset))
}
export function composeMarkdown(
  value: Content,
  presentation: Presentation = defaultPresentation,
) {
  if (value.status !== 'answered') return escapeMarkdown(value.answer_text)
  const sources = new Map(value.citations.map((s, i) => [s.id, i + 1]))
  const render = (row: Claim) => {
    const text = claimMarkdown(row.text)
    return (
      text +
      (text.includes('```') ? '\n\n' : ' ') +
      row.source_ids.map((id) => `[${sources.get(id)}](#cite-${id})`).join(' ')
    )
  }
  const { focus, detail } = presentation
  const groups: (keyof Content['sections'])[] =
    focus === 'definition' &&
    detail !== 'detailed' &&
    (presentation.version === 'canonical-markdown-v1' ||
      !presentation.code_requested)
      ? ['description']
      : focus === 'remediation' && detail === 'concise'
        ? ['remediation']
        : focus === 'verification' && detail !== 'detailed'
          ? ['verification']
          : focus === 'remediation' && detail === 'standard'
            ? presentation.version === 'canonical-markdown-v1'
              ? ['remediation', 'verification']
              : ['description', 'remediation', 'verification']
            : ['description', 'remediation', 'verification']
  const take = (name: keyof Content['sections']) => {
    let rows = value.sections[name]
    if (
      presentation.version === 'canonical-markdown-v2' &&
      !presentation.code_requested &&
      detail !== 'detailed'
    )
      rows = rows.filter((row) => !row.text.includes('```'))
    if (!rows.length) rows = value.sections[name].slice(0, 1)
    return detail === 'concise' ? rows.slice(0, 1) : rows
  }
  const blocks: string[] = []
  for (const name of groups) {
    const rows = take(name)
    if (name === 'remediation' && !rows.some((row) => row.text.includes('```')))
      blocks.push(rows.map((row, i) => `${i + 1}. ${render(row)}`).join('\n'))
    else blocks.push(...rows.map(render))
  }
  if (
    presentation.code_requested &&
    !groups.some((name) => take(name).some((row) => row.text.includes('```')))
  )
    blocks.push(
      '*The retrieved guidance does not include a reviewed code example or command.*',
    )
  return blocks.join('\n\n')
}
