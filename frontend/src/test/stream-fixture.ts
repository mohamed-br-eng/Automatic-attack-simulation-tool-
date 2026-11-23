import type { AssistantResponse } from '@/data/assistant-api'
export const streamId = '12345678-1234-4234-8234-123456789abc'
export function events(response: AssistantResponse) {
  const rows: { event: string; payload: Record<string, unknown> }[] = [
    'accepted',
    'retrieving',
    'generating',
    'validating',
    'preparing',
  ].map((phase) => ({ event: 'status', payload: { phase } }))
  if (response.status === 'answered') {
    for (const citation of response.citations)
      rows.push({ event: 'citation', payload: { citation } })
    for (const name of ['description', 'remediation', 'verification'] as const)
      rows.push({
        event: 'section',
        payload: { name, claims: response.sections[name] },
      })
  } else
    rows.push({
      event:
        response.status === 'clarification_required'
          ? 'clarification'
          : response.status === 'abstained'
            ? 'abstention'
            : 'error',
      payload: { status: response.status, message: response.answer_text },
    })
  if (response.answer_markdown && response.presentation) {
    const chunks = Array.from(response.answer_markdown)
    for (
      let offset = 0, index = 0;
      offset < chunks.length;
      offset += 768, index++
    )
      rows.push({
        event: 'markdown',
        payload: {
          index,
          text: chunks.slice(offset, offset + 768).join(''),
          presentation: response.presentation,
        },
      })
  }
  rows.push({
    event: 'uncertainty',
    payload: {
      uncertainty: response.uncertainty,
      requires_verification: true,
      finding_cwe_assignments: [],
    },
  })
  rows.push({
    event: 'complete',
    payload: { status: response.status, response },
  })
  return rows
}
export function encode(rows: ReturnType<typeof events>) {
  return rows
    .map(
      (row, i) =>
        `id: ${streamId}:${i + 1}\nevent: ${row.event}\ndata: ${JSON.stringify({ version: '1.0', request_id: streamId, sequence: i + 1, ...row.payload })}\n\n`,
    )
    .join('')
}
export function streamReply(response: AssistantResponse) {
  return new Response(encode(events(response)), {
    headers: { 'Content-Type': 'text/event-stream' },
  })
}
