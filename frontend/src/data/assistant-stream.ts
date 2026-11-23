import { z } from 'zod'
import {
  AssistantApiError,
  assistantRequestSchema,
  assistantResponseSchema,
  claim,
  source,
  presentationSchema,
  type AssistantRequest,
  type AssistantResponse,
} from './assistant-api'
import { composeMarkdown, type Presentation } from './assistant-markdown'

const phases = [
  'accepted',
  'retrieving',
  'generating',
  'validating',
  'preparing',
] as const
const names = ['description', 'remediation', 'verification'] as const
export type Progress = (typeof phases)[number]
export interface StreamPreview {
  answer_markdown?: string
  presentation?: Presentation
  phase: Progress
  citations: AssistantResponse['citations']
  sections: AssistantResponse['sections']
}
export interface AssistantStreamApi {
  stream(
    request: AssistantRequest,
    options: {
      signal?: AbortSignal
      onUpdate: (preview: StreamPreview) => void
    },
  ): Promise<AssistantResponse>
}
const common = {
  version: z.literal('1.0'),
  request_id: z.uuid(),
  sequence: z.number().int().positive(),
}
const status = z.strictObject({ ...common, phase: z.enum(phases) })
const citation = z.strictObject({ ...common, citation: source })
const section = z.strictObject({
  ...common,
  name: z.enum(names),
  claims: z.array(claim).min(1).max(12),
})
const markdown = z.strictObject({
  ...common,
  index: z.number().int().nonnegative(),
  text: z.string().min(1).max(8000),
  presentation: presentationSchema,
})
const outcome = z.strictObject({
  ...common,
  status: assistantResponseSchema.shape.status,
  message: z.string().min(1).max(32000),
})
const uncertainty = z.strictObject({
  ...common,
  uncertainty: assistantResponseSchema.shape.uncertainty,
  requires_verification: z.literal(true),
  finding_cwe_assignments: z.array(z.never()).max(0),
})
const complete = z.strictObject({
  ...common,
  status: assistantResponseSchema.shape.status,
  response: assistantResponseSchema.optional(),
})
const invalid = () => new AssistantApiError('invalid_response')

// Finite stream, not an open subscription. EOF and the terminal DTO must agree.
export async function readAssistantStream(
  body: ReadableStream<Uint8Array>,
  request: AssistantRequest,
  update: (preview: StreamPreview) => void,
): Promise<AssistantResponse> {
  const reader = body.getReader(),
    decoder = new TextDecoder('utf-8', { fatal: true })
  let buffer = '',
    bytes = 0,
    sequence = 0,
    requestId = '',
    phaseIndex = -1,
    sectionIndex = 0,
    markdownIndex = 0
  let result: AssistantResponse | undefined,
    terminal = false,
    limitation: z.infer<typeof uncertainty> | undefined
  let failure: z.infer<typeof outcome> | undefined
  const preview: StreamPreview = {
    phase: 'accepted',
    citations: [],
    sections: { description: [], remediation: [], verification: [] },
  }
  const publish = () => update(structuredClone(preview))
  function frame(value: string) {
    const fields: Record<string, string> = {}
    const data: string[] = []
    for (const line of value.split(/\r?\n/)) {
      if (!line || line.startsWith(':')) continue
      const colon = line.indexOf(':')
      if (colon < 0) throw invalid()
      const key = line.slice(0, colon),
        raw = line.slice(colon + 1).replace(/^ /, '')
      if (key === 'data') data.push(raw)
      else if (!['id', 'event'].includes(key) || key in fields) throw invalid()
      else fields[key] = raw
    }
    if (!data.length && !Object.keys(fields).length) return // heartbeat
    if (terminal || ++sequence > 64) throw invalid()
    let raw: unknown
    try {
      raw = JSON.parse(data.join('\n'))
    } catch {
      throw invalid()
    }
    const identity = z.object(common).parse(raw)
    if (
      identity.sequence !== sequence ||
      fields.id !== `${identity.request_id}:${sequence}` ||
      (requestId && requestId !== identity.request_id)
    )
      throw invalid()
    requestId = identity.request_id
    switch (fields.event) {
      case 'status': {
        const event = status.parse(raw),
          index = phases.indexOf(event.phase)
        if (
          index <= phaseIndex ||
          preview.citations.length ||
          sectionIndex ||
          failure ||
          limitation ||
          (sequence === 1 && index !== 0)
        )
          throw invalid()
        phaseIndex = index
        preview.phase = event.phase
        publish()
        break
      }
      case 'citation': {
        const event = citation.parse(raw)
        if (
          phaseIndex !== 4 ||
          sectionIndex ||
          failure ||
          limitation ||
          preview.citations.some((s) => s.id === event.citation.id) ||
          preview.citations.length >= 40
        )
          throw invalid()
        preview.citations.push(event.citation)
        break
      }
      case 'section': {
        const event = section.parse(raw)
        if (
          phaseIndex !== 4 ||
          failure ||
          limitation ||
          event.name !== names[sectionIndex]
        )
          throw invalid()
        const seen = new Set(
          Object.values(preview.sections)
            .flat()
            .map((c) => c.claim_id),
        )
        for (const row of event.claims) {
          if (
            !new RegExp(`^kb\\.[a-z0-9.-]+:${event.name}:\\d+$`).test(
              row.claim_id,
            ) ||
            seen.has(row.claim_id) ||
            new Set(row.source_ids).size !== row.source_ids.length ||
            row.source_ids.some(
              (id) => !preview.citations.some((s) => s.id === id),
            )
          )
            throw invalid()
          seen.add(row.claim_id)
        }
        if (seen.size > 12) throw invalid()
        preview.sections[event.name] = event.claims
        sectionIndex++
        publish()
        break
      }
      case 'clarification':
      case 'abstention':
      case 'error': {
        const event = outcome.parse(raw)
        if (
          phaseIndex < 0 ||
          preview.citations.length ||
          sectionIndex ||
          failure ||
          limitation ||
          event.status === 'answered'
        )
          throw invalid()
        if (
          (fields.event === 'clarification') !==
            (event.status === 'clarification_required') ||
          (fields.event === 'abstention') !== (event.status === 'abstained')
        )
          throw invalid()
        failure = event
        break
      }
      case 'markdown': {
        const event = markdown.parse(raw)
        if (
          phaseIndex !== 4 ||
          limitation ||
          event.index !== markdownIndex++ ||
          (!failure && sectionIndex !== 3) ||
          (preview.presentation &&
            JSON.stringify(preview.presentation) !==
              JSON.stringify(event.presentation))
        )
          throw invalid()
        preview.presentation = event.presentation
        const expected = composeMarkdown(
          {
            status: failure?.status ?? 'answered',
            answer_text: failure?.message ?? '',
            citations: preview.citations,
            sections: preview.sections,
          },
          event.presentation,
        )
        const next = (preview.answer_markdown ?? '') + event.text
        if (!expected.startsWith(next) || next.length > 48000) throw invalid()
        preview.answer_markdown = next
        publish()
        break
      }
      case 'uncertainty': {
        if (limitation || (!failure && sectionIndex !== 3)) throw invalid()
        limitation = uncertainty.parse(raw)
        break
      }
      case 'complete': {
        const event = complete.parse(raw)
        if (!event.response) {
          if (
            !failure ||
            failure.status !== event.status ||
            !['timeout', 'provider_error'].includes(event.status) ||
            limitation
          )
            throw invalid()
        } else {
          const dto = event.response
          if (
            !limitation ||
            dto.status !== event.status ||
            dto.answer_markdown !== preview.answer_markdown ||
            JSON.stringify(dto.presentation) !==
              JSON.stringify(preview.presentation) ||
            JSON.stringify(dto.citations) !==
              JSON.stringify(preview.citations) ||
            JSON.stringify(dto.sections) !== JSON.stringify(preview.sections) ||
            JSON.stringify(dto.uncertainty) !==
              JSON.stringify(limitation.uncertainty) ||
            (dto.status === 'answered'
              ? !!failure
              : !failure ||
                failure.status !== dto.status ||
                failure.message !== dto.answer_text)
          )
            throw invalid()
          if (
            dto.status !== 'invalid_input' &&
            dto.referenced_finding_ids.join() !==
              (request.context === 'finding' ? request.finding.id : '')
          )
            throw invalid()
          result = dto
        }
        terminal = true
        break
      }
      default:
        throw invalid()
    }
  }
  try {
    while (true) {
      const chunk = await reader.read()
      if (chunk.done) {
        buffer += decoder.decode()
        break
      }
      bytes += chunk.value.byteLength
      if (bytes > 256000) throw invalid()
      buffer += decoder.decode(chunk.value, { stream: true })
      let boundary: RegExpExecArray | null
      while ((boundary = /\r?\n\r?\n/.exec(buffer))) {
        frame(buffer.slice(0, boundary.index))
        buffer = buffer.slice(boundary.index + boundary[0].length)
      }
      if (buffer.length > 128000) throw invalid()
    }
    if (buffer.trim() || !terminal) throw invalid()
    if (!result)
      throw new AssistantApiError(
        failure?.status === 'timeout' ? 'timeout' : 'unavailable',
      )
    return result
  } catch (error) {
    await reader.cancel().catch(() => {})
    throw error instanceof AssistantApiError ? error : invalid()
  } finally {
    reader.releaseLock()
  }
}

export function createAssistantStreamApi(
  endpoint = import.meta.env.VITE_ASSISTANT_STREAM_URL ||
    `${import.meta.env.VITE_ASSISTANT_API_URL || 'http://127.0.0.1:8765/p5/assistant'}/stream`,
  fetcher: typeof fetch = fetch,
  timeoutMs = Number(import.meta.env.VITE_ASSISTANT_TIMEOUT_MS || 55000),
): AssistantStreamApi {
  return {
    async stream(input, { signal, onUpdate }) {
      const parsed = assistantRequestSchema.safeParse(input)
      if (
        !parsed.success ||
        !Number.isFinite(timeoutMs) ||
        timeoutMs <= 0 ||
        timeoutMs > 120000
      )
        throw new AssistantApiError('invalid_request')
      const controller = new AbortController()
      let timedOut = false
      const cancel = () => controller.abort()
      signal?.addEventListener('abort', cancel, { once: true })
      if (signal?.aborted) cancel()
      const timer = setTimeout(() => {
        timedOut = true
        cancel()
      }, timeoutMs)
      try {
        const response = await fetcher(endpoint, {
          method: 'POST',
          signal: controller.signal,
          credentials: 'omit',
          redirect: 'error',
          cache: 'no-store',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'text/event-stream',
          },
          body: JSON.stringify(parsed.data),
        })
        if (!response.ok)
          throw new AssistantApiError(
            [400, 413, 415].includes(response.status)
              ? 'invalid_request'
              : response.status === 504
                ? 'timeout'
                : 'unavailable',
          )
        if (
          !response.headers
            .get('Content-Type')
            ?.toLowerCase()
            .startsWith('text/event-stream') ||
          !response.body
        )
          throw invalid()
        const answer = await readAssistantStream(
          response.body,
          parsed.data,
          onUpdate,
        )
        if (controller.signal.aborted) throw new AssistantApiError('cancelled')
        return answer
      } catch (error) {
        if (timedOut) throw new AssistantApiError('timeout')
        if (controller.signal.aborted) throw new AssistantApiError('cancelled')
        throw error instanceof AssistantApiError
          ? error
          : new AssistantApiError('unavailable')
      } finally {
        clearTimeout(timer)
        signal?.removeEventListener('abort', cancel)
      }
    },
  }
}
