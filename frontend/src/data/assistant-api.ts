import { z } from 'zod'
import type { Finding } from './schema'
import { composeMarkdown } from './assistant-markdown'

const reference = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$/)
const sourceId = z.string().regex(/^[a-z0-9][a-z0-9.-]{0,99}$/)
const findingContext = z.strictObject({
  id: reference,
  title: z.string().trim().min(1).max(400),
  category: z.string().max(400).optional(),
  plugin: z.string().max(400).optional(),
})
export const assistantRequestSchema = z.discriminatedUnion('context', [
  z.strictObject({
    question: z.string().trim().min(1).max(1000),
    context: z.literal('general'),
    finding: z.null().optional(),
  }),
  z.strictObject({
    question: z.string().trim().min(1).max(1000),
    context: z.literal('finding'),
    finding: findingContext,
  }),
])
const sections = ['description', 'remediation', 'verification'] as const
export const claim = z.strictObject({
  claim_id: z.string().max(200),
  text: z.string().min(1).max(2000),
  source_ids: z.array(sourceId).min(1).max(40),
})
export const source = z.strictObject({
  id: sourceId,
  title: z.string().min(1).max(2000),
  url: z
    .url()
    .max(2000)
    .refine((value) => {
      const url = new URL(value)
      return (
        url.protocol === 'https:' &&
        [
          'cheatsheetseries.owasp.org',
          'top10.owasp.org',
          'owasp.org',
          'cwe.mitre.org',
        ].includes(url.hostname) &&
        !url.username &&
        !url.password &&
        !url.search &&
        (!url.port || url.port === '443')
      )
    }, 'Expected an official source URL'),
})
export const presentationSchema = z.strictObject({
  version: z.enum(['canonical-markdown-v1', 'canonical-markdown-v2']),
  focus: z.enum(['definition', 'remediation', 'verification', 'overview']),
  detail: z.enum(['concise', 'standard', 'detailed']),
  code_requested: z.boolean(),
})
export const assistantResponseSchema = z
  .strictObject({
    schema_version: z.literal('1.0'),
    status: z.enum([
      'answered',
      'clarification_required',
      'abstained',
      'invalid_input',
      'unavailable',
      'model_unavailable',
      'timeout',
      'invalid_response',
      'provider_error',
      'blocked_context',
    ]),
    answer_text: z.string().min(1).max(32000),
    answer_markdown: z.string().min(1).max(48000).optional(),
    presentation: presentationSchema.optional(),
    sections: z.strictObject({
      description: z.array(claim).max(12),
      remediation: z.array(claim).max(12),
      verification: z.array(claim).max(12),
    }),
    citations: z.array(source).max(40),
    referenced_finding_ids: z.array(reference).max(1),
    uncertainty: z.array(z.string().min(1).max(2000)).min(1).max(30),
    requires_verification: z.literal(true),
    finding_cwe_assignments: z.array(z.never()).max(0),
    abstained: z.boolean(),
    model: z.strictObject({
      provider: z.string().min(1).max(120),
      configured: z.string().min(1).max(120),
      reported: z.string().max(120).nullable(),
      prompt_version: z.string().min(1).max(120),
    }),
    recovery: z.strictObject({
      applied: z.boolean(),
      added_claim_ids: z.array(z.string().max(200)).max(2),
    }),
  })
  .superRefine((value, ctx) => {
    const fail = () =>
      ctx.addIssue({
        code: 'custom',
        message: 'Inconsistent assistant response',
      })
    if (
      (value.answer_markdown === undefined) !==
        (value.presentation === undefined) ||
      (value.presentation &&
        value.answer_markdown !== composeMarkdown(value, value.presentation))
    )
      fail()
    const cited = new Set(value.citations.map((c) => c.id))
    const seen = new Set<string>(),
      used = new Set<string>()
    if (
      cited.size !== value.citations.length ||
      value.abstained !== (value.status !== 'answered')
    )
      fail()
    for (const section of sections) {
      const rows = value.sections[section]
      if (Boolean(rows.length) !== (value.status === 'answered')) fail()
      for (const row of rows) {
        if (
          !new RegExp(`^kb\\.[a-z0-9.-]+:${section}:\\d+$`).test(
            row.claim_id,
          ) ||
          seen.has(row.claim_id) ||
          new Set(row.source_ids).size !== row.source_ids.length
        )
          fail()
        seen.add(row.claim_id)
        for (const id of row.source_ids) {
          if (!cited.has(id)) fail()
          used.add(id)
        }
      }
    }
    if (
      seen.size > 12 ||
      used.size !== cited.size ||
      value.recovery.applied !==
        Boolean(value.recovery.added_claim_ids.length) ||
      new Set(value.recovery.added_claim_ids).size !==
        value.recovery.added_claim_ids.length ||
      value.recovery.added_claim_ids.some((id) => !seen.has(id))
    )
      fail()
  })
export type AssistantRequest = z.infer<typeof assistantRequestSchema>
export type AssistantResponse = z.infer<typeof assistantResponseSchema>
export interface AssistantApi {
  ask(
    request: AssistantRequest,
    signal?: AbortSignal,
  ): Promise<AssistantResponse>
}
export type AssistantErrorCode =
  | 'unavailable'
  | 'timeout'
  | 'invalid_response'
  | 'invalid_request'
  | 'cancelled'
export class AssistantApiError extends Error {
  constructor(public code: AssistantErrorCode) {
    super(code)
  }
}

// Explicit projection: reports/evidence/HTTP data/scores are never uploaded.
export function findingMetadata(finding: Finding) {
  return findingContext.parse({
    id: finding.id,
    title: finding.title,
    category: finding.category,
    plugin: finding.plugin,
  })
}

export function assistantEndpoint() {
  if (import.meta.env.VITE_ASSISTANT_API_URL)
    return import.meta.env.VITE_ASSISTANT_API_URL
  return import.meta.env.VITE_DATA_SOURCE === 'api'
    ? `${(import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '')}/p5/assistant`
    : 'http://127.0.0.1:8765/p5/assistant'
}

export function createAssistantApi(
  endpoint = assistantEndpoint(),
  fetcher: typeof fetch = fetch,
  timeoutMs = Number(import.meta.env.VITE_ASSISTANT_TIMEOUT_MS || 55000),
): AssistantApi {
  return {
    async ask(input, signal) {
      const parsed = assistantRequestSchema.safeParse(input)
      if (!parsed.success) throw new AssistantApiError('invalid_request')
      if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 120000)
        throw new AssistantApiError('invalid_request')
      const controller = new AbortController()
      let timedOut = false
      const cancel = () => controller.abort()
      signal?.addEventListener('abort', cancel, { once: true })
      if (signal?.aborted) controller.abort()
      const timer = setTimeout(() => {
        timedOut = true
        controller.abort()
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
            Accept: 'application/json',
          },
          body: JSON.stringify(parsed.data),
        })
        const reader = response.body?.getReader()
        if (!reader) throw new AssistantApiError('invalid_response')
        let length = 0,
          text = ''
        const decoder = new TextDecoder('utf-8', { fatal: true })
        try {
          while (true) {
            const chunk = await reader.read()
            if (chunk.done) break
            length += chunk.value.byteLength
            if (length > 128000) {
              await reader.cancel()
              throw new AssistantApiError('invalid_response')
            }
            text += decoder.decode(chunk.value, { stream: true })
          }
          text += decoder.decode()
        } catch (error) {
          if (controller.signal.aborted || error instanceof AssistantApiError)
            throw error
          throw new AssistantApiError('invalid_response')
        } finally {
          reader.releaseLock()
        }
        let value: unknown
        try {
          value = JSON.parse(text)
        } catch {
          throw new AssistantApiError('invalid_response')
        }
        const result = assistantResponseSchema.safeParse(value)
        if (!result.success)
          throw new AssistantApiError(
            response.status === 400 || response.status === 413
              ? 'invalid_request'
              : response.status === 504
                ? 'timeout'
                : response.status === 503
                  ? 'unavailable'
                  : 'invalid_response',
          )
        if (
          (result.data.status === 'answered' && !response.ok) ||
          (result.data.status !== 'invalid_input' &&
            result.data.referenced_finding_ids.join() !==
              (parsed.data.context === 'finding' ? parsed.data.finding.id : ''))
        )
          throw new AssistantApiError('invalid_response')
        return result.data
      } catch (error) {
        if (timedOut) throw new AssistantApiError('timeout')
        if (controller.signal.aborted) throw new AssistantApiError('cancelled')
        if (error instanceof AssistantApiError) throw error
        throw new AssistantApiError('unavailable')
      } finally {
        clearTimeout(timer)
        signal?.removeEventListener('abort', cancel)
      }
    },
  }
}
