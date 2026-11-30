import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import App from '@/App'
import { ScanProvider } from '@/data/store'
import { fromP4 } from '@/data/adapters'
import {
  createAssistantApi,
  assistantEndpoint,
  assistantRequestSchema,
  assistantResponseSchema,
  findingMetadata,
  type AssistantResponse,
} from '@/data/assistant-api'
import fixture from './fixtures/assistant-response.json'
import qualityFixture from './fixtures/assistant-quality-response.json'
import report from './fixtures/p4-report.json'
import findingReply from './fixtures/assistant-finding-response.json'
import type { Scan } from '@/data/schema'
import { composeMarkdown } from '@/data/assistant-markdown'
import { streamReply } from './stream-fixture'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})
function reply(
  status: AssistantResponse['status'] = 'answered',
): AssistantResponse {
  const value = assistantResponseSchema.parse(structuredClone(fixture))
  value.status = status
  if (status !== 'answered')
    Object.assign(value, {
      sections: { description: [], remediation: [], verification: [] },
      citations: [],
      abstained: true,
      recovery: { applied: false, added_claim_ids: [] },
    })
  return value
}
function mount(path = '/assistant', scans: Scan[] = []) {
  return render(
    <QueryClientProvider
      client={
        new QueryClient({
          defaultOptions: {
            queries: { retry: false, gcTime: 0 },
            mutations: { retry: false },
          },
        })
      }
    >
      <MemoryRouter initialEntries={[path]}>
        <ScanProvider
          api={{ listScans: async () => scans, getTopology: async () => null }}
        >
          <App />
        </ScanProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}
async function ask(question = 'How do I fix SQL injection?') {
  const user = userEvent.setup()
  await user.type(await screen.findByLabelText('Your question'), question)
  await user.click(screen.getByRole('button', { name: 'Ask assistant' }))
  return user
}

describe('assistant API boundary', () => {
  it('validates the cross-language response fixture and request discrimination', () => {
    expect(assistantResponseSchema.safeParse(fixture).success).toBe(true)
    expect(
      assistantRequestSchema.safeParse({
        context: 'finding',
        question: 'Explain SQL injection.',
      }).success,
    ).toBe(false)
    expect(
      assistantRequestSchema.safeParse({
        context: 'general',
        question: 'x'.repeat(1001),
      }).success,
    ).toBe(false)
    expect(
      assistantRequestSchema.safeParse({
        context: 'general',
        question: 'Explain SQL injection.',
        evidence: 'secret',
      }).success,
    ).toBe(false)
    expect(
      Object.keys(findingMetadata(fromP4(report).report.findings[0])),
    ).toEqual(['id', 'title', 'category', 'plugin'])
  })
  it('rejects fabricated scores, CWE assignments, bad links and incomplete claims', () => {
    for (const change of ['score', 'cwe', 'link', 'section', 'citation']) {
      const value = structuredClone(fixture)
      if (change === 'score') Object.assign(value, { cvss_score: 10 })
      if (change === 'cwe')
        Object.assign(value, { finding_cwe_assignments: ['CWE-99999'] })
      if (change === 'link') value.citations[0].url = 'javascript:alert(1)'
      if (change === 'section') value.sections.verification = []
      if (change === 'citation')
        value.sections.description[0].source_ids = ['fake']
      expect(assistantResponseSchema.safeParse(value).success).toBe(false)
    }
  })
  it('projects requests, omits credentials, and permits a configurable P1 route', async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response(JSON.stringify(fixture)))
    await createAssistantApi('/future/assistant', fetcher).ask({
      context: 'general',
      question: 'Explain SQL injection.',
    })
    expect(fetcher).toHaveBeenCalledWith(
      '/future/assistant',
      expect.objectContaining({
        credentials: 'omit',
        redirect: 'error',
        method: 'POST',
      }),
    )
    expect(JSON.parse(String(fetcher.mock.calls[0][1]?.body))).toEqual({
      context: 'general',
      question: 'Explain SQL injection.',
    })
  })
  it('rejects mismatched finding references rather than displaying the wrong answer', async () => {
    const value = reply()
    value.referenced_finding_ids = ['other-id']
    const api = createAssistantApi(
      '/assistant',
      vi
        .fn<typeof fetch>()
        .mockResolvedValue(new Response(JSON.stringify(value))),
    )
    await expect(
      api.ask({ context: 'general', question: 'Explain SQL injection.' }),
    ).rejects.toMatchObject({ code: 'invalid_response' })
  })
  it('rejects malformed and oversized responses without exposing raw text', async () => {
    for (const text of [
      '<img src=x onerror=alert(1)>synthetic-secret',
      'x'.repeat(128001),
    ]) {
      const api = createAssistantApi(
        '/assistant',
        vi.fn<typeof fetch>().mockResolvedValue(new Response(text)),
      )
      await expect(
        api.ask({ context: 'general', question: 'Explain SQL injection.' }),
      ).rejects.toMatchObject({ code: 'invalid_response' })
    }
  })
  it('times out and aborts the fetch', async () => {
    vi.useFakeTimers()
    const fetcher = vi
      .fn<typeof fetch>()
      .mockImplementation(
        (_url, init) =>
          new Promise((_resolve, reject) =>
            init?.signal?.addEventListener('abort', () =>
              reject(new DOMException('synthetic-secret', 'AbortError')),
            ),
          ),
      )
    const pending = createAssistantApi('/assistant', fetcher, 50).ask({
      context: 'general',
      question: 'Explain SQL injection.',
    })
    const assertion = expect(pending).rejects.toMatchObject({ code: 'timeout' })
    await vi.advanceTimersByTimeAsync(51)
    await assertion
    expect(fetcher.mock.calls[0][1]?.signal?.aborted).toBe(true)
  })
  it('classifies invalid UTF-8 and fixed gateway errors without leaking server details', async () => {
    const invalid = createAssistantApi(
      '/assistant',
      vi
        .fn<typeof fetch>()
        .mockResolvedValue(new Response(new Uint8Array([255]))),
    )
    await expect(
      invalid.ask({ context: 'general', question: 'Explain IDOR.' }),
    ).rejects.toMatchObject({ code: 'invalid_response' })
    for (const [status, code] of [
      [413, 'invalid_request'],
      [503, 'unavailable'],
      [504, 'timeout'],
    ] as const) {
      const api = createAssistantApi(
        '/assistant',
        vi.fn<typeof fetch>().mockResolvedValue(
          new Response('{"error":{"message":"synthetic-secret"}}', {
            status,
          }),
        ),
      )
      await expect(
        api.ask({ context: 'general', question: 'Explain IDOR.' }),
      ).rejects.toMatchObject({ code })
    }
  })
})

describe('assistant dashboard workflows with mocked HTTP API', () => {
  it('uses the P1 backend URL in API mode and preserves explicit overrides', () => {
    try {
      vi.stubEnv('VITE_DATA_SOURCE', 'api')
      vi.stubEnv('VITE_API_BASE_URL', 'http://127.0.0.1:8000/')
      vi.stubEnv('VITE_ASSISTANT_API_URL', '')
      expect(assistantEndpoint()).toBe('http://127.0.0.1:8000/p5/assistant')
      vi.stubEnv('VITE_ASSISTANT_API_URL', '/custom/assistant')
      expect(assistantEndpoint()).toBe('/custom/assistant')
    } finally { vi.unstubAllEnvs() }
  })

  it('submits only safe metadata for backend findings', async () => {
    const scan = { ...fromP4(report), source: 'api' as const }
    const choice = scan.report.findings[0]
    const response = assistantResponseSchema.parse(structuredClone(findingReply))
    response.referenced_finding_ids = [choice.id]
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(
      streamReply(response),
    )
    vi.stubGlobal('fetch', fetcher)
    mount('/assistant', [scan])
    await screen.findAllByRole('option', { name: /Backend ·/ })
    await userEvent.selectOptions(screen.getByLabelText('Question context'), JSON.stringify([scan.id, choice.id]))
    await ask('How do I fix SQL injection?')
    await waitFor(() => expect(fetcher).toHaveBeenCalled())
    const sent = JSON.parse(String(fetcher.mock.calls[0][1]?.body))
    expect(sent.finding).toEqual(findingMetadata(choice))
    expect(sent.finding).not.toHaveProperty('evidence')
    expect(sent.finding).not.toHaveProperty('request')
    expect(sent.finding).not.toHaveProperty('cvss_score')
  })

  it('renders explanation, remediation, verification, citations and uncertainty', async () => {
    vi.stubGlobal(
      'fetch',
      vi
        .fn<typeof fetch>()
        .mockResolvedValue(streamReply(assistantResponseSchema.parse(fixture))),
    )
    mount()
    await ask()
    expect(
      await screen.findByText(fixture.sections.description[0].text),
    ).toBeInTheDocument()
    expect(
      screen.getByText(fixture.sections.remediation[0].text),
    ).toBeInTheDocument()
    expect(
      screen.getByText(fixture.sections.verification[0].text),
    ).toBeInTheDocument()
    expect(screen.getByText('Details')).toBeInTheDocument()
    await userEvent.click(screen.getByText(/References \(2\)/))
    await userEvent.click(screen.getByText('Details'))
    expect(
      screen.getByRole('link', {
        name: /^SQL Injection Prevention Cheat Sheet/,
      }),
    ).toHaveAttribute(
      'href',
      'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
    )
    expect(screen.getByText(/Verification required/)).toBeInTheDocument()
    expect(
      screen.getByText(/Guidance does not confirm a vulnerability/),
    ).toBeInTheDocument()
  })
  it.each([
    'clarification_required',
    'abstained',
    'unavailable',
    'model_unavailable',
    'timeout',
    'invalid_response',
  ] as const)('displays the %s state with no answer claims', async (status) => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>().mockResolvedValue(streamReply(reply(status))),
    )
    mount()
    await ask()
    await waitFor(() =>
      expect(screen.getByLabelText('Your question')).toBeEnabled(),
    )
    expect(
      screen.queryByText(fixture.sections.remediation[0].text),
    ).not.toBeInTheDocument()
    expect(
      screen.getByText(
        status === 'clarification_required'
          ? 'Clarification needed'
          : status === 'abstained'
            ? 'Insufficient supported information'
            : status === 'unavailable'
              ? 'Assistant service unavailable'
              : status === 'model_unavailable'
                ? 'Local model unavailable'
                : status === 'timeout'
                  ? 'Assistant request timed out'
                  : 'Response rejected',
      ),
    ).toBeInTheDocument()
  })
  it('handles network and safe server errors without displaying raw error bodies', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>().mockRejectedValue(new Error('synthetic-secret')),
    )
    mount()
    await ask()
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Assistant service unavailable',
    )
    expect(screen.queryByText(/synthetic-secret/)).not.toBeInTheDocument()
  })
  it('shows loading, prevents double submission and supports cancellation', async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockImplementation(
        (_url, init) =>
          new Promise((_resolve, reject) =>
            init?.signal?.addEventListener('abort', () =>
              reject(new DOMException('cancelled', 'AbortError')),
            ),
          ),
      )
    vi.stubGlobal('fetch', fetcher)
    mount()
    const user = await ask()
    expect(await screen.findByRole('status')).toHaveTextContent(
      'Request accepted',
    )
    expect(screen.getByLabelText('Your question')).toBeDisabled()
    expect(fetcher).toHaveBeenCalledTimes(1)
    await user.click(screen.getByRole('button', { name: 'Stop generation' }))
    expect(await screen.findByText('Request cancelled')).toBeInTheDocument()
    expect(screen.getByLabelText('Your question')).toBeEnabled()
  })
  it('imports a P4 report and submits only the selected finding labels', async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockImplementation(async (_url, init) => {
        const request = JSON.parse(String(init?.body))
        const response = assistantResponseSchema.parse(
          structuredClone(findingReply),
        )
        response.referenced_finding_ids = [request.finding.id]
        return streamReply(response)
      })
    vi.stubGlobal('fetch', fetcher)
    mount('/reports')
    const user = userEvent.setup()
    const file = new File([JSON.stringify(report)], 'p4-report.json', {
      type: 'application/json',
    })
    Object.defineProperty(file, 'text', {
      value: async () => JSON.stringify(report),
    })
    await user.upload(await screen.findByLabelText('Import JSON report'), file)
    await screen.findByText(/Imported 3 findings/)
    await user.click(screen.getByRole('link', { name: /AI assistant/ }))
    const selector = await screen.findByLabelText('Question context')
    const options = screen.getAllByRole('option')
    await user.selectOptions(selector, (options[2] as HTMLOptionElement).value)
    await user.type(
      screen.getByLabelText('Your question'),
      'How do I fix IDOR?',
    )
    await user.click(screen.getByRole('button', { name: 'Ask assistant' }))
    await screen.findByText(findingReply.sections.remediation[0].text)
    const request = JSON.parse(String(fetcher.mock.calls[0][1]?.body))
    expect(request.context).toBe('finding')
    expect(request.finding).toEqual(
      findingMetadata(fromP4(report).report.findings[1]),
    )
    expect(Object.keys(request.finding)).toEqual([
      'id',
      'title',
      'category',
      'plugin',
    ])
    expect(JSON.stringify(request)).not.toContain('evidence')
    expect(JSON.stringify(request)).not.toContain('cvss_score')
    expect(screen.getByText(/Imported finding ·/)).toHaveTextContent(
      report.findings[1].id,
    )
  })
  it.each([true, false])(
    'copies the approved response and handles clipboard availability: %s',
    async (available) => {
      vi.stubGlobal(
        'fetch',
        vi
          .fn<typeof fetch>()
          .mockImplementation(async () => streamReply(reply())),
      )
      mount()
      const user = await ask()
      await screen.findByRole('button', { name: 'Copy response' })
      const write = vi.spyOn(navigator.clipboard, 'writeText')
      if (available) write.mockResolvedValue()
      else write.mockRejectedValue(new Error('clipboard denied'))
      await user.click(screen.getByRole('button', { name: 'Copy response' }))
      expect(write).toHaveBeenCalledWith(composeMarkdown(reply()))
      expect(await screen.findByRole('status')).toHaveTextContent(
        available ? 'Copied' : 'Copy unavailable',
      )
    },
  )
  it('keeps a long grounded answer clean with collapsed references/details and compact composer', async () => {
    vi.stubGlobal(
      'fetch',
      vi
        .fn<typeof fetch>()
        .mockImplementation(async () =>
          streamReply(assistantResponseSchema.parse(qualityFixture)),
        ),
    )
    mount()
    await ask()
    await screen.findByText(qualityFixture.sections.description[0].text)
    expect(screen.queryByLabelText('Completed')).not.toBeInTheDocument()
    expect(screen.queryByText('General guidance')).not.toBeInTheDocument()
    expect(
      screen.queryByText('General vulnerability question'),
    ).not.toBeInTheDocument()
    expect(
      screen.getByText(/References \(2\)/).closest('details'),
    ).not.toHaveAttribute('open')
    expect(screen.getByText('Details').closest('details')).not.toHaveAttribute(
      'open',
    )
    expect(
      screen.getByPlaceholderText(
        'Ask Sentinel anything about cybersecurity...',
      ),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('region', { name: 'Conversation' }),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'New Chat' })).toBeEnabled()
  })
  it('offers general context and import guidance when no P4 findings exist', async () => {
    mount()
    await screen.findByLabelText('Question context')
    expect(screen.getAllByRole('option')).toHaveLength(1)
    expect(
      screen.getByRole('link', { name: 'import a P4 report' }),
    ).toHaveAttribute('href', '/reports')
  })
})
