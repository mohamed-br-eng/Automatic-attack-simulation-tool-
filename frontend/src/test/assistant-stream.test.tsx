import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ScanProvider } from '@/data/store'
import Assistant from '@/pages/assistant'
import {
  assistantResponseSchema,
  type AssistantRequest,
} from '@/data/assistant-api'
import {
  createAssistantStreamApi,
  readAssistantStream,
  type AssistantStreamApi,
} from '@/data/assistant-stream'
import fixture from './fixtures/assistant-response.json'
import { encode, events, streamReply } from './stream-fixture'
import { composeMarkdown, defaultPresentation } from '@/data/assistant-markdown'
const dto = () => assistantResponseSchema.parse(structuredClone(fixture))
const request: AssistantRequest = {
  context: 'general',
  question: 'Explain SQL injection.',
}
const bytes = (text: string, chunkSize = 17) =>
  new ReadableStream<Uint8Array>({
    start(controller) {
      const data = new TextEncoder().encode(text)
      for (let n = 0; n < data.length; n += chunkSize)
        controller.enqueue(data.slice(n, n + chunkSize))
      controller.close()
    },
  })
const parse = (text: string, update = vi.fn()) =>
  readAssistantStream(bytes(text), request, update)
afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})
describe('finite validated SSE boundary', () => {
  it('parses split UTF-8, CRLF, multiline data and heartbeats with exact citation relationships', async () => {
    const value = dto()
    value.sections.description[0].text += ' é'
    const update = vi.fn()
    const text = encode(events(value))
      .replace(/\n/g, '\r\n')
      .replace('data: {', 'data: {\r\ndata: ')
    expect(await parse(': keepalive\r\n\r\n' + text, update)).toEqual(value)
    expect(
      update.mock.calls.some(
        ([p]) =>
          p.sections.description.length > 0 &&
          p.sections.verification.length === 0,
      ),
    ).toBe(true)
  })
  it.each([
    'truncated',
    'missing complete',
    'duplicate complete',
    'duplicate section',
    'reordered section',
    'changed request',
    'bad sequence',
    'unknown event',
    'bad citation',
    'contradictory final',
    'extra field',
    'early claim',
    'bad JSON',
    'invalid UTF8',
    'oversize',
  ])('rejects %s', async (kind) => {
    const rows = events(dto())
    let text = ''
    switch (kind) {
      case 'truncated':
        text = encode(rows).slice(0, -1)
        break
      case 'missing complete':
        rows.pop()
        break
      case 'duplicate complete':
        rows.push(rows.at(-1)!)
        break
      case 'duplicate section':
        rows.splice(
          8,
          0,
          rows.find((r) => r.event === 'section')!,
        )
        break
      case 'reordered section': {
        const index = rows.findIndex((r) => r.event === 'section')
        ;[rows[index], rows[index + 1]] = [rows[index + 1], rows[index]]
        break
      }
      case 'changed request':
        text = encode(rows).replace(
          '12345678-1234-4234-8234-123456789abc:2',
          '12345678-1234-4234-8234-123456789abd:2',
        )
        break
      case 'bad sequence':
        rows[1].payload.sequence = 99
        break
      case 'unknown event':
        rows[1].event = 'token'
        break
      case 'bad citation':
        ;(
          rows.find((r) => r.event === 'section')!.payload.claims as {
            source_ids: string[]
          }[]
        )[0].source_ids = ['invented']
        break
      case 'contradictory final':
        ;(rows.at(-1)!.payload.response as ReturnType<typeof dto>).uncertainty =
          ['Changed limitation']
        break
      case 'extra field':
        rows[0].payload.raw_token = 'CANARY'
        break
      case 'early claim':
        rows.splice(
          1,
          0,
          rows.find((r) => r.event === 'section')!,
        )
        break
      case 'bad JSON':
        text = 'id: bad\nevent: status\ndata: {\n\n'
        break
      case 'invalid UTF8':
        await expect(
          readAssistantStream(
            new ReadableStream({
              start(c) {
                c.enqueue(new Uint8Array([255]))
                c.close()
              },
            }),
            request,
            vi.fn(),
          ),
        ).rejects.toMatchObject({ code: 'invalid_response' })
        return
      case 'oversize':
        text = ': ' + 'x'.repeat(256001)
        break
    }
    await expect(parse(text || encode(rows))).rejects.toMatchObject({
      code: 'invalid_response',
    })
  })
  it('does not resolve until a clean stream close, even after complete', async () => {
    let controller!: ReadableStreamDefaultController<Uint8Array>
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        controller = c
        c.enqueue(new TextEncoder().encode(encode(events(dto()))))
      },
    })
    let finished = false
    const pending = readAssistantStream(body, request, vi.fn()).then((v) => {
      finished = true
      return v
    })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(finished).toBe(false)
    controller.close()
    expect((await pending).status).toBe('answered')
  })
  it('rejects a broken transport after validated previews', async () => {
    let controller!: ReadableStreamDefaultController<Uint8Array>
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        controller = c
        c.enqueue(new TextEncoder().encode(encode(events(dto()).slice(0, -1))))
      },
    })
    const update = vi.fn()
    const pending = readAssistantStream(body, request, update)
    const assertion = expect(pending).rejects.toMatchObject({
      code: 'invalid_response',
    })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(update).toHaveBeenCalled()
    controller.error(new Error('secret'))
    await assertion
  })
  it('validates requests, media types, deadlines and safe gateway errors', async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response('secret', { status: 413 }))
    await expect(
      createAssistantStreamApi('/stream', fetcher).stream(request, {
        onUpdate: vi.fn(),
      }),
    ).rejects.toMatchObject({ code: 'invalid_request' })
    fetcher.mockResolvedValue(new Response('{}'))
    await expect(
      createAssistantStreamApi('/stream', fetcher).stream(request, {
        onUpdate: vi.fn(),
      }),
    ).rejects.toMatchObject({ code: 'invalid_response' })
    await expect(
      createAssistantStreamApi('/stream', fetcher).stream(
        { ...request, question: '' },
        { onUpdate: vi.fn() },
      ),
    ).rejects.toMatchObject({ code: 'invalid_request' })
    vi.useFakeTimers()
    fetcher.mockImplementation(
      (_u, init) =>
        new Promise((_r, reject) =>
          init?.signal?.addEventListener('abort', () =>
            reject(new Error('secret')),
          ),
        ),
    )
    const promise = createAssistantStreamApi('/stream', fetcher, 50).stream(
      request,
      { onUpdate: vi.fn() },
    )
    const assertion = expect(promise).rejects.toMatchObject({ code: 'timeout' })
    await vi.advanceTimersByTimeAsync(51)
    await assertion
  })
})
function mount(api?: AssistantStreamApi) {
  return render(
    <QueryClientProvider
      client={
        new QueryClient({
          defaultOptions: { queries: { retry: false, gcTime: 0 } },
        })
      }
    >
      <MemoryRouter>
        <ScanProvider
          api={{ listScans: async () => [], getTopology: async () => null }}
        >
          <Assistant api={api} />
        </ScanProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}
async function send(text = 'Explain SQL injection.') {
  const user = userEvent.setup()
  await user.type(screen.getByLabelText('Your question'), text)
  await user.click(screen.getByRole('button', { name: 'Ask assistant' }))
  return user
}
describe('session chat interactions', () => {
  it('keeps multiple messages but sends each independent question without history; clears New Chat', async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockImplementation(async () => streamReply(dto()))
    vi.stubGlobal('fetch', fetcher)
    mount()
    const user = await send('Explain SQL injection.')
    await screen.findByRole('button', { name: 'Copy response' })
    await send('How do I verify SQL injection?')
    await waitFor(() =>
      expect(
        screen.getAllByRole('button', { name: 'Copy response' }),
      ).toHaveLength(2),
    )
    expect(screen.getAllByLabelText('Your message')).toHaveLength(2)
    expect(JSON.parse(String(fetcher.mock.calls[1][1]?.body))).toEqual({
      context: 'general',
      question: 'How do I verify SQL injection?',
    })
    expect(fetcher.mock.calls[0][1]).toMatchObject({
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
    })
    await user.click(screen.getByRole('button', { name: 'New Chat' }))
    expect(screen.queryByLabelText('Your message')).not.toBeInTheDocument()
    expect(
      screen.getByText('Security guidance, with sources.'),
    ).toBeInTheDocument()
  })
  it('sends Enter, keeps Shift+Enter as newline, and grows textarea', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>().mockImplementation(async () => streamReply(dto())),
    )
    mount()
    const user = userEvent.setup()
    const input = screen.getByLabelText('Your question')
    Object.defineProperty(input, 'scrollHeight', {
      configurable: true,
      value: 110,
    })
    await user.type(input, 'SQL injection')
    await user.keyboard('{Shift>}{Enter}{/Shift}')
    expect(input).toHaveValue('SQL injection\n')
    expect(input).toHaveStyle({ height: '110px' })
    await user.keyboard('{Enter}')
    await screen.findByRole('button', { name: 'Copy response' })
  })
  it('reveals references using inline numbered citations', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>().mockImplementation(async () => streamReply(dto())),
    )
    mount()
    const user = await send()
    await screen.findByRole('button', { name: 'Copy response' })
    const summary = screen.getByText(/References \(2\)/)
    expect(summary.closest('details')).not.toHaveAttribute('open')
    await user.click(screen.getAllByRole('link', { name: /Source 1:/ })[0])
    expect(summary.closest('details')).toHaveAttribute('open')
    expect(screen.getByRole('link', { name: /^CWE-89:/ })).toHaveAttribute(
      'target',
      '_blank',
    )
  })
  it('shows real phases and validated sections progressively, then rejects interruption', async () => {
    let stream!: ReadableStreamDefaultController<Uint8Array>
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>().mockResolvedValue(
        new Response(
          new ReadableStream({
            start(c) {
              stream = c
            },
          }),
          { headers: { 'Content-Type': 'text/event-stream' } },
        ),
      ),
    )
    mount()
    await send()
    const value = dto()
    value.presentation = defaultPresentation
    value.answer_markdown = composeMarkdown(value)
    const rows = events(value)
    const split = rows.findIndex((r) => r.event === 'uncertainty')
    await act(async () =>
      stream.enqueue(new TextEncoder().encode(encode(rows.slice(0, 3)))),
    )
    expect(screen.getByRole('status')).toHaveTextContent('Consulting local AI')
    // Continue with original sequence numbers, not a restarted stream.
    const text = encode(rows),
      frames = text.split('\n\n')
    await act(async () =>
      stream.enqueue(
        new TextEncoder().encode(frames.slice(3, split).join('\n\n') + '\n\n'),
      ),
    )
    expect(
      screen.getByText(fixture.sections.description[0].text),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Copy response' }),
    ).not.toBeInTheDocument()
    await act(async () => stream.close())
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Response rejected',
    )
    expect(
      screen.queryByText(fixture.sections.description[0].text),
    ).not.toBeInTheDocument()
  })
  it('supports Stop, Retry, New Chat during inference and ignores late callbacks', async () => {
    let options: Parameters<AssistantStreamApi['stream']>[1] | undefined
    const api: AssistantStreamApi = {
      stream: vi.fn((_request, opts) => {
        options = opts
        return new Promise<never>((_resolve, reject) =>
          opts.signal?.addEventListener('abort', () =>
            reject(
              new (class extends Error {
                code = 'cancelled'
              })(),
            ),
          ),
        )
      }),
    }
    // Use the actual fetch adapter to ensure abort maps to the typed cancellation error.
    const fetcher = vi
      .fn<typeof fetch>()
      .mockImplementation(
        (_url, init) =>
          new Promise((_r, reject) =>
            init?.signal?.addEventListener('abort', () =>
              reject(new Error('aborted')),
            ),
          ),
      )
    vi.stubGlobal('fetch', fetcher)
    const view = mount()
    const user = await send()
    await user.click(screen.getByRole('button', { name: 'Stop generation' }))
    await screen.findByText('Request cancelled')
    fetcher.mockImplementation(async () => streamReply(dto()))
    await user.click(screen.getByRole('button', { name: 'Retry' }))
    await screen.findByRole('button', { name: 'Copy response' })
    expect(fetcher).toHaveBeenCalledTimes(2)
    view.unmount()
    mount(api)
    await send()
    await user.click(screen.getByRole('button', { name: 'New Chat' }))
    await act(async () =>
      options?.onUpdate({
        phase: 'generating',
        citations: [],
        sections: { description: [], remediation: [], verification: [] },
      }),
    )
    expect(screen.queryByText('Consulting local AI…')).not.toBeInTheDocument()
  })
  it('cancels on unmount and respects upward scrolling with a latest control', async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockImplementation(async () => streamReply(dto()))
    vi.stubGlobal('fetch', fetcher)
    const view = mount()
    await send()
    await screen.findByRole('button', { name: 'Copy response' })
    const region = screen.getByRole('region', { name: 'Conversation' })
    Object.defineProperties(region, {
      scrollHeight: { configurable: true, value: 2000 },
      clientHeight: { configurable: true, value: 500 },
    })
    region.scrollTop = 200
    fireEvent.scroll(region)
    await send('How do I fix SQL injection?')
    await waitFor(() =>
      expect(
        screen.getAllByRole('button', { name: 'Copy response' }),
      ).toHaveLength(2),
    )
    // New submissions and incoming sections preserve an upward-scrolled viewport.
    expect(region.scrollTop).toBe(200)
    region.scrollTop = 200
    fireEvent.scroll(region)
    expect(
      screen.getByRole('button', { name: 'Scroll to latest' }),
    ).toBeInTheDocument()
    await userEvent.click(
      screen.getByRole('button', { name: 'Scroll to latest' }),
    )
    expect(region.scrollTop).toBe(2000)
    fetcher.mockImplementation(
      (_url, init) =>
        new Promise((_r, reject) =>
          init?.signal?.addEventListener('abort', () =>
            reject(new Error('aborted')),
          ),
        ),
    )
    await send()
    const signal = fetcher.mock.calls.at(-1)![1]!.signal
    view.unmount()
    expect(signal?.aborted).toBe(true)
  })
})
