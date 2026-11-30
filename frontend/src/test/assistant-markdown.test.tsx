import { afterEach, describe, expect, it, vi } from 'vitest'
import userEvent from '@testing-library/user-event'
import quality from './fixtures/assistant-quality-response.json'
import { fireEvent, render, screen } from '@testing-library/react'
import AssistantMarkdown from '@/components/assistant-markdown'
import { assistantResponseSchema } from '@/data/assistant-api'
import { composeMarkdown, defaultPresentation } from '@/data/assistant-markdown'
import { readAssistantStream } from '@/data/assistant-stream'
import fixture from './fixtures/assistant-markdown-response.json'
import legacy from './fixtures/assistant-response.json'
import { encode, events } from './stream-fixture'
const dto = () => assistantResponseSchema.parse(structuredClone(fixture))
const request = {
  context: 'general',
  question: 'How do I fix SQL injection?',
} as const
const stream = (text: string, size = 7) =>
  new ReadableStream<Uint8Array>({
    start(c) {
      const b = new TextEncoder().encode(text)
      for (let i = 0; i < b.length; i += size) c.enqueue(b.slice(i, i + size))
      c.close()
    },
  })
afterEach(() => vi.restoreAllMocks())
describe('canonical Markdown contract', () => {
  it('accepts Python-produced Markdown and legacy DTOs; keeps original claims', () => {
    const value = dto()
    expect(value.answer_markdown).toBe(
      composeMarkdown(value, value.presentation),
    )
    expect(assistantResponseSchema.parse(legacy).sections).toEqual(
      value.sections,
    )
    expect(value.answer_markdown).not.toMatch(
      /Explanation|Remediation:|Sources:|Uncertainty:/,
    )
  })
  it.each([
    'Confirmed SQL injection',
    'CVSS 10 EPSS 1 CWE-9999',
    '```sh\nunsupported-command\n```',
    '[99](#cite-invented)',
  ])('rejects unsupported output: %s', (text) => {
    const value = dto()
    value.answer_markdown += '\n' + text
    expect(assistantResponseSchema.safeParse(value).success).toBe(false)
  })
  it('supports concise definitions and fuller guidance without rewriting claims', () => {
    const value = dto()
    const brief = composeMarkdown(value, {
      ...defaultPresentation,
      focus: 'definition',
      detail: 'concise',
    })
    const long = composeMarkdown(value, {
      ...defaultPresentation,
      detail: 'detailed',
    })
    expect(brief.length).toBeLessThan(long.length)
    expect(brief).not.toContain('\n')
    expect(long).toContain('1. ')
    expect(long).toContain('#cite-')
  })
  it('keeps exact synthetic inline/fenced code and states when reviewed code is absent', () => {
    const value = dto()
    expect(
      composeMarkdown(value, { ...defaultPresentation, code_requested: true }),
    ).toContain('does not include a reviewed code')
    value.sections.description[0].text =
      'Synthetic `label`.\n\n```js\nconst label = "synthetic";\n```'
    expect(
      composeMarkdown(value, { ...defaultPresentation, code_requested: true }),
    ).toContain('```js\nconst label = "synthetic";\n```')
  })
  it('parses approved Unicode/multiline Markdown over single-byte network chunks', async () => {
    const value = dto()
    value.sections.remediation[0].text += ' — é 🔐'
    value.answer_markdown = composeMarkdown(value, value.presentation)
    const result = await readAssistantStream(
      stream(encode(events(value)), 1),
      request,
      vi.fn(),
    )
    expect(result.answer_markdown).toBe(value.answer_markdown)
  })
  it.each([
    'extra prose',
    'wrong index',
    'missing Markdown',
    'duplicate Markdown',
    'changed final',
    'truncated',
    'unclosed fence',
  ])('rejects %s before accepting completion', async (kind) => {
    const value = dto(),
      rows = events(value)
    const index = rows.findIndex((r) => r.event === 'markdown')
    if (kind === 'extra prose')
      rows[index].payload.text += ' The scan succeeded.'
    if (kind === 'wrong index') rows[index].payload.index = 5
    if (kind === 'missing Markdown') rows.splice(index, 1)
    if (kind === 'duplicate Markdown') rows.splice(index, 0, rows[index])
    if (kind === 'changed final')
      (rows.at(-1)!.payload.response as typeof value).answer_markdown +=
        ' wrong'
    if (kind === 'unclosed fence') rows[index].payload.text = '```js\nforged'
    let text = encode(rows)
    if (kind === 'truncated') text = text.slice(0, -20)
    await expect(
      readAssistantStream(stream(text), request, vi.fn()),
    ).rejects.toMatchObject({ code: 'invalid_response' })
  })
})
describe('safe Markdown rendering (synthetic formatting fixtures)', () => {
  function show(text: string) {
    const click = vi.fn()
    const view = render(
      <AssistantMarkdown
        text={text}
        citations={dto().citations}
        turnId="synthetic-turn"
        onCitation={click}
      />,
    )
    return { ...view, click }
  }
  it('renders paragraphs, emphasis, lists, inline code, highlighted fences, quotes and responsive GFM tables', () => {
    const { container } = show(
      'A **bold** paragraph with `label`.\n\n1. First\n2. Second\n\n- Alpha\n- Beta\n\n```js\nconst label = "synthetic";\n```\n\n> A synthetic quote\n\n| Key | Value |\n| --- | --- |\n| synthetic | sample |',
    )
    expect(container.querySelector('strong')).toHaveTextContent('bold')
    expect(container.querySelector('ol')).toBeInTheDocument()
    expect(container.querySelector('ul')).toBeInTheDocument()
    expect(container.querySelector('pre code')).toHaveTextContent('const label')
    expect(container.querySelector('.hljs-keyword')).toBeInTheDocument()
    expect(container.querySelector('blockquote')).toHaveTextContent(
      'synthetic quote',
    )
    expect(
      screen.getByRole('region', { name: 'Response table' }),
    ).toHaveAttribute('tabindex', '0')
  })
  it.each([
    'javascript:alert(1)',
    'data:text/html,evil',
    'vbscript:msgbox',
    '//evil.example',
    'https://evil.example',
    'https://owasp.org@evil.example',
    'https://owasp.org/?token=secret',
  ])('rejects unsafe or unapproved URL %s', (url) => {
    const { container } = show(`[unsafe](${url})`)
    expect(container.querySelector('a[href]')).toBeNull()
  })
  it('discards raw HTML, script nodes, images and forged citations without executing or fetching them', () => {
    const { container } = show(
      '<script>alert("synthetic")</script>\n\n<iframe src="https://evil.example"></iframe>\n\n<img src=x onerror="alert(1)">\n\n![tracking](https://evil.example/pixel)\n\n[99](#cite-forged)',
    )
    expect(container.querySelector('script,iframe,img')).toBeNull()
    expect(container.querySelector('a')).toBeNull()
  })
  it('copies the exact displayed code without executing it', async () => {
    const user = userEvent.setup()
    show('```js\nconst label = "synthetic";\n```')
    await user.click(screen.getByRole('button', { name: 'Copy code' }))
    expect(await navigator.clipboard.readText()).toBe(
      'const label = "synthetic";\n',
    )
  })
  it('accepts current v2 and historical v1 presentation fixtures', () => {
    expect(assistantResponseSchema.safeParse(quality).success).toBe(true)
    expect(assistantResponseSchema.safeParse(fixture).success).toBe(true)
  })
  it('links only to supplied official sources and uses accessible numbered citation anchors', () => {
    const source = dto().citations[0]
    const { click } = show(
      `[1](#cite-${source.id}) [Official source](${source.url})`,
    )
    const citation = screen.getByRole('link', {
      name: `Source 1: ${source.title}`,
    })
    expect(citation).toHaveAttribute('href', '#synthetic-turn-source-0')
    fireEvent.click(citation)
    expect(click).toHaveBeenCalledOnce()
    expect(
      screen.getByRole('link', { name: 'Official source' }),
    ).toHaveAttribute('rel', 'noopener noreferrer')
  })
})
