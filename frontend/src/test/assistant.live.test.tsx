import { expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import App from '@/App'
import { ScanProvider } from '@/data/store'
import {
  assistantResponseSchema,
  type AssistantResponse,
} from '@/data/assistant-api'
import report from './fixtures/p4-report.json'

// Opt-in only. The ordinary automated suite never requires a model/server.
it.skipIf(!process.env.P5_LIVE_API)(
  'imports P4 JSON through React and answers via the real local API and Ollama',
  async () => {
    const endpoint = process.env.P5_LIVE_API!
    vi.stubEnv('VITE_ASSISTANT_STREAM_URL', `${endpoint}/stream`)
    const original = JSON.stringify(report)
    const realFetch = globalThis.fetch
    let captured: AssistantResponse | undefined
    let capture: Promise<void> | undefined
    let requestBody: unknown
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (url, init) => {
        requestBody = JSON.parse(String(init?.body))
        const response = await realFetch(url, init)
        capture = response
          .clone()
          .text()
          .then((text) => {
            const terminal = text
              .split('\n\n')
              .find((frame) => frame.includes('event: complete\n'))!
            captured = assistantResponseSchema.parse(
              JSON.parse(terminal.split('data: ')[1]).response,
            )
          })
        return response
      })
    const start = performance.now()
    try {
      render(
        <QueryClientProvider
          client={
            new QueryClient({
              defaultOptions: { queries: { retry: false, gcTime: 0 } },
            })
          }
        >
          <MemoryRouter initialEntries={['/reports']}>
            <ScanProvider
              api={{ listScans: async () => [], getTopology: async () => null }}
            >
              <App />
            </ScanProvider>
          </MemoryRouter>
        </QueryClientProvider>,
      )
      const user = userEvent.setup()
      const file = new File([original], 'p4-report.json', {
        type: 'application/json',
      })
      Object.defineProperty(file, 'text', { value: async () => original })
      await user.upload(
        await screen.findByLabelText('Import JSON report'),
        file,
      )
      await screen.findByText(/Imported 3 findings/)
      await user.click(screen.getByRole('link', { name: /AI assistant/ }))
      const selector = await screen.findByLabelText('Question context')
      const first = screen.getAllByRole('option')[2] as HTMLOptionElement
      await user.selectOptions(selector, first.value)
      await user.type(
        screen.getByLabelText('Your question'),
        'How do I fix IDOR?',
      )
      await user.click(screen.getByRole('button', { name: 'Ask assistant' }))
      await screen.findByRole(
        'button',
        { name: 'Copy response' },
        { timeout: 50000 },
      )
      await capture
      expect(screen.getByLabelText('Your message')).toHaveTextContent(
        report.findings[1].id,
      )
      expect(captured?.answer_markdown).toBeTruthy()
      expect(
        await screen.findByText(captured!.sections.remediation[0].text),
      ).toBeInTheDocument()
      expect(
        screen.getByRole('button', { name: 'Copy response' }),
      ).toBeInTheDocument()
      expect(
        screen.queryByRole('heading', { name: 'Explanation' }),
      ).not.toBeInTheDocument()
      await user.click(screen.getByRole('button', { name: 'Copy response' }))
      expect(await navigator.clipboard.readText()).toBe(
        captured?.answer_markdown,
      )
      expect(captured?.status).toBe('answered')
      expect(captured?.referenced_finding_ids).toEqual([report.findings[1].id])
      expect(captured?.model.reported).toBe('qwen2.5:7b')
      expect(captured?.finding_cwe_assignments).toEqual([])
      expect(captured?.requires_verification).toBe(true)
      expect(JSON.stringify(requestBody)).not.toContain('evidence')
      expect(JSON.stringify(requestBody)).not.toContain('cvss_score')
      expect(JSON.stringify(report)).toBe(original)
      expect(fetchSpy).toHaveBeenCalledTimes(1)
      await writeFile(
        resolve(
          process.cwd(),
          process.env.P5_LIVE_ARTIFACT_PATH || '../p5_rag/evaluation/quality-chat-e2e-2026-11-22.json',
        ),
        JSON.stringify(
          {
            evaluation_kind: 'react-import-real-markdown-sse-ollama',
            synthetic_fixture: true,
            browser_environment:
              'React/jsdom with real HTTP SSE and local Ollama; no mock model',
            executed_at_utc: new Date().toISOString(),
            endpoint,
            report_fixture: 'frontend/src/test/fixtures/p4-report.json',
            findings_imported: report.findings.length,
            request_fields: Object.keys(requestBody as object),
            latency_seconds: (performance.now() - start) / 1000,
            assertions_passed: true,
            response: captured,
          },
          null,
          2,
        ) + '\n',
        'utf8',
      )
    } finally {
      vi.unstubAllEnvs()
      fetchSpy.mockRestore()
    }
  },
  60000,
)
