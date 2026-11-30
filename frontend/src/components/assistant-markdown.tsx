import { useRef, useState, type ReactNode } from 'react'
import { Copy } from 'lucide-react'
import Markdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import rehypeHighlight from 'rehype-highlight'
import rehypeSanitize, { defaultSchema } from 'rehype-sanitize'
import type { AssistantResponse } from '@/data/assistant-api'
const sanitize = {
  ...defaultSchema,
  attributes: {
    ...defaultSchema.attributes,
    code: [
      ...(defaultSchema.attributes?.code ?? []),
      ['className', /^language-/, 'hljs'],
    ],
    span: [['className', /^hljs-/, 'hljs']],
  },
}
function CodeBlock({ children }: { children: ReactNode }) {
  const pre = useRef<HTMLPreElement>(null),
    [status, setStatus] = useState('')
  async function copy() {
    try {
      await navigator.clipboard.writeText(pre.current?.textContent ?? '')
      setStatus('Copied')
    } catch {
      setStatus('Copy unavailable')
    }
  }
  return (
    <div className="markdown-code-block">
      <button type="button" aria-label="Copy code" onClick={() => void copy()}>
        <Copy size={12} />
        {status || 'Copy code'}
      </button>
      <pre ref={pre}>{children}</pre>
      {status && (
        <span className="sr-only" role="status">
          {status}
        </span>
      )}
    </div>
  )
}
export default function AssistantMarkdown({
  text,
  citations,
  turnId,
  onCitation,
}: {
  text: string
  citations: AssistantResponse['citations']
  turnId: string
  onCitation: () => void
}) {
  function safeUrl(value: string) {
    if (
      value.startsWith('#cite-') &&
      citations.some((s) => `#cite-${s.id}` === value)
    )
      return value
    const source = citations.find((s) => s.url === value)
    if (!source) return undefined
    try {
      const url = new URL(value)
      return url.protocol === 'https:' &&
        !url.username &&
        !url.password &&
        !url.search &&
        [
          'owasp.org',
          'cheatsheetseries.owasp.org',
          'top10.owasp.org',
          'cwe.mitre.org',
        ].includes(url.hostname)
        ? value
        : undefined
    } catch {
      return undefined
    }
  }
  return (
    <div className="assistant-markdown">
      <Markdown
        remarkPlugins={[remarkGfm]}
        rehypePlugins={[
          [rehypeHighlight, { detect: false, ignoreMissing: true }],
          [rehypeSanitize, sanitize],
        ]}
        skipHtml
        allowedElements={[
          'p',
          'br',
          'strong',
          'em',
          'del',
          'ul',
          'ol',
          'li',
          'blockquote',
          'h1',
          'h2',
          'h3',
          'h4',
          'h5',
          'h6',
          'hr',
          'pre',
          'code',
          'span',
          'a',
          'table',
          'thead',
          'tbody',
          'tr',
          'th',
          'td',
          'sup',
        ]}
        urlTransform={safeUrl}
        components={{
          pre: ({ children }) => <CodeBlock>{children}</CodeBlock>,
          a: ({ href, children }) => {
            if (!href) return <span>{children}</span>
            const index = citations.findIndex((s) => `#cite-${s.id}` === href)
            if (index >= 0)
              return (
                <a
                  className="chat-citation"
                  href={`#${turnId}-source-${index}`}
                  onClick={onCitation}
                  aria-label={`Source ${index + 1}: ${citations[index].title}`}
                >
                  [{index + 1}]
                </a>
              )
            return (
              <a href={href} target="_blank" rel="noopener noreferrer">
                {children}
              </a>
            )
          },
          table: ({ children }) => (
            <div
              className="markdown-table"
              tabIndex={0}
              role="region"
              aria-label="Response table"
            >
              <table>{children}</table>
            </div>
          ),
        }}
      >
        {text}
      </Markdown>
    </div>
  )
}
