import {
  lazy,
  Suspense,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type FormEvent,
} from 'react'
import { Link } from 'react-router-dom'
import {
  ArrowDown,
  ArrowUp,
  Bot,
  Copy,
  ExternalLink,
  Loader2,
  Plus,
  ShieldCheck,
  Square,
} from 'lucide-react'
const AssistantMarkdown = lazy(() => import('@/components/assistant-markdown'))
import { composeMarkdown } from '@/data/assistant-markdown'
import { Button } from '@/components/ui/button'
import { useScans } from '@/data/store'
import {
  AssistantApiError,
  findingMetadata,
  type AssistantRequest,
  type AssistantResponse,
} from '@/data/assistant-api'
import {
  createAssistantStreamApi,
  type AssistantStreamApi,
  type StreamPreview,
} from '@/data/assistant-stream'

const stages = {
  accepted: 'Request accepted…',
  retrieving: 'Searching security knowledge…',
  generating: 'Consulting local AI…',
  validating: 'Validating sources…',
  preparing: 'Preparing answer…',
}
const errors = {
  unavailable: [
    'Assistant service unavailable',
    'Start the local assistant API and Ollama, then try again.',
  ],
  timeout: [
    'Assistant request timed out',
    'The local model took too long. Try again when it is ready.',
  ],
  invalid_response: [
    'Response rejected',
    'The stream or generated guidance could not be validated. No answer was accepted.',
  ],
  invalid_request: [
    'Check your question',
    'Use a question of 1–1,000 characters and valid finding metadata.',
  ],
  cancelled: ['Request cancelled', 'No new answer was accepted.'],
} as const
const statuses = {
  answered: 'Cited guidance',
  clarification_required: 'Clarification needed',
  abstained: 'Insufficient supported information',
  invalid_input: 'Check your question',
  unavailable: 'Assistant service unavailable',
  model_unavailable: 'Local model unavailable',
  timeout: 'Assistant request timed out',
  invalid_response: 'Response rejected',
  provider_error: 'Local model error',
  blocked_context: 'Knowledge review required',
}
interface Turn {
  id: string
  request: AssistantRequest
  label: string
  preview?: StreamPreview
  result?: AssistantResponse
  error?: keyof typeof errors
  pending: boolean
}

function Guidance({ turn }: { turn: Turn }) {
  const [sourcesOpen, setSourcesOpen] = useState(false)
  const [copyState, setCopyState] = useState('')
  const result = turn.result,
    content = result ?? turn.preview
  if (turn.error)
    return (
      <div role="alert" className="chat-error">
        <strong>{errors[turn.error][0]}</strong>
        <p>{errors[turn.error][1]}</p>
      </div>
    )
  const legacy = result ? composeMarkdown(result) : ''
  const markdown = content?.answer_markdown ?? legacy
  const refs =
    content?.citations.filter((s) => markdown.includes(`](#cite-${s.id})`)) ??
    []
  async function copy() {
    try {
      await navigator.clipboard.writeText(markdown)
      setCopyState('Copied')
    } catch {
      setCopyState('Copy unavailable. Select the response text to copy.')
    }
  }
  return (
    <>
      {turn.pending && (
        <p className="chat-progress" role="status">
          <Loader2 size={14} className="assistant-spinner" />
          {stages[turn.preview?.phase ?? 'accepted']}
        </p>
      )}
      {result && result.status !== 'answered' && (
        <p className="chat-outcome" role="status">
          {statuses[result.status]}
        </p>
      )}
      {turn.request.context === 'finding' && markdown && (
        <p className="chat-finding-note">
          Finding guidance · vulnerability not confirmed
        </p>
      )}
      {markdown && (
        <Suspense
          fallback={<p className="chat-progress">Preparing response…</p>}
        >
          <AssistantMarkdown
            text={markdown}
            citations={content?.citations ?? []}
            turnId={turn.id}
            onCitation={() => setSourcesOpen(true)}
          />
        </Suspense>
      )}
      {result && (
        <div className="chat-toolbar">
          <div className="chat-answer-actions">
            <Button
              variant="ghost"
              aria-label="Copy response"
              onClick={() => void copy()}
            >
              <Copy size={14} />
              {copyState === 'Copied' && <span>Copied</span>}
            </Button>
            {copyState && (
              <span className="sr-only" role="status">
                {copyState}
              </span>
            )}
          </div>
          {refs.length > 0 && (
            <details
              className="chat-details"
              open={sourcesOpen}
              onToggle={(e) => setSourcesOpen(e.currentTarget.open)}
            >
              <summary>References ({refs.length})</summary>
              <ol className="chat-references">
                {refs.map((s) => {
                  const index = result.citations.findIndex((c) => c.id === s.id)
                  return (
                    <li
                      id={`${turn.id}-source-${index}`}
                      key={s.id}
                      value={index + 1}
                      tabIndex={-1}
                    >
                      <a href={s.url} target="_blank" rel="noopener noreferrer">
                        {s.title} <ExternalLink size={12} />
                      </a>
                      <small>
                        {new URL(s.url).hostname === 'cwe.mitre.org'
                          ? 'MITRE CWE'
                          : 'OWASP'}{' '}
                        · {s.url}
                      </small>
                    </li>
                  )
                })}
              </ol>
            </details>
          )}
          <details className="chat-details">
            <summary>Details</summary>
            <p>
              Verification required. Guidance does not confirm a vulnerability
              or a successful fix.
            </p>
            <ul>
              {result.uncertainty.map((line, i) => (
                <li key={i}>{line}</li>
              ))}
            </ul>
            <details>
              <summary>Technical details</summary>
              <p>
                {result.model.provider} ·{' '}
                {result.model.reported ?? result.model.configured}
              </p>
              {result.recovery.applied && (
                <p>Uses validated canonical completion.</p>
              )}
            </details>
          </details>
        </div>
      )}
    </>
  )
}

export default function Assistant({
  api: suppliedApi,
}: {
  api?: AssistantStreamApi
}) {
  const { scans } = useScans()
  const [api] = useState(() => suppliedApi ?? createAssistantStreamApi())
  const [selection, setSelection] = useState('general'),
    [question, setQuestion] = useState('')
  const [turns, setTurns] = useState<Turn[]>([]),
    [pending, setPending] = useState(false),
    [atBottom, setAtBottom] = useState(true)
  const [invalidMetadata, setInvalidMetadata] = useState(false)
  const active = useRef<{ id: string; controller: AbortController } | null>(
    null,
  )
  const transcript = useRef<HTMLDivElement>(null),
    textarea = useRef<HTMLTextAreaElement>(null),
    nearBottom = useRef(true)
  const choices = scans
    .filter((s) => s.source === 'p4' || s.source === 'api')
    .flatMap((s) =>
      s.report.findings.map((finding) => ({
        key: JSON.stringify([s.id, finding.id]),
        finding,
        kind: s.source === 'api' ? 'Backend finding' : 'Imported finding',
        label: `${s.source === 'api' ? 'Backend · ' : ''}${s.report.meta.scan_id} · ${finding.category} · ${finding.id}`,
      })),
    )
  const selected = choices.find((c) => c.key === selection),
    missing = selection !== 'general' && !selected
  useEffect(
    () => () => {
      active.current?.controller.abort()
      active.current = null
    },
    [],
  )
  useLayoutEffect(() => {
    if (textarea.current) {
      textarea.current.style.height = 'auto'
      textarea.current.style.height = `${Math.min(Math.max(textarea.current.scrollHeight, 48), 160)}px`
    }
  }, [question])
  useLayoutEffect(() => {
    if (nearBottom.current && transcript.current)
      transcript.current.scrollTop = transcript.current.scrollHeight
  }, [turns])
  function latest() {
    if (transcript.current)
      transcript.current.scrollTop = transcript.current.scrollHeight
    nearBottom.current = true
    setAtBottom(true)
  }
  async function send(request: AssistantRequest, label: string) {
    if (active.current) return
    const id = crypto.randomUUID(),
      controller = new AbortController()
    active.current = { id, controller }
    setPending(true)
    setQuestion('')
    setInvalidMetadata(false)
    setTurns((previous) => [
      ...previous.slice(-19),
      { id, request, label, pending: true },
    ])
    function change(patch: Partial<Turn>) {
      if (active.current?.id === id)
        setTurns((previous) =>
          previous.map((t) => (t.id === id ? { ...t, ...patch } : t)),
        )
    }
    try {
      const result = await api.stream(request, {
        signal: controller.signal,
        onUpdate: (preview) => change({ preview }),
      })
      change({ result, preview: undefined, pending: false })
    } catch (error) {
      change({
        error: error instanceof AssistantApiError ? error.code : 'unavailable',
        preview: undefined,
        pending: false,
      })
    } finally {
      if (active.current?.id === id) {
        active.current = null
        setPending(false)
        textarea.current?.focus()
      }
    }
  }
  function submit(e?: FormEvent) {
    e?.preventDefault()
    if (!question.trim() || missing || pending) return
    try {
      void send(
        selected
          ? {
              context: 'finding',
              question,
              finding: findingMetadata(selected.finding),
            }
          : { context: 'general', question },
        selected
          ? `${selected.kind} · ${selected.label}`
          : 'General vulnerability question',
      )
    } catch {
      setInvalidMetadata(true)
    }
  }
  function newChat() {
    active.current?.controller.abort()
    active.current = null
    setPending(false)
    setTurns([])
    setQuestion('')
    setSelection('general')
    setInvalidMetadata(false)
    latest()
    textarea.current?.focus()
  }
  return (
    <section className="sentinel-chat" aria-label="Sentinel AI chat">
      <header className="chat-header">
        <div className="chat-brand">
          <span className="chat-avatar">
            <Bot size={20} />
          </span>
          <div>
            <h1 aria-label="AI assistant">
              AI assistant <span>Sentinel</span>
            </h1>
            <p>
              <span className="chat-local-dot" />
              Local
              {' · Source-backed guidance'}
            </p>
          </div>
        </div>
        <details className="chat-scope">
          <summary>About Sentinel</summary>
          <div>
            <p>
              Local, read-only guidance from the reviewed OWASP/MITRE knowledge
              base. Coverage is limited to the supported topics; no scans or
              automatic fixes are run.
            </p>
            <p>
              Each question is independent; previous messages are not sent. Do
              not include secrets. Credential redaction is heuristic. Finding
              evidence and risk scores are excluded.
            </p>
          </div>
        </details>
        <Button variant="outline" onClick={newChat}>
          <Plus size={15} />
          New Chat
        </Button>
      </header>
      <div
        className="chat-transcript"
        ref={transcript}
        role="region"
        aria-label="Conversation"
        tabIndex={0}
        onScroll={(e) => {
          const el = e.currentTarget
          nearBottom.current =
            el.scrollHeight - el.scrollTop - el.clientHeight < 80
          setAtBottom(nearBottom.current)
        }}
      >
        <div className="chat-thread">
          {!turns.length && (
            <div className="chat-welcome">
              <span className="chat-welcome-icon">
                <ShieldCheck size={30} />
              </span>
              <p className="eyebrow">SENTINEL AI</p>
              <h2>Security guidance, with sources.</h2>
              <p>
                Understand a vulnerability, plan a remediation, and learn how to
                verify it. Grounded in OWASP and MITRE knowledge.
              </p>
              <div className="chat-suggestions">
                {[
                  'How do I fix SQL injection?',
                  'Explain IDOR and how to verify a fix.',
                  'How can I prevent SSRF?',
                ].map((text) => (
                  <button
                    key={text}
                    onClick={() => {
                      setQuestion(text)
                      textarea.current?.focus()
                    }}
                  >
                    {text}
                    <ArrowUp size={14} />
                  </button>
                ))}
              </div>
              <small>
                Read-only. No scans, attacks or automatic fixes are run.
              </small>
            </div>
          )}
          {turns.map((turn) => (
            <div className="chat-turn" key={turn.id}>
              <article className="chat-user" aria-label="Your message">
                {turn.request.context === 'finding' && (
                  <small>{turn.label}</small>
                )}
                <p>{turn.request.question}</p>
              </article>
              <article
                className="chat-assistant"
                aria-label="Assistant response"
                aria-busy={turn.pending}
              >
                <div className="chat-assistant-label">
                  <Bot size={16} />
                  <strong>Sentinel AI</strong>
                </div>
                <Guidance turn={turn} />
                {turn.error && !pending && (
                  <Button
                    variant="outline"
                    onClick={() => void send(turn.request, turn.label)}
                  >
                    Retry
                  </Button>
                )}
              </article>
            </div>
          ))}
        </div>
      </div>
      {!atBottom && (
        <button className="chat-latest" onClick={latest}>
          <ArrowDown size={14} />
          Scroll to latest
        </button>
      )}
      <form className="chat-compose" onSubmit={submit}>
        <div className="chat-context">
          <label htmlFor="assistant-context">Question context</label>
          <select
            id="assistant-context"
            value={selection}
            disabled={pending}
            onChange={(e) => setSelection(e.target.value)}
          >
            <option value="general">General question</option>
            {choices.map((c) => (
              <option key={c.key} value={c.key}>
                {c.label}
              </option>
            ))}
          </select>
        </div>
        {choices.length === 0 && (
          <Link
            className="chat-import-link"
            aria-label="import a P4 report"
            to="/reports"
          >
            Import finding
          </Link>
        )}
        {missing && (
          <p role="alert">
            Selected finding is no longer available. Choose another context.
          </p>
        )}
        {invalidMetadata && (
          <p role="alert">
            Finding metadata is invalid. Choose general mode or another finding.
          </p>
        )}
        <div className="chat-input">
          <label className="sr-only" htmlFor="assistant-question">
            Your question
          </label>
          <textarea
            id="assistant-question"
            ref={textarea}
            value={question}
            rows={1}
            maxLength={1000}
            disabled={pending}
            placeholder="Ask Sentinel anything about cybersecurity..."
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={(e) => {
              if (
                e.key === 'Enter' &&
                !e.shiftKey &&
                !e.nativeEvent.isComposing
              ) {
                e.preventDefault()
                submit()
              }
            }}
          />
          {pending ? (
            <Button
              type="button"
              aria-label="Stop generation"
              onClick={() => active.current?.controller.abort()}
            >
              <Square size={15} />
              Stop
            </Button>
          ) : (
            <Button
              type="submit"
              aria-label="Ask assistant"
              disabled={!question.trim() || missing}
            >
              <ArrowUp size={18} />
              <span className="sr-only">Send</span>
            </Button>
          )}
        </div>
        {question.length > 800 && (
          <p className="chat-character-count" aria-live="polite">
            {1000 - question.length} remaining
          </p>
        )}
      </form>
    </section>
  )
}
