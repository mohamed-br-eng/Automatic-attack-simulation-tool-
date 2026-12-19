import { useRef, useState } from 'react'
import { Send, User } from 'lucide-react'
import { AppShell } from '../components/AppShell'
import { askAssistant, assistantEnabled } from '../data/assistant'
import squirrel from '../assets/isep/squirrel-defender-cut.png'

interface Msg {
  role: 'user' | 'agent'
  text: string
}

const SUGGESTIONS = [
  'How do I fix SQL injection?',
  'What is IDOR and how do I prevent it?',
  'How should I store passwords securely?',
]

function Avatar() {
  return (
    <div
      className="rounded-circle overflow-hidden flex-shrink-0 border"
      style={{ width: 40, height: 40, background: '#fff' }}
    >
      <img
        src={squirrel}
        alt="Sentinel agent"
        style={{ width: '100%', height: '100%', objectFit: 'cover', objectPosition: '62% 50%' }}
      />
    </div>
  )
}

export function Assistant() {
  const [messages, setMessages] = useState<Msg[]>([])
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const endRef = useRef<HTMLDivElement>(null)

  async function send(question: string) {
    const q = question.trim()
    if (!q || busy) return
    setMessages((m) => [...m, { role: 'user', text: q }])
    setInput('')
    setBusy(true)
    try {
      const reply = await askAssistant(q)
      setMessages((m) => [...m, { role: 'agent', text: reply.answer }])
    } catch (e) {
      setMessages((m) => [
        ...m,
        { role: 'agent', text: e instanceof Error ? e.message : 'Request failed.' },
      ])
    } finally {
      setBusy(false)
      requestAnimationFrame(() => endRef.current?.scrollIntoView({ behavior: 'smooth' }))
    }
  }

  return (
    <AppShell
      title="Assistant"
      subtitle="Grounded remediation guidance for every finding"
      theme="assistant"
    >
      <div className="card border-0 shadow-sm mx-auto isep-rise" style={{ maxWidth: 820 }}>
        {/* Agent header */}
        <div className="card-header bg-white d-flex align-items-center gap-3 py-3">
          <Avatar />
          <div>
            <div className="fw-semibold" style={{ color: 'var(--isep-blue-dark)' }}>Sentinel assistant</div>
            <div className="small text-secondary">
              Grounded remediation guidance {assistantEnabled ? '· live' : '· offline'}
            </div>
          </div>
        </div>

        {/* Conversation */}
        <div className="card-body" style={{ minHeight: 360, maxHeight: 520, overflowY: 'auto' }}>
          {messages.length === 0 ? (
            <div className="text-center text-secondary py-5">
              <img src={squirrel} alt="" style={{ height: 190 }} className="mb-3" />
              <p className="mb-4">Ask the Sentinel assistant how to fix a finding. Answers are grounded in OWASP and MITRE guidance.</p>
              <div className="d-flex flex-wrap justify-content-center gap-2">
                {SUGGESTIONS.map((s) => (
                  <button key={s} className="btn btn-sm btn-outline-primary rounded-pill" onClick={() => send(s)}>
                    {s}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div className="d-flex flex-column gap-3">
              {messages.map((m, i) => (
                <div key={i} className={`d-flex gap-2 ${m.role === 'user' ? 'flex-row-reverse' : ''}`}>
                  {m.role === 'agent' ? (
                    <Avatar />
                  ) : (
                    <div className="rounded-circle d-flex align-items-center justify-content-center flex-shrink-0 text-white"
                      style={{ width: 40, height: 40, background: 'var(--isep-blue)' }}>
                      <User size={20} />
                    </div>
                  )}
                  <div
                    className="p-3 rounded-3"
                    style={{
                      maxWidth: '78%',
                      whiteSpace: 'pre-wrap',
                      background: m.role === 'user' ? 'var(--isep-blue)' : 'var(--bs-tertiary-bg)',
                      color: m.role === 'user' ? '#fff' : 'inherit',
                    }}
                  >
                    {m.text}
                  </div>
                </div>
              ))}
              {busy && <div className="text-secondary small ps-5">Sentinel is thinking...</div>}
              <div ref={endRef} />
            </div>
          )}
        </div>

        {/* Composer: one soft rounded field, circular send. No attached grey block. */}
        <div className="card-footer bg-white border-top-0 pb-3">
          <form
            className="d-flex align-items-center gap-2 ps-3 pe-2 py-1"
            style={{ border: '1px solid #ccd5dd', borderRadius: 999, background: '#fff' }}
            onSubmit={(e) => {
              e.preventDefault()
              send(input)
            }}
          >
            <input
              className="flex-grow-1 border-0"
              placeholder="Ask about a vulnerability or a fix..."
              value={input}
              onChange={(e) => setInput(e.target.value)}
              disabled={busy}
              style={{
                outline: 'none',
                background: 'transparent',
                fontSize: '.92rem',
                padding: '.45rem 0',
                minWidth: 0,
              }}
            />
            <button
              className="btn btn-primary rounded-circle d-flex align-items-center justify-content-center flex-shrink-0 p-0"
              style={{ width: 38, height: 38 }}
              type="submit"
              aria-label="Send"
              disabled={busy || !input.trim()}
            >
              <Send size={16} />
            </button>
          </form>
        </div>
      </div>
    </AppShell>
  )
}
