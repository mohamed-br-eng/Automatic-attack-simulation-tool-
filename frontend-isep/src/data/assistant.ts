// Talks to the P5 RAG assistant exposed by the unified backend.
// Endpoint and behavior documented in the Sentinel user guide:
//   POST {VITE_ASSISTANT_API_URL}  body: { context, question }
// Falls back cleanly when the backend or Ollama is not running.

const ASSISTANT_URL =
  import.meta.env.VITE_ASSISTANT_API_URL ?? ''

export interface AssistantReply {
  answer: string
  grounded: boolean
}

export async function askAssistant(
  question: string,
  signal?: AbortSignal,
): Promise<AssistantReply> {
  if (!ASSISTANT_URL) {
    return {
      answer:
        'The assistant backend is not configured. Start the unified API and a local Ollama model, then set VITE_ASSISTANT_API_URL to enable live answers. See the Sentinel user guide, pages 9 and 10.',
      grounded: false,
    }
  }

  const response = await fetch(ASSISTANT_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ context: 'general', question }),
    signal,
  })

  if (!response.ok) {
    throw new Error(
      `Assistant request failed (${response.status}). Check the backend and the configured Ollama model.`,
    )
  }

  const data = (await response.json()) as Record<string, unknown>
  const answer =
    (data.answer as string) ??
    (data.markdown as string) ??
    (data.content as string) ??
    (data.message as string) ??
    'The assistant returned no content.'
  return { answer, grounded: true }
}

export const assistantEnabled = Boolean(ASSISTANT_URL)
