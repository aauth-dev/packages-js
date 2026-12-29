// A JSON-RPC response carried in a Server-Sent Events body. An MCP server may
// answer tools/call as an SSE stream; a caller wants the JSON-RPC message in
// it, not the framing.

/** The JSON `data` payloads of an SSE body, one per event; non-JSON events are skipped. */
export function parseSseMessages(text: string): unknown[] {
  const out: unknown[] = []
  let data: string[] = []
  const flush = () => {
    if (data.length === 0) return
    try {
      out.push(JSON.parse(data.join('\n')))
    } catch {
      /* not JSON */
    }
    data = []
  }
  for (const raw of text.split(/\r\n|\r|\n/)) {
    if (raw === '') {
      flush()
      continue
    }
    if (raw.startsWith(':')) continue
    const colon = raw.indexOf(':')
    const field = colon === -1 ? raw : raw.slice(0, colon)
    if (field !== 'data') continue
    let value = colon === -1 ? '' : raw.slice(colon + 1)
    if (value.startsWith(' ')) value = value.slice(1)
    data.push(value)
  }
  flush()
  return out
}

type JsonRpcMessage = { id?: string | number; result?: unknown; error?: unknown } | null

/**
 * The JSON-RPC response in an SSE body: the message answering `id` when one is
 * given, else the last message carrying `result` or `error`, else the last
 * message. A server may send notifications on the stream ahead of the response.
 */
export function jsonRpcFromSse(text: string, id?: string | number): unknown {
  const messages = parseSseMessages(text) as JsonRpcMessage[]
  if (messages.length === 0) return undefined
  const isResponse = (m: JsonRpcMessage) => !!m && typeof m === 'object' && ('result' in m || 'error' in m)
  if (id !== undefined) {
    const match = messages.find((m) => isResponse(m) && m!.id === id)
    if (match) return match
  }
  for (let i = messages.length - 1; i >= 0; i--) if (isResponse(messages[i]!)) return messages[i]
  return messages[messages.length - 1]
}
