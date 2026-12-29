// Response bodies and SSE framing (client.ts safeBody, sse.ts). Ported from
// @aauth/proxy response-media.test.ts and mcp-vocabulary.test.ts
// (aauth-dev/proxy#40).

import { describe, it, expect } from 'vitest'
import { safeBody } from './client.js'
import { jsonRpcFromSse, parseSseMessages } from './sse.js'

describe('safeBody', () => {
  it('returns bytes intact as base64', async () => {
    const bytes = new Uint8Array([0x00, 0xff, 0xfe, 0x80, 0xc3, 0x28, 0x41])
    const body = await safeBody(new Response(bytes, { headers: { 'content-type': 'application/octet-stream' } }))
    expect(body).toEqual({ content_type: 'application/octet-stream', size: 7, base64: Buffer.from(bytes).toString('base64') })
  })
  it('handles bodies larger than one chunk', async () => {
    const bytes = new Uint8Array(100_000).map((_, i) => i % 256)
    const body = (await safeBody(new Response(bytes, { headers: { 'content-type': 'image/png' } }))) as { base64: string; size: number }
    expect(body.size).toBe(100_000)
    expect(Buffer.from(body.base64, 'base64').equals(Buffer.from(bytes))).toBe(true)
  })
  it('still parses JSON and returns text', async () => {
    expect(await safeBody(new Response('{"a":1}', { headers: { 'content-type': 'application/json; charset=utf-8' } }))).toEqual({ a: 1 })
    expect(await safeBody(new Response('{"a":1}', { headers: { 'content-type': 'application/problem+json' } }))).toEqual({ a: 1 })
    expect(await safeBody(new Response('hello', { headers: { 'content-type': 'text/plain' } }))).toBe('hello')
    expect(await safeBody(new Response('{"a":1}'))).toEqual({ a: 1 })
  })
})

describe('SSE parsing', () => {
  it('joins multi-line data and ignores comments and non-JSON events', () => {
    const text = ': keepalive\n\ndata: {"a":\ndata: 1}\n\ndata: not json\n\nid: 7\ndata: {"b":2}\n'
    expect(parseSseMessages(text)).toEqual([{ a: 1 }, { b: 2 }])
  })

  it('picks the response by id, else the last response', () => {
    const text = [
      { jsonrpc: '2.0', id: 1, result: 'one' },
      { jsonrpc: '2.0', method: 'notifications/progress' },
      { jsonrpc: '2.0', id: 2, result: 'two' },
    ]
      .map((m) => `data: ${JSON.stringify(m)}\n\n`)
      .join('')
    expect(jsonRpcFromSse(text, 1)).toMatchObject({ result: 'one' })
    expect(jsonRpcFromSse(text)).toMatchObject({ result: 'two' })
  })
})

describe('safeBody on an SSE answer', () => {
  it('returns the JSON-RPC response, not the framing', async () => {
    const text = `data: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/message' })}\n\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: 1, result: { ok: true } })}\n\n`
    expect(await safeBody(new Response(text, { headers: { 'content-type': 'text/event-stream' } }))).toEqual({ jsonrpc: '2.0', id: 1, result: { ok: true } })
  })
})
