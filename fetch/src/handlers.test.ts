import { describe, it, expect, vi, beforeEach } from 'vitest'
import type { KeyMaterial, AAuthFetchOptions } from '@aauth/agent'

// --- Mocks ---

const { mockCreateSignedFetch, mockSignedFetch } = vi.hoisted(() => {
  const mockSignedFetch = vi.fn()
  return {
    mockSignedFetch,
    mockCreateSignedFetch: vi.fn(() => mockSignedFetch),
  }
})

const { mockCreateAAuthFetch, mockAAuthFetch } = vi.hoisted(() => {
  const mockAAuthFetch = vi.fn()
  return {
    mockAAuthFetch,
    mockCreateAAuthFetch: vi.fn((_opts: AAuthFetchOptions) => mockAAuthFetch),
  }
})

const { mockExchangeToken } = vi.hoisted(() => ({
  mockExchangeToken: vi.fn(),
}))

// -11: `authorize` gets a person token first when a person server is
// configured, and presents it to the resource. The token is opaque here.
const { mockRequestPersonToken } = vi.hoisted(() => ({
  mockRequestPersonToken: vi.fn(async () => ({ personToken: 'eyJ.person.token', expiresIn: 3600 })),
}))

const { mockParseRequirementHeader } = vi.hoisted(() => ({
  mockParseRequirementHeader: vi.fn(),
}))

const { FakeTokenExchangeError } = vi.hoisted(() => ({
  FakeTokenExchangeError: class extends Error {
    constructor(public readonly status: number) {
      super(`Token exchange failed with status ${status}`)
      this.name = 'TokenExchangeError'
    }
  },
}))

const { FakeAAuthFetchError } = vi.hoisted(() => ({
  FakeAAuthFetchError: class extends Error {
    constructor(public readonly status: number, public readonly body?: unknown) {
      super(`AAuth flow failed (${status})`)
      this.name = 'AAuthFetchError'
    }
  },
}))

vi.mock('@aauth/agent', () => ({
  AAuthFetchError: FakeAAuthFetchError,
  createSignedFetch: mockCreateSignedFetch,
  createAAuthFetch: mockCreateAAuthFetch,
  exchangeToken: mockExchangeToken,
  requestPersonToken: mockRequestPersonToken,
  TokenExchangeError: FakeTokenExchangeError,
}))

vi.mock('@aauth/protocol', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@aauth/protocol')>()),
  parseRequirementHeader: mockParseRequirementHeader,
}))

vi.mock('@aauth/local-keys', () => ({
  createAgentToken: vi.fn(),
  readConfig: vi.fn(() => ({ agents: {} })),
  getAgentConfig: vi.fn(() => null),
  readCachedMetadata: vi.fn(() => null),
  writeCachedMetadata: vi.fn(),
  evictCachedMetadata: vi.fn(),
}))

vi.mock('open', () => ({ default: vi.fn() }))

import {
  handleAuthorize,
  handlePreAuthed,
  handleAgentOnly,
  handleFullFlow,
  buildRequestInit,
  resolvePersonServer,
  resolvePersonServerMetadata,
  savePersonServerMetadata,
  runWithMetadataSelfHeal,
  tryParseJson,
} from './handlers.js'
import { readConfig, getAgentConfig, readCachedMetadata, writeCachedMetadata, evictCachedMetadata } from '@aauth/local-keys'
import { AAuthFetchError, TokenExchangeError } from '@aauth/agent'
import open from 'open'

// --- Helpers ---

const fakeKeyMaterial: KeyMaterial = {
  signingKey: { kty: 'OKP', crv: 'Ed25519', x: 'testpub', d: 'testpriv' },
  signatureKey: { type: 'jwt', jwt: 'eyJ.agent.token' },
}
const fakeGetKeyMaterial = vi.fn().mockResolvedValue(fakeKeyMaterial)

function captureStdout(): { output: string[]; restore: () => void } {
  const output: string[] = []
  const orig = console.log
  console.log = (...args: unknown[]) => output.push(args.join(' '))
  return { output, restore: () => { console.log = orig } }
}

function captureStderr(): { output: string[]; restore: () => void } {
  const output: string[] = []
  const orig = console.error
  console.error = (...args: unknown[]) => output.push(args.join(' '))
  return { output, restore: () => { console.error = orig } }
}

// --- Tests ---

describe('utility functions', () => {
  it('tryParseJson parses valid JSON', () => {
    expect(tryParseJson('{"a":1}')).toEqual({ a: 1 })
  })

  it('tryParseJson returns undefined for invalid JSON', () => {
    expect(tryParseJson('not json')).toBeUndefined()
  })
})

describe('buildRequestInit', () => {
  it('sets method and parses headers', () => {
    const init = buildRequestInit({
      method: 'POST',
      data: '{"a":1}',
      headers: ['Accept: text/plain', 'X-Custom: foo'],
    })
    expect(init.method).toBe('POST')
    expect(init.body).toBe('{"a":1}')
    const h = init.headers as Headers
    expect(h.get('accept')).toBe('text/plain')
    expect(h.get('x-custom')).toBe('foo')
    expect(h.get('content-type')).toBe('application/json')
  })

  it('skips invalid headers without colon', () => {
    const init = buildRequestInit({ method: 'GET', headers: ['no-colon-here'] })
    const h = init.headers as Headers
    expect(h.get('no-colon-here')).toBeNull()
  })

  it('does not set content-type without data', () => {
    const init = buildRequestInit({ method: 'GET', headers: [] })
    const h = init.headers as Headers
    expect(h.get('content-type')).toBeNull()
  })

  it('does not override explicit content-type', () => {
    const init = buildRequestInit({
      method: 'POST',
      data: '<xml/>',
      headers: ['Content-Type: application/xml'],
    })
    const h = init.headers as Headers
    expect(h.get('content-type')).toBe('application/xml')
  })
})

describe('resolvePersonServer', () => {
  beforeEach(() => vi.clearAllMocks())

  it('returns override when provided', () => {
    expect(resolvePersonServer('https://agent.com', 'https://override.com')).toBe('https://override.com')
  })

  it('reads from config when agentUrl provided', () => {
    vi.mocked(getAgentConfig).mockReturnValueOnce({
      personServerUrl: 'https://config-ps.com',
      keys: {},
    })
    expect(resolvePersonServer('https://agent.com', undefined)).toBe('https://config-ps.com')
  })

  it('reads sole agent from config when no agentUrl', () => {
    vi.mocked(readConfig).mockReturnValueOnce({
      agents: {
        'https://sole-agent.com': { personServerUrl: 'https://sole-ps.com', keys: {} },
      },
    })
    expect(resolvePersonServer(undefined, undefined)).toBe('https://sole-ps.com')
  })

  it('returns undefined when multiple agents and no agentUrl', () => {
    vi.mocked(readConfig).mockReturnValueOnce({
      agents: {
        'https://a.com': { keys: {} },
        'https://b.com': { keys: {} },
      },
    })
    expect(resolvePersonServer(undefined, undefined)).toBeUndefined()
  })
})

describe('resolvePersonServerMetadata', () => {
  beforeEach(() => vi.clearAllMocks())
  const meta = { auth_token_endpoint: 'https://ps.com/aauth/token/auth', person_token_endpoint: 'https://ps.com/aauth/token/person', jwks_uri: 'https://ps.com/jwks' }

  it('returns the cached metadata for the PS host', () => {
    vi.mocked(readCachedMetadata).mockReturnValueOnce(meta)
    expect(resolvePersonServerMetadata('https://ps.com')).toEqual(meta)
    expect(readCachedMetadata).toHaveBeenCalledWith('ps.com')
  })

  it('returns undefined when nothing is cached (or it expired)', () => {
    vi.mocked(readCachedMetadata).mockReturnValueOnce(null)
    expect(resolvePersonServerMetadata('https://ps.com')).toBeUndefined()
  })

  it('returns undefined (no cache lookup) when no person server is given', () => {
    expect(resolvePersonServerMetadata(undefined)).toBeUndefined()
    expect(readCachedMetadata).not.toHaveBeenCalled()
  })
})

describe('savePersonServerMetadata', () => {
  beforeEach(() => vi.clearAllMocks())
  const meta = { auth_token_endpoint: 'https://ps.com/aauth/token/auth', person_token_endpoint: 'https://ps.com/aauth/token/person', jwks_uri: 'https://ps.com/jwks' }

  it('writes the fetched metadata to the cache, keyed by PS host', () => {
    savePersonServerMetadata('https://ps.com', meta)
    expect(writeCachedMetadata).toHaveBeenCalledWith('ps.com', meta)
  })

  it('is a no-op when no person server is given', () => {
    savePersonServerMetadata(undefined, meta)
    expect(writeCachedMetadata).not.toHaveBeenCalled()
  })
})

describe('runWithMetadataSelfHeal', () => {
  beforeEach(() => vi.clearAllMocks())
  const meta = { auth_token_endpoint: 'https://ps.com/aauth/token/auth' }

  it('passes the cached metadata through on success (no eviction)', async () => {
    const run = vi.fn().mockResolvedValue(undefined)
    await runWithMetadataSelfHeal('https://ps.com', meta, run)
    expect(run).toHaveBeenCalledTimes(1)
    expect(run).toHaveBeenCalledWith(meta)
    expect(evictCachedMetadata).not.toHaveBeenCalled()
  })

  it('evicts and retries once (fresh fetch) on a 404 from the cached endpoint', async () => {
    const run = vi.fn()
      .mockRejectedValueOnce(new TokenExchangeError(404))
      .mockResolvedValueOnce(undefined)
    await runWithMetadataSelfHeal('https://ps.com', meta, run)
    expect(evictCachedMetadata).toHaveBeenCalledWith('ps.com')
    expect(run).toHaveBeenCalledTimes(2)
    expect(run).toHaveBeenNthCalledWith(2, undefined) // retry forces a fresh fetch
  })

  it('evicts and retries once on a 404 the default flow (createAAuthFetch) rejects with', async () => {
    const run = vi.fn()
      .mockRejectedValueOnce(new AAuthFetchError(404, { error: 'not_found' }))
      .mockResolvedValueOnce(undefined)
    await runWithMetadataSelfHeal('https://ps.com', meta, run)
    expect(evictCachedMetadata).toHaveBeenCalledWith('ps.com')
    expect(run).toHaveBeenNthCalledWith(2, undefined)
  })

  it('does NOT self-heal a 403 the default flow rejects with', async () => {
    const run = vi.fn().mockRejectedValue(new AAuthFetchError(403, { error: 'access_denied' }))
    await expect(runWithMetadataSelfHeal('https://ps.com', meta, run)).rejects.toThrow()
    expect(evictCachedMetadata).not.toHaveBeenCalled()
  })

  it('self-heals on a network error (TypeError) reaching the cached endpoint', async () => {
    const run = vi.fn()
      .mockRejectedValueOnce(new TypeError('fetch failed'))
      .mockResolvedValueOnce(undefined)
    await runWithMetadataSelfHeal('https://ps.com', meta, run)
    expect(evictCachedMetadata).toHaveBeenCalledOnce()
    expect(run).toHaveBeenCalledTimes(2)
  })

  it('does NOT self-heal a 401 challenge (rethrows, no retry)', async () => {
    const run = vi.fn().mockRejectedValue(new TokenExchangeError(401))
    await expect(runWithMetadataSelfHeal('https://ps.com', meta, run)).rejects.toThrow()
    expect(evictCachedMetadata).not.toHaveBeenCalled()
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('does NOT self-heal a 5xx (rethrows, no retry)', async () => {
    const run = vi.fn().mockRejectedValue(new TokenExchangeError(503))
    await expect(runWithMetadataSelfHeal('https://ps.com', meta, run)).rejects.toThrow()
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('does not retry when there was no cached metadata to blame', async () => {
    const run = vi.fn().mockRejectedValue(new TokenExchangeError(404))
    await expect(runWithMetadataSelfHeal('https://ps.com', undefined, run)).rejects.toThrow()
    expect(run).toHaveBeenCalledTimes(1)
    expect(evictCachedMetadata).not.toHaveBeenCalled()
  })

  it('does not loop: a second stale failure on retry propagates', async () => {
    const run = vi.fn().mockRejectedValue(new TokenExchangeError(404))
    await expect(runWithMetadataSelfHeal('https://ps.com', meta, run)).rejects.toThrow()
    // one eviction, exactly two attempts (original + single retry)
    expect(evictCachedMetadata).toHaveBeenCalledOnce()
    expect(run).toHaveBeenCalledTimes(2)
  })
})

describe('handleAgentOnly', () => {
  beforeEach(() => vi.clearAllMocks())

  it('calls signedFetch and outputs response body', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"data":"ok"}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleAgentOnly(
        { url: 'https://resource.example/api', explain: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
      )
    } finally {
      stdout.restore()
    }

    expect(mockCreateSignedFetch).toHaveBeenCalledWith(fakeGetKeyMaterial, undefined)
    expect(mockSignedFetch).toHaveBeenCalledWith('https://resource.example/api', expect.any(Object))
    expect(stdout.output[0]).toContain('"data": "ok"')
  })

  it('with --explain, writes descriptive request/response events (with body) to stderr', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"data":"ok"}', {
      status: 200, headers: { 'content-type': 'application/json' },
    }))

    const lines: string[] = []
    const origWrite = process.stderr.write.bind(process.stderr)
    process.stderr.write = ((s: string) => { lines.push(String(s)); return true }) as typeof process.stderr.write
    const stdout = captureStdout()
    try {
      await handleAgentOnly(
        { url: 'https://resource.example/api', explain: true, debug: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
      )
    } finally {
      process.stderr.write = origWrite
      stdout.restore()
    }

    // stderr is not a TTY here → compact JSONL (one parseable object per line),
    // so a captured stream needs no separate log-file discovery.
    const events = lines.filter((l) => l.trim().startsWith('{')).map((l) => JSON.parse(l) as Record<string, unknown>)
    expect(events.length).toBeGreaterThanOrEqual(2)
    expect(events[0].step).toBe('agent_token_request')
    expect(events[0].request).toBeDefined()
    expect(events[0].description).toBeDefined()
    const resp = events.find((e) => e.response !== undefined)?.response as Record<string, unknown>
    expect(resp.status).toBe(200)
    expect(resp.body).toEqual({ data: 'ok' }) // body plumbed through
    // teaching view: no top-level type discriminator (request/response are nested keys)
    for (const e of events) expect(e.type).toBeUndefined()
  })

  it('with --debug, writes raw { request } / { response } objects (with body), no descriptions', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"data":"ok"}', {
      status: 200, headers: { 'content-type': 'application/json' },
    }))

    const lines: string[] = []
    const origWrite = process.stderr.write.bind(process.stderr)
    process.stderr.write = ((s: string) => { lines.push(String(s)); return true }) as typeof process.stderr.write
    const stdout = captureStdout()
    try {
      await handleAgentOnly(
        { url: 'https://resource.example/api', explain: false, debug: true },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
      )
    } finally {
      process.stderr.write = origWrite
      stdout.restore()
    }

    // stderr is not a TTY here → compact JSONL
    const events = lines.filter((l) => l.trim().startsWith('{')).map((l) => JSON.parse(l) as Record<string, unknown>)
    expect(events.some((e) => e.request !== undefined)).toBe(true)
    const resp = events.find((e) => e.response !== undefined)?.response as Record<string, unknown>
    expect(resp.status).toBe(200)
    expect(resp.body).toEqual({ data: 'ok' })
    // raw view — no teaching vocabulary
    for (const e of events) {
      expect(e.description).toBeUndefined()
      expect(e.type).toBeUndefined()
    }
    // body still on stdout
    expect(stdout.output[0]).toContain('"data": "ok"')
  })
})

// R3 -02 operation access annotations: fetching a resource's OpenAPI document is
// how an agent learns what each operation needs, so fetch reads the annotations out
// of the body it just printed and shows them. Advisory — nothing is gated on them.
describe('operation access annotations', () => {
  beforeEach(() => vi.clearAllMocks())

  const openapi = JSON.stringify({
    openapi: '3.1.0',
    paths: {
      '/health': { get: { operationId: 'getHealth', 'x-aauth-access-mode': 'agent-token' } },
      '/me': { get: { operationId: 'getMe', 'x-aauth-access-mode': 'person-token' } },
      '/datasets': { get: { operationId: 'listDatasets', 'x-aauth-access-mode': 'auth-token' } },
      '/datasets/{id}/purchase': {
        post: { operationId: 'purchaseDataset', 'x-aauth-access-mode': 'per-call', 'x-aauth-budget': true },
      },
      '/unannotated': { get: { operationId: 'plainOp' } },
    },
  })

  /** Fetch `body` with --agent-only and return everything written to stderr. */
  async function runAgentOnly(body: string, personServer?: string): Promise<string> {
    const lines: string[] = []
    const origWrite = process.stderr.write.bind(process.stderr)
    process.stderr.write = ((s: string) => { lines.push(String(s)); return true }) as typeof process.stderr.write
    const stdout = captureStdout()
    mockSignedFetch.mockResolvedValueOnce(new Response(body, { status: 200 }))
    try {
      await handleAgentOnly(
        { url: 'https://api.example/openapi.json', explain: false, debug: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        personServer,
      )
    } finally {
      process.stderr.write = origWrite
      stdout.restore()
    }
    return lines.join('')
  }

  it('groups annotated operations by the credential each needs', async () => {
    const err = await runAgentOnly(openapi, 'https://ps.example.com')
    expect(err).toContain('Operation access annotations')
    expect(err).toContain('advisory')
    expect(err).toMatch(/agent-token —[\s\S]*getHealth/)
    expect(err).toMatch(/person-token —[\s\S]*getMe/)
    expect(err).toMatch(/auth-token —[\s\S]*listDatasets/)
    expect(err).toMatch(/per-call —[\s\S]*purchaseDataset/)
    expect(err).toContain('[budget]')
    // Annotations are sparse: an unannotated operation takes the resource's own
    // access_mode and is not listed.
    expect(err).not.toContain('plainOp')
  })

  it('says which operations this agent cannot complete (no person server)', async () => {
    const err = await runAgentOnly(openapi, undefined)
    expect(err).toContain('not satisfiable with your setup')
    expect(err).toContain('no person server')
  })

  it('prints nothing for a body that is not an OpenAPI document', async () => {
    const err = await runAgentOnly('{"data":"ok"}', 'https://ps.example.com')
    expect(err).not.toContain('Operation access annotations')
  })

  it('never gates the call — the body still reaches stdout', async () => {
    const stdout = captureStdout()
    const origWrite = process.stderr.write.bind(process.stderr)
    process.stderr.write = (() => true) as typeof process.stderr.write
    mockSignedFetch.mockResolvedValueOnce(new Response(openapi, { status: 200 }))
    try {
      await handleAgentOnly(
        { url: 'https://api.example/openapi.json', explain: false, debug: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      process.stderr.write = origWrite
      stdout.restore()
    }
    expect(stdout.output[0]).toContain('purchaseDataset')
  })

  it('with --explain, rides the event stream as an operation_annotations event', async () => {
    const lines: string[] = []
    const origWrite = process.stderr.write.bind(process.stderr)
    process.stderr.write = ((s: string) => { lines.push(String(s)); return true }) as typeof process.stderr.write
    const stdout = captureStdout()
    mockSignedFetch.mockResolvedValueOnce(new Response(openapi, { status: 200 }))
    try {
      await handleAgentOnly(
        { url: 'https://api.example/openapi.json', explain: true, debug: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      process.stderr.write = origWrite
      stdout.restore()
    }

    const events = lines.filter((l) => l.trim().startsWith('{')).map((l) => JSON.parse(l) as Record<string, unknown>)
    const event = events.find((e) => e.step === 'operation_annotations')
    expect(event).toBeDefined()
    const annotations = event!.annotations as Array<Record<string, unknown>>
    expect(annotations.map((a) => a.operationId)).toEqual(['getHealth', 'getMe', 'listDatasets', 'purchaseDataset'])
    expect(annotations[3]).toMatchObject({ access_mode: 'per-call', budget: true, plan: 'satisfiable' })
    // stderr is captured (not a TTY) → prose would corrupt the JSONL stream.
    expect(lines.join('')).not.toContain('Operation access annotations (advisory')
  })
})

describe('handlePreAuthed', () => {
  beforeEach(() => vi.clearAllMocks())

  it('uses provided auth token and signing key', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"result":"secret"}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handlePreAuthed(
        {
          url: 'https://resource.example/api',
          method: 'GET',
          authToken: 'eyJ.auth.token',
          signingKey: '{"kty":"OKP","crv":"Ed25519","x":"pub","d":"priv"}',
          explain: false,
          headers: [],
        },
        { method: 'GET', headers: new Headers() },
      )
    } finally {
      stdout.restore()
    }

    // createSignedFetch should have been called with a getKeyMaterial that returns the provided key
    expect(mockCreateSignedFetch).toHaveBeenCalled()
    const getKM = mockCreateSignedFetch.mock.calls[mockCreateSignedFetch.mock.calls.length - 1][0]
    const km = await getKM()
    expect(km.signingKey).toEqual({ kty: 'OKP', crv: 'Ed25519', x: 'pub', d: 'priv' })
    expect(km.signatureKey).toEqual({ type: 'jwt', jwt: 'eyJ.auth.token' })
  })

  it('errors on invalid signing key JSON', async () => {
    const stderr = captureStderr()
    const origExitCode = process.exitCode
    try {
      await handlePreAuthed(
        {
          url: 'https://resource.example/api',
          method: 'GET',
          authToken: 'eyJ.auth.token',
          signingKey: 'not-json',
          explain: false,
          headers: [],
        },
        { method: 'GET', headers: new Headers() },
      )
    } finally {
      stderr.restore()
    }

    expect(stderr.output[0]).toContain('Invalid --signing-key')
    expect(process.exitCode).toBe(1)
    process.exitCode = origExitCode
  })
})

describe('handleFullFlow', () => {
  beforeEach(() => vi.clearAllMocks())

  it('calls createAAuthFetch and outputs response', async () => {
    mockAAuthFetch.mockResolvedValueOnce(new Response('{"data":"full"}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stdout.restore()
    }

    expect(mockCreateAAuthFetch).toHaveBeenCalledWith(expect.objectContaining({
      personServerUrl: 'https://ps.example.com',
    }))
    // getKeyMaterial is pinned, so it's a wrapper — not the original
    const passedGetKM = mockCreateAAuthFetch.mock.calls[0][0].getKeyMaterial
    expect(passedGetKM).not.toBe(fakeGetKeyMaterial)
    expect(await passedGetKM()).toBe(fakeKeyMaterial)
    expect(stdout.output[0]).toContain('"data": "full"')
  })

  it('passes cached PS metadata through to createAAuthFetch', async () => {
    mockAAuthFetch.mockResolvedValueOnce(new Response('{}', { status: 200 }))
    const meta = { auth_token_endpoint: 'https://ps.example.com/aauth/token/auth' }

    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        'https://ps.example.com',
        meta,
      )
    } finally {
      stdout.restore()
    }

    expect(mockCreateAAuthFetch).toHaveBeenCalledWith(expect.objectContaining({
      personServerMetadata: meta,
    }))
  })

  it('passes --account through', async () => {
    mockAAuthFetch.mockResolvedValueOnce(new Response('{}', { status: 200 }))
    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false, account: 'me@example.com' },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stdout.restore()
    }
    expect(mockCreateAAuthFetch).toHaveBeenCalledWith(expect.objectContaining({ account: 'me@example.com' }))
  })

  it('works without person server (identity-only resources)', async () => {
    mockAAuthFetch.mockResolvedValueOnce(new Response('ok', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      stdout.restore()
    }

    expect(mockCreateAAuthFetch).toHaveBeenCalledWith(expect.objectContaining({
      personServerUrl: undefined,
    }))
  })

  it('--emit returns { auth_token, expires_in, signingKey, response }', async () => {
    // Simulate an auth token being minted during the flow (resource challenged).
    mockCreateAAuthFetch.mockImplementationOnce((opts: { onAuthToken?: (t: string, e: number) => void }) => {
      opts.onAuthToken?.('eyJ.minted.token', 3600)
      return mockAAuthFetch
    })
    mockAAuthFetch.mockResolvedValueOnce(new Response('{"data":"secret"}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false, emit: true },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stdout.restore()
    }

    const result = JSON.parse(stdout.output[0])
    expect(result.auth_token).toBe('eyJ.minted.token')
    expect(result.expires_in).toBe(3600)
    expect(result.signingKey).toEqual(fakeKeyMaterial.signingKey)
    expect(result.response).toEqual({ data: 'secret' })  // response IS the body, no status/body wrapper
    // The onAuthToken callback was wired in.
    expect(typeof mockCreateAAuthFetch.mock.calls[0][0].onAuthToken).toBe('function')
  })

  it('--emit omits auth_token when none was minted (agent-token 200)', async () => {
    mockAAuthFetch.mockResolvedValueOnce(new Response('{"ok":true}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false, emit: true },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stdout.restore()
    }

    const result = JSON.parse(stdout.output[0])
    expect(result.auth_token).toBeUndefined()
    expect(result.expires_in).toBeUndefined()
    // No auth_token minted → no signingKey to carry (only emitted for three-party reuse).
    expect(result.signingKey).toBeUndefined()
    expect(result.response).toEqual({ ok: true })
  })

  it('default (no --emit) prints the raw resource body', async () => {
    mockAAuthFetch.mockResolvedValueOnce(new Response('{"data":"full"}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stdout.restore()
    }

    // Raw body, not wrapped in a { response } object.
    expect(stdout.output[0]).toContain('"data": "full"')
    expect(stdout.output[0]).not.toContain('signingKey')
  })

  it('--emit includes session_token in two-party mode', async () => {
    // Simulate a resource handing back a session token via AAuth-Access.
    mockCreateAAuthFetch.mockImplementationOnce((opts) => {
      opts.onOpaqueToken?.('opaque-xyz')
      return mockAAuthFetch
    })
    mockAAuthFetch.mockResolvedValueOnce(new Response('{"ok":true}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false, emit: true },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      stdout.restore()
    }

    const result = JSON.parse(stdout.output[0])
    expect(result.session_token).toBe('opaque-xyz')
    expect(result.auth_token).toBeUndefined()
    // Two-party reuse binds per-request to the agent identity — no signingKey to carry.
    expect(result.signingKey).toBeUndefined()
  })

  it('--session-token seeds the session token into createAAuthFetch', async () => {
    mockAAuthFetch.mockResolvedValueOnce(new Response('ok', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleFullFlow(
        { url: 'https://resource.example/api', nonInteractive: false, explain: false, sessionToken: 'reuse-me' },
        { method: 'GET', headers: new Headers() },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      stdout.restore()
    }

    // The agent package still names this option `opaqueToken`; the protocol only
    // named the credential (`session token`) in -11.
    expect(mockCreateAAuthFetch).toHaveBeenCalledWith(expect.objectContaining({
      opaqueToken: 'reuse-me',
    }))
  })
})

describe('handleAuthorize', () => {
  beforeEach(() => vi.clearAllMocks())

  it('returns signingKey + signatureKey when resource returns 200', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"identity":"me"}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleAuthorize(
        { url: 'https://whoami.aauth.dev', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      stdout.restore()
    }

    const result = JSON.parse(stdout.output[0])
    // Agent-token-only 200 path: surface the agent token + its key for reuse.
    expect(result.signingKey).toEqual(fakeKeyMaterial.signingKey)
    expect(result.signatureKey).toEqual(fakeKeyMaterial.signatureKey)
    expect(result.response).toEqual({ identity: 'me' })  // response IS the body
    expect(result.session_token).toBeUndefined() // no AAuth-Access header → no field
  })

  it('surfaces session_token from a two-party 200 (AAuth-Access header)', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"data":1}', {
      status: 200,
      headers: { 'aauth-access': 'opaque-aaa' },
    }))

    const stdout = captureStdout()
    try {
      await handleAuthorize(
        { url: 'https://resource.example', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      stdout.restore()
    }

    const result = JSON.parse(stdout.output[0])
    expect(result.session_token).toBe('opaque-aaa')
    expect(result.response).toEqual({ data: 1 })  // response IS the body
    // Two-party reuse doesn't need a signing key — none should be emitted.
    expect(result.signingKey).toBeUndefined()
    expect(result.signatureKey).toBeUndefined()
  })

  it('exchanges token on 401 challenge and returns authToken + signingKey', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('', {
      status: 401,
      headers: { 'aauth-requirement': 'requirement=auth-token; resource-token="rt123"' },
    }))
    mockParseRequirementHeader.mockReturnValueOnce({
      requirement: 'auth-token',
      resourceToken: 'rt123',
    })
    mockExchangeToken.mockResolvedValueOnce({
      authToken: 'eyJ.auth.result',
      expiresIn: 3600,
    })

    const stdout = captureStdout()
    try {
      await handleAuthorize(
        { url: 'https://resource.example', local: 'fetch', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stdout.restore()
    }

    const result = JSON.parse(stdout.output[0])
    expect(result.auth_token).toBe('eyJ.auth.result')
    expect(result.expires_in).toBe(3600)
    expect(result.signingKey).toEqual(fakeKeyMaterial.signingKey)

    expect(mockExchangeToken).toHaveBeenCalledWith(expect.objectContaining({
      authServerUrl: 'https://ps.example.com',
      resourceToken: 'rt123',
      // the person token the resource was shown (AAuth -11, issue #152)
      presentedToken: 'eyJ.person.token',
    }))
    expect(mockRequestPersonToken).toHaveBeenCalledWith(expect.objectContaining({
      personServerUrl: 'https://ps.example.com',
      resource: 'https://resource.example',
    }))
  })

  it('errors on 401 without AAuth-Requirement header', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('', { status: 401 }))

    const stderr = captureStderr()
    const origExitCode = process.exitCode
    try {
      await handleAuthorize(
        { url: 'https://resource.example', local: 'fetch', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stderr.restore()
    }

    expect(stderr.output[0]).toContain('401 response without AAuth-Requirement')
    expect(process.exitCode).toBe(1)
    process.exitCode = origExitCode
  })

  it('errors on 401 challenge without person server', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('', {
      status: 401,
      headers: { 'aauth-requirement': 'requirement=auth-token; resource-token="rt"' },
    }))
    mockParseRequirementHeader.mockReturnValueOnce({
      requirement: 'auth-token',
      resourceToken: 'rt',
    })

    const stderr = captureStderr()
    const origExitCode = process.exitCode
    try {
      await handleAuthorize(
        { url: 'https://resource.example', local: 'fetch', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      stderr.restore()
    }

    expect(stderr.output[0]).toContain('Person server URL required')
    expect(process.exitCode).toBe(1)
    process.exitCode = origExitCode
  })

  it('errors on unexpected challenge requirement', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('', {
      status: 401,
      headers: { 'aauth-requirement': 'requirement=approval' },
    }))
    mockParseRequirementHeader.mockReturnValueOnce({
      requirement: 'approval',
    })

    const stderr = captureStderr()
    const origExitCode = process.exitCode
    try {
      await handleAuthorize(
        { url: 'https://resource.example', local: 'fetch', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stderr.restore()
    }

    expect(stderr.output[0]).toContain('Unexpected challenge requirement: approval')
    expect(process.exitCode).toBe(1)
    process.exitCode = origExitCode
  })

  it('errors on unexpected response status', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('server error', { status: 500 }))

    const stderr = captureStderr()
    const origExitCode = process.exitCode
    try {
      await handleAuthorize(
        { url: 'https://resource.example', local: 'fetch', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stderr.restore()
    }

    expect(stderr.output[0]).toContain('Unexpected response status: 500')
    expect(process.exitCode).toBe(1)
    process.exitCode = origExitCode
  })

  it('appends scope to URL as query parameter', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleAuthorize(
        { url: 'https://whoami.aauth.dev', local: 'fetch', scope: 'email profile', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      stdout.restore()
    }

    const calledUrl = mockSignedFetch.mock.calls[0][0] as string
    expect(calledUrl).toContain('scope=email+profile')
  })

  it('pins key material so same ephemeral key is used', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{}', { status: 200 }))

    const stdout = captureStdout()
    try {
      await handleAuthorize(
        { url: 'https://resource.example', local: 'fetch', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        undefined,
      )
    } finally {
      stdout.restore()
    }

    // getKeyMaterial should be called exactly once, then pinned
    expect(fakeGetKeyMaterial).toHaveBeenCalledOnce()
    // createSignedFetch gets a pinned function, not the original
    const pinnedFn = mockCreateSignedFetch.mock.calls[mockCreateSignedFetch.mock.calls.length - 1][0]
    expect(pinnedFn).not.toBe(fakeGetKeyMaterial)
    // But it returns the same key material
    const km = await pinnedFn()
    expect(km).toBe(fakeKeyMaterial)
  })

  // --- R3 (--operations) branch ---

  it('R3: POSTs operations to the authorize endpoint and exchanges the resource token', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"resource_token":"rt_r3"}', { status: 200 }))
    mockExchangeToken.mockResolvedValueOnce({ authToken: 'eyJ.r3.auth', expiresIn: 1800 })

    const stdout = captureStdout()
    try {
      await handleAuthorize(
        { url: 'https://notes.aauth.dev/authorize', operations: 'listNotes, createNote', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stdout.restore()
    }

    // POSTed an R3 body with the requested operationIds
    const [calledUrl, init] = mockSignedFetch.mock.calls[0]
    expect(calledUrl).toBe('https://notes.aauth.dev/authorize')
    expect((init as RequestInit).method).toBe('POST')
    const body = JSON.parse((init as RequestInit).body as string)
    expect(body.r3_operations.vocabulary).toBe('urn:aauth:vocabulary:openapi')
    expect(body.r3_operations.operations).toEqual([{ operationId: 'listNotes' }, { operationId: 'createNote' }])

    // exchanged the resource token from the authorize response
    expect(mockExchangeToken).toHaveBeenCalledWith(expect.objectContaining({
      authServerUrl: 'https://ps.example.com',
      resourceToken: 'rt_r3',
    }))

    const result = JSON.parse(stdout.output[0])
    expect(result.auth_token).toBe('eyJ.r3.auth')
    expect(result.expires_in).toBe(1800)
    expect(result.signingKey).toEqual(fakeKeyMaterial.signingKey)
  })

  // R3 -02 deleted `urn:aauth:vocabulary:openapi-gateway` (continued as
  // dickhardt/AAuth#72). A colon in an id no longer selects a second vocabulary —
  // ids are scoped to the one discovery endpoint the resource advertises, so they
  // go over the wire verbatim.
  it('R3: sends a colon-bearing id verbatim under the openapi vocabulary (no gateway)', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"resource_token":"rt"}', { status: 200 }))
    mockExchangeToken.mockResolvedValueOnce({ authToken: 'eyJ.auth', expiresIn: 60 })

    const stdout = captureStdout()
    try {
      await handleAuthorize(
        { url: 'https://gw.aauth.dev/authorize', operations: 'gmail:messages.send, listNotes', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stdout.restore()
    }

    const body = JSON.parse((mockSignedFetch.mock.calls[0][1] as RequestInit).body as string)
    expect(body.r3_operations.vocabulary).toBe('urn:aauth:vocabulary:openapi')
    expect(body.r3_operations.operations).toEqual([
      { operationId: 'gmail:messages.send' },
      { operationId: 'listNotes' },
    ])
    // No mixed-form rejection either — there is no second form to mix with.
    expect(process.exitCode).not.toBe(1)
  })

  it('R3: errors when the authorize endpoint returns non-200', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"error":"forbidden"}', { status: 403 }))

    const stderr = captureStderr()
    const origExitCode = process.exitCode
    try {
      await handleAuthorize(
        { url: 'https://notes.aauth.dev/authorize', operations: 'listNotes', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stderr.restore()
    }

    expect(stderr.output[0]).toContain('Authorize endpoint returned status 403')
    expect(mockExchangeToken).not.toHaveBeenCalled()
    expect(process.exitCode).toBe(1)
    process.exitCode = origExitCode
  })

  it('R3: errors when the authorize response has no resource_token', async () => {
    mockSignedFetch.mockResolvedValueOnce(new Response('{"not_a_token":1}', { status: 200 }))

    const stderr = captureStderr()
    const origExitCode = process.exitCode
    try {
      await handleAuthorize(
        { url: 'https://notes.aauth.dev/authorize', operations: 'listNotes', nonInteractive: false, explain: false },
        fakeGetKeyMaterial,
        'https://ps.example.com',
      )
    } finally {
      stderr.restore()
    }

    expect(stderr.output[0]).toContain('missing resource_token')
    expect(mockExchangeToken).not.toHaveBeenCalled()
    expect(process.exitCode).toBe(1)
    process.exitCode = origExitCode
  })
})
