// createAAuthFetch on the AAuth client: a resource, a PS and their
// well-knowns stand behind a mocked @hellocoop/httpsig and a stubbed global
// fetch, and each test reads back what the agent sent.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import type { AAuthEvent, KeyMaterial } from './types.js'

const { httpsig } = vi.hoisted(() => ({ httpsig: vi.fn() }))
vi.mock('@hellocoop/httpsig', () => ({ fetch: httpsig }))

const { createAAuthFetch, AAuthFetchError, routeOpenAPI } = await import('./aauth-fetch.js')

interface Call {
  url: string
  method: string
  headers: Record<string, string>
  body?: string
  typ?: string
  jwt?: string
}

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url')
const now = () => Math.floor(Date.now() / 1000)
let serial = 0
function jwt(typ: string, claims: Record<string, unknown> = {}): string {
  serial++
  return `${b64({ alg: 'EdDSA', typ })}.${b64({ jti: `j${serial}`, iat: now(), exp: now() + 3600, ...claims })}.sig`
}
const typOf = (token: string) => JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString()).typ as string
const claimsOf = (token: string) => JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()) as Record<string, unknown>

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } })
}

const RES = 'https://res.example'
const PS = 'https://ps.example'
const PS_META = {
  issuer: PS,
  auth_token_endpoint: `${PS}/token`,
  person_token_endpoint: `${PS}/person`,
  interaction_endpoint: `${PS}/interact`,
}
const SIGNING_KEY = { kty: 'OKP', crv: 'Ed25519', x: 'AAAA', d: 'BBBB' } as JsonWebKey
const AGENT = jwt('aa-agent+jwt', { iss: 'https://agent.example', sub: 'aauth:a@agent.example', ps: PS })
const AGENT_NO_PS = jwt('aa-agent+jwt', { iss: 'https://agent.example', sub: 'aauth:a@agent.example' })
const keyMaterial = (token = AGENT): KeyMaterial => ({ signingKey: SIGNING_KEY, signatureKey: { type: 'jwt', jwt: token } })

let calls: Call[]
let handle: (c: Call) => Response | Promise<Response>
let wellKnown: Record<string, unknown>
let unsigned: string[]

beforeEach(() => {
  calls = []
  unsigned = []
  wellKnown = { [`${PS}/.well-known/aauth-person.json`]: PS_META }
  httpsig.mockReset()
  httpsig.mockImplementation(async (url: string | URL, opts: Record<string, unknown>) => {
    const token = (opts.signatureKey as { jwt?: string } | undefined)?.jwt
    const c: Call = {
      url: String(url),
      method: String(opts.method ?? 'GET').toUpperCase(),
      headers: { ...(opts.headers as Record<string, string> | undefined) },
      ...(typeof opts.body === 'string' ? { body: opts.body } : {}),
      ...(token ? { jwt: token, typ: typOf(token) } : {}),
    }
    calls.push(c)
    const response = await handle(c)
    if (opts.returnSent) {
      return { response, sent: { method: c.method, url: c.url, headers: new Headers({ ...c.headers, signature: 'sig=:x:' }), body: c.body } }
    }
    return response
  })
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string | URL) => {
      const u = String(url)
      unsigned.push(u)
      return u in wellKnown ? json(200, wellKnown[u]) : new Response('not found', { status: 404 })
    }),
  )
})

afterEach(() => {
  vi.unstubAllGlobals()
})

const resourceCalls = () => calls.filter((c) => c.url.startsWith(RES))
const psCalls = () => calls.filter((c) => c.url.startsWith(PS))
const bodyOf = (c: Call) => JSON.parse(c.body ?? '{}') as Record<string, unknown>

/**
 * A resource that wants an auth token, issued through the 401s (no
 * authorization endpoint), and a PS with consent on file.
 */
function threeParty(): { personTokens: string[]; authTokens: string[] } {
  const personTokens: string[] = []
  const authTokens: string[] = []
  handle = (c) => {
    if (c.url === `${PS}/person`) {
      const pt = jwt('aa-person+jwt', { aud: RES })
      personTokens.push(pt)
      return json(200, { person_token: pt, expires_in: 3600 })
    }
    if (c.url === `${PS}/token`) {
      const at = jwt('aa-auth+jwt', { aud: RES, sub: 'person-1' })
      authTokens.push(at)
      return json(200, { auth_token: at, expires_in: 3600 })
    }
    if (c.typ === 'aa-auth+jwt' && authTokens.includes(c.jwt!)) return json(200, { hello: 'person-1' }, { 'x-resource': 'yes' })
    if (c.typ === 'aa-person+jwt') {
      const rt = jwt('aa-resource+jwt', { aud: PS, presented_jti: claimsOf(c.jwt!).jti })
      return json(401, { error: 'auth_required' }, { 'aauth-requirement': `requirement=auth-token; resource-token="${rt}"` })
    }
    return json(401, { error: 'person_required' }, { 'aauth-requirement': 'requirement=person-token' })
  }
  return { personTokens, authTokens }
}

describe('createAAuthFetch', () => {
  it('returns a 200 to the agent token as-is, headers and all', async () => {
    handle = () => json(200, { ok: true }, { 'x-resource': 'yes' })
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial() })
    const res = await fetch(`${RES}/data?x=1`)
    expect(res.status).toBe(200)
    expect(res.headers.get('x-resource')).toBe('yes')
    expect(await res.json()).toEqual({ ok: true })
    expect(calls).toHaveLength(1)
    expect(calls[0]).toMatchObject({ url: `${RES}/data?x=1`, method: 'GET', typ: 'aa-agent+jwt' })
  })

  it('returns a 401 without AAuth-Requirement as-is', async () => {
    handle = () => json(401, { error: 'nope' })
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS })
    const res = await fetch(`${RES}/data`)
    expect(res.status).toBe(401)
    expect(await res.json()).toEqual({ error: 'nope' })
    expect(psCalls()).toHaveLength(0)
  })

  it('person-token, then auth-token: obtains both from the PS and retries with each', async () => {
    const { personTokens, authTokens } = threeParty()
    const onPersonToken = vi.fn()
    const onAuthToken = vi.fn()
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, onPersonToken, onAuthToken })
    const res = await fetch(`${RES}/me`)
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ hello: 'person-1' })
    expect(resourceCalls().map((c) => c.typ)).toEqual(['aa-agent+jwt', 'aa-person+jwt', 'aa-auth+jwt'])
    const [personReq, exchange] = psCalls()
    expect(bodyOf(personReq)).toMatchObject({ resource: RES, capabilities: ['interaction'] })
    // AAuth -11 §PS Token Endpoint: the token the resource token was issued against.
    expect(bodyOf(exchange)).toMatchObject({ presented_token: personTokens[0] })
    expect(onPersonToken).toHaveBeenCalledWith(personTokens[0], RES)
    expect(onAuthToken).toHaveBeenCalledWith(authTokens[0], expect.any(Number))
    expect(onAuthToken.mock.calls[0][1]).toBeGreaterThan(3500)
  })

  it('opens the next call with the auth token it holds: one request, no PS', async () => {
    const { authTokens } = threeParty()
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS })
    await fetch(`${RES}/me`)
    calls = []
    const res = await fetch(`${RES}/me/again`)
    expect(res.status).toBe(200)
    expect(calls).toHaveLength(1)
    expect(calls[0]).toMatchObject({ typ: 'aa-auth+jwt', jwt: authTokens[0] })
  })

  it('drops the held tokens when the agent key changes', async () => {
    const { personTokens, authTokens } = threeParty()
    let km = keyMaterial()
    const fetch = createAAuthFetch({ getKeyMaterial: async () => km, personServerUrl: PS })
    await fetch(`${RES}/me`)
    km = { signingKey: { ...SIGNING_KEY, x: 'CCCC' }, signatureKey: { type: 'jwt', jwt: jwt('aa-agent+jwt', { ps: PS }) } }
    calls = []
    const res = await fetch(`${RES}/me`)
    expect(res.status).toBe(200)
    // Both tokens are bound to the old key: neither is presented again.
    expect(personTokens).toHaveLength(2)
    expect(authTokens).toHaveLength(2)
    expect(resourceCalls().map((c) => c.jwt)).not.toContain(personTokens[0])
    expect(resourceCalls().map((c) => c.jwt)).not.toContain(authTokens[0])
  })

  it('defaults the person server to the agent token ps claim', async () => {
    threeParty()
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial() })
    const res = await fetch(`${RES}/me`)
    expect(res.status).toBe(200)
    expect(psCalls()).toHaveLength(2)
  })

  it('returns the 401 as-is when the agent token names no person server', async () => {
    threeParty()
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(AGENT_NO_PS) })
    const res = await fetch(`${RES}/me`)
    expect(res.status).toBe(401)
    expect(res.headers.get('aauth-requirement')).toBe('requirement=person-token')
    expect(psCalls()).toHaveLength(0)
  })

  it('forwards the hints and capabilities to the PS, and capabilities to the resource', async () => {
    threeParty()
    const fetch = createAAuthFetch({
      getKeyMaterial: async () => keyMaterial(),
      personServerUrl: PS,
      loginHint: 'me@example.com',
      tenant: 'acme',
      domainHint: 'acme.example',
      justification: 'Because',
      prompt: 'consent',
      capabilities: ['interaction'],
      missionS256: 'm-s256',
    })
    await fetch(`${RES}/me`)
    const [personReq, exchange] = psCalls()
    expect(bodyOf(personReq)).toMatchObject({
      resource: RES,
      mission_s256: 'm-s256',
      login_hint: 'me@example.com',
      tenant: 'acme',
      domain_hint: 'acme.example',
      justification: 'Because',
      prompt: 'consent',
      capabilities: ['interaction'],
    })
    expect(bodyOf(exchange)).toMatchObject({ login_hint: 'me@example.com', tenant: 'acme', capabilities: ['interaction'] })
    expect(resourceCalls()[0].headers['aauth-capabilities']).toBe('interaction')
  })

  it('capabilities [] tells the PS the agent cannot show a URL', async () => {
    threeParty()
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, capabilities: [] })
    await fetch(`${RES}/me`)
    expect(bodyOf(psCalls()[0]).capabilities).toEqual([])
    expect(resourceCalls()[0].headers['aauth-capabilities']).toBeUndefined()
  })

  it('surfaces a PS interaction, polls the pending, and presents the auth token it settled with', async () => {
    const settled = jwt('aa-auth+jwt', { aud: RES })
    let polls = 0
    handle = (c) => {
      if (c.url === `${PS}/person`) return json(200, { person_token: jwt('aa-person+jwt'), expires_in: 3600 })
      if (c.url === `${PS}/token`) {
        return json(202, { status: 'pending' }, { location: `${PS}/pending/1`, 'aauth-requirement': 'requirement=interaction; code="ABCD"' })
      }
      if (c.url === `${PS}/pending/1`) {
        polls++
        return polls < 2 ? json(202, { status: 'pending' }) : json(200, { auth_token: settled, expires_in: 3600 })
      }
      if (c.jwt === settled) return json(200, { ok: true })
      if (c.typ === 'aa-person+jwt') {
        return json(401, {}, { 'aauth-requirement': `requirement=auth-token; resource-token="${jwt('aa-resource+jwt')}"` })
      }
      return json(401, {}, { 'aauth-requirement': 'requirement=person-token' })
    }
    const onInteraction = vi.fn()
    const onAuthToken = vi.fn()
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, onInteraction, onAuthToken })
    const res = await fetch(`${RES}/me`)
    expect(res.status).toBe(200)
    expect(onInteraction).toHaveBeenCalledWith(`${PS}/interact`, 'ABCD')
    expect(onAuthToken).toHaveBeenCalledWith(settled, expect.any(Number))
    // The settled token is presented: the PS is not asked again.
    expect(psCalls().filter((c) => c.url === `${PS}/token`)).toHaveLength(1)
    expect(resourceCalls().at(-1)).toMatchObject({ jwt: settled })
  })

  it('rejects with AAuthFetchError when nothing settles within maxPollDuration', async () => {
    handle = (c) => {
      if (c.url === `${PS}/person`) return json(202, {}, { location: `${PS}/pending/2`, 'aauth-requirement': 'requirement=interaction; code="WXYZ"' })
      if (c.url === `${PS}/pending/2`) return json(202, { status: 'pending' })
      return json(401, {}, { 'aauth-requirement': 'requirement=person-token' })
    }
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, maxPollDuration: 0.001 })
    const err = await fetch(`${RES}/me`).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(AAuthFetchError)
    expect((err as InstanceType<typeof AAuthFetchError>).status).toBe(202)
    expect((err as Error).message).toMatch(/timeout/)
  })

  it('rejects with the PS refusal', async () => {
    handle = (c) => {
      if (c.url === `${PS}/person`) return json(403, { error: 'access_denied', detail: 'The person said no' })
      return json(401, {}, { 'aauth-requirement': 'requirement=person-token' })
    }
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS })
    const err = await fetch(`${RES}/me`).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(AAuthFetchError)
    expect((err as InstanceType<typeof AAuthFetchError>).status).toBe(403)
    expect((err as Error).message).toBe('AAuth flow failed (403): access_denied: The person said no')
  })

  it('an onInteraction that throws (non-interactive) stops the flow', async () => {
    handle = (c) => {
      if (c.url === `${PS}/person`) return json(202, {}, { location: `${PS}/pending/3`, 'aauth-requirement': 'requirement=interaction; code="Q"' })
      return json(401, {}, { 'aauth-requirement': 'requirement=person-token' })
    }
    const fetch = createAAuthFetch({
      getKeyMaterial: async () => keyMaterial(),
      personServerUrl: PS,
      onInteraction: (url, code) => {
        throw new Error(`Consent required but --non-interactive set. URL: ${url}?code=${code}`)
      },
    })
    await expect(fetch(`${RES}/me`)).rejects.toThrow(`URL: ${PS}/interact?code=Q`)
  })

  describe('session tokens (AAuth-Access)', () => {
    it('reports one a resource returns and presents it on the next call', async () => {
      handle = (c) => (c.headers.authorization === 'AAuth s-1' ? json(200, { again: true }) : json(200, { first: true }, { 'aauth-access': 's-1' }))
      const onOpaqueToken = vi.fn()
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), onOpaqueToken })
      await fetch(`${RES}/a`)
      expect(onOpaqueToken).toHaveBeenCalledWith('s-1')
      const res = await fetch(`${RES}/b`)
      expect(await res.json()).toEqual({ again: true })
      expect(calls[1]).toMatchObject({ typ: 'aa-agent+jwt', headers: { authorization: 'AAuth s-1' } })
    })

    it('presents a seeded one on the first call', async () => {
      handle = () => json(200, {})
      const onOpaqueToken = vi.fn()
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), opaqueToken: 'seeded', onOpaqueToken })
      await fetch(`${RES}/a`)
      expect(calls[0].headers.authorization).toBe('AAuth seeded')
      expect(onOpaqueToken).not.toHaveBeenCalled()
    })

    it('a replacement replaces it', async () => {
      handle = (c) => json(200, {}, c.headers.authorization === 'AAuth seeded' ? { 'aauth-access': 'rolled' } : {})
      const onOpaqueToken = vi.fn()
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), opaqueToken: 'seeded', onOpaqueToken })
      await fetch(`${RES}/a`)
      await fetch(`${RES}/b`)
      expect(onOpaqueToken).toHaveBeenCalledWith('rolled')
      expect(calls[1].headers.authorization).toBe('AAuth rolled')
    })
  })

  // The resource holds the request itself: 202, requirement=interaction and a
  // Location on its own origin. No PS takes part.
  describe('a 202 from the resource itself', () => {
    const held = (n: number) =>
      json(202, { status: 'pending' }, { location: `${RES}/pending/${n}`, 'aauth-requirement': `requirement=interaction; url="${RES}/approve"; code="C-${n}"` })
    const isPoll = (c: Call) => c.url.startsWith(`${RES}/pending/`)

    it('makes the call again with the session token its consent settled with', async () => {
      // With no vocabulary, a resource-wide access_mode does not plan the call.
      wellKnown[`${RES}/.well-known/aauth-resource.json`] = { issuer: RES, access_mode: 'session-token' }
      let asked = 0
      handle = (c) => {
        if (isPoll(c)) return json(200, { status: 'authorized' }, { 'aauth-access': 's-1' })
        return c.headers.authorization === 'AAuth s-1' ? json(200, { ok: true }) : held(++asked)
      }
      const onInteraction = vi.fn()
      const onOpaqueToken = vi.fn()
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), onInteraction, onOpaqueToken })
      const res = await fetch(`${RES}/me`)
      expect(await res.json()).toEqual({ ok: true })
      expect(onInteraction).toHaveBeenCalledTimes(1)
      expect(onOpaqueToken).toHaveBeenCalledWith('s-1')
      expect(calls.at(-1)).toMatchObject({ typ: 'aa-agent+jwt', headers: { authorization: 'AAuth s-1' } })
    })

    it('does so when it already holds a person token for the resource', async () => {
      const personToken = jwt('aa-person+jwt', { aud: RES })
      let asked = 0
      handle = (c) => {
        if (c.url === `${PS}/person`) return json(200, { person_token: personToken, expires_in: 3600 })
        if (c.url === `${RES}/docs`) return c.typ === 'aa-person+jwt' ? json(200, {}) : json(401, {}, { 'aauth-requirement': 'requirement=person-token' })
        if (isPoll(c)) return json(200, { status: 'authorized' }, { 'aauth-access': 's-1' })
        return c.headers.authorization === 'AAuth s-1' ? json(200, { ok: true }) : held(++asked)
      }
      const onInteraction = vi.fn()
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, onInteraction })
      await fetch(`${RES}/docs`)
      const res = await fetch(`${RES}/me`)
      expect(await res.json()).toEqual({ ok: true })
      expect(onInteraction).toHaveBeenCalledTimes(1)
    })

    it('polls with the credential the request presented', async () => {
      const personToken = jwt('aa-person+jwt', { aud: RES })
      let approved = false
      handle = (c) => {
        if (c.url === `${PS}/person`) return json(200, { person_token: personToken, expires_in: 3600 })
        if (c.typ !== 'aa-person+jwt') return json(401, {}, isPoll(c) ? {} : { 'aauth-requirement': 'requirement=person-token' })
        if (isPoll(c)) {
          approved = true
          return json(200, { status: 'authorized' })
        }
        return approved ? json(200, { ok: true }) : held(1)
      }
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS })
      const res = await fetch(`${RES}/me`)
      expect(await res.json()).toEqual({ ok: true })
      expect(calls.filter(isPoll).map((c) => c.jwt)).toEqual([personToken])
    })
  })

  describe('declared operations (OpenAPI vocabulary)', () => {
    const DOC = `${RES}/openapi.json`
    function r3Resource(mode: string, extra: Record<string, unknown> = {}): void {
      wellKnown[`${RES}/.well-known/aauth-resource.json`] = {
        issuer: RES,
        authorization_endpoint: `${RES}/authorize`,
        r3_vocabularies: { 'urn:aauth:vocabulary:openapi': DOC },
        ...extra,
      }
      wellKnown[DOC] = {
        openapi: '3.1.0',
        paths: {
          '/items/{id}': { get: { operationId: 'getItem', 'x-aauth-access-mode': mode } },
          '/items/new': { get: { operationId: 'newItem', 'x-aauth-access-mode': 'agent-token' } },
        },
      }
    }

    it('authorize-first: declares the operation, exchanges, opens with the auth token', async () => {
      r3Resource('auth-token')
      const granted = jwt('aa-auth+jwt', { r3_granted: { vocabulary: 'urn:aauth:vocabulary:openapi', operations: [{ operationId: 'getItem' }] } })
      handle = (c) => {
        if (c.url === `${PS}/person`) return json(200, { person_token: jwt('aa-person+jwt'), expires_in: 3600 })
        if (c.url === `${RES}/authorize`) return json(200, { resource_token: jwt('aa-resource+jwt') })
        if (c.url === `${PS}/token`) return json(200, { auth_token: granted, expires_in: 3600 })
        if (c.jwt === granted) return json(200, { item: 7 })
        return json(500, {})
      }
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS })
      const res = await fetch(`${RES}/items/7`)
      expect(await res.json()).toEqual({ item: 7 })
      expect(calls.map((c) => c.url)).toEqual([`${PS}/person`, `${RES}/authorize`, `${PS}/token`, `${RES}/items/7`])
      expect(bodyOf(calls[1])).toEqual({
        r3_operations: { vocabulary: 'urn:aauth:vocabulary:openapi', operations: [{ operationId: 'getItem' }] },
      })
      expect(calls[1].typ).toBe('aa-person+jwt')

      // Held: the next call of the operation it grants presents it at once.
      calls = []
      await fetch(`${RES}/items/8`)
      expect(calls.map((c) => c.url)).toEqual([`${RES}/items/8`])
    })

    it('an agent-token operation opens with the agent token (the literal path wins)', async () => {
      r3Resource('auth-token')
      handle = () => json(200, { fresh: true })
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS })
      await fetch(`${RES}/items/new`)
      expect(calls).toHaveLength(1)
      expect(calls[0].typ).toBe('aa-agent+jwt')
    })

    it('per-call: the proposal token is presented once and not held', async () => {
      r3Resource('per-call')
      const proposals: string[] = []
      handle = (c) => {
        if (c.url === `${PS}/person`) return json(200, { person_token: jwt('aa-person+jwt'), expires_in: 3600 })
        if (c.url === `${RES}/authorize`) return json(200, { resource_token: jwt('aa-resource+jwt') })
        if (c.url === `${PS}/token`) {
          const rt = bodyOf(c).resource_token as string
          const perCall = claimsOf(rt).r3_uri !== undefined
          const at = jwt('aa-auth+jwt', perCall
            ? { r3_per_call: { vocabulary: 'urn:aauth:vocabulary:openapi', operations: [{ operationId: 'getItem' }] } }
            : { r3_granted: { vocabulary: 'urn:aauth:vocabulary:openapi', operations: [{ operationId: 'getItem' }] } })
          if (perCall) proposals.push(at)
          return json(200, { auth_token: at, expires_in: 3600 })
        }
        if (proposals.includes(c.jwt!)) return json(200, { done: true })
        const rt = jwt('aa-resource+jwt', { r3_uri: `${RES}/proposals/1`, r3_s256: 'h' })
        return json(401, {}, { 'aauth-requirement': `requirement=auth-token; resource-token="${rt}"` })
      }
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS })
      expect((await fetch(`${RES}/items/1`)).status).toBe(200)
      expect((await fetch(`${RES}/items/2`)).status).toBe(200)
      expect(proposals).toHaveLength(2)
      expect(resourceCalls().filter((c) => proposals.includes(c.jwt!))).toHaveLength(2)
    })
  })

  describe('account authorization', () => {
    it('opens with the account token and reuses it', async () => {
      wellKnown[`${RES}/.well-known/aauth-resource.json`] = {
        issuer: RES,
        authorization_endpoint: `${RES}/authorize`,
        connection: { endpoint: `${RES}/connections` },
      }
      const account = jwt('aa-auth+jwt', { account: 'me@example.com' })
      handle = (c) => {
        if (c.url === `${PS}/person`) return json(200, { person_token: jwt('aa-person+jwt'), expires_in: 3600 })
        if (c.url === `${RES}/authorize` && c.method === 'POST') return json(200, { resource_token: jwt('aa-resource+jwt') })
        if (c.url === `${PS}/token`) return json(200, { auth_token: account, expires_in: 3600 })
        if (c.jwt === account) return json(200, { mail: [] })
        return json(401, {}, { 'aauth-requirement': 'requirement=person-token' })
      }
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, account: 'me@example.com' })
      const res = await fetch(`${RES}/mail`)
      expect(await res.json()).toEqual({ mail: [] })
      const authorize = calls.find((c) => c.url === `${RES}/authorize` && c.method === 'POST')!
      expect(bodyOf(authorize)).toEqual({ account: 'me@example.com' })
      calls = []
      await fetch(`${RES}/mail`)
      expect(calls).toHaveLength(1)
      expect(calls[0].jwt).toBe(account)
    })
  })

  describe('MCP vocabulary', () => {
    it('routes tools/call by tool name under the resource access_mode', async () => {
      const MCP = `${RES}/mcp`
      wellKnown[`${RES}/.well-known/aauth-resource.json`] = {
        issuer: RES,
        access_mode: 'auth-token',
        authorization_endpoint: `${RES}/authorize`,
        r3_vocabularies: { 'urn:aauth:vocabulary:mcp': MCP },
      }
      const granted = jwt('aa-auth+jwt')
      handle = (c) => {
        if (c.url === `${PS}/person`) return json(200, { person_token: jwt('aa-person+jwt'), expires_in: 3600 })
        if (c.url === `${RES}/authorize`) return json(200, { resource_token: jwt('aa-resource+jwt') })
        if (c.url === `${PS}/token`) return json(200, { auth_token: granted, expires_in: 3600 })
        return json(200, { jsonrpc: '2.0', id: 1, result: {} })
      }
      const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS })
      await fetch(MCP, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'mcp-session-id': 'abc' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'search', arguments: {} } }),
      })
      const authorize = calls.find((c) => c.url === `${RES}/authorize`)!
      expect(bodyOf(authorize)).toEqual({ r3_operations: { vocabulary: 'urn:aauth:vocabulary:mcp', operations: [{ tool: 'search' }] } })
      const call = calls.at(-1)!
      expect(call).toMatchObject({ jwt: granted, headers: { 'mcp-session-id': 'abc' } })
    })
  })

  it('takes PS metadata from personServerMetadata, and reports a fetched copy to onMetadata', async () => {
    threeParty()
    const cached = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, personServerMetadata: PS_META })
    await cached(`${RES}/me`)
    expect(unsigned).not.toContain(`${PS}/.well-known/aauth-person.json`)

    const onMetadata = vi.fn()
    const fresh = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, onMetadata })
    await fresh(`${RES}/me`)
    expect(onMetadata).toHaveBeenCalledWith(PS_META)
  })

  it('narrates the flow through onEvent', async () => {
    threeParty()
    const events: AAuthEvent[] = []
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial(), personServerUrl: PS, onEvent: (e) => events.push(e) })
    await fetch(`${RES}/me`)
    const steps = events.map((e) => `${e.step}:${e.phase}`)
    expect(steps).toEqual([
      'resource_metadata_request:start',
      'resource_metadata_request:done',
      'signed_request:start',
      'signed_request:done',
      'challenge_received:info',
      'ps_metadata_request:start',
      'ps_metadata_request:done',
      'ps_person_token_request:start',
      'ps_person_token_request:done',
      'person_token_received:info',
      'retry_with_person_token:start',
      'retry_with_person_token:done',
      'challenge_received:info',
      'ps_token_request:start',
      'ps_token_request:done',
      'auth_token_received:info',
      'retry_with_auth_token:start',
      'retry_with_auth_token:done',
    ])
    const done = events.find((e) => e.step === 'retry_with_auth_token' && e.phase === 'done')!
    expect(done.status).toBe(200)
    expect(done.request_headers).toMatchObject({ signature: 'sig=:x:' })
    expect(events.find((e) => e.step === 'challenge_received')).toMatchObject({ requirement: 'person-token' })
  })

  it('needs an agent token', async () => {
    const fetch = createAAuthFetch({ getKeyMaterial: async () => ({ signingKey: SIGNING_KEY, signatureKey: { type: 'hwk' } }) })
    await expect(fetch(`${RES}/a`)).rejects.toThrow(TypeError)
  })

  it('sends string and URLSearchParams bodies, and refuses others', async () => {
    handle = () => json(200, {})
    const fetch = createAAuthFetch({ getKeyMaterial: async () => keyMaterial() })
    await fetch(`${RES}/a`, { method: 'POST', body: new URLSearchParams({ a: '1' }) })
    expect(calls[0]).toMatchObject({ body: 'a=1', headers: { 'content-type': 'application/x-www-form-urlencoded;charset=UTF-8' } })
    await expect(fetch(`${RES}/a`, { method: 'POST', body: new Blob(['x']) })).rejects.toThrow(TypeError)
  })
})

describe('routeOpenAPI', () => {
  const doc = {
    openapi: '3.1.0',
    servers: [{ url: 'https://api.example/v1' }],
    paths: {
      '/users/{id}': { get: { operationId: 'getUser', 'x-aauth-access-mode': 'person-token' }, delete: { operationId: 'deleteUser' } },
      '/users/me': { get: { operationId: 'getMe' } },
      '/files/{name}.{ext}': { get: { operationId: 'getFile' } },
    },
  }
  const at = (path: string) => new URL(`https://api.example${path}`)

  it('matches under the server path, literal before template', () => {
    expect(routeOpenAPI(doc, 'GET', at('/v1/users/42'))).toEqual({ operationId: 'getUser', accessMode: 'person-token' })
    expect(routeOpenAPI(doc, 'GET', at('/v1/users/me'))).toEqual({ operationId: 'getMe' })
    expect(routeOpenAPI(doc, 'DELETE', at('/v1/users/42'))).toEqual({ operationId: 'deleteUser' })
    expect(routeOpenAPI(doc, 'GET', at('/v1/files/a.txt'))).toEqual({ operationId: 'getFile' })
  })

  it('does not match outside the server path, another method, or another shape', () => {
    expect(routeOpenAPI(doc, 'GET', at('/users/42'))).toBeUndefined()
    expect(routeOpenAPI(doc, 'POST', at('/v1/users/42'))).toBeUndefined()
    expect(routeOpenAPI(doc, 'GET', at('/v1/users/42/posts'))).toBeUndefined()
    expect(routeOpenAPI({ paths: 'nope' }, 'GET', at('/v1/users/42'))).toBeUndefined()
  })
})
