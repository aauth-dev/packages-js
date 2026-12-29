import { describe, it, expect, vi, beforeEach } from 'vitest'
import type { Mock } from 'vitest'

// vitest 4+ types a bare vi.fn() as Mock<Procedure | Constructable>, which is
// not callable as FetchLike; this keeps vitest 3's loose mock typing.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyFn = (...args: any[]) => any

const { mockPollDeferred } = vi.hoisted(() => ({
  mockPollDeferred: vi.fn(),
}))

vi.mock('./deferred.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./deferred.js')>()),
  pollDeferred: mockPollDeferred,
}))

import {
  requestPersonToken,
  PersonTokenError,
} from './person-token.js'

const MISSION = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
const RESOURCE = 'https://resource.example'

const metadata = {
  auth_token_endpoint: 'https://ps.example/aauth/token/auth',
  person_token_endpoint: 'https://ps.example/aauth/token/person',
  jwks_uri: 'https://ps.example/jwks',
}

function json(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
    ...init,
  })
}

describe('requestPersonToken', () => {
  let mockFetch: Mock<AnyFn>

  beforeEach(() => {
    vi.clearAllMocks()
    mockFetch = vi.fn<AnyFn>()
  })

  it('sends the whole consent-flow parameter set the endpoint accepts', async () => {
    // The person token endpoint takes the auth token endpoint's full parameter
    // set (contract, §Person Token Endpoint). `tenant` in particular is the
    // agreed resolution to AAuth issue #88 — nothing else selects which tenant
    // a person token carries — and `capabilities` answers #89, since the
    // AAuth-Capabilities header is ruled out on PS endpoints.
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(json({ person_token: 'eyJ.p', expires_in: 3600 }))

    await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
      missionS256: MISSION,
      subagentToken: 'eyJ.subagent',
      justification: 'draft a reply',
      loginHint: 'alice@example.com',
      tenant: 'acme-corp',
      domainHint: 'example.com',
      prompt: 'consent',
      platform: 'desktop',
      device: 'alice-macbook',
      capabilities: ['interaction'],
    })

    const body = JSON.parse(mockFetch.mock.calls[1][1].body as string) as Record<string, unknown>
    expect(body).toEqual({
      resource: RESOURCE,
      mission_s256: MISSION,
      subagent_token: 'eyJ.subagent',
      justification: 'draft a reply',
      login_hint: 'alice@example.com',
      tenant: 'acme-corp',
      domain_hint: 'example.com',
      prompt: 'consent',
      platform: 'desktop',
      device: 'alice-macbook',
      capabilities: ['interaction'],
    })
    // Call chaining is opt-in; without upstreamToken it must never appear.
    expect(body.upstream_token).toBeUndefined()
  })

  it('omits every optional parameter the caller did not set', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(json({ person_token: 'eyJ.p', expires_in: 3600 }))

    await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
    })

    expect(JSON.parse(mockFetch.mock.calls[1][1].body as string)).toEqual({ resource: RESOURCE })
  })

  it('carries the PS error code and detail on a direct refusal', async () => {
    // §Error Response Format: RFC 9457 problem details with a REQUIRED `error`
    // extension member and an OPTIONAL `detail`. Reporting only the status
    // turns "you stripped the mission" into "400".
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(new Response(
      JSON.stringify({ error: 'invalid_request', detail: 'resource is required' }),
      { status: 400, headers: { 'Content-Type': 'application/problem+json' } },
    ))

    const err = await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
    }).catch((e: unknown) => e as PersonTokenError)

    expect(err).toBeInstanceOf(PersonTokenError)
    expect((err as PersonTokenError).status).toBe(400)
    expect((err as PersonTokenError).error).toBe('invalid_request')
    expect((err as PersonTokenError).detail).toBe('resource is required')
    expect((err as PersonTokenError).message).toBe('resource is required')
  })

  it('accepts the pre-11 error_description spelling of detail', async () => {
    // What deployed servers still emit, including mockin.
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(new Response(
      JSON.stringify({ error: 'invalid_jwt', error_description: 'alg "EdDSA" — Ed25519 required' }),
      { status: 401, headers: { 'Content-Type': 'application/json' } },
    ))

    const err = await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
    }).catch((e: unknown) => e as PersonTokenError)

    expect((err as PersonTokenError).error).toBe('invalid_jwt')
    expect((err as PersonTokenError).detail).toBe('alg "EdDSA" — Ed25519 required')
  })

  it('discovers the endpoint, POSTs resource + mission_s256, returns the token', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(json({ person_token: 'eyJ.person.token', expires_in: 3600 }))

    const result = await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
      missionS256: MISSION,
    })

    expect(result).toEqual({ personToken: 'eyJ.person.token', expiresIn: 3600 })

    expect(mockFetch).toHaveBeenNthCalledWith(1,
      'https://ps.example/.well-known/aauth-person.json',
      { method: 'GET' },
    )
    expect(mockFetch).toHaveBeenNthCalledWith(2,
      'https://ps.example/aauth/token/person',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          'Content-Type': 'application/json',
          Prefer: 'wait=45',
        }),
      }),
    )
    expect(JSON.parse(mockFetch.mock.calls[1][1].body)).toEqual({
      resource: RESOURCE,
      mission_s256: MISSION,
    })
  })

  it('omits mission_s256 when the agent is not on a mission', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(json({ person_token: 'pt', expires_in: 3600 }))

    await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
    })

    expect(JSON.parse(mockFetch.mock.calls[1][1].body)).toEqual({ resource: RESOURCE })
  })

  it('carries subagent_token when a parent requests for a sub-agent', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(json({ person_token: 'pt', expires_in: 3600 }))

    await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
      missionS256: MISSION,
      subagentToken: 'eyJ.subagent.token',
    })

    expect(JSON.parse(mockFetch.mock.calls[1][1].body)).toEqual({
      resource: RESOURCE,
      mission_s256: MISSION,
      subagent_token: 'eyJ.subagent.token',
    })
  })

  it('never sends upstream_token unless the caller is chaining', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(json({ person_token: 'pt', expires_in: 3600 }))

    await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
      missionS256: MISSION,
    })

    expect(JSON.parse(mockFetch.mock.calls[1][1].body)).not.toHaveProperty('upstream_token')
  })

  it('call chaining: sends upstream_token and never mission_s256 beside it', async () => {
    // §Call Chaining: the upstream token carries the mission, so mission_s256
    // is "Not sent with upstream_token".
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(json({ person_token: 'pt', expires_in: 3600 }))

    await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
      missionS256: MISSION,
      upstreamToken: 'eyJ.upstream.token',
    })

    expect(JSON.parse(mockFetch.mock.calls[1][1].body)).toEqual({
      resource: RESOURCE,
      upstream_token: 'eyJ.upstream.token',
    })
  })

  it('uses provided metadata and skips the /.well-known fetch', async () => {
    mockFetch.mockResolvedValueOnce(json({ person_token: 'pt', expires_in: 3600 }))

    await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      personServerMetadata: metadata,
      resource: RESOURCE,
      missionS256: MISSION,
    })

    expect(mockFetch).toHaveBeenCalledOnce()
    expect(mockFetch.mock.calls[0][0]).toBe('https://ps.example/aauth/token/person')
  })

  it('202 with requirement=interaction — polls the Location URL', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(new Response(null, {
      status: 202,
      headers: {
        Location: '/aauth/token/person/pending/abc123',
        'aauth-requirement': 'requirement=interaction; url="https://ps.example/interact"; code="A1B2-C3D4"',
      },
    }))
    mockPollDeferred.mockResolvedValueOnce({
      response: json({ person_token: 'eyJ.deferred.token', expires_in: 1800 }),
    })

    const onInteraction = vi.fn()
    const result = await requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
      missionS256: MISSION,
      onInteraction,
    })

    expect(result).toEqual({ personToken: 'eyJ.deferred.token', expiresIn: 1800 })
    expect(mockPollDeferred).toHaveBeenCalledOnce()
    const pollOpts = mockPollDeferred.mock.calls[0][0]
    expect(pollOpts.locationUrl).toBe('https://ps.example/aauth/token/person/pending/abc123')
    expect(pollOpts.interactionUrl).toBe('https://ps.example/interact')
    expect(pollOpts.interactionCode).toBe('A1B2-C3D4')
    expect(pollOpts.onInteraction).toBe(onInteraction)
  })

  it('throws on a 202 with no Location header', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(new Response(null, { status: 202 }))

    await expect(requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
    })).rejects.toThrow('202 response missing Location header')
  })

  it('throws PersonTokenError with the PS error detail on refusal', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(new Response(null, {
      status: 202,
      headers: { Location: 'https://ps.example/aauth/token/person/pending/x' },
    }))
    mockPollDeferred.mockResolvedValueOnce({
      response: new Response(null, { status: 403 }),
      error: { error: 'access_denied', error_description: 'Person declined' },
    })

    const promise = requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
      missionS256: MISSION,
    })
    await expect(promise).rejects.toBeInstanceOf(PersonTokenError)
    await expect(promise).rejects.toThrow('Person declined')
  })

  it('throws PersonTokenError on an unexpected status', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(new Response('nope', { status: 500 }))

    await expect(requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
    })).rejects.toThrow('Person token request failed with status 500')
  })

  it('rejects a PS with no person_token_endpoint as non-conformant', async () => {
    mockFetch.mockResolvedValueOnce(json({ auth_token_endpoint: 'https://ps.example/aauth/token/auth' }))

    await expect(requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
    })).rejects.toThrow('missing person_token_endpoint')
  })

  it('throws when the 200 body has no person_token', async () => {
    mockFetch.mockResolvedValueOnce(json(metadata))
    mockFetch.mockResolvedValueOnce(json({ expires_in: 3600 }))

    await expect(requestPersonToken({
      signedFetch: mockFetch,
      personServerUrl: 'https://ps.example',
      resource: RESOURCE,
    })).rejects.toThrow('Person token response missing person_token')
  })
})
