/**
 * ML-DSA-65 issuer keys and RS256 or ML-DSA-65 cnf keys (bootstrap 3).
 *
 * Agent providers and person servers sign with ML-DSA-65 (RFC 9964, kty
 * "AKP"). The agent's per-token cnf key is RS256 now and ML-DSA-65 later.
 */
import { describe, it, expect, beforeEach } from 'vitest'
import { generateKeyPair, jwtVerify, SignJWT, calculateJwkThumbprint } from 'jose'
import { verifyToken, clearMetadataCache, createResourceToken, AAuthTokenError } from './index.js'
import type { VerifiedAgentToken, VerifiedAuthToken, VerifiedPersonToken } from './index.js'
import {
  createTestKeys, signTestJwt, mockJwksFetch, RESOURCE, PS, AP, MISSION_S256,
  type TestKeys,
} from './testing.js'

const ML_DSA = { alg: 'ML-DSA-65' }

async function setup(agentAlg: 'RS256' | 'ML-DSA-65') {
  clearMetadataCache()
  const keys = await createTestKeys('issuer-1', { issuerAlg: 'ML-DSA-65', agentAlg })
  const fetchMock = mockJwksFetch([
    { iss: AP, dwk: 'aauth-agent.json', keys: [keys.issuerJwk] },
    { iss: PS, dwk: 'aauth-person.json', keys: [keys.issuerJwk] },
  ])
  const opts = (jwt: string, over: Record<string, unknown> = {}) => ({
    jwt,
    httpSignatureThumbprint: keys.agentThumbprint,
    resource: RESOURCE,
    accept: ['agent', 'person', 'auth'] as const,
    fetch: fetchMock as never,
    ...over,
  })
  return { keys, opts }
}

function claims(keys: TestKeys, kind: 'agent' | 'person' | 'auth') {
  const cnf = { jwk: keys.agentJwk }
  if (kind === 'agent') {
    return { iss: AP, dwk: 'aauth-agent.json', sub: 'aauth:test@agent.example', jti: 'at-1', cnf }
  }
  const base = {
    iss: PS,
    dwk: 'aauth-person.json',
    aud: RESOURCE,
    sub: '8f14e45fceea167a5a36dedd4bea2543',
    cnf,
    mission_s256: MISSION_S256,
  }
  return kind === 'person'
    ? { ...base, jti: 'pt-1' }
    : { ...base, jti: 'auth-1', ps: PS, scope: 'notes.read' }
}

for (const agentAlg of ['RS256', 'ML-DSA-65'] as const) {
  describe(`ML-DSA-65 issuer, ${agentAlg} cnf`, () => {
    let keys: TestKeys
    let opts: Awaited<ReturnType<typeof setup>>['opts']
    beforeEach(async () => {
      ;({ keys, opts } = await setup(agentAlg))
    })

    it('verifies an agent token', async () => {
      const jwt = await signTestJwt(keys.issuerPrivate, 'aa-agent+jwt', claims(keys, 'agent'), ML_DSA)
      const result = (await verifyToken(opts(jwt))) as VerifiedAgentToken
      expect(result.type).toBe('agent')
      expect(result.cnf.jwk.alg).toBe(agentAlg)
    })

    it('verifies a person token', async () => {
      const jwt = await signTestJwt(keys.issuerPrivate, 'aa-person+jwt', claims(keys, 'person'), ML_DSA)
      const result = (await verifyToken(opts(jwt))) as VerifiedPersonToken
      expect(result.type).toBe('person')
    })

    it('verifies an auth token', async () => {
      const jwt = await signTestJwt(keys.issuerPrivate, 'aa-auth+jwt', claims(keys, 'auth'), ML_DSA)
      const result = (await verifyToken(opts(jwt))) as VerifiedAuthToken
      expect(result.type).toBe('auth')
      expect(result.scope).toBe('notes.read')
    })

    it('rejects a token whose cnf key is not the HTTP signing key', async () => {
      const jwt = await signTestJwt(keys.issuerPrivate, 'aa-agent+jwt', claims(keys, 'agent'), ML_DSA)
      await expect(
        verifyToken(opts(jwt, { httpSignatureThumbprint: 'not-the-key' })),
      ).rejects.toThrow(AAuthTokenError)
    })
  })
}

describe('ML-DSA-65 issuer keys', () => {
  it('rejects a token signed by a different ML-DSA-65 key', async () => {
    const { keys, opts } = await setup('RS256')
    const other = await generateKeyPair('ML-DSA-65', { extractable: true })
    const jwt = await signTestJwt(other.privateKey as CryptoKey, 'aa-agent+jwt', claims(keys, 'agent'), ML_DSA)
    await expect(verifyToken(opts(jwt))).rejects.toThrow('JWT signature verification failed')
  })

  it('rejects a JWT header alg that disagrees with the ML-DSA-65 key', async () => {
    const { keys, opts } = await setup('RS256')
    const jwt = await signTestJwt(keys.issuerPrivate, 'aa-agent+jwt', claims(keys, 'agent'), {
      alg: 'ML-DSA-65',
    })
    const tampered = (await import('jose')).base64url
    const [, payload, signature] = jwt.split('.')
    const header = tampered.encode(JSON.stringify({ alg: 'ML-DSA-44', typ: 'aa-agent+jwt', kid: 'issuer-1' }))
    await expect(verifyToken(opts(`${header}.${payload}.${signature}`))).rejects.toThrow(
      'disagrees with JWT header alg',
    )
  })
})

describe('ML-DSA cnf.jwk structure', () => {
  it('rejects an AKP cnf.jwk without pub', async () => {
    const { keys, opts } = await setup('RS256')
    const jwt = await signTestJwt(
      keys.issuerPrivate,
      'aa-agent+jwt',
      { ...claims(keys, 'agent'), cnf: { jwk: { kty: 'AKP', alg: 'ML-DSA-65' } } },
      ML_DSA,
    )
    await expect(verifyToken(opts(jwt))).rejects.toThrow('structurally incomplete: missing pub')
  })

  it('rejects an AKP cnf.jwk whose alg is not ML-DSA', async () => {
    const { keys, opts } = await setup('RS256')
    const jwt = await signTestJwt(
      keys.issuerPrivate,
      'aa-agent+jwt',
      { ...claims(keys, 'agent'), cnf: { jwk: { kty: 'AKP', alg: 'Ed25519', pub: 'AAAA' } } },
      ML_DSA,
    )
    await expect(verifyToken(opts(jwt))).rejects.toThrow('cnf.jwk alg disagrees with kty')
  })

  it('computes the cnf thumbprint over alg, kty and pub', async () => {
    const { keys } = await setup('ML-DSA-65')
    const { alg, kty, pub } = keys.agentJwk as { alg: string; kty: string; pub: string }
    const { createHash } = await import('node:crypto')
    const expected = createHash('sha256')
      .update(JSON.stringify({ alg, kty, pub }))
      .digest('base64url')
    expect(await calculateJwkThumbprint(keys.agentJwk, 'sha256')).toBe(expected)
    expect(keys.agentThumbprint).toBe(expected)
  })
})

describe('createResourceToken with an ML-DSA-65 key', () => {
  it('signs with the alg it is given', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ML-DSA-65', { extractable: true })
    const jwt = await createResourceToken(
      {
        resource: RESOURCE,
        audience: PS,
        agentJkt: 'agent-thumbprint',
        presentedToken: {
          type: 'person',
          iss: PS,
          sub: '8f14e45fceea167a5a36dedd4bea2543',
          jti: 'pt-1',
        },
        scope: 'notes.read',
        kid: 'resource-key-1',
        alg: 'ML-DSA-65',
      } as never,
      (payload, header) => new SignJWT(payload).setProtectedHeader(header as never).sign(privateKey),
    )
    const { protectedHeader } = await jwtVerify(jwt, publicKey)
    expect(protectedHeader.alg).toBe('ML-DSA-65')
    expect(protectedHeader.typ).toBe('aa-resource+jwt')
  })

  it('refuses EdDSA', async () => {
    await expect(
      createResourceToken(
        {
          resource: RESOURCE,
          audience: PS,
          agentJkt: 'agent-thumbprint',
          presentedToken: { type: 'person', iss: PS, sub: 's', jti: 'j' },
          scope: 'notes.read',
          alg: 'EdDSA',
        } as never,
        async () => 'unused',
      ),
    ).rejects.toThrow('fully-specified asymmetric identifier')
  })
})
