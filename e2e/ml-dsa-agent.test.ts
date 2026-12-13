/**
 * An ML-DSA-65 agent provider key from `@aauth/local-keys`, end to end without
 * a person server: generate and store the key the way `bootstrap create
 * --algorithm ML-DSA-65` does, mint an agent token, sign a request with its
 * RS256 `cnf` key through `@hellocoop/httpsig`, verify the HTTP signature, then
 * verify the agent token with `@aauth/resource`'s `verifyToken`.
 *
 * Hermetic: the OS keychain is an in-memory map, the hardware keystores are
 * absent, `~/.aauth` is a temp dir, and the agent provider's metadata and JWKS
 * come from a fake fetch. mockin is not involved; its ML-DSA-65 support is
 * unreleased (hellocoop/mockin#15).
 */
import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import type { JWK } from 'jose'

const keychain = vi.hoisted(() => new Map<string, string>())
vi.mock('@napi-rs/keyring', () => ({
  Entry: class {
    constructor(
      private service: string,
      private account: string,
    ) {}
    getPassword() {
      return keychain.get(`${this.service}\n${this.account}`) ?? null
    }
    setPassword(value: string) {
      keychain.set(`${this.service}\n${this.account}`, value)
    }
    deletePassword() {
      keychain.delete(`${this.service}\n${this.account}`)
    }
  },
  findCredentials: (service: string) =>
    [...keychain.keys()]
      .filter((k) => k.startsWith(`${service}\n`))
      .map((k) => ({ account: k.slice(service.length + 1), password: keychain.get(k) })),
}))
vi.mock('../local-keys/src/backends/secure-enclave.js', () => ({
  secureEnclaveBackend: { discover: () => null },
}))
vi.mock('../local-keys/src/backends/yubikey-piv.js', () => ({
  yubikeyPivBackend: { discover: () => null },
}))

const { generateKey, writeKeychain, addKeyToAgent, setAgentConfig, getAgentConfig, createAgentToken } =
  await import('@aauth/local-keys')
const { verifyToken, clearMetadataCache } = await import('@aauth/resource')
const { fetch: httpsigFetch, verify: httpsigVerify } = await import('@hellocoop/httpsig')

const AGENT = 'https://agent.example'
const AGENT_ID = 'aauth:e2e@agent.example'
const RESOURCE = 'https://resource.example'

let dir: string
let savedDir: string | undefined
let published: JWK[] = []

const agentProviderFetch = vi.fn(async (input: string | URL) => {
  const url = input.toString()
  if (url === `${AGENT}/.well-known/aauth-agent.json`) {
    return Response.json({ issuer: AGENT, jwks_uri: `${AGENT}/.well-known/jwks.json` })
  }
  if (url === `${AGENT}/.well-known/jwks.json`) return Response.json({ keys: published })
  return new Response('Not Found', { status: 404 })
})

beforeAll(() => {
  savedDir = process.env.AAUTH_DIR
  dir = mkdtempSync(join(tmpdir(), 'aauth-ml-dsa-'))
  process.env.AAUTH_DIR = dir
  vi.stubGlobal('fetch', agentProviderFetch)
  clearMetadataCache()
})

afterAll(() => {
  vi.unstubAllGlobals()
  if (savedDir === undefined) delete process.env.AAUTH_DIR
  else process.env.AAUTH_DIR = savedDir
  rmSync(dir, { recursive: true, force: true })
})

describe('ML-DSA-65 agent provider key, end to end', () => {
  it('signs an agent token that @aauth/resource verifies, bound to an RS256 HTTP signature', async () => {
    // What `bootstrap create --algorithm ML-DSA-65` does with the software keystore.
    const { privateJwk, publicJwk } = await generateKey('ML-DSA-65')
    const kid = publicJwk.kid as string
    writeKeychain(AGENT, { current: kid, keys: { [kid]: privateJwk } })
    addKeyToAgent(AGENT, kid, { backend: 'software', algorithm: 'ML-DSA-65', keyId: kid, deviceLabel: 'e2e' })
    setAgentConfig(AGENT, { ...getAgentConfig(AGENT)!, agentId: AGENT_ID })

    // The keychain holds the seed only.
    const stored = JSON.parse(keychain.get(`aauth\n${AGENT}`)!)
    expect(Object.keys(stored.keys[kid]).sort()).toEqual(['alg', 'kid', 'kty', 'priv', 'use'])

    // Publish the public JWK as the platform skills do, `aauth` metadata included.
    published = [{ ...publicJwk, aauth: { device: 'e2e', created: kid.slice(0, 10) } } as JWK]

    const { signingKey, signatureKey } = await createAgentToken({ agentUrl: AGENT })
    const [headerB64] = signatureKey.jwt.split('.')
    expect(JSON.parse(Buffer.from(headerB64, 'base64url').toString())).toMatchObject({
      alg: 'ML-DSA-65',
      kid,
    })
    expect(signingKey).toMatchObject({ kty: 'RSA', alg: 'RS256' })

    // Sign a request with the cnf key, as @aauth/agent does.
    const { headers } = await httpsigFetch(`${RESOURCE}/whoami`, {
      method: 'GET',
      signingKey: signingKey as JsonWebKey,
      signatureKey,
      dryRun: true,
    })
    expect(headers.get('signature-key')!.length).toBeLessThan(8192)

    const http = await httpsigVerify(
      { method: 'GET', authority: 'resource.example', path: '/whoami', headers },
      { supportedAlgorithms: ['RS256', 'ML-DSA-65'] },
    )
    expect(http.error).toBeUndefined()
    expect(http.verified).toBe(true)
    expect(http.keyType).toBe('jwt')
    expect(http.publicKey).toMatchObject({ kty: 'RSA', alg: 'RS256' })

    const token = await verifyToken({
      jwt: http.jwt!.raw,
      httpSignatureThumbprint: http.thumbprint,
      resource: RESOURCE,
      accept: ['agent'],
      fetch: agentProviderFetch as never,
    })
    expect(token.type).toBe('agent')
    expect(token).toMatchObject({ iss: AGENT, sub: AGENT_ID })
    expect(token.cnf.jwk).toMatchObject({ kty: 'RSA', alg: 'RS256' })
  })

  it('a resource rejects the token when the published key is a different ML-DSA-65 key', async () => {
    const { signatureKey } = await createAgentToken({ agentUrl: AGENT, local: 'other' })
    const { publicJwk: other } = await generateKey('ML-DSA-65')
    const kid = JSON.parse(Buffer.from(signatureKey.jwt.split('.')[0], 'base64url').toString()).kid
    clearMetadataCache()
    const otherFetch = vi.fn(async (input: string | URL) => {
      const url = input.toString()
      if (url === `${AGENT}/.well-known/aauth-agent.json`) {
        return Response.json({ issuer: AGENT, jwks: { keys: [{ ...other, kid }] } })
      }
      return new Response('Not Found', { status: 404 })
    })
    const { calculateJwkThumbprint } = await import('jose')
    const cnf = JSON.parse(Buffer.from(signatureKey.jwt.split('.')[1], 'base64url').toString()).cnf.jwk
    await expect(
      verifyToken({
        jwt: signatureKey.jwt,
        httpSignatureThumbprint: await calculateJwkThumbprint(cnf, 'sha256'),
        resource: RESOURCE,
        accept: ['agent'],
        fetch: otherFetch as never,
      }),
    ).rejects.toThrow(/signature verification failed/)
  })
})
