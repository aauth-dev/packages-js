import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { exportJWK, generateKeyPair } from 'jose'
import type { JWK } from 'jose'
import type { KeyBackend, KeyBackendDriver, KeyReference } from '../types.js'

// Key discovery without the OS keychain, hardware or network: fake keystores
// and a fake fetch serving the agent provider's metadata and JWKS.
vi.mock('../config.js', () => ({ getAgentConfig: vi.fn(() => null) }))

const local = vi.hoisted(() => ({ keys: [] as Array<{ backend: string; ref: unknown }> }))
vi.mock('../backends/index.js', () => {
  const driverFor = (backend: string) =>
    ({
      discover: () => ({ backend, description: backend, algorithms: [], deviceId: 'test' }),
      listKeys: async () => local.keys.filter((k) => k.backend === backend).map((k) => k.ref),
      getPublicKey: async () => {
        throw new Error('not used')
      },
    }) as unknown as KeyBackendDriver
  return {
    discoverBackends: () =>
      [...new Set(local.keys.map((k) => k.backend))].map((b) => driverFor(b).discover()),
    getBackend: (name: string) => driverFor(name),
  }
})

const { resolveKey } = await import('../resolve-key.js')
const { generateMlDsaKeyPair } = await import('../ml-dsa.js')

const AGENT = 'https://agent.example'

function setLocal(...refs: KeyReference[]) {
  local.keys = refs.map((ref) => ({ backend: ref.backend, ref }))
}

function publish(...keys: JWK[]) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      if (url === `${AGENT}/.well-known/aauth-agent.json`) {
        return Response.json({ issuer: AGENT, jwks_uri: `${AGENT}/.well-known/jwks.json` })
      }
      if (url === `${AGENT}/.well-known/jwks.json`) return Response.json({ keys })
      return new Response('Not Found', { status: 404 })
    }),
  )
}

async function key(alg: 'Ed25519' | 'ES256' | 'ML-DSA-65', backend: KeyBackend, kid: string): Promise<KeyReference> {
  let publicJwk: JWK
  if (alg === 'ML-DSA-65') {
    publicJwk = generateMlDsaKeyPair('ML-DSA-65').publicJwk
  } else {
    const { publicKey } = await generateKeyPair(alg, { extractable: true })
    publicJwk = { ...(await exportJWK(publicKey)), alg }
  }
  return { backend, algorithm: alg, keyId: kid, publicJwk: { ...publicJwk, kid, use: 'sig' } }
}

let ed: KeyReference
let ml: KeyReference
let hw: KeyReference

beforeEach(async () => {
  ed = await key('Ed25519', 'software', 'ed-1')
  ml = await key('ML-DSA-65', 'software', 'ml-1')
  hw = await key('ES256', 'secure-enclave', 'se-1')
})

afterEach(() => vi.unstubAllGlobals())

describe('resolveKey: published keys', () => {
  it('prefers ML-DSA-65 when an Ed25519 key is also published', async () => {
    setLocal(ed, ml)
    publish(ed.publicJwk, ml.publicJwk)
    expect(await resolveKey(AGENT)).toMatchObject({ kid: 'ml-1', algorithm: 'ML-DSA-65', backend: 'software' })

    publish(ml.publicJwk, ed.publicJwk)
    expect((await resolveKey(AGENT)).kid).toBe('ml-1')
  })

  it('prefers ML-DSA-65 over a hardware ES256 key', async () => {
    setLocal(hw, ml)
    publish(hw.publicJwk, ml.publicJwk)
    expect((await resolveKey(AGENT)).kid).toBe('ml-1')
  })

  it('still prefers hardware over software among non-ML-DSA keys', async () => {
    setLocal(ed, hw)
    publish(ed.publicJwk, hw.publicJwk)
    expect((await resolveKey(AGENT)).kid).toBe('se-1')
  })

  it('does not pick a local ML-DSA-65 key that is not published', async () => {
    setLocal(ml, ed)
    publish(ed.publicJwk)
    expect((await resolveKey(AGENT)).kid).toBe('ed-1')
  })

  it('matches an AKP key only with the same alg (the thumbprint covers alg, kty, pub)', async () => {
    setLocal(ml, ed)
    publish(ed.publicJwk, { ...ml.publicJwk, alg: 'ML-DSA-44' })
    expect((await resolveKey(AGENT)).kid).toBe('ed-1')
  })

  it('takes the kid from the published JWKS', async () => {
    setLocal(ml)
    publish({ ...ml.publicJwk, kid: 'published-kid' })
    expect(await resolveKey(AGENT)).toMatchObject({ kid: 'published-kid', keyId: 'ml-1' })
  })
})
