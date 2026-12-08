import { describe, it, expect, vi, beforeEach } from 'vitest'
import { exportJWK, generateKeyPair } from 'jose'
import type { JWK } from 'jose'

// An in-memory OS keychain: these tests never touch the real one.
const store = vi.hoisted(() => new Map<string, string>())
vi.mock('@napi-rs/keyring', () => ({
  Entry: class {
    constructor(
      private service: string,
      private account: string,
    ) {}
    getPassword() {
      return store.get(`${this.service}\n${this.account}`) ?? null
    }
    setPassword(value: string) {
      store.set(`${this.service}\n${this.account}`, value)
    }
    deletePassword() {
      store.delete(`${this.service}\n${this.account}`)
    }
  },
  findCredentials: (service: string) =>
    [...store.keys()]
      .filter((k) => k.startsWith(`${service}\n`))
      .map((k) => ({ account: k.slice(service.length + 1), password: store.get(k) })),
}))

const { readKeychain, writeKeychain } = await import('../keychain.js')
const { generateKey } = await import('../keygen.js')
const { softwareBackend } = await import('../backends/software.js')

const URL_A = 'https://agent.example'
/** Windows Credential Manager's CRED_MAX_CREDENTIAL_BLOB_SIZE. */
const WINDOWS_LIMIT = 2560

function stored(url: string): { current: string; keys: Record<string, JWK> } {
  return JSON.parse(store.get(`aauth\n${url}`)!)
}

async function legacyEd25519(kid: string): Promise<JWK> {
  const { privateKey } = await generateKeyPair('Ed25519', { extractable: true })
  return { ...(await exportJWK(privateKey)), alg: 'Ed25519', kid, use: 'sig' }
}

beforeEach(() => store.clear())

describe('keychain storage of ML-DSA-65 (AKP) keys', () => {
  it('stores the seed only and rebuilds pub on read', async () => {
    const { privateJwk, publicJwk } = await generateKey('ML-DSA-65')
    const kid = privateJwk.kid as string
    writeKeychain(URL_A, { current: kid, keys: { [kid]: privateJwk } })

    const raw = stored(URL_A)
    expect(raw.keys[kid]).toEqual({ kty: 'AKP', alg: 'ML-DSA-65', priv: privateJwk.priv, kid, use: 'sig' })
    expect(raw.keys[kid].pub).toBeUndefined()

    const read = readKeychain(URL_A)!
    expect(read.current).toBe(kid)
    expect(read.keys[kid].pub).toBe(publicJwk.pub)
    expect(read.keys[kid].priv).toBe(privateJwk.priv)
  })

  it('fits the Windows credential limit with a legacy key alongside', async () => {
    const legacy = await legacyEd25519('2026-01-01_aaa')
    const { privateJwk } = await generateKey('ML-DSA-65')
    const kid = privateJwk.kid as string
    writeKeychain(URL_A, { current: kid, keys: { [legacy.kid!]: legacy, [kid]: privateJwk } })

    const raw = store.get(`aauth\n${URL_A}`)!
    expect(raw.length).toBeLessThan(WINDOWS_LIMIT)
    // A full private JWK would not fit on its own.
    expect(JSON.stringify(privateJwk).length).toBeGreaterThan(WINDOWS_LIMIT)
  })

  it('reads an existing Ed25519 entry unchanged', async () => {
    const legacy = await legacyEd25519('2026-01-01_aaa')
    const entry = { current: legacy.kid!, keys: { [legacy.kid!]: legacy } }
    store.set(`aauth\n${URL_A}`, JSON.stringify(entry))
    expect(readKeychain(URL_A)).toEqual(entry)

    writeKeychain(URL_A, entry)
    expect(stored(URL_A)).toEqual(entry)
  })

  it('the software backend lists, reads and deletes around a seed-only key', async () => {
    const legacy = await legacyEd25519('2026-01-01_aaa')
    const { privateJwk, publicJwk } = await generateKey('ML-DSA-65')
    const kid = privateJwk.kid as string
    writeKeychain(URL_A, { current: kid, keys: { [legacy.kid!]: legacy, [kid]: privateJwk } })

    const refs = await softwareBackend.listKeys()
    const ml = refs.find((r) => r.keyId === kid)!
    expect(ml.algorithm).toBe('ML-DSA-65')
    expect(ml.publicJwk).toEqual(publicJwk)
    expect(refs.find((r) => r.keyId === legacy.kid)!.algorithm).toBe('Ed25519')

    expect(await softwareBackend.getPublicKey(kid)).toEqual(publicJwk)

    await softwareBackend.deleteKey!(legacy.kid!)
    const raw = stored(URL_A)
    expect(Object.keys(raw.keys)).toEqual([kid])
    expect(raw.keys[kid].pub).toBeUndefined()
  })
})
