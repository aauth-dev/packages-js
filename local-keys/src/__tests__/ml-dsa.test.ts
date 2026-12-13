import { describe, it, expect } from 'vitest'
import { createPublicKey, verify } from 'node:crypto'
import type { JWK } from 'jose'
import {
  ML_DSA_MIN_NODE_VERSION,
  mlDsaSupportError,
  mlDsaSupported,
  generateMlDsaKeyPair,
  mlDsaPrivateKeyFromJwk,
  compactAkpPrivateJwk,
  expandAkpPrivateJwk,
  signWithMlDsa,
} from '../ml-dsa.js'
import { generateKey, toPublicJwk } from '../keygen.js'
import { getBackend } from '../backends/index.js'
import { assertFullySpecifiedAlg, withFullySpecifiedAlg } from '../jwk-alg.js'

const b64len = (s: unknown) => Buffer.from(s as string, 'base64url').length

describe('runtime check', () => {
  it('this runtime (Node >= 24.7) supports ML-DSA', () => {
    expect(mlDsaSupported()).toBe(true)
    expect(mlDsaSupportError()).toBeNull()
  })

  it('names the Node.js version needed on an older Node', () => {
    const err = mlDsaSupportError('24.6.0', () => true)
    expect(err).toContain(`Node.js ${ML_DSA_MIN_NODE_VERSION} or later`)
    expect(err).toContain('this is Node.js 24.6.0')
    expect(mlDsaSupportError('22.12.0', () => false)).toContain('24.7.0')
  })

  it('reports a Node.js without ML-DSA in its crypto library', () => {
    expect(mlDsaSupportError('24.7.0', () => false)).toMatch(/OpenSSL 3\.5/)
  })

  it('accepts 24.7.0 and later', () => {
    expect(mlDsaSupportError('24.7.0', () => true)).toBeNull()
    expect(mlDsaSupportError('v25.0.0', () => true)).toBeNull()
  })
})

describe('ML-DSA-65 key generation', () => {
  it('generateKey("ML-DSA-65") returns an AKP pair (RFC 9964)', async () => {
    const { privateJwk, publicJwk } = await generateKey('ML-DSA-65')
    expect(publicJwk.kty).toBe('AKP')
    expect(publicJwk.alg).toBe('ML-DSA-65')
    expect(b64len(publicJwk.pub)).toBe(1952)
    expect(publicJwk.priv).toBeUndefined()
    expect(publicJwk.crv).toBeUndefined()
    expect(publicJwk.use).toBe('sig')
    expect(publicJwk.kid).toMatch(/^\d{4}-\d{2}-\d{2}_[0-9a-f]{3}$/)

    expect(privateJwk.kid).toBe(publicJwk.kid)
    expect(privateJwk.pub).toBe(publicJwk.pub)
    expect(b64len(privateJwk.priv)).toBe(32)
  })

  it('generateKey() still defaults to Ed25519', async () => {
    const { publicJwk } = await generateKey()
    expect(publicJwk.kty).toBe('OKP')
    expect(publicJwk.alg).toBe('Ed25519')
  })

  it('the software backend lists and generates ML-DSA-65', async () => {
    const backend = getBackend('software')
    expect(backend.discover()?.algorithms).toEqual(['Ed25519', 'ES256', 'ML-DSA-65'])
    const ref = await backend.generateKey('ML-DSA-65')
    expect(ref.algorithm).toBe('ML-DSA-65')
    expect(ref.publicJwk).toMatchObject({ kty: 'AKP', alg: 'ML-DSA-65', use: 'sig', kid: ref.keyId })
    expect(ref.publicJwk.priv).toBeUndefined()
  })
})

describe('seed-only AKP keys', () => {
  it('rebuilds the same key from the 32-byte seed', () => {
    const { privateJwk, publicJwk } = generateMlDsaKeyPair('ML-DSA-65')
    const seedOnly = compactAkpPrivateJwk({ ...privateJwk, kid: 'k1', use: 'sig' })
    expect(Object.keys(seedOnly).sort()).toEqual(['alg', 'kid', 'kty', 'priv', 'use'])

    const expanded = expandAkpPrivateJwk(seedOnly)
    expect(expanded.pub).toBe(publicJwk.pub)
    expect(expanded.priv).toBe(privateJwk.priv)

    const key = mlDsaPrivateKeyFromJwk(seedOnly)
    expect(key.asymmetricKeyType).toBe('ml-dsa-65')
    const sig = signWithMlDsa(seedOnly, Buffer.from('hello'))
    expect(sig.length).toBe(3309)
    const pub = createPublicKey({ key: publicJwk as never, format: 'jwk' })
    expect(verify(null, Buffer.from('hello'), pub, sig)).toBe(true)
  })

  it('toPublicJwk derives pub from a seed-only key and drops priv', () => {
    const { privateJwk, publicJwk } = generateMlDsaKeyPair('ML-DSA-65')
    const pub = toPublicJwk(compactAkpPrivateJwk({ ...privateJwk, kid: 'k1' }))
    expect(pub).toEqual({ kty: 'AKP', alg: 'ML-DSA-65', pub: publicJwk.pub, kid: 'k1', use: 'sig' })
  })

  it('rejects a seed of the wrong length and a non-ML-DSA alg', () => {
    expect(() =>
      mlDsaPrivateKeyFromJwk({ kty: 'AKP', alg: 'ML-DSA-65', priv: Buffer.alloc(31).toString('base64url') }),
    ).toThrow(/31 bytes/)
    expect(() =>
      mlDsaPrivateKeyFromJwk({ kty: 'AKP', alg: 'Ed25519', priv: Buffer.alloc(32).toString('base64url') }),
    ).toThrow(/not an ML-DSA algorithm/)
  })

  it('signing does not print a WebCrypto ExperimentalWarning', async () => {
    const warnings: Error[] = []
    const onWarning = (w: Error) => warnings.push(w)
    process.on('warning', onWarning)
    try {
      const { privateJwk } = await generateKey('ML-DSA-65')
      signWithMlDsa(compactAkpPrivateJwk(privateJwk), Buffer.from('x'))
      toPublicJwk(compactAkpPrivateJwk(privateJwk))
      await new Promise((r) => setImmediate(r))
    } finally {
      process.off('warning', onWarning)
    }
    expect(warnings.map((w) => w.message).filter((m) => /ML-DSA/.test(m))).toEqual([])
  })
})

describe('AKP keys in jwk-alg', () => {
  const { publicJwk } = generateMlDsaKeyPair('ML-DSA-65')

  it('accepts an AKP key with alg ML-DSA-65', () => {
    expect(() => assertFullySpecifiedAlg(publicJwk)).not.toThrow()
    expect(withFullySpecifiedAlg(publicJwk)).toEqual(publicJwk)
  })

  it('requires alg on an AKP key, and ignores a fallback', () => {
    const { alg: _alg, ...noAlg } = publicJwk
    expect(() => assertFullySpecifiedAlg(noAlg)).toThrow(/'alg' is absent/)
    expect(() => withFullySpecifiedAlg(noAlg, 'ML-DSA-65')).toThrow(/requires alg/)
  })

  it('rejects an AKP key whose alg is not ML-DSA', () => {
    expect(() => assertFullySpecifiedAlg({ ...publicJwk, alg: 'Ed25519' })).toThrow(/not valid for kty=AKP/)
    expect(() => withFullySpecifiedAlg({ ...publicJwk, alg: 'EdDSA' })).toThrow(/not valid for kty=AKP/)
  })

  it('rejects an AKP key with crv', () => {
    expect(() => assertFullySpecifiedAlg({ ...publicJwk, crv: 'Ed25519' } as JWK)).toThrow(/no crv/)
  })

  it('rejects a pub whose size disagrees with alg', () => {
    expect(() => assertFullySpecifiedAlg({ ...publicJwk, alg: 'ML-DSA-44' })).toThrow(/1952 bytes/)
  })

  it('rejects an ML-DSA alg on a non-AKP key', () => {
    expect(() => assertFullySpecifiedAlg({ kty: 'OKP', crv: 'Ed25519', alg: 'ML-DSA-65' })).toThrow(
      /disagrees with kty=OKP/,
    )
    expect(() => assertFullySpecifiedAlg({ kty: 'RSA', alg: 'ML-DSA-65' })).toThrow(/expected kty=AKP/)
  })
})
