import { describe, it, expect, vi, beforeEach } from 'vitest'
import { createPublicKey, verify } from 'node:crypto'
import { exportJWK, generateKeyPair, importJWK, jwtVerify } from 'jose'
import type { JWK } from 'jose'

// signAgentToken's key discovery (network + OS keychain + hardware) is not what
// is under test here — the algorithm identifiers it puts on the wire are.
vi.mock('../keychain.js', () => ({ readKeychain: vi.fn() }))
vi.mock('../config.js', () => ({ getAgentConfig: vi.fn(() => null) }))
vi.mock('../resolve-key.js', () => ({ resolveKey: vi.fn() }))

const { readKeychain } = await import('../keychain.js')
const { resolveKey } = await import('../resolve-key.js')
const { signAgentToken } = await import('../agent-token.js')
const { generateKey } = await import('../keygen.js')
const { compactAkpPrivateJwk, signWithMlDsa } = await import('../ml-dsa.js')

const AGENT_URL = 'https://agent.example'
const SUB = 'aauth:test@agent.example'

async function edKeychainKey(alg: string): Promise<{ jwk: JWK; publicJwk: JWK }> {
  const { publicKey, privateKey } = await generateKeyPair('Ed25519', { crv: 'Ed25519', extractable: true })
  const jwk = await exportJWK(privateKey)
  jwk.kid = 'kid-1'
  jwk.alg = alg
  return { jwk, publicJwk: await exportJWK(publicKey) }
}

function header(jwt: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jwt.split('.')[0], 'base64url').toString())
}

beforeEach(() => {
  vi.mocked(resolveKey).mockResolvedValue({
    backend: 'software',
    keyId: 'kid-1',
    kid: 'kid-1',
    algorithm: 'Ed25519',
    publicJwk: {},
  })
})

describe('agent token algorithm identifiers', () => {
  it('signs with alg=Ed25519 and confirms an RS256 cnf.jwk', async () => {
    const { jwk, publicJwk } = await edKeychainKey('Ed25519')
    vi.mocked(readKeychain).mockReturnValue({ current: 'kid-1', keys: { 'kid-1': jwk } })

    const result = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
    const jwt = result.signatureKey.jwt

    expect(header(jwt).alg).toBe('Ed25519')
    expect(header(jwt).typ).toBe('aa-agent+jwt')

    const { payload } = await jwtVerify(jwt, await importJWK(publicJwk, 'Ed25519'), {
      algorithms: ['Ed25519'],
    })
    expect(payload.iss).toBe(AGENT_URL)
    // The cnf key is RS256 whatever the agent provider key's algorithm.
    expect((payload.cnf as { jwk: JWK }).jwk.alg).toBe('RS256')
    // The ephemeral private key handed to the HTTP-signature layer.
    expect(result.signingKey.alg).toBe('RS256')
  })

  it('upgrades a keychain key still stamped with the pre-11 EdDSA', async () => {
    const { jwk, publicJwk } = await edKeychainKey('EdDSA')
    vi.mocked(readKeychain).mockReturnValue({ current: 'kid-1', keys: { 'kid-1': jwk } })

    const result = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
    const jwt = result.signatureKey.jwt

    expect(header(jwt).alg).toBe('Ed25519')
    expect(JSON.stringify(result)).not.toContain('EdDSA')

    const { payload } = await jwtVerify(jwt, await importJWK(publicJwk, 'Ed25519'), {
      algorithms: ['Ed25519'],
    })
    expect((payload.cnf as { jwk: JWK }).jwk.alg).toBe('RS256')
  })

  it('refuses a keychain key whose alg contradicts its curve', async () => {
    const { jwk } = await edKeychainKey('ES256')
    vi.mocked(readKeychain).mockReturnValue({ current: 'kid-1', keys: { 'kid-1': jwk } })

    await expect(signAgentToken({ agentUrl: AGENT_URL, sub: SUB })).rejects.toThrow(
      /disagrees with/,
    )
  })

  it('never puts EdDSA in a hardware-signed header, even from a pre-11 config', async () => {
    // A ~/.aauth/config.json written before -11 records algorithm: "EdDSA".
    vi.mocked(resolveKey).mockResolvedValue({
      backend: 'yubikey-piv',
      keyId: '9e',
      kid: 'kid-hw',
      algorithm: 'EdDSA' as 'Ed25519',
      publicJwk: {},
    })
    const backends = await import('../backends/index.js')
    vi.spyOn(backends, 'getBackend').mockReturnValue({
      discover: () => null,
      generateKey: vi.fn(),
      signHash: vi.fn(async () => ({ signature: Buffer.alloc(64), algorithm: 'Ed25519' as const })),
      listKeys: vi.fn(async () => []),
      getPublicKey: vi.fn(),
      getDeviceLabel: () => 'test',
    })

    const result = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
    expect(header(result.signatureKey.jwt).alg).toBe('Ed25519')
    vi.restoreAllMocks()
  })
})

describe('ML-DSA-65 agent provider key', () => {
  async function mlDsaKeychainKey(form: 'full' | 'seed') {
    const { privateJwk, publicJwk } = await generateKey('ML-DSA-65')
    const kid = privateJwk.kid as string
    const stored = form === 'seed' ? compactAkpPrivateJwk(privateJwk) : privateJwk
    vi.mocked(readKeychain).mockReturnValue({ current: kid, keys: { [kid]: stored } })
    vi.mocked(resolveKey).mockResolvedValue({
      backend: 'software',
      keyId: kid,
      kid,
      algorithm: 'ML-DSA-65',
      publicJwk,
    })
    return { kid, publicJwk }
  }

  function verifyMlDsa(jwt: string, publicJwk: JWK): boolean {
    const [h, p, s] = jwt.split('.')
    const key = createPublicKey({ key: publicJwk as never, format: 'jwk' })
    return verify(null, Buffer.from(`${h}.${p}`), key, Buffer.from(s, 'base64url'))
  }

  for (const form of ['full', 'seed'] as const) {
    it(`signs with alg=ML-DSA-65 (${form} keychain form) and confirms an RS256 2048-bit cnf key`, async () => {
      const { kid, publicJwk } = await mlDsaKeychainKey(form)

      const result = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB, personServerUrl: 'https://ps.example' })
      const jwt = result.signatureKey.jwt

      expect(header(jwt)).toEqual({ alg: 'ML-DSA-65', typ: 'aa-agent+jwt', kid })
      expect(verifyMlDsa(jwt, publicJwk)).toBe(true)

      const cnf = (JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString()).cnf as { jwk: JWK }).jwk
      expect(cnf.kty).toBe('RSA')
      expect(cnf.alg).toBe('RS256')
      expect(Buffer.from(cnf.n!, 'base64url').length * 8).toBe(2048)
      expect(Object.keys(cnf).sort()).toEqual(['alg', 'e', 'kty', 'n'])

      expect(result.signingKey.kty).toBe('RSA')
      expect(result.signingKey.alg).toBe('RS256')
      expect(result.signingKey.n).toBe(cnf.n)
      expect(result.signingKey.d).toBeTruthy()
    })
  }

  it('verifies in jose, the library @aauth/resource verifies with', async () => {
    const { publicJwk } = await mlDsaKeychainKey('seed')
    const result = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
    const { payload, protectedHeader } = await jwtVerify(
      result.signatureKey.jwt,
      await importJWK(publicJwk, 'ML-DSA-65'),
      { algorithms: ['ML-DSA-65'], typ: 'aa-agent+jwt' },
    )
    expect(protectedHeader.alg).toBe('ML-DSA-65')
    expect(payload).toMatchObject({ iss: AGENT_URL, sub: SUB, dwk: 'aauth-agent.json' })
    expect(payload.exp! - payload.iat!).toBe(3600)
  })

  it('makes a new cnf key for every agent token', async () => {
    await mlDsaKeychainKey('full')
    const a = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
    const b = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
    expect(a.signingKey.n).not.toBe(b.signingKey.n)
  })

  it('makes an RS256 2048-bit cnf key for an ES256 agent provider key', async () => {
    const { privateKey } = await generateKeyPair('ES256', { extractable: true })
    const jwk = { ...(await exportJWK(privateKey)), kid: 'kid-1', alg: 'ES256' }
    vi.mocked(readKeychain).mockReturnValue({ current: 'kid-1', keys: { 'kid-1': jwk } })

    const result = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
    expect(header(result.signatureKey.jwt).alg).toBe('ES256')
    expect(result.signingKey).toMatchObject({ kty: 'RSA', alg: 'RS256' })
    expect(Buffer.from(result.signingKey.n!, 'base64url').length * 8).toBe(2048)
  })

  it('refuses an ML-DSA key from a backend without signMessage', async () => {
    vi.mocked(resolveKey).mockResolvedValue({
      backend: 'secure-enclave',
      keyId: 'se-1',
      kid: 'kid-hw',
      algorithm: 'ML-DSA-65',
      publicJwk: {},
    })
    // secure-enclave.ts has no signMessage yet.
    await expect(signAgentToken({ agentUrl: AGENT_URL, sub: SUB })).rejects.toThrow(
      /secure-enclave backend cannot sign ML-DSA \(no signMessage\)/,
    )
  })
})

describe('backend signMessage hook for ML-DSA keys', () => {
  /** A backend that holds an ML-DSA-65 key and signs whole messages, as hardware would. */
  async function messageSigningBackend() {
    const { privateJwk, publicJwk } = await generateKey('ML-DSA-65')
    const signMessage = vi.fn(async (_keyId: string, message: Buffer) => ({
      signature: signWithMlDsa(privateJwk, message),
      algorithm: 'ML-DSA-65' as const,
    }))
    const signHash = vi.fn(async () => {
      throw new Error('signHash must not be used for ML-DSA')
    })
    const driver = {
      discover: () => null,
      generateKey: vi.fn(),
      signHash,
      signMessage,
      listKeys: vi.fn(async () => []),
      getPublicKey: vi.fn(),
      getDeviceLabel: () => 'test',
    }
    return { driver, signMessage, signHash, publicJwk }
  }

  it('signs the whole signing input through signMessage, with an RS256 cnf key', async () => {
    const { driver, signMessage, signHash, publicJwk } = await messageSigningBackend()
    vi.mocked(resolveKey).mockResolvedValue({
      backend: 'secure-enclave',
      keyId: 'se-ml-1',
      kid: 'kid-hw-ml',
      algorithm: 'ML-DSA-65',
      publicJwk,
    })
    const backends = await import('../backends/index.js')
    vi.spyOn(backends, 'getBackend').mockReturnValue(driver)
    try {
      const result = await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
      const jwt = result.signatureKey.jwt
      const [h, p] = jwt.split('.')

      expect(signMessage).toHaveBeenCalledOnce()
      expect(signMessage.mock.calls[0][0]).toBe('se-ml-1')
      expect(signMessage.mock.calls[0][1].toString()).toBe(`${h}.${p}`)
      expect(signHash).not.toHaveBeenCalled()

      expect(header(jwt)).toEqual({ alg: 'ML-DSA-65', typ: 'aa-agent+jwt', kid: 'kid-hw-ml' })
      const key = createPublicKey({ key: publicJwk as never, format: 'jwk' })
      expect(verify(null, Buffer.from(`${h}.${p}`), key, Buffer.from(jwt.split('.')[2], 'base64url'))).toBe(true)
      expect(result.signingKey).toMatchObject({ kty: 'RSA', alg: 'RS256' })
    } finally {
      vi.restoreAllMocks()
    }
  })

  it('uses signMessage for a software-resolved ML-DSA key when the backend implements it', async () => {
    const { driver, signMessage, publicJwk } = await messageSigningBackend()
    vi.mocked(readKeychain).mockClear()
    vi.mocked(resolveKey).mockResolvedValue({
      backend: 'software',
      keyId: 'sw-ml-1',
      kid: 'sw-ml-1',
      algorithm: 'ML-DSA-65',
      publicJwk,
    })
    const backends = await import('../backends/index.js')
    vi.spyOn(backends, 'getBackend').mockReturnValue(driver)
    try {
      await signAgentToken({ agentUrl: AGENT_URL, sub: SUB })
      expect(signMessage).toHaveBeenCalledOnce()
      expect(readKeychain).not.toHaveBeenCalled()
    } finally {
      vi.restoreAllMocks()
    }
  })
})
