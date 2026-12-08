import { createHash, randomUUID } from 'node:crypto'
import { importJWK, SignJWT, generateKeyPair, exportJWK } from 'jose'
import { readKeychain } from './keychain.js'
import { getAgentConfig } from './config.js'
import { getBackend } from './backends/index.js'
import { resolveKey } from './resolve-key.js'
import { publicJwkWithAlg, normalizeAlgId } from './jwk-alg.js'
import { assertMlDsaSupported, isMlDsaAlg, signWithMlDsa } from './ml-dsa.js'
import type { SignAgentTokenOptions, AgentTokenResult, ResolvedKey, KeyBackendDriver } from './types.js'

type EphemeralAlg = 'Ed25519' | 'ES256' | 'RS256'

/** RSA modulus for the RS256 `cnf` key: the RFC 7518 §3.3 floor. */
const RS256_MODULUS_BITS = 2048

/**
 * The `cnf` key algorithm for an agent provider key algorithm.
 *
 * - ML-DSA (opt-in): RS256 with a 2048-bit modulus. ML-DSA-65 as the `cnf` key
 *   would put about 13 KB of signature headers on every request; RS256 keeps
 *   them near 6 KB.
 * - ES256 or RS256: ES256, as before.
 * - Anything else (Ed25519): Ed25519, as before.
 */
export function ephemeralAlgFor(agentProviderAlg: string): EphemeralAlg {
  if (isMlDsaAlg(agentProviderAlg)) return 'RS256'
  if (agentProviderAlg === 'ES256' || agentProviderAlg === 'RS256') return 'ES256'
  return 'Ed25519'
}

/**
 * Generate the ephemeral key the agent token confirms in `cnf.jwk`. A new key
 * for every agent token.
 *
 * Both JWKs carry a fully-specified `alg` (RFC 9864): `@hellocoop/httpsig` 2.0
 * (signature-key -08) takes the signing algorithm from the JWK's `alg` and
 * rejects the polymorphic `EdDSA`, and AAuth -11 §Signature Algorithms requires
 * the same of every key it conveys. `exportJWK` sets no `alg` at all, so it is
 * derived from the key material here (and supplied for RSA, which the material
 * doesn't determine).
 */
async function generateEphemeralKey(alg: EphemeralAlg) {
  // jose 6: keys are non-extractable by default, and these are exported to JWK below
  const opts =
    alg === 'RS256'
      ? { modulusLength: RS256_MODULUS_BITS, extractable: true }
      : alg === 'ES256'
        ? { crv: 'P-256', extractable: true }
        : { crv: 'Ed25519', extractable: true }
  const { publicKey, privateKey } = await generateKeyPair(alg, opts)
  return {
    privateJwk: publicJwkWithAlg(await exportJWK(privateKey), alg, 'ephemeral private key'),
    publicJwk: publicJwkWithAlg(await exportJWK(publicKey), alg, 'ephemeral public key'),
  }
}

function b64url(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url')
}

/**
 * Sign an agent token for the given agent URL.
 *
 * Resolves the signing key automatically:
 * 1. Fetches {agentUrl}/.well-known/aauth-agent.json → JWKS
 * 2. Matches JWKS against local hardware + software keys
 * 3. Falls back to config, then keychain, then any available hardware key
 * 4. Prefers an ML-DSA-65 key, then hardware keys over software keys
 *
 * An ML-DSA key is signed through its backend's `signMessage` whenever the
 * backend implements it (the hook for hardware ML-DSA, e.g. a Secure Enclave
 * backend); otherwise a software key signs here with `node:crypto`.
 */
export async function signAgentToken(
  options: SignAgentTokenOptions,
): Promise<AgentTokenResult> {
  const { agentUrl, sub, lifetime = 3600, personServerUrl: psOverride } = options
  const agentConfig = getAgentConfig(agentUrl)
  const personServerUrl = psOverride ?? agentConfig?.personServerUrl

  const resolved = await resolveKey(agentUrl)
  const driver = getBackend(resolved.backend)
  const signsWholeMessage =
    isMlDsaAlg(normalizeAlgId(resolved.algorithm)) && typeof driver.signMessage === 'function'

  // Software keys in the OS keychain sign here (they have the private JWK),
  // unless the backend signs ML-DSA messages itself.
  if (resolved.backend === 'software' && !signsWholeMessage) {
    return signWithSoftwareKey(agentUrl, sub, lifetime, resolved.kid, personServerUrl)
  }

  // Backend keys sign a SHA-256 hash (signHash), or the whole message for ML-DSA (signMessage)
  return signWithBackendKey(resolved, driver, { agentUrl, sub, lifetime, personServerUrl })
}

async function signWithSoftwareKey(
  agentUrl: string,
  sub: string,
  lifetime: number,
  kid: string,
  personServerUrl?: string,
): Promise<AgentTokenResult> {
  const data = readKeychain(agentUrl)
  if (!data) {
    throw new Error(`No software keys found in keychain for ${agentUrl}`)
  }

  const storedJwk = data.keys[kid] || data.keys[data.current]
  if (!storedJwk) {
    throw new Error(`Key ${kid} not found in keychain for ${agentUrl}`)
  }

  // Keys minted before AAuth -11 sit in the keychain with `alg: "EdDSA"`.
  // Derive the fully-specified alg from the key material so neither the JWT
  // header nor anything downstream ever sees the polymorphic identifier.
  const rootJwk = publicJwkWithAlg(storedJwk, undefined, `keychain key ${kid}`)
  const actualKid = rootJwk.kid || kid
  const alg = rootJwk.alg as string
  const mlDsa = isMlDsaAlg(alg)
  if (mlDsa) assertMlDsaSupported()

  const { privateJwk: ephPrivJwk, publicJwk: ephPubJwk } = await generateEphemeralKey(ephemeralAlgFor(alg))

  const now = Math.floor(Date.now() / 1000)

  const claims: Record<string, unknown> = {
    iss: agentUrl,
    dwk: 'aauth-agent.json',
    sub,
    jti: randomUUID(),
    cnf: { jwk: ephPubJwk },
    iat: now,
    exp: now + lifetime,
  }
  if (personServerUrl) claims.ps = personServerUrl

  const header = { alg, typ: 'aa-agent+jwt', kid: actualKid }
  let jwt: string
  if (mlDsa) {
    // node:crypto, not jose: jose signs ML-DSA through WebCrypto, which prints
    // an ExperimentalWarning on stderr.
    const signingInput = `${b64url(header)}.${b64url(claims)}`
    const signature = signWithMlDsa(rootJwk, Buffer.from(signingInput), `keychain key ${kid}`)
    jwt = `${signingInput}.${signature.toString('base64url')}`
  } else {
    jwt = await new SignJWT(claims).setProtectedHeader(header).sign(await importJWK(rootJwk, alg))
  }

  return {
    signingKey: ephPrivJwk,
    signatureKey: { type: 'jwt', jwt },
  }
}

async function signWithBackendKey(
  resolved: ResolvedKey,
  driver: KeyBackendDriver,
  opts: {
    agentUrl: string
    sub: string
    lifetime: number
    personServerUrl?: string
  },
): Promise<AgentTokenResult> {
  const { agentUrl, sub, lifetime, personServerUrl } = opts

  // A pre-11 config entry can still say "EdDSA"; never put that in a header.
  const alg = normalizeAlgId(resolved.algorithm)

  // ML-DSA signs the whole message, not a SHA-256 hash, so the backend must
  // implement signMessage.
  const mlDsa = isMlDsaAlg(alg)
  if (mlDsa && !driver.signMessage) {
    throw new Error(
      `${resolved.backend} key ${resolved.keyId} is ${alg}, and the ${resolved.backend} backend ` +
        'cannot sign ML-DSA (no signMessage). Use the software keystore for ML-DSA-65.',
    )
  }

  // Ephemeral signing key — always software (see ephemeralAlgFor)
  const { privateJwk: ephPrivJwk, publicJwk: ephPubJwk } = await generateEphemeralKey(ephemeralAlgFor(alg))

  const now = Math.floor(Date.now() / 1000)

  const header: Record<string, string> = {
    alg,
    typ: 'aa-agent+jwt',
    kid: resolved.kid,
  }

  const payload: Record<string, unknown> = {
    iss: agentUrl,
    dwk: 'aauth-agent.json',
    sub,
    jti: randomUUID(),
    cnf: { jwk: ephPubJwk },
    iat: now,
    exp: now + lifetime,
  }
  if (personServerUrl) payload.ps = personServerUrl

  const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url')
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url')
  const signingInput = `${headerB64}.${payloadB64}`

  const { signature } = mlDsa
    ? await driver.signMessage!(resolved.keyId, Buffer.from(signingInput))
    : await driver.signHash(resolved.keyId, createHash('sha256').update(signingInput).digest())
  const sigB64 = Buffer.from(signature).toString('base64url')

  return {
    signingKey: ephPrivJwk,
    signatureKey: { type: 'jwt', jwt: `${signingInput}.${sigB64}` },
  }
}
