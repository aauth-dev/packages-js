import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import type { JWK } from 'jose'

/**
 * ML-DSA (FIPS 204) agent provider keys, as AKP JWKs (RFC 9964).
 *
 * Everything here uses `node:crypto`, not WebCrypto. jose signs through
 * WebCrypto, and Node prints `ExperimentalWarning: The ML-DSA-65 Web Crypto API
 * algorithm is an experimental feature` on stderr the first time that runs.
 * `node:crypto` prints nothing.
 */

export type MlDsaAlg = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'

/**
 * Lowest Node.js release this package supports ML-DSA on. `node:crypto` has
 * ML-DSA from 24.6.0; WebCrypto, which jose and most verifiers use, from 24.7.0.
 */
export const ML_DSA_MIN_NODE_VERSION = '24.7.0'

const PARAMS: Record<MlDsaAlg, { keyType: 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87'; oid: number; pubBytes: number }> = {
  // id-ml-dsa-44/65/87 = 2.16.840.1.101.3.4.3.{17,18,19}; public key sizes from FIPS 204 Table 2
  'ML-DSA-44': { keyType: 'ml-dsa-44', oid: 0x11, pubBytes: 1312 },
  'ML-DSA-65': { keyType: 'ml-dsa-65', oid: 0x12, pubBytes: 1952 },
  'ML-DSA-87': { keyType: 'ml-dsa-87', oid: 0x13, pubBytes: 2592 },
}

export function isMlDsaAlg(alg: unknown): alg is MlDsaAlg {
  return typeof alg === 'string' && Object.hasOwn(PARAMS, alg)
}

/** Decoded `pub` length an AKP key with this `alg` must have. */
export function mlDsaPublicKeyBytes(alg: MlDsaAlg): number {
  return PARAMS[alg].pubBytes
}

function versionAtLeast(version: string, min: string): boolean {
  const a = version.replace(/^v/, '').split('.').map((n) => parseInt(n, 10) || 0)
  const b = min.split('.').map((n) => parseInt(n, 10) || 0)
  for (let i = 0; i < 3; i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0)
  }
  return true
}

function probeMlDsa(): boolean {
  try {
    generateKeyPairSync('ml-dsa-65')
    return true
  } catch {
    return false
  }
}

/**
 * Why this runtime can't use ML-DSA, or `null` when it can. Pure, so the
 * version and capability branches are testable without another Node.
 */
export function mlDsaSupportError(
  nodeVersion: string = process.versions.node,
  probe: () => boolean = probeMlDsa,
): string | null {
  if (versionAtLeast(nodeVersion, ML_DSA_MIN_NODE_VERSION) && probe()) return null
  const v = nodeVersion.replace(/^v/, '')
  return (
    `ML-DSA-65 keys need Node.js ${ML_DSA_MIN_NODE_VERSION} or later; this is Node.js ${v}` +
    (versionAtLeast(nodeVersion, ML_DSA_MIN_NODE_VERSION)
      ? ' and its crypto library has no ML-DSA (Node.js must be built with OpenSSL 3.5 or later).'
      : '. Upgrade Node.js, or use an Ed25519 key.')
  )
}

let cachedSupport: boolean | undefined

/** True when this runtime can generate and sign with ML-DSA keys. */
export function mlDsaSupported(): boolean {
  if (cachedSupport === undefined) cachedSupport = mlDsaSupportError() === null
  return cachedSupport
}

/** Throw a clear error naming the Node.js version needed when ML-DSA is unavailable. */
export function assertMlDsaSupported(): void {
  if (mlDsaSupported()) return
  throw new Error(mlDsaSupportError() ?? 'ML-DSA is not available in this runtime')
}

function paramsFor(alg: unknown, context: string) {
  if (!isMlDsaAlg(alg)) {
    throw new Error(`${context}: alg=${String(alg)} is not an ML-DSA algorithm`)
  }
  return PARAMS[alg]
}

/**
 * Generate an ML-DSA key pair as AKP JWKs (`kty`, `alg`, `pub`, and `priv` on
 * the private half). `priv` is the 32-byte seed.
 */
export function generateMlDsaKeyPair(alg: MlDsaAlg = 'ML-DSA-65'): { privateJwk: JWK; publicJwk: JWK } {
  assertMlDsaSupported()
  const { keyType } = paramsFor(alg, 'generateMlDsaKeyPair')
  const { publicKey, privateKey } = generateKeyPairSync(keyType)
  return {
    privateJwk: privateKey.export({ format: 'jwk' }) as JWK,
    publicJwk: publicKey.export({ format: 'jwk' }) as JWK,
  }
}

/**
 * Private KeyObject from an AKP JWK's 32-byte seed (`priv`).
 *
 * Node.js rejects an AKP JWK without `pub` (`ERR_CRYPTO_INVALID_JWK`), and
 * `createPrivateKey({ format: 'raw-seed' })` exists only from Node.js 24.15.0.
 * The seed-only PKCS#8 encoding (RFC 9881: `PrivateKeyInfo` whose privateKey
 * is `[0] seed`) imports on every Node.js with ML-DSA, so build that instead.
 */
export function mlDsaPrivateKeyFromJwk(jwk: JWK, context = 'AKP key'): KeyObject {
  assertMlDsaSupported()
  const { oid, keyType } = paramsFor(jwk.alg, context)
  if (typeof jwk.priv !== 'string') throw new Error(`${context}: no private seed (priv)`)
  const seed = Buffer.from(jwk.priv, 'base64url')
  if (seed.length !== 32) {
    throw new Error(`${context}: priv is ${seed.length} bytes; an ML-DSA seed is 32`)
  }
  const der = Buffer.concat([
    // SEQUENCE { INTEGER 0, SEQUENCE { OID id-ml-dsa-* }, OCTET STRING { [0] seed } }
    Buffer.from([
      0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
      0x04, 0x03, oid, 0x04, 0x22, 0x80, 0x20,
    ]),
    seed,
  ])
  const key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })
  if (key.asymmetricKeyType !== keyType) {
    throw new Error(`${context}: imported as ${key.asymmetricKeyType}, expected ${keyType}`)
  }
  return key
}

/** `pub` derived from an AKP private JWK's seed. */
export function mlDsaPublicFromSeed(jwk: JWK, context = 'AKP key'): string {
  const pub = createPublicKey(mlDsaPrivateKeyFromJwk(jwk, context)).export({ format: 'jwk' }) as JWK
  return pub.pub as string
}

/**
 * The form an AKP private key is stored in: the seed and its labels, never
 * `pub`. A full ML-DSA-65 private JWK is about 2.7 KB as JSON, over Windows
 * Credential Manager's 2560-byte credential limit; seed-only it is under 200 B.
 */
export function compactAkpPrivateJwk(jwk: JWK): JWK {
  const out: JWK = { kty: jwk.kty, alg: jwk.alg, priv: jwk.priv }
  if (jwk.kid !== undefined) out.kid = jwk.kid
  if (jwk.use !== undefined) out.use = jwk.use
  return out
}

/** A seed-only AKP private JWK with `pub` rebuilt from the seed. */
export function expandAkpPrivateJwk(jwk: JWK, context = 'AKP key'): JWK {
  if (typeof jwk.pub === 'string') return jwk
  const { kty, alg, priv, ...rest } = jwk
  return { kty, alg, pub: mlDsaPublicFromSeed(jwk, context), priv, ...rest }
}

/** Sign `data` with an AKP private JWK. Pure ML-DSA, empty context, as JOSE uses it. */
export function signWithMlDsa(jwk: JWK, data: Uint8Array, context = 'AKP key'): Buffer {
  return sign(null, data, mlDsaPrivateKeyFromJwk(jwk, context))
}
