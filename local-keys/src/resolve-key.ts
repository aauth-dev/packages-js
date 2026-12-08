import { calculateJwkThumbprint } from 'jose'
import type { JWK } from 'jose'
import { getAgentConfig } from './config.js'
import { discoverBackends, getBackend } from './backends/index.js'
import { normalizeAlgId, publicJwkWithAlg } from './jwk-alg.js'
import type { ResolvedKey, KeyBackend, KeyAlgorithm } from './types.js'

/**
 * Resolve a signing key for an agent URL.
 *
 * 1. Fetch {agentUrl}/.well-known/aauth-agent.json → jwks_uri → JWKS
 * 2. Discover all local keys (hardware + software)
 * 3. Match local thumbprints against JWKS, prefer ML-DSA-65, then hardware
 * 4. Fall back to config-registered keys
 * 5. Fall back to OS keychain (backward compat)
 * 6. Fall back to any available hardware key (bootstrap)
 *
 * Each step tolerates failure and falls through to the next.
 */
export async function resolveKey(agentUrl: string): Promise<ResolvedKey> {
  // Step 1: Try to fetch the published JWKS
  // Use cached jwks_uri from config if available, otherwise discover from agent server
  const agentConfig = getAgentConfig(agentUrl)
  const jwksKeys = await fetchAgentJwks(agentUrl, agentConfig?.jwksUri)

  // Step 2: Discover all local keys
  const localKeys = await discoverLocalKeys()

  // Step 3: Match against JWKS — prefer ML-DSA-65, then hardware
  if (jwksKeys.length > 0 && localKeys.length > 0) {
    const match = await matchJwksToLocal(jwksKeys, localKeys)
    if (match) return match
  }

  // Step 4: Fall back to config
  if (agentConfig && Object.keys(agentConfig.keys).length > 0) {
    const configMatch = await resolveFromConfig(agentConfig.keys, localKeys)
    if (configMatch) return configMatch
  }

  // Step 5: Fall back to any local hardware key (bootstrap — just generated, not yet published)
  const hardwareKeys = localKeys.filter((k) => k.backend !== 'software')
  if (hardwareKeys.length > 0) {
    return hardwareKeys[0]
  }

  // Step 6: Fall back to any local software key
  if (localKeys.length > 0) {
    return localKeys[0]
  }

  throw new Error(
    `No signing key found for ${agentUrl}. ` +
    `Run 'npx @aauth/local-keys generate' to create one.`,
  )
}

// === JWKS Fetching ===

async function fetchAgentJwks(agentUrl: string, cachedJwksUri?: string): Promise<JWK[]> {
  try {
    // Fetch agent server metadata and JWKS in parallel when possible
    const metaUrl = `${agentUrl.replace(/\/$/, '')}/.well-known/aauth-agent.json`

    if (cachedJwksUri) {
      // Fetch both in parallel: JWKS from cache + metadata to verify
      const [jwksResp, metaResp] = await Promise.all([
        fetch(cachedJwksUri, { signal: AbortSignal.timeout(5000) }).catch(() => null),
        fetch(metaUrl, { signal: AbortSignal.timeout(5000) }).catch(() => null),
      ])

      // Verify the agent server still points to the same jwks_uri
      if (metaResp?.ok) {
        const meta = (await metaResp.json()) as { jwks_uri?: string }
        if (meta.jwks_uri && meta.jwks_uri !== cachedJwksUri) {
          // jwks_uri changed — fetch from the new location instead
          const freshResp = await fetch(meta.jwks_uri, { signal: AbortSignal.timeout(5000) })
          if (freshResp.ok) {
            const jwks = (await freshResp.json()) as { keys?: JWK[] }
            return jwks.keys || []
          }
        }
      }

      // Use the cached jwks_uri response
      if (jwksResp?.ok) {
        const jwks = (await jwksResp.json()) as { keys?: JWK[] }
        return jwks.keys || []
      }
    }

    // No cache — discover from agent server metadata
    const metaResp = await fetch(metaUrl, { signal: AbortSignal.timeout(5000) })
    if (!metaResp.ok) return []

    const meta = (await metaResp.json()) as { jwks_uri?: string }
    if (!meta.jwks_uri) return []

    const jwksResp = await fetch(meta.jwks_uri, { signal: AbortSignal.timeout(5000) })
    if (!jwksResp.ok) return []

    const jwks = (await jwksResp.json()) as { keys?: JWK[] }
    return jwks.keys || []
  } catch {
    // Network error, timeout, parse error — all fine, fall through
    return []
  }
}

// === Local Key Discovery ===

interface LocalKey {
  backend: KeyBackend
  keyId: string
  kid: string
  algorithm: KeyAlgorithm
  publicJwk: JWK
  thumbprint: string
}

async function discoverLocalKeys(): Promise<LocalKey[]> {
  const keys: LocalKey[] = []
  const backends = discoverBackends()

  for (const info of backends) {
    const driver = getBackend(info.backend)
    try {
      const backendKeys = await driver.listKeys()
      for (const k of backendKeys) {
        if (!k.publicJwk || !k.publicJwk.kty) continue
        try {
          const thumbprint = await calculateJwkThumbprint(k.publicJwk, 'sha256')
          keys.push({
            backend: k.backend,
            keyId: k.keyId,
            kid: k.publicJwk.kid || k.keyId,
            algorithm: normalizeAlgId(k.algorithm) as KeyAlgorithm,
            publicJwk: k.publicJwk,
            thumbprint,
          })
        } catch {
          // Skip keys we can't compute thumbprints for
        }
      }
    } catch {
      // Backend unavailable, skip
    }
  }

  return keys
}

// === Matching ===

/**
 * Rank a published local key: ML-DSA-65 first, then hardware over software.
 * An agent provider that publishes an ML-DSA-65 key next to an older key signs
 * with the ML-DSA-65 one.
 */
function matchPreference(k: { algorithm: KeyAlgorithm; backend: KeyBackend }): number {
  return (k.algorithm === 'ML-DSA-65' ? 2 : 0) + (k.backend !== 'software' ? 1 : 0)
}

/**
 * Match JWKS keys against local keys. Prefers ML-DSA-65, then hardware over
 * software; among equals, the first in JWKS order.
 *
 * Matching is by JWK thumbprint (RFC 7638). For OKP, EC and RSA keys the
 * thumbprint covers only the key material — `alg` is not an input. That is
 * deliberate: an agent whose published `jwks.json` still carries the pre-11
 * `alg: "EdDSA"` must still resolve to its local key. The resolved algorithm is
 * taken from the local key, never from the remote document, so a stale
 * published `alg` cannot reach a signature or a `cnf.jwk`. Verifying a remote
 * key's `alg` is the verifier's job — see `assertFullySpecifiedAlg` in
 * `jwk-alg.ts`.
 *
 * An AKP (ML-DSA) thumbprint covers `{alg, kty, pub}` (RFC 9964), so a local
 * ML-DSA-65 key matches only a published AKP key with the same `pub` and
 * `alg: "ML-DSA-65"`.
 */
async function matchJwksToLocal(
  jwksKeys: JWK[],
  localKeys: LocalKey[],
): Promise<ResolvedKey | null> {
  let best: ResolvedKey | null = null
  let bestScore = -1

  for (const jwk of jwksKeys) {
    if (!jwk.kty) continue
    try {
      const remoteThumbprint = await calculateJwkThumbprint(jwk, 'sha256')
      const match = localKeys.find((k) => k.thumbprint === remoteThumbprint)
      if (match) {
        const score = matchPreference(match)
        if (score > bestScore) {
          best = {
            backend: match.backend,
            keyId: match.keyId,
            kid: jwk.kid || match.kid,
            algorithm: match.algorithm,
            publicJwk: match.publicJwk,
          }
          bestScore = score
        }
      }
    } catch {
      // Skip malformed JWKs
    }
  }

  return best
}

/**
 * Try to resolve a key from config entries against discovered local keys.
 * Prefers hardware over software. Skips keys whose backend is unavailable
 * (e.g. YubiKey unplugged).
 */
async function resolveFromConfig(
  // `algorithm` is widened to string: a `~/.aauth/config.json` written before
  // AAuth -11 records "EdDSA", which is no longer a KeyAlgorithm. It is
  // normalized to "Ed25519" below rather than migrating the file.
  configKeys: Record<string, { backend: KeyBackend; keyId: string; algorithm: string }>,
  localKeys: LocalKey[],
): Promise<ResolvedKey | null> {
  const backends = discoverBackends()
  let softwareMatch: ResolvedKey | null = null
  let lazyHardwareMatch: ResolvedKey | null = null

  for (const [kid, meta] of Object.entries(configKeys)) {
    // Is this backend even present right now?
    const backendAvailable = backends.some((b) => b.backend === meta.backend)
    if (!backendAvailable) continue

    // Match against discovered local keys (fast path)
    const local = localKeys.find(
      (k) => k.backend === meta.backend && k.keyId === meta.keyId,
    )
    if (local) {
      const resolved: ResolvedKey = { ...local, kid }
      if (local.backend !== 'software') return resolved
      if (!softwareMatch) softwareMatch = resolved
      continue
    }

    // Key not in discovery but backend is available (e.g. SE with lazy public key)
    // Verify the key actually exists by trying to load it
    if (meta.backend !== 'software' && !lazyHardwareMatch) {
      try {
        const driver = getBackend(meta.backend)
        const rawJwk = await driver.getPublicKey(meta.keyId)
        if (rawJwk && rawJwk.kty) {
          const algorithm = normalizeAlgId(meta.algorithm) as KeyAlgorithm
          lazyHardwareMatch = {
            backend: meta.backend,
            keyId: meta.keyId,
            kid,
            algorithm,
            publicJwk: publicJwkWithAlg(rawJwk, algorithm, `${meta.backend} key ${meta.keyId}`),
          }
        }
      } catch {
        // Key doesn't exist on this backend — skip
      }
    }
  }

  return lazyHardwareMatch || softwareMatch
}

/**
 * Check which JWKS keys are available locally vs potentially stale.
 */
export async function checkKeyAvailability(jwksKeys: JWK[]): Promise<{
  available: Array<{ jwk: JWK; backend: KeyBackend; keyId: string }>
  unavailable: JWK[]
}> {
  const localKeys = await discoverLocalKeys()
  const available: Array<{ jwk: JWK; backend: KeyBackend; keyId: string }> = []
  const unavailable: JWK[] = []

  for (const jwk of jwksKeys) {
    if (!jwk.kty) continue
    try {
      const thumbprint = await calculateJwkThumbprint(jwk, 'sha256')
      const match = localKeys.find((k) => k.thumbprint === thumbprint)
      if (match) {
        available.push({ jwk, backend: match.backend, keyId: match.keyId })
      } else {
        unavailable.push(jwk)
      }
    } catch {
      unavailable.push(jwk)
    }
  }

  return { available, unavailable }
}
