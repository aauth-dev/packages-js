import { Entry, findCredentials } from '@napi-rs/keyring'
import type { JWK } from 'jose'
import { compactAkpPrivateJwk, expandAkpPrivateJwk, mlDsaSupported } from './ml-dsa.js'
import type { KeychainData } from './types.js'

const SERVICE = 'aauth'

/**
 * AKP (ML-DSA) keys are stored as their seed only: `{kty, alg, priv, kid, use}`.
 * Windows Credential Manager caps a credential at 2560 bytes, and a full
 * ML-DSA-65 private JWK is about 2.7 KB. Other keys are stored as given.
 */
function toStoredForm(data: KeychainData): KeychainData {
  const keys: Record<string, JWK> = {}
  for (const [kid, jwk] of Object.entries(data.keys)) {
    keys[kid] = jwk.kty === 'AKP' ? compactAkpPrivateJwk(jwk) : jwk
  }
  return { ...data, keys }
}

/**
 * Rebuild `pub` for seed-only AKP keys. A key that can't be rebuilt (no ML-DSA
 * in this runtime, or a bad seed) is returned as stored; signing with it then
 * fails with the reason, and the other keys in the entry stay readable.
 */
function fromStoredForm(data: KeychainData): KeychainData {
  if (!data?.keys) return data
  const keys: Record<string, JWK> = {}
  for (const [kid, jwk] of Object.entries(data.keys)) {
    if (jwk.kty === 'AKP' && typeof jwk.pub !== 'string' && mlDsaSupported()) {
      try {
        keys[kid] = expandAkpPrivateJwk(jwk, `keychain key ${kid}`)
        continue
      } catch {
        // fall through: keep the stored form
      }
    }
    keys[kid] = jwk
  }
  return { ...data, keys }
}

export function readKeychain(agentUrl: string): KeychainData | null {
  try {
    const entry = new Entry(SERVICE, agentUrl)
    const raw = entry.getPassword()
    if (!raw) return null
    return fromStoredForm(JSON.parse(raw) as KeychainData)
  } catch {
    return null
  }
}

export function writeKeychain(agentUrl: string, data: KeychainData): void {
  const entry = new Entry(SERVICE, agentUrl)
  entry.setPassword(JSON.stringify(toStoredForm(data)))
}

export function deleteKeychain(agentUrl: string): void {
  const entry = new Entry(SERVICE, agentUrl)
  entry.deletePassword()
}

export function listAgentUrls(): string[] {
  const creds = findCredentials(SERVICE)
  return creds.map((c) => c.account)
}
