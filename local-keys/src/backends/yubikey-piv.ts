import { createRequire } from 'node:module'
import { dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { JWK } from 'jose'
import { yubikeyLabel } from '../device-label.js'
import { publicJwkWithAlg } from '../jwk-alg.js'
import type {
  BackendInfo,
  KeyReference,
  KeyBackendDriver,
  KeyAlgorithm,
} from '../types.js'
import { KeyDeletionUnsupportedError } from '../types.js'

const require = createRequire(import.meta.url)
const __dirname = dirname(fileURLToPath(import.meta.url))

interface NativeAddon {
  discover(): Array<{
    backend: string
    description: string
    algorithms: string[]
    deviceId: string
  }>
  generateKey(
    backend: string,
    algorithm: string,
  ): { keyId: string; algorithm: string; publicJwk: string }
  signHash(
    backend: string,
    keyId: string,
    hash: Buffer,
  ): { signature: Buffer; algorithm: string }
  listKeys(
    backend: string,
  ): Array<{ keyId: string; algorithm: string; publicJwk: string }>
}

let nativeAddon: NativeAddon | null | undefined = undefined

function loadAddon(): NativeAddon | null {
  if (nativeAddon !== undefined) return nativeAddon
  try {
    nativeAddon = require('@aauth/hardware-keys') as NativeAddon
    return nativeAddon
  } catch {
    // Fallback: try loading from relative path in workspace
    try {
      const path = require('node:path')
      const addonPath = path.resolve(
        __dirname,
        '..', '..', '..', 'hardware-keys', 'index.js',
      )
      nativeAddon = require(addonPath) as NativeAddon
      return nativeAddon
    } catch {
      nativeAddon = null
      return null
    }
  }
}

export const yubikeyPivBackend: KeyBackendDriver = {
  discover(): BackendInfo | null {
    const addon = loadAddon()
    if (!addon) return null

    try {
      const backends = addon.discover()
      const yk = backends.find((b) => b.backend === 'yubikey-piv')
      if (!yk) return null
      return {
        backend: 'yubikey-piv',
        description: yk.description,
        algorithms: yk.algorithms as KeyAlgorithm[],
        deviceId: yk.deviceId,
      }
    } catch {
      return null
    }
  },

  async generateKey(algorithm: KeyAlgorithm): Promise<KeyReference> {
    if (algorithm === 'ML-DSA-65') {
      throw new Error('YubiKey PIV cannot generate ML-DSA-65 keys; use the software keystore')
    }
    const addon = loadAddon()
    if (!addon) throw new Error('hardware-keys addon not available')

    const algStr = algorithm === 'RS256' ? 'RS256' : 'ES256'
    const result = addon.generateKey('yubikey-piv', algStr)
    // The native addon emits a bare JWK with no `alg`; AAuth -11 requires one.
    const publicJwk = publicJwkWithAlg(
      JSON.parse(result.publicJwk) as JWK,
      algStr,
      `yubikey-piv key ${result.keyId}`,
    )

    return {
      backend: 'yubikey-piv',
      algorithm,
      keyId: result.keyId,
      publicJwk,
    }
  },

  async signHash(
    keyId: string,
    hash: Buffer,
  ): Promise<{ signature: Buffer; algorithm: KeyAlgorithm }> {
    const addon = loadAddon()
    if (!addon) throw new Error('hardware-keys addon not available')

    const result = addon.signHash('yubikey-piv', keyId, hash)
    return {
      signature: Buffer.from(result.signature),
      algorithm: result.algorithm as KeyAlgorithm,
    }
  },

  async listKeys(): Promise<KeyReference[]> {
    const addon = loadAddon()
    if (!addon) return []

    try {
      const keys = addon.listKeys('yubikey-piv')
      const refs: KeyReference[] = []
      for (const k of keys) {
        try {
          refs.push({
            backend: 'yubikey-piv' as const,
            algorithm: k.algorithm as KeyAlgorithm,
            keyId: k.keyId,
            publicJwk: publicJwkWithAlg(
              JSON.parse(k.publicJwk) as JWK,
              k.algorithm,
              `yubikey-piv key ${k.keyId}`,
            ),
          })
        } catch {
          // No fully-specified alg derivable — unusable under AAuth -11.
        }
      }
      return refs
    } catch {
      return []
    }
  },

  async getPublicKey(keyId: string): Promise<JWK> {
    const keys = await this.listKeys()
    const key = keys.find((k) => k.keyId === keyId)
    if (!key) throw new Error(`YubiKey PIV key not found in slot ${keyId}`)
    return key.publicJwk
  },

  getDeviceLabel(): string {
    const info = this.discover()
    if (!info) return 'yubikey'
    // description is like "YubiKey Yubico YubiKey OTP+FIDO+CCID (serial: 9570775, firmware: 5.1.2)"
    // deviceId is the serial number
    const name = info.description.split('(')[0].trim()
    return yubikeyLabel(name, info.deviceId)
  },

  async deleteKey(keyId: string): Promise<void> {
    // The native addon has no PIV key-deletion path yet (firmware 5.7+ feature,
    // unsupported by the yubikey crate). Signal so callers report the manual step.
    throw new KeyDeletionUnsupportedError(
      `Can't wipe the YubiKey PIV key in slot ${keyId} programmatically yet — clear it manually with: ykman piv keys delete ${keyId}`,
    )
  },
}
