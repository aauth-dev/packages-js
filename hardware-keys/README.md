# @aauth/hardware-keys

Native bindings for hardware key backends used by AAuth: YubiKey PIV and macOS Secure Enclave. Built with [napi-rs](https://napi.rs/) and shipped as prebuilt binaries for macOS (Apple Silicon + Intel), Linux x86_64, and Windows x86_64.

Part of [aauth-dev/packages-js](https://github.com/aauth-dev/packages-js). Protocol spec: [dickhardt/AAuth](https://github.com/dickhardt/AAuth).

> Most users do not depend on this package directly. It is loaded as an optional dependency of [`@aauth/local-keys`](../local-keys), which provides a higher-level API with automatic key resolution and fallback to software keys.

## Install

```bash
npm install @aauth/hardware-keys
```

The right prebuilt binary for your platform is selected automatically. If no prebuilt is available, key operations on hardware backends will be unavailable but the package will still load.

## Supported Backends

| Backend | Algorithm | Platform | Notes |
|---------|-----------|----------|-------|
| `yubikey-piv` | ES256, RS256 | macOS, Linux, Windows | Uses slot 9e (no PIN required) |
| `secure-enclave` | ES256, ML-DSA-65 | macOS (Apple Silicon) | Keys never leave the Secure Enclave. ML-DSA-65 needs macOS 26 |

## API

```ts
import { discover, generateKey, signHash, listKeys } from '@aauth/hardware-keys'

// Discover available hardware backends
const backends = discover()
// [{ backend: 'yubikey-piv', description: '...', algorithms: ['ES256'], deviceId: '9570775' }]

// Generate a key on a backend
const key = generateKey('yubikey-piv', 'ES256')
// { backend, keyId, algorithm, publicJwk }

// Sign a SHA-256 hash with an existing key
const result = signHash('yubikey-piv', '9e', hashBuffer)
// { signature: Buffer, algorithm: 'ES256' }

// List existing keys on a backend
const keys = listKeys('secure-enclave')
```

## `se-helper` (macOS)

The darwin packages also ship `se-helper`, a CLI that `@aauth/local-keys` calls for Secure Enclave keys. Each command prints one line of JSON and exits 0; on failure it prints `error: <message>` to stderr and exits 1. The source and the full command list are in [`local-keys/se-helper/main.swift`](../local-keys/se-helper/main.swift).

```bash
se-helper capabilities                          # {"ES256":true,"ML-DSA-65":true}
se-helper generate <label> --alg ML-DSA-65      # {"algorithm","label","publicJwk":{"kty":"AKP","alg":"ML-DSA-65","pub"}}
se-helper sign-message <label> < signing-input  # {"algorithm","signature","signatureLength"}
```

For most uses, prefer the higher-level [`@aauth/local-keys`](../local-keys) API which handles backend discovery, key resolution against published JWKS, and graceful fallback between hardware and software keys.

## License

MIT
