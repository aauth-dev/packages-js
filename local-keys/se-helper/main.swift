import Foundation
import CryptoKit

// AAuth Secure Enclave Helper
// A codesigned CLI that manages persistent Secure Enclave keys.
// Called by Node.js via child_process.
//
// Usage:
//   se-helper generate <label> [--alg ES256|ML-DSA-65]
//                                     — create key, print JSON with public JWK (default ES256)
//   se-helper sign <label> <hex-hash> — ES256 only: sign SHA-256 hash, print JSON with base64url signature
//   se-helper sign-message <label>    — sign the message bytes read from stdin, print JSON with
//                                       base64url signature (ML-DSA-65: empty context; ES256: SHA-256)
//   se-helper list                    — list all aauth keys, print JSON array
//   se-helper delete <label>          — delete a key (either algorithm)
//   se-helper public-key <label>      — get public key for existing key
//   se-helper capabilities            — print JSON {"ES256": bool, "ML-DSA-65": bool}
//
// Output: one line of JSON on stdout, exit 0. On failure: nothing on stdout,
// "error: <message>" on stderr, exit 1.
//
// Storage: each key's CryptoKit `dataRepresentation` (an opaque, Secure
// Enclave-wrapped blob) is a generic-password keychain item whose account is
// the label. The service records the algorithm:
//   com.aauth.secure-enclave            — ES256 (P-256), as before
//   com.aauth.secure-enclave.ml-dsa-65  — ML-DSA-65
// A label is unique across both services. ML-DSA-65 keys live in their own
// service so that an older se-helper never sees them and tries to load one as
// P-256.
//
// ML-DSA-65 needs CryptoKit's SecureEnclave.MLDSA65 (macOS 26 SDK to build,
// macOS 26 to run). Build with a pre-26 deployment target and keep every
// ML-DSA call inside `if #available(macOS 26.0, *)`, so the binary still runs
// the ES256 paths on older macOS.

let p256Service = "com.aauth.secure-enclave"
let mldsa65Service = "com.aauth.secure-enclave.ml-dsa-65"

enum KeyAlg: String {
    case es256 = "ES256"
    case mldsa65 = "ML-DSA-65"

    var service: String {
        switch self {
        case .es256: return p256Service
        case .mldsa65: return mldsa65Service
        }
    }
}

let args = CommandLine.arguments

guard args.count >= 2 else {
    printError("Usage: se-helper <generate|sign|sign-message|list|delete|public-key|capabilities> [args...]")
    exit(1)
}

let command = args[1]

do {
    switch command {
    case "generate":
        guard args.count >= 3 else {
            printError("Usage: se-helper generate <label> [--alg ES256|ML-DSA-65]")
            exit(1)
        }
        switch try parseGenerateOptions(Array(args.dropFirst(3))) {
        case .es256: try generateKey(label: args[2])
        case .mldsa65: try generateMLDSA65Key(label: args[2])
        }

    case "sign":
        guard args.count >= 4 else {
            printError("Usage: se-helper sign <label> <hex-hash>")
            exit(1)
        }
        try signHash(label: args[2], hexHash: args[3])

    case "sign-message":
        guard args.count >= 3 else {
            printError("Usage: se-helper sign-message <label> < message")
            exit(1)
        }
        try signMessage(label: args[2])

    case "list":
        try listKeys()

    case "delete":
        guard args.count >= 3 else {
            printError("Usage: se-helper delete <label>")
            exit(1)
        }
        try deleteKey(label: args[2])

    case "public-key":
        guard args.count >= 3 else {
            printError("Usage: se-helper public-key <label>")
            exit(1)
        }
        try getPublicKey(label: args[2])

    case "capabilities":
        capabilities()

    default:
        printError("Unknown command: \(command)")
        exit(1)
    }
} catch {
    printError("\(error)")
    exit(1)
}

// MARK: - Commands

func parseGenerateOptions(_ options: [String]) throws -> KeyAlg {
    if options.isEmpty { return .es256 }
    guard options.count == 2, options[0] == "--alg" else {
        throw SEError.usage("se-helper generate <label> [--alg ES256|ML-DSA-65]")
    }
    guard let alg = KeyAlg(rawValue: options[1]) else {
        throw SEError.unsupportedAlgorithm(options[1])
    }
    return alg
}

func generateKey(label: String) throws {
    guard SecureEnclave.isAvailable else {
        throw SEError.notAvailable
    }

    // Check if key already exists
    if findKey(label: label) != nil {
        throw SEError.keyExists(label)
    }

    // Create key in Secure Enclave
    let key = try SecureEnclave.P256.Signing.PrivateKey(
        compactRepresentable: false
    )

    // Store the key's dataRepresentation in keychain
    // This is an opaque blob that CryptoKit can use to reconnect to the SE key
    try storeKeyData(key.dataRepresentation, label: label, alg: .es256)

    let jwk = publicKeyToJWK(key.publicKey)
    let result: [String: Any] = [
        "label": label,
        "algorithm": "ES256",
        "publicJwk": jwk,
    ]
    printJSON(result)
}

func generateMLDSA65Key(label: String) throws {
    guard SecureEnclave.isAvailable else {
        throw SEError.notAvailable
    }
    guard #available(macOS 26.0, *) else {
        throw SEError.mldsaUnavailable
    }

    if findKey(label: label) != nil {
        throw SEError.keyExists(label)
    }

    let key = try SecureEnclave.MLDSA65.PrivateKey()
    try storeKeyData(key.dataRepresentation, label: label, alg: .mldsa65)

    printJSON([
        "label": label,
        "algorithm": "ML-DSA-65",
        "publicJwk": mldsa65PublicKeyToJWK(key.publicKey.rawRepresentation),
    ])
}

func signHash(label: String, hexHash: String) throws {
    guard let found = findKey(label: label) else {
        throw SEError.keyNotFound(label)
    }
    guard found.alg == .es256 else {
        throw SEError.wrongAlgorithm(label, found.alg.rawValue, "use sign-message")
    }
    let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: found.data)
    let hashData = try hexToData(hexHash)

    guard hashData.count == 32 else {
        throw SEError.invalidHash("Expected 32 bytes (SHA-256), got \(hashData.count)")
    }

    // Sign the pre-computed hash using the SE key
    let signature = try key.signature(for: RawDigest(hashData))

    let rawSig = signature.rawRepresentation
    let sigB64 = base64url(rawSig)

    let result: [String: Any] = [
        "algorithm": "ES256",
        "signature": sigB64,
        "signatureLength": rawSig.count,
    ]
    printJSON(result)
}

func signMessage(label: String) throws {
    guard let found = findKey(label: label) else {
        throw SEError.keyNotFound(label)
    }

    let message = FileHandle.standardInput.readDataToEndOfFile()
    guard !message.isEmpty else {
        throw SEError.emptyMessage
    }

    let rawSig: Data
    switch found.alg {
    case .es256:
        // CryptoKit hashes the message with SHA-256: an ES256 signature (r || s).
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: found.data)
        rawSig = try key.signature(for: message).rawRepresentation
    case .mldsa65:
        guard #available(macOS 26.0, *) else {
            throw SEError.mldsaUnavailable
        }
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: found.data)
        // No context argument: JOSE ML-DSA (RFC 9964) signs with the empty context.
        rawSig = try key.signature(for: message)
    }

    printJSON([
        "algorithm": found.alg.rawValue,
        "signature": base64url(rawSig),
        "signatureLength": rawSig.count,
    ])
}

func listKeys() throws {
    var keys: [[String: Any]] = []

    for alg in [KeyAlg.es256, KeyAlg.mldsa65] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: alg.service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        if status == errSecSuccess, let items = result as? [[String: Any]] {
            for item in items {
                if let account = item[kSecAttrAccount as String] as? String {
                    keys.append([
                        "label": account,
                        "algorithm": alg.rawValue,
                        "backend": "secure-enclave",
                    ])
                }
            }
        }
    }

    printJSON(keys)
}

func deleteKey(label: String) throws {
    for service in [p256Service, mldsa65Service] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: label,
        ]

        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SEError.keychainError("SecItemDelete failed: \(status)")
        }
    }

    printJSON(["deleted": label])
}

func getPublicKey(label: String) throws {
    guard let found = findKey(label: label) else {
        throw SEError.keyNotFound(label)
    }

    switch found.alg {
    case .es256:
        // dataRepresentation is an opaque handle that reconnects to the SE key
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: found.data)
        let jwk = publicKeyToJWK(key.publicKey)
        printJSON([
            "label": label,
            "algorithm": "ES256",
            "publicJwk": jwk,
        ])
    case .mldsa65:
        guard #available(macOS 26.0, *) else {
            throw SEError.mldsaUnavailable
        }
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: found.data)
        printJSON([
            "label": label,
            "algorithm": "ML-DSA-65",
            "publicJwk": mldsa65PublicKeyToJWK(key.publicKey.rawRepresentation),
        ])
    }
}

/// Can this Mac make Secure Enclave keys of each algorithm? ML-DSA-65 is
/// probed by creating a Secure Enclave key and discarding it (it is never
/// written to the keychain). Always exits 0.
func capabilities() {
    let es256 = SecureEnclave.isAvailable
    var mldsa65 = false
    if es256 {
        if #available(macOS 26.0, *) {
            mldsa65 = (try? SecureEnclave.MLDSA65.PrivateKey()) != nil
        }
    }
    printJSON([
        "ES256": es256,
        "ML-DSA-65": mldsa65,
    ])
}

// MARK: - Key Storage

func storeKeyData(_ keyData: Data, label: String, alg: KeyAlg) throws {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: alg.service,
        kSecAttrAccount as String: label,
        kSecValueData as String: keyData,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    ]

    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else {
        throw SEError.keychainError("SecItemAdd failed: \(status)")
    }
}

/// The key stored under `label`, from whichever service holds it.
func findKey(label: String) -> (alg: KeyAlg, data: Data)? {
    for alg in [KeyAlg.es256, KeyAlg.mldsa65] {
        if let data = try? loadKeyData(label: label, alg: alg) {
            return (alg, data)
        }
    }
    return nil
}

func loadKeyData(label: String, alg: KeyAlg) throws -> Data {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: alg.service,
        kSecAttrAccount as String: label,
        kSecReturnData as String: true,
    ]

    var result: AnyObject?
    let status = SecItemCopyMatching(query as CFDictionary, &result)

    guard status == errSecSuccess, let data = result as? Data else {
        throw SEError.keyNotFound(label)
    }

    return data
}

// MARK: - Helpers

func publicKeyToJWK(_ publicKey: P256.Signing.PublicKey) -> [String: String] {
    let raw = publicKey.rawRepresentation // 64 bytes: x || y
    let x = raw.prefix(32)
    let y = raw.suffix(32)

    return [
        "kty": "EC",
        "crv": "P-256",
        "x": base64url(x),
        "y": base64url(y),
        "alg": "ES256",
        "use": "sig",
    ]
}

/// RFC 9964 AKP public JWK: `pub` is the raw 1952-byte ML-DSA-65 public key.
func mldsa65PublicKeyToJWK(_ raw: Data) -> [String: String] {
    return [
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "pub": base64url(raw),
    ]
}

/// Wraps pre-computed hash bytes so CryptoKit can sign them directly
struct RawDigest: Digest {
    static var byteCount = 32
    private var bytes: Data

    init(_ data: Data) {
        self.bytes = data
    }

    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try bytes.withUnsafeBytes(body)
    }

    static func hash<D: DataProtocol>(data: D) -> RawDigest {
        fatalError("Not used")
    }

    typealias Bytes = Data

    func hash(into hasher: inout Hasher) {
        hasher.combine(bytes)
    }

    static func == (lhs: RawDigest, rhs: RawDigest) -> Bool {
        lhs.bytes == rhs.bytes
    }
}

func base64url(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func base64url(_ data: some DataProtocol) -> String {
    base64url(Data(data))
}

func hexToData(_ hex: String) throws -> Data {
    var data = Data()
    var index = hex.startIndex
    while index < hex.endIndex {
        let nextIndex = hex.index(index, offsetBy: 2)
        guard nextIndex <= hex.endIndex,
              let byte = UInt8(hex[index..<nextIndex], radix: 16) else {
            throw SEError.invalidHash("Invalid hex")
        }
        data.append(byte)
        index = nextIndex
    }
    return data
}

func printJSON(_ value: Any) {
    if let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]),
       let str = String(data: data, encoding: .utf8) {
        print(str)
    }
}

func printError(_ message: String) {
    FileHandle.standardError.write(Data("error: \(message)\n".utf8))
}

// MARK: - Errors

enum SEError: Error, CustomStringConvertible {
    case notAvailable
    case keyExists(String)
    case keyNotFound(String)
    case keychainError(String)
    case invalidHash(String)
    case usage(String)
    case unsupportedAlgorithm(String)
    case mldsaUnavailable
    case wrongAlgorithm(String, String, String)
    case emptyMessage

    var description: String {
        switch self {
        case .notAvailable: return "Secure Enclave not available"
        case .keyExists(let l): return "Key already exists: \(l)"
        case .keyNotFound(let l): return "Key not found: \(l)"
        case .keychainError(let m): return "Keychain error: \(m)"
        case .invalidHash(let m): return "Invalid hash: \(m)"
        case .usage(let u): return "Usage: \(u)"
        case .unsupportedAlgorithm(let a): return "Unsupported algorithm: \(a) (expected ES256 or ML-DSA-65)"
        case .mldsaUnavailable: return "ML-DSA-65 requires macOS 26 or later"
        case .wrongAlgorithm(let l, let a, let hint): return "Key \(l) is \(a): \(hint)"
        case .emptyMessage: return "No message on stdin"
        }
    }
}
