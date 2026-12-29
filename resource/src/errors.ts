/**
 * Error raised by token verification.
 *
 * `code` is the stable identifier — callers MUST branch on `code`, never on
 * `message`. The messages are for logs and may change.
 *
 * `cause` is the error underneath, when there was one. For a discovery
 * failure (`metadata_fetch_failed`, or the token's code when the JWKS fetch
 * failed) it is what the key resolver threw: with `@hellocoop/httpsig`
 * 2.9.0 or later a `KeyFetchError`, whose `transient` tells a verifier that
 * could not fetch the issuer's keys (timeout, 5xx, 429) from a token that
 * failed. `isKeyFetchError()` in `@hellocoop/httpsig` tests for one.
 */
export class AAuthTokenError extends Error {
  constructor(public code: string, message: string, options?: { cause?: unknown }) {
    super(message, options)
    this.name = 'AAuthTokenError'
  }
}

/** Error raised by R3 document publication, fetch authorization, and per-call
 *  proposal verification. */
export class R3Error extends Error {
  constructor(public code: string, message: string) {
    super(message)
    this.name = 'R3Error'
  }
}
