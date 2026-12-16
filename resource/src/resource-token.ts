import { TOKEN_TYP, DWK, SIGNING_ALG } from '@aauth/protocol'
import { AAuthTokenError } from './errors.js'
import { isServerIdentifier, nowSeconds, randomId } from './util.js'
import type { VerifiedPersonToken, VerifiedAuthToken } from './verify-token.js'

/**
 * Resource token minting (AAuth Protocol §Resource Token Structure).
 *
 * A resource MUST have verified a person token before it issues a resource
 * token, and MUST challenge with `requirement=person-token` when it has not.
 * Only a person server can act on a resource token, so one issued to an agent
 * that cannot name a person is one nobody can redeem — hence `personToken` is
 * required here rather than a loose set of claims.
 */

/** Default lifetime. The spec says SHOULD NOT exceed 5 minutes. */
export const DEFAULT_RESOURCE_TOKEN_LIFETIME = 300

/**
 * The claims a resource token copies out of the token the request carried —
 * the person token on the first challenge of a grant, or the auth token on a
 * step-up or per-call challenge (AAuth -11, issue #152).
 */
export interface PresentedTokenReference {
  /** The PS whose namespace `sub` belongs to: a person token's `iss`, an auth
   *  token's `ps`. Give either; `ps` wins when both are present. */
  ps?: string
  iss?: string
  /** `sub` of the presented token — directed, opaque, meaningful only with the PS. */
  sub: string
  /** `jti` of the presented token — binds this resource token to that one.
   *  Emitted as `presented_jti` (and its pre-rename alias `person_token_jti`). */
  jti: string
  /** Copied unchanged when present. A resource MUST NOT omit it. */
  mission_s256?: string
  tenant?: string
}

/** @deprecated pre-#152 name for {@link PresentedTokenReference}. */
export type PersonTokenReference = PresentedTokenReference

export type PresentedToken = VerifiedPersonToken | VerifiedAuthToken | PresentedTokenReference

/**
 * The account a resource token names. A plain string is the account id; the
 * object form adds a human-readable `label` (an email, a username, a workspace
 * name). Emitted as `{ id, label }` when a label is given, else as the plain
 * string id.
 */
export type ResourceTokenAccount = string | { id: string; label?: string }

export interface ResourceTokenOptions {
  /** `iss` — the resource's own server identifier. */
  resource: string
  /** `aud` — the PS in three-party access, the AS in four-party. */
  audience: string
  /** The token this resource verified on the request: the person token on the
   *  first challenge, or the auth token on a step-up / per-call challenge.
   *  `ps`, `sub`, `presented_jti`, `mission_s256` and `tenant` are copied from
   *  it, and the agent presents the same token to its PS as `presented_token`. */
  presentedToken?: PresentedToken
  /** @deprecated pre-#152 name for `presentedToken`. */
  personToken?: PresentedToken
  /** JWK thumbprint (RFC 7638) of the agent's current signing key. For a
   *  parent-mediated sub-agent authorization this is the sub-agent's key. */
  agentJkt: string
  /** Space-separated scope values. REQUIRED unless `connectionOnly` is set or
   *  `account` is given (an account authorization token, below): `scope`
   *  present means the PS will issue a scoped auth token, so pass the scopes
   *  the request needs. An R3-only resource that expresses everything through
   *  `r3_uri` still states a scope, because the claim is REQUIRED on a token
   *  that authorizes anything. */
  scope?: string
  /**
   * A connection-only resource token (the answer to `POST /connections`): it
   * carries `interaction_code` and NO `scope`, so the PS drives the resource's
   * interaction and terminates with `connection_established` instead of issuing
   * an auth token. Requires `interactionCode`; forbids `scope` and `r3`.
   *
   * The same shape is what an account-authorization request answers when the
   * account is not known yet (an opaque resource, no account named): only
   * `interaction_code`. The PS runs the interaction, and the resource's
   * callback carries a fresh account token naming the account the person
   * connected.
   */
  connectionOnly?: boolean
  /**
   * The account this token is about: a string id, or `{ id, label? }`. Emitted
   * as `{ id, label }` when a label is given, else as the plain string id.
   *
   * With a `scope`, it echoes the `account` parameter of the request that
   * produced the token. Without a `scope` (and without `connectionOnly`) it
   * makes an **account authorization** token: the agent asks the PS to let it
   * act for this account at this resource. Such a token carries no `scope` and
   * no R3 reference; `interactionCode` is optional on it — present when the
   * resource's own interaction must run first (account not connected, scopes
   * not held, re-auth needed).
   */
  account?: ResourceTokenAccount
  /** Overrides the `tenant` copied from the person token. */
  tenant?: string
  /**
   * The resource's own user-facing flow, needed before the PS can issue. Emitted
   * as the flat `interaction_code` claim; the PS composes the URL from the
   * resource's published `interaction_endpoint` (`{interaction_endpoint}?code=…`).
   * The nested `interaction: { url, code }` claim of 2.x is gone.
   */
  interactionCode?: string
  /** R3: both are REQUIRED together when either is present. */
  r3?: { uri: string; s256: string }
  /** Seconds. Default 300. */
  lifetime?: number
  /**
   * The mission's `expires_at`, in Unix seconds. When the person token carries
   * `mission_s256`, no token may outlive the mission — `exp` is clamped to it.
   */
  missionExpiresAt?: number
  /** JWT header `kid`. Include it; verifiers select the key by `kid`. */
  kid?: string
  /**
   * JWT header `alg`: the fully-specified identifier of the resource's
   * signing key, such as `ML-DSA-65`. Default `Ed25519` (`SIGNING_ALG`).
   */
  alg?: string
  /** Override "now", in seconds. For tests. */
  now?: number
}

/**
 * Caller-supplied signer. Decouples this package from any particular key
 * management — a Workers `crypto.subtle` key, a KMS, a service binding.
 *
 * The header is handed over complete: `{ alg: 'Ed25519', typ:
 * 'aa-resource+jwt', kid? }`. Sign it as given. `alg` is the fully-specified
 * RFC 9864 identifier; the polymorphic `EdDSA` MUST NOT be used.
 */
export type SignFn = (
  payload: Record<string, unknown>,
  header: Record<string, unknown>,
) => Promise<string>

/**
 * Clamp an expiry to a mission's `expires_at`.
 *
 * No token carrying `mission_s256` may outlive the mission it was issued
 * under. Applies to resource tokens here, and to anything else a resource
 * derives from a mission-scoped person token.
 */
export function clampToMission(exp: number, missionExpiresAt?: number): number {
  if (missionExpiresAt === undefined) return exp
  return Math.min(exp, missionExpiresAt)
}

function presentedRef(token: PresentedToken | undefined): Required<Pick<PresentedTokenReference, 'ps' | 'sub' | 'jti'>> & Pick<PresentedTokenReference, 'mission_s256' | 'tenant'> {
  if (!token || typeof token !== 'object') {
    throw new AAuthTokenError(
      'presented_token_required',
      'createResourceToken requires the person token or auth token this resource verified on the request',
    )
  }
  const t = token as PresentedTokenReference & { type?: string }
  // An auth token names the PS as `ps` (its `iss` may be an AS); a person
  // token's PS is its `iss`.
  const ps = t.ps ?? t.iss
  const { sub, jti } = t
  if (!ps || !sub || !jti) {
    throw new AAuthTokenError(
      'presented_token_required',
      'The presented token needs a PS (ps or iss), sub and jti — an auth token without a jti cannot be named by a resource token',
    )
  }
  const ref: Required<Pick<PresentedTokenReference, 'ps' | 'sub' | 'jti'>> & Pick<PresentedTokenReference, 'mission_s256' | 'tenant'> = { ps, sub, jti }
  if (t.mission_s256) ref.mission_s256 = t.mission_s256
  if (t.tenant) ref.tenant = t.tenant
  return ref
}

/** Validate and normalize `account` to its claim value: the `{ id, label }`
 *  object when a label is known, else the plain string id. */
function accountClaim(account: ResourceTokenAccount): string | { id: string; label: string } {
  if (typeof account === 'string') {
    if (!account) throw new AAuthTokenError('invalid_account', 'account must be a non-empty string')
    return account
  }
  if (!account || typeof account !== 'object' || typeof account.id !== 'string' || !account.id) {
    throw new AAuthTokenError('invalid_account', 'account must be a non-empty string or { id, label? } with a non-empty id')
  }
  const { id, label } = account
  if (label !== undefined && typeof label !== 'string') {
    throw new AAuthTokenError('invalid_account', 'account label must be a string')
  }
  return label ? { id, label } : id
}

/**
 * Mint a resource token (`typ: aa-resource+jwt`).
 *
 * The resource signs it and hands it to the agent in a
 * `requirement=auth-token` challenge; the agent forwards it to its PS (or the
 * resource's AS) to obtain an auth token.
 *
 * Three shapes:
 * - **scoped** — `scope` (and optionally `r3`, `account`, `interactionCode`);
 * - **account authorization** — `account` and no `scope`: no R3 reference,
 *   `interactionCode` optional;
 * - **connection-only** — `connectionOnly` with `interactionCode`, no `scope`.
 */
export async function createResourceToken(
  options: ResourceTokenOptions,
  sign: SignFn,
): Promise<string> {
  const {
    resource,
    audience,
    agentJkt,
    scope,
    connectionOnly = false,
    account,
    interactionCode,
    r3,
    lifetime = DEFAULT_RESOURCE_TOKEN_LIFETIME,
    missionExpiresAt,
    kid,
    alg = SIGNING_ALG,
  } = options

  if (!isServerIdentifier(resource)) {
    throw new AAuthTokenError(
      'invalid_resource_identifier',
      `Resource token iss must be a valid HTTPS server identifier, got: ${resource}`,
    )
  }
  if (!isServerIdentifier(audience)) {
    throw new AAuthTokenError(
      'invalid_audience',
      `Resource token aud must be a valid HTTPS server identifier, got: ${audience}`,
    )
  }
  if (typeof agentJkt !== 'string' || !agentJkt) {
    throw new AAuthTokenError('invalid_agent_jkt', 'agentJkt is REQUIRED')
  }
  const accountValue = account !== undefined ? accountClaim(account) : undefined
  if (connectionOnly) {
    if (scope !== undefined) {
      throw new AAuthTokenError(
        'invalid_scope',
        'A connection-only resource token carries no scope — scope present means the PS will issue an auth token',
      )
    }
    if (typeof interactionCode !== 'string' || !interactionCode) {
      throw new AAuthTokenError(
        'interaction_code_required',
        'A connection-only resource token needs an interactionCode — it exists only to drive the resource interaction',
      )
    }
    if (r3) {
      throw new AAuthTokenError(
        'invalid_r3_reference',
        'A connection-only resource token authorizes no operations and carries no R3 reference',
      )
    }
  } else if (scope === undefined && account !== undefined) {
    // Account authorization: the PS classifies a token with `account` and no
    // `scope` (and no R3) as a request to act for that account.
    if (r3) {
      throw new AAuthTokenError(
        'invalid_r3_reference',
        'An account authorization resource token carries no R3 reference — R3 needs a scope',
      )
    }
  } else if (typeof scope !== 'string' || !scope) {
    throw new AAuthTokenError(
      'invalid_scope',
      'scope is a REQUIRED resource token claim unless the token is connection-only or names an account',
    )
  }
  if (interactionCode !== undefined && (typeof interactionCode !== 'string' || !interactionCode)) {
    throw new AAuthTokenError('invalid_interaction_code', 'interactionCode must be a non-empty string')
  }
  if (r3 && (!r3.uri || !r3.s256)) {
    throw new AAuthTokenError(
      'invalid_r3_reference',
      'r3_uri and r3_s256 are REQUIRED together — a resource including R3 information MUST include both',
    )
  }

  const person = presentedRef(options.presentedToken ?? options.personToken)

  const now = options.now ?? nowSeconds()
  const exp = clampToMission(now + lifetime, missionExpiresAt)
  if (exp <= now) {
    throw new AAuthTokenError(
      'mission_expired',
      'The mission expires_at is in the past — no token may outlive the mission',
    )
  }

  const payload: Record<string, unknown> = {
    iss: resource,
    dwk: DWK.resource,
    aud: audience,
    jti: randomId(),
    ps: person.ps,
    sub: person.sub,
    // `presented_jti` is the -11 name (spec issue #95); `person_token_jti` is
    // its pre-rename alias, emitted alongside until every PS reads the new
    // name. Same value: the jti of the token this resource verified on the
    // request — the person token, or on a step-up the auth token (#152).
    presented_jti: person.jti,
    person_token_jti: person.jti, // deprecated alias of presented_jti
    agent_jkt: agentJkt,
    iat: now,
    exp,
  }

  // Absent on a connection-only token: the PS reads "no scope" as "issue
  // nothing, terminate with connection_established".
  if (scope !== undefined) payload.scope = scope

  if (accountValue !== undefined) payload.account = accountValue

  // REQUIRED when the person token carried one, copied unchanged. A resource
  // MUST NOT omit it: the PS resolves the person token by `presented_jti`
  // and compares, so dropping it is detected as mission stripping.
  if (person.mission_s256) payload.mission_s256 = person.mission_s256

  const tenant = options.tenant ?? person.tenant
  if (tenant) payload.tenant = tenant

  if (interactionCode !== undefined) payload.interaction_code = interactionCode

  if (r3) {
    payload.r3_uri = r3.uri
    payload.r3_s256 = r3.s256
  }

  if (typeof alg !== 'string' || alg.length === 0 || alg === 'EdDSA' || alg === 'none' || alg.startsWith('HS')) {
    throw new AAuthTokenError(
      'invalid_signing_alg',
      `Resource token alg must be a fully-specified asymmetric identifier, got: ${alg}`,
    )
  }

  const header: Record<string, unknown> = {
    alg,
    typ: TOKEN_TYP.resource,
  }
  if (kid) header.kid = kid

  return sign(payload, header)
}
