// What the client needs to know about a resource, and the shapes it reads off
// one. A host keeps richer records (@aauth/proxy's L1Entry adds the name,
// description, picked vocabularies and cache fields); any object with these
// fields will do.

import type { KnownAccessMode } from './access-mode.js'

/**
 * `access_mode` as it arrives from a resource's well-known document.
 *
 * Not a closed union: the value set is an IANA registry (protocol §AAuth Access
 * Mode Value Registry), so an agent must carry unrecognized values intact rather
 * than reject them. `KnownAccessMode` names the ones this build can plan against;
 * anything else is treated as undeclared (see access-mode.ts).
 */
export type AccessMode = KnownAccessMode | (string & {})

/**
 * One declared upstream scope on a resource's `connection` object. Raw
 * upstream vocabulary, not a profile layer: `default: true` marks what a bare
 * connect requests; the description is agent-facing English.
 */
export interface ConnectionScope {
  scope: string
  default?: boolean
  description?: string
}

/**
 * The `connection` object from a resource's well-known. Its PRESENCE is the
 * capability signal: this resource fronts an upstream the person must link.
 * `account_description` present ⟺ the agent MUST name an account at connect.
 */
export interface ConnectionMetadata {
  endpoint: string
  upstream_name?: string
  scopes?: ConnectionScope[]
  account_description?: string
}

/**
 * One row of `GET {authorization_endpoint}` (`accounts[]`, its `scope` split)
 * or of the older `GET {connection.endpoint}` — what the resource believes it
 * holds.
 */
export interface ConnectionRow {
  account: string
  account_label?: string
  scopes: string[]
  connected_at?: string
  status?: string
}

/** A resource, as the client calls it. */
export interface AAuthResource {
  /** Canonical host: the identifier a caller names the resource by. */
  resource: string
  /** `https://{host}` (or `http://` for local): where requests go. */
  origin: string
  /** The resource's issuer URL, from its well-known. Tokens are keyed on it. */
  issuer: string
  authorization_endpoint?: string
  interaction_endpoint?: string
  /** The whole `connection` object, when the resource publishes one. */
  connection?: ConnectionMetadata
  /**
   * The resource's top-level `account_description` (account authorization,
   * 2026-12-14): accounts are nameable and an authorization request MUST name
   * one. Same value as `connection.account_description`, which older resources
   * publish alone (`accountDescriptionOf` reads either).
   */
  account_description?: string
  /** The connections last listed for the person, when the host keeps them. */
  connections?: ConnectionRow[]
}

/**
 * What a connect must name: the resource's `account_description`, top-level or
 * on its `connection` object. Undefined for a resource whose accounts are opaque
 * (the person picks one in the upstream's own UI).
 */
export function accountDescriptionOf(entry: Pick<AAuthResource, 'account_description' | 'connection'>): string | undefined {
  return entry.account_description ?? entry.connection?.account_description
}

/** An operation's own access annotations (R3 -02 §Applying Annotations). */
export interface OperationAnnotations {
  /** The operation's own access mode, when it carries one. Never `session-token`. */
  access_mode?: string
  /** true when invoking this operation draws down a budget. */
  budget?: boolean
}

export type OperationKind = 'sync.request' | 'async.send' | 'async.receive'

/** One operation of a resource, as a vocabulary lists it (for a ScopePolicy). */
export interface OperationSummary {
  opId: string
  kind: OperationKind
  summary?: string
  method?: string
  path?: string
  channel?: string
  tags?: string[]
  /** The operation's own annotations, when its vocabulary document carries them. */
  annotations?: OperationAnnotations
  /** The access mode that applies to this operation: its annotation, else the resource-wide one. */
  access_mode?: string
  /** true when invoking this operation draws down a budget. Omitted when false. */
  budget?: boolean
}
