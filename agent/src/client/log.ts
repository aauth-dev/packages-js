// Structured events from inside the client, for the host to record.
//
// The client is what obtains person and auth tokens from the Person Server and
// signs requests to resources. Nothing outside it can see that exchange, so it
// reports it through one optional sink (`AAuthClientConfig.log`). @aauth/proxy
// passes the same sink through and adds its MCP-side events (tool.call,
// resource.fetch, invoke.resume, mrtr.*).
//
// Events (fields are flat; a host maps them onto its own log shape):
//
//   aauth.call        — one per signed request the client makes: to the PS
//                       (token endpoints, polls) or the resource
//                       (authorization, the operation itself, connections).
//                       The @aauth/call-log record, whole: side 'caller',
//                       call_id (SHA-256 of the Signature header — the
//                       callee's own record carries the same one), from (the
//                       agent), to, to_role, agent, method, path, query,
//                       status, started_at, duration_ms, signed,
//                       request/response bodies up to 8 KB, response.params
//                       (AAuth-Requirement, Signature-Error, AAuth-Budget
//                       parsed), error, level, msg.
//   token.hit         — a held token presented instead of obtaining one (no
//                       PS round trip). kind (person | auth), resource, jti?
//   token.put         — a token kept as the one held for its key, replacing
//                       what the key held. kind, resource?, account? (boolean),
//                       mission? (boolean), reason (initial | grow | refresh |
//                       step-up | settled | connect), jti?, expires_in?,
//                       operations? (the identifiers it grants), budget? (amount)
//   token.drop        — a held token let go. kind, resource?, reason
//                       (refused | replaced | exhausted | resource_deleted |
//                       key_rotated), jti?, flushed? (the whole store, on a
//                       key rotation)
//   token.refresh_failed — refreshing a held person token failed; the held
//                       token is presented until it expires. kind, resource,
//                       outcome (result | interaction | pending), status?
//   scope.policy_error — the ScopePolicy threw; the call asked for only what it
//                       needs. resource, error

import { loggedHttpsigFetch, type CallLogHost, type HttpsigFetchLike } from '@aauth/call-log'
import { decodeJwtPayload } from './jwt.js'

export type ClientLogFields = Record<string, unknown>
export type ClientLog = (event: string, fields: ClientLogFields) => void

const originOf = (url: string): string | undefined => {
  try {
    return new URL(url).origin
  } catch {
    return undefined
  }
}

/**
 * A signed fetch for a request to `url` that writes its `aauth.call` record
 * to the sink. Without a sink it is `signedFetch` itself. `to_role` is `ps`
 * for the Person Server's origin and `resource` otherwise: the agent calls
 * nothing else (a registry is a resource).
 */
export function callLogged<F>(
  signedFetch: F,
  cfg: { log?: ClientLog; waitUntil?: (p: Promise<unknown>) => void; agentToken: string; psUrl: string },
  url: string,
): F {
  const log = cfg.log
  if (!log) return signedFetch
  let agent: string | undefined
  try {
    const sub = decodeJwtPayload(cfg.agentToken).sub
    if (typeof sub === 'string') agent = sub
  } catch {
    /* an unreadable agent token names no agent */
  }
  const host: CallLogHost = {
    origin: agent ?? 'agent',
    role: 'agent',
    log: (record) => log('aauth.call', record as unknown as ClientLogFields),
    defer: cfg.waitUntil,
  }
  const to_role = originOf(url) !== undefined && originOf(url) === originOf(cfg.psUrl) ? 'ps' : 'resource'
  return loggedHttpsigFetch(signedFetch as unknown as HttpsigFetchLike, host, { to_role, agent }) as unknown as F
}
