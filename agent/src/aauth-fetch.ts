// createAAuthFetch: a fetch that speaks AAuth, built on the AAuth client
// (./client/) — the agent side @aauth/proxy runs: person, auth and session
// tokens held per resource, account and mission; authorize-first at a
// resource's authorization endpoint; account authorization; per-call
// proposals; budgets; and the requirement loop.
//
// The client is non-blocking: an interaction, or a PS still reaching the
// person, comes back for the caller to surface. A fetch is one blocking call,
// so this waits — the interaction goes to `onInteraction`, the pending URL is
// polled until it settles or `maxPollDuration` runs out, and the call is made
// again with what the pending delivered.
//
// What the client plans the opening credential from:
//   - an operation in a vocabulary the resource publishes (`r3_vocabularies`
//     in /.well-known/aauth-resource.json): OpenAPI by method and path, MCP by
//     the `tools/call` tool name. Its access mode is the operation's
//     `x-aauth-access-mode`, else the resource's `access_mode`.
//   - otherwise the request is undeclared. It opens with what this fetch
//     already holds for the resource — an auth token, a person token, a
//     session token — or the agent token, and follows AAuth-Requirement.

import { fetch as httpsigFetch } from '@hellocoop/httpsig'
import { buildCapabilitiesHeader, parseRequirementHeader, TOKEN_TYP } from '@aauth/protocol'
import type { Capability } from '@aauth/protocol'
import { adoptSettled, invokeOperation, makeAgentPoll, pollUntilDone, safeBody } from './client/client.js'
import type { AAuthClientConfig, AgentSigningKey, InvokeResult, PlannedOperation, PSMetadata } from './client/client.js'
import { agentTokenPs, decodeJwtHeader } from './client/jwt.js'
import type { AAuthResource, ConnectionMetadata } from './client/resource.js'
import { createMemoryTokenStore, grantsOperation, isLive } from './client/tokens.js'
import type { TokenKey, TokenRecord, TokenStore } from './client/tokens.js'
import type { PersonServerMetadata } from './token-exchange.js'
import { captureSentFromHttpsig, decodeJwtPayloadSafe, peekResponseBody, summarizeResponseHeaders } from './log-helpers.js'
import type { FetchLike, GetKeyMaterial, OnEvent } from './types.js'

export interface AAuthFetchOptions {
  /**
   * The agent's key and agent token. Called once per request; a new agent
   * token (a new key) drops every token held for the old one.
   */
  getKeyMaterial: GetKeyMaterial
  /**
   * The agent's person server — the `ps` claim of its agent token. Defaults to
   * that claim. Person tokens and auth tokens both come from here.
   */
  personServerUrl?: string
  /** Cached PS metadata; when provided, the /.well-known fetch is skipped. */
  personServerMetadata?: PersonServerMetadata
  /** Called with freshly-fetched metadata so the caller can persist it. */
  onMetadata?: (metadata: PersonServerMetadata) => void
  /** Called with each auth token the PS issues, so the caller can surface it
   * as a reusable credential (e.g. `fetch --emit`). */
  onAuthToken?: (authToken: string, expiresIn: number) => void
  /** Called with each person token obtained for a resource. */
  onPersonToken?: (personToken: string, resource: string) => void
  /** Called with each session token (AAuth-Access) a resource returns,
   * including replacements, so the caller can surface it for reuse. */
  onOpaqueToken?: (opaqueToken: string) => void
  /** Seed a session token (AAuth-Access) to present at the first resource
   * called — the reuse counterpart of `onOpaqueToken`. */
  opaqueToken?: string
  /** Put the interaction in front of the person: `{url}?code={code}`. */
  onInteraction?: (url: string, code: string) => void | Promise<void>
  onEvent?: OnEvent
  justification?: string
  loginHint?: string
  tenant?: string
  domainHint?: string
  /**
   * Sent to the PS in the token request bodies (default `['interaction']`),
   * and as `AAuth-Capabilities` on resource requests when non-empty. `[]`
   * tells the PS this agent cannot put a URL in front of anyone.
   */
  capabilities?: Capability[]
  /**
   * The mission the agent is operating under — the base64url SHA-256 of the
   * approved mission blob. Sent on person token requests; the PS stamps it
   * into the person token and the chain carries it from there.
   */
  missionS256?: string
  prompt?: string
  /**
   * Which of the person's connected upstream accounts the call is for (the
   * AAuth `account` extension), at a resource that takes account
   * authorization or binds an account into its auth tokens.
   */
  account?: string
  /** Seconds to wait for each interaction or pending to settle (default 900). */
  maxPollDuration?: number
  /** Where held tokens live. Defaults to memory, for the life of this fetch. */
  tokens?: TokenStore
}

/**
 * The flow stopped short of the resource's answer: the PS refused a token,
 * the resource's authorization endpoint refused, or the requirement loop gave
 * up. `status` and `body` are what the refusing party said (status 0 when no
 * request was made).
 */
export class AAuthFetchError extends Error {
  constructor(
    readonly status: number,
    readonly body: unknown,
  ) {
    super(describeFailure(status, body))
    this.name = 'AAuthFetchError'
  }
}

function describeFailure(status: number, body: unknown): string {
  const b = body && typeof body === 'object' ? (body as Record<string, unknown>) : undefined
  const error = typeof b?.error === 'string' ? b.error : undefined
  const nested = b?.detail && typeof b.detail === 'object' ? (b.detail as Record<string, unknown>) : undefined
  const text = [b?.detail, b?.error_description, nested?.detail, nested?.error_description, nested?.error].find(
    (v): v is string => typeof v === 'string' && v.length > 0,
  )
  const what = error ? (text ? `${error}: ${text}` : error) : (text ?? (typeof body === 'string' && body ? body : undefined))
  return `AAuth flow failed${status ? ` (${status})` : ''}${what ? `: ${what}` : ''}`
}

const OPENAPI_VOCABULARY = 'urn:aauth:vocabulary:openapi'
const MCP_VOCABULARY = 'urn:aauth:vocabulary:mcp'
const DEFAULT_MAX_POLL_SECONDS = 900
/** Invocations per fetch: every interaction or pending waited out costs one. */
const MAX_INVOCATIONS = 6

/** What a resource's /.well-known/aauth-resource.json says, as far as a fetch needs it. */
interface ResourceMetadata {
  issuer?: string
  access_mode?: string
  authorization_endpoint?: string
  interaction_endpoint?: string
  connection?: ConnectionMetadata
  account_description?: string
  r3_vocabularies?: Record<string, string>
}

interface Discovered {
  l1: AAuthResource
  /** The resource-wide `access_mode`, when it declared one. */
  accessMode?: string
  vocabularies: Record<string, string>
}

/** The operation a request is, in a vocabulary the resource publishes. */
interface Routed {
  vocabulary: string
  operationId: string
  accessMode?: string
}

const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)

/**
 * Create a fetch that handles the AAuth flow for whatever it calls. Every
 * request is signed; the response is the resource's own, unread, with its
 * status and headers. When the flow cannot reach the resource's answer the
 * returned promise rejects with an {@link AAuthFetchError}.
 */
export function createAAuthFetch(options: AAuthFetchOptions): FetchLike {
  const { onEvent } = options
  const maxPollMs = (options.maxPollDuration ?? DEFAULT_MAX_POLL_SECONDS) * 1000
  const backing = options.tokens ?? createMemoryTokenStore()
  const tokens = observedStore(backing, options)
  const resources = new Map<string, Promise<Discovered>>()
  const vocabularyDocs = new Map<string, Promise<unknown>>()
  const seededSessions = new Set<string>()
  let psMeta: PSMetadata | undefined = options.personServerMetadata
  let cachedNoted = false
  let cfg: AAuthClientConfig | undefined

  const resolvePS = async (psUrl: string): Promise<PSMetadata> => {
    if (psMeta) {
      if (options.personServerMetadata && !cachedNoted) {
        cachedNoted = true
        onEvent?.({ step: 'ps_metadata_cached', phase: 'info' })
      }
      return psMeta
    }
    const url = `${psUrl.replace(/\/$/, '')}/.well-known/aauth-person.json`
    onEvent?.({ step: 'ps_metadata_request', phase: 'start', url, method: 'GET' })
    const res = await fetch(url, { headers: { accept: 'application/json' } })
    await emitDone(onEvent, 'ps_metadata_request', res)
    if (!res.ok) throw new AAuthFetchError(res.status, await safeBody(res))
    const meta = (await res.json()) as PSMetadata
    if (typeof meta?.auth_token_endpoint !== 'string') {
      throw new AAuthFetchError(res.status, { error: 'invalid_metadata', detail: `${url} names no auth_token_endpoint` })
    }
    psMeta = meta
    options.onMetadata?.(meta as PersonServerMetadata)
    return meta
  }

  const configFor = async (getKeyMaterial: GetKeyMaterial): Promise<AAuthClientConfig> => {
    const km = await getKeyMaterial()
    if (km.signatureKey.type === 'hwk') {
      throw new TypeError('createAAuthFetch needs an agent token: getKeyMaterial must return signatureKey type jwt or jkt-jwt')
    }
    const agentToken = km.signatureKey.jwt
    if (cfg && cfg.agentToken === agentToken && cfg.agentPrivateJwk === km.signingKey) return cfg
    const psUrl = options.personServerUrl ?? agentTokenPs(agentToken) ?? ''
    const psHints = {
      ...(options.loginHint !== undefined ? { login_hint: options.loginHint } : {}),
      ...(options.domainHint !== undefined ? { domain_hint: options.domainHint } : {}),
      ...(options.tenant !== undefined ? { tenant: options.tenant } : {}),
      ...(options.justification !== undefined ? { justification: options.justification } : {}),
      ...(options.prompt !== undefined ? { prompt: options.prompt } : {}),
      ...(options.capabilities !== undefined ? { capabilities: options.capabilities } : {}),
    }
    const next: AAuthClientConfig = {
      psUrl,
      agentPrivateJwk: km.signingKey as AgentSigningKey,
      agentToken,
      ...(options.missionS256 ? { missionS256: options.missionS256 } : {}),
      psHints,
      tokens,
      psMetadata: resolvePS,
      onAuthToken: (token) => {
        const exp = decodeJwtPayloadSafe(token)?.exp
        const expiresIn = typeof exp === 'number' ? Math.max(0, exp - Math.floor(Date.now() / 1000)) : 0
        onEvent?.({ step: 'auth_token_received', phase: 'info', expiresIn, authToken: decodeJwtPayloadSafe(token) })
        options.onAuthToken?.(token, expiresIn)
      },
      ...(onEvent ? { httpsigFetch: narrated(onEvent, () => cfg, resources) } : {}),
    }
    cfg = next
    return next
  }

  const discover = (origin: string): Promise<Discovered> => {
    let found = resources.get(origin)
    if (!found) {
      found = discoverResource(origin, onEvent)
      resources.set(origin, found)
    }
    return found
  }

  const vocabularyDoc = (url: string): Promise<unknown> => {
    let doc = vocabularyDocs.get(url)
    if (!doc) {
      doc = loadVocabularyDoc(url, onEvent)
      vocabularyDocs.set(url, doc)
    }
    return doc
  }

  return async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input.toString())
    const c = await configFor(options.getKeyMaterial)
    const { l1, accessMode: resourceMode, vocabularies } = await discover(url.origin)
    const hasPS = agentTokenPs(c.agentToken) !== undefined

    if (options.opaqueToken && !seededSessions.has(l1.issuer)) {
      // A session token the caller already holds: presented on the first call
      // (as if this fetch had been handed it), replaced by any the resource
      // returns. Not reported back through onOpaqueToken.
      seededSessions.add(l1.issuer)
      const key: TokenKey = { kind: 'session', resource: l1.issuer }
      if (!(await backing.get(key))) {
        await backing.put({ ...key, value: options.opaqueToken, obtained_at: Math.floor(Date.now() / 1000) })
      }
    }

    const method = (init?.method ?? 'GET').toUpperCase()
    const headers = requestHeaders(init?.headers, options.capabilities)
    const body = requestBody(init?.body, headers)

    const routed = await route(vocabularies, vocabularyDoc, url, method, body, l1, resourceMode)
    const vocabulary = routed?.vocabulary ?? ''
    const operationId = routed?.operationId ?? `${method} ${url.pathname}`
    const entryFor = (id: string): Record<string, string> => (vocabulary === MCP_VOCABULARY ? { tool: id } : { operationId: id })

    let accessMode = routed?.accessMode
    let target = l1
    if (accessMode === undefined) {
      // Undeclared: open with what is held. The authorization endpoint is for
      // declared operations; an undeclared call never declares one there.
      accessMode = await heldMode(tokens, l1, { hasPS, vocabulary, entry: entryFor(operationId), missionS256: options.missionS256, account: options.account })
      if (!l1.connection && l1.authorization_endpoint) {
        target = { ...l1 }
        delete target.authorization_endpoint
      }
    }

    const op: PlannedOperation = {
      operationId,
      vocabulary,
      method,
      path: url.pathname,
      ...(url.search.length > 1 ? { query: url.search.slice(1) } : {}),
      headers,
      ...(body !== undefined ? { body } : {}),
      ...(accessMode !== undefined ? { accessMode } : {}),
      entryFor,
      ...(init?.signal ? { signal: init.signal } : {}),
    }

    return complete(c, target, op, {
      ...(options.account ? { account: options.account } : {}),
      maxPollMs,
      onInteraction: options.onInteraction,
      onEvent,
      resolvePS: () => resolvePS(c.psUrl),
    })
  }
}

/**
 * Drive one call to the resource's response: wait out each interaction and
 * pending, keep what it delivered, and call again.
 */
async function complete(
  cfg: AAuthClientConfig,
  l1: AAuthResource,
  op: PlannedOperation,
  opts: {
    account?: string
    maxPollMs: number
    onInteraction?: (url: string, code: string) => void | Promise<void>
    onEvent?: OnEvent
    resolvePS: () => Promise<PSMetadata>
  },
): Promise<Response> {
  const agentPoll = makeAgentPoll(cfg)
  let authToken: string | undefined
  let sessionToken: string | undefined
  for (let round = 0; round < MAX_INVOCATIONS; round++) {
    const result: InvokeResult = await invokeOperation(cfg, l1, op, {
      raw: true,
      ...(opts.account ? { account: opts.account } : {}),
      ...(authToken ? { authToken } : {}),
      ...(sessionToken ? { sessionToken } : {}),
    })
    authToken = undefined
    sessionToken = undefined
    if (result.kind === 'result') {
      if (result.response) return result.response
      throw new AAuthFetchError(result.status, result.body)
    }
    if (result.kind === 'skipped') {
      throw new AAuthFetchError(0, { error: 'access_mode_unsatisfiable', detail: result.reason })
    }

    let shown: string | undefined
    const surface = async (url: string, code: string): Promise<void> => {
      shown = code
      opts.onEvent?.({ step: 'interaction_required', phase: 'info', url, code })
      await opts.onInteraction?.(url, code)
    }
    const pollUrl = result.kind === 'interaction' ? result.interaction.pollUrl : result.pollUrl
    const poll = (result.kind === 'interaction' && result.poll) || agentPoll
    if (result.kind === 'interaction') await surface(result.interaction.url, result.interaction.code)

    // Poll until the pending settles. A PS that falls back from reaching the
    // person itself to an interaction advertises a code on the poll: surface it
    // and keep polling the same pending.
    const deadline = Date.now() + opts.maxPollMs
    let res: Response
    for (;;) {
      res = await pollUntilDone(poll, pollUrl, Math.max(0, deadline - Date.now()), undefined, (r) => advertisedCode(r) !== undefined && advertisedCode(r) !== shown)
      const code = res.status === 202 ? advertisedCode(res) : undefined
      if (code === undefined || code === shown || Date.now() >= deadline) break
      const url = advertisedUrl(res) ?? (await opts.resolvePS().catch(() => undefined))?.interaction_endpoint
      if (!url) break
      await surface(url, code)
    }
    if (res.status === 202) {
      throw new AAuthFetchError(202, {
        error: 'timeout',
        detail: `nothing settled at ${pollUrl} within ${Math.round(opts.maxPollMs / 1000)}s`,
      })
    }
    const settledBody = await safeBody(res)
    if (!res.ok) {
      opts.onEvent?.({ step: 'consent_resolved', phase: 'info', status: res.status })
      throw new AAuthFetchError(res.status, settledBody)
    }
    const access = res.headers.get('aauth-access') ?? undefined
    const adopted = await adoptSettled(cfg, l1, { body: settledBody, ...(access ? { access } : {}) })
    authToken = adopted.authToken
    sessionToken = access
  }
  throw new AAuthFetchError(0, { error: 'interaction_loop', detail: `still waiting on the person after ${MAX_INVOCATIONS} rounds` })
}

function parsedRequirement(res: Response): { requirement?: string; code?: string; url?: string } | undefined {
  const header = res.headers.get('aauth-requirement')
  if (!header) return undefined
  try {
    return parseRequirementHeader(header) as { requirement?: string; code?: string; url?: string }
  } catch {
    return undefined
  }
}

function advertisedCode(res: Response): string | undefined {
  const r = parsedRequirement(res)
  return r?.requirement === 'interaction' && r.code ? r.code : undefined
}

function advertisedUrl(res: Response): string | undefined {
  const r = parsedRequirement(res)
  return r?.requirement === 'interaction' && r.url ? r.url : undefined
}

/**
 * The opening access mode for an undeclared call: what is held for the
 * resource. A held auth token is presented when it grants the call (one with
 * no R3 grant is presented and the resource decides); a held person token
 * next; a session token last. Nothing held: undefined, the agent token.
 */
async function heldMode(
  tokens: TokenStore,
  l1: AAuthResource,
  r: { hasPS: boolean; vocabulary: string; entry: Record<string, string>; missionS256?: string; account?: string },
): Promise<string | undefined> {
  const live = (rec: TokenRecord | undefined): rec is TokenRecord => rec !== undefined && isLive(rec)
  const mission = r.missionS256 ? { mission_s256: r.missionS256 } : {}
  if (r.hasPS && !l1.connection) {
    const auth = await tokens.get({ kind: 'auth', resource: l1.issuer, ...(r.account ? { account: r.account } : {}), ...mission })
    if (live(auth) && grantsOperation(auth, r.vocabulary, r.entry)) return 'auth-token'
    if (live(await tokens.get({ kind: 'person', resource: l1.issuer, ...mission }))) return 'person-token'
  }
  if (live(await tokens.get({ kind: 'session', resource: l1.issuer }))) return 'session-token'
  return undefined
}

// ── The request ──

function requestHeaders(init: HeadersInit | undefined, capabilities: Capability[] | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  new Headers(init).forEach((value, key) => {
    out[key] = value
  })
  if (capabilities?.length && out['aauth-capabilities'] === undefined) {
    out['aauth-capabilities'] = buildCapabilitiesHeader(capabilities)
  }
  return out
}

function requestBody(body: RequestInit['body'] | undefined, headers: Record<string, string>): string | undefined {
  if (body === undefined || body === null) return undefined
  if (typeof body === 'string') return body
  if (body instanceof URLSearchParams) {
    headers['content-type'] ??= 'application/x-www-form-urlencoded;charset=UTF-8'
    return body.toString()
  }
  // A per-call retry presents exactly the body the proposal was approved for,
  // and the content digest covers it: the body has to be a string to be sent
  // more than once.
  throw new TypeError('createAAuthFetch sends string or URLSearchParams bodies')
}

// ── Discovery ──

async function discoverResource(origin: string, onEvent: OnEvent | undefined): Promise<Discovered> {
  const bare: Discovered = { l1: { resource: new URL(origin).host, origin, issuer: origin }, vocabularies: {} }
  const url = `${origin}/.well-known/aauth-resource.json`
  let meta: ResourceMetadata
  try {
    onEvent?.({ step: 'resource_metadata_request', phase: 'start', url, method: 'GET' })
    const res = await fetch(url, { redirect: 'manual', headers: { accept: 'application/json' } })
    await emitDone(onEvent, 'resource_metadata_request', res)
    if (!res.ok) return bare
    meta = (await res.json()) as ResourceMetadata
  } catch {
    // No metadata (or none readable): the requirement loop still works.
    return bare
  }
  if (!isRecord(meta) || typeof meta.issuer !== 'string' || meta.issuer.replace(/\/+$/, '') !== origin) return bare
  const l1: AAuthResource = {
    resource: new URL(origin).host,
    origin,
    issuer: origin,
    ...(typeof meta.authorization_endpoint === 'string' ? { authorization_endpoint: meta.authorization_endpoint } : {}),
    ...(typeof meta.interaction_endpoint === 'string' ? { interaction_endpoint: meta.interaction_endpoint } : {}),
    ...(isRecord(meta.connection) && typeof meta.connection.endpoint === 'string' ? { connection: meta.connection as unknown as ConnectionMetadata } : {}),
    ...(typeof meta.account_description === 'string' && meta.account_description ? { account_description: meta.account_description } : {}),
  }
  const vocabularies: Record<string, string> = {}
  if (isRecord(meta.r3_vocabularies)) {
    for (const [uri, doc] of Object.entries(meta.r3_vocabularies)) {
      if (typeof doc === 'string' && doc) vocabularies[uri] = new URL(doc, origin).toString()
    }
  }
  return { l1, ...(typeof meta.access_mode === 'string' ? { accessMode: meta.access_mode } : {}), vocabularies }
}

async function loadVocabularyDoc(url: string, onEvent: OnEvent | undefined): Promise<unknown> {
  try {
    onEvent?.({ step: 'vocabulary_request', phase: 'start', url, method: 'GET' })
    const res = await fetch(url, { headers: { accept: 'application/json' } })
    await emitDone(onEvent, 'vocabulary_request', res)
    return res.ok ? await res.json() : undefined
  } catch {
    return undefined
  }
}

/** Which operation the request is, in a vocabulary the resource publishes. */
async function route(
  vocabularies: Record<string, string>,
  load: (url: string) => Promise<unknown>,
  url: URL,
  method: string,
  body: string | undefined,
  l1: AAuthResource,
  resourceMode: string | undefined,
): Promise<Routed | undefined> {
  const mcp = vocabularies[MCP_VOCABULARY]
  if (mcp && method === 'POST' && sameEndpoint(mcp, url)) {
    const tool = toolCalled(body)
    // Tool annotations arrive in tools/list, which this fetch does not read:
    // the resource-wide access_mode applies.
    if (tool) return { vocabulary: MCP_VOCABULARY, operationId: tool, ...(resourceMode !== undefined ? { accessMode: resourceMode } : {}) }
    return undefined
  }
  const openapi = vocabularies[OPENAPI_VOCABULARY]
  if (openapi) {
    const found = routeOpenAPI(await load(openapi), method, url)
    if (found) {
      // @aauth/proxy's rule: an operation's own annotation, else the
      // resource's access_mode, else auth-token where the resource publishes
      // an authorization endpoint (the only thing one is for).
      const accessMode = found.accessMode ?? resourceMode ?? (l1.authorization_endpoint ? 'auth-token' : undefined)
      return { vocabulary: OPENAPI_VOCABULARY, operationId: found.operationId, ...(accessMode !== undefined ? { accessMode } : {}) }
    }
  }
  return undefined
}

function sameEndpoint(doc: string, url: URL): boolean {
  try {
    const d = new URL(doc)
    return d.origin === url.origin && d.pathname.replace(/\/+$/, '') === url.pathname.replace(/\/+$/, '')
  } catch {
    return false
  }
}

function toolCalled(body: string | undefined): string | undefined {
  if (!body) return undefined
  try {
    const msg = JSON.parse(body) as { method?: unknown; params?: { name?: unknown } }
    return msg.method === 'tools/call' && typeof msg.params?.name === 'string' ? msg.params.name : undefined
  } catch {
    return undefined
  }
}

const HTTP_METHODS = new Set(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'])

/**
 * The OpenAPI operation for a method and path: the literal match when there
 * is one, else the template with the fewest parameters. Paths are relative
 * to the first server's path when it names one on this origin.
 */
export function routeOpenAPI(doc: unknown, method: string, url: URL): { operationId: string; accessMode?: string } | undefined {
  if (!isRecord(doc) || !isRecord(doc.paths)) return undefined
  const m = method.toLowerCase()
  if (!HTTP_METHODS.has(m)) return undefined
  let path = url.pathname
  const base = serverBasePath(doc, url.origin)
  if (base) {
    if (path !== base && !path.startsWith(`${base}/`)) return undefined
    path = path.slice(base.length) || '/'
  }
  let best: { operationId: string; accessMode?: string; params: number } | undefined
  for (const [template, item] of Object.entries(doc.paths)) {
    if (!isRecord(item)) continue
    const operation = item[m]
    if (!isRecord(operation) || typeof operation.operationId !== 'string') continue
    const params = matchTemplate(template, path)
    if (params === undefined || (best && best.params <= params)) continue
    const mode = operation['x-aauth-access-mode']
    best = { operationId: operation.operationId, ...(typeof mode === 'string' ? { accessMode: mode } : {}), params }
  }
  if (!best) return undefined
  return { operationId: best.operationId, ...(best.accessMode !== undefined ? { accessMode: best.accessMode } : {}) }
}

function serverBasePath(doc: Record<string, unknown>, origin: string): string {
  const servers = doc.servers
  const first = Array.isArray(servers) && isRecord(servers[0]) ? servers[0].url : undefined
  if (typeof first !== 'string' || first.includes('{')) return ''
  try {
    const u = new URL(first, origin)
    return u.origin === origin ? u.pathname.replace(/\/+$/, '') : ''
  } catch {
    return ''
  }
}

/** The number of template parameters when `path` matches `template`; undefined otherwise. */
function matchTemplate(template: string, path: string): number | undefined {
  const t = template.split('/')
  const p = path.split('/')
  if (t.length !== p.length) return undefined
  let params = 0
  for (let i = 0; i < t.length; i++) {
    if (!t[i].includes('{')) {
      if (t[i] !== p[i]) return undefined
      continue
    }
    const pattern = new RegExp(`^${t[i].split(/\{[^}]+\}/).map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[^/]+')}$`)
    let segment: string
    try {
      segment = decodeURIComponent(p[i])
    } catch {
      segment = p[i]
    }
    if (!pattern.test(p[i]) && !pattern.test(segment)) return undefined
    params += (t[i].match(/\{[^}]+\}/g) ?? []).length
  }
  return params
}

// ── Token callbacks ──

/** The store, reporting each person token and session token kept. */
function observedStore(store: TokenStore, options: AAuthFetchOptions): TokenStore {
  const { onPersonToken, onOpaqueToken, onEvent } = options
  if (!onPersonToken && !onOpaqueToken && !onEvent) return store
  return {
    ...store,
    get: (key) => store.get(key),
    update: (key, jti, patch) => store.update(key, jti, patch),
    drop: (key, jti) => store.drop(key, jti),
    list: () => store.list(),
    flush: () => store.flush(),
    ...(store.acquire ? { acquire: (key: TokenKey) => store.acquire!(key) } : {}),
    ...(store.release ? { release: (key: TokenKey, lease: string) => store.release!(key, lease) } : {}),
    put: async (rec) => {
      const before = await store.get(rec)
      await store.put(rec)
      if (before?.value === rec.value) return
      if (rec.kind === 'person' && rec.resource) {
        onEvent?.({
          step: 'person_token_received',
          phase: 'info',
          ...(rec.exp !== undefined ? { expiresIn: rec.exp - rec.obtained_at } : {}),
          personToken: decodeJwtPayloadSafe(rec.value),
        })
        onPersonToken?.(rec.value, rec.resource)
      }
      if (rec.kind === 'session') onOpaqueToken?.(rec.value)
    },
  }
}

// ── onEvent ──

async function emitDone(onEvent: OnEvent | undefined, step: string, res: Response): Promise<void> {
  if (!onEvent) return
  const body = await peekResponseBody(res)
  onEvent({
    step,
    phase: 'done',
    status: res.status,
    response: { headers: summarizeResponseHeaders(res.headers), ...(body !== undefined ? { body } : {}) },
  })
}

type HttpsigFetch = typeof httpsigFetch
type HttpsigOptions = Parameters<HttpsigFetch>[1]

/** The token typ a request presents in Signature-Key. */
function presented(options: HttpsigOptions): { typ?: string; jwt?: string } {
  const key = (options as { signatureKey?: { type?: string; jwt?: string } }).signatureKey
  if (!key?.jwt) return {}
  try {
    const typ = decodeJwtHeader(key.jwt).typ
    return { ...(typeof typ === 'string' ? { typ } : {}), jwt: key.jwt }
  } catch {
    return { jwt: key.jwt }
  }
}

function headerOf(options: HttpsigOptions, name: string): string | undefined {
  const h = (options as { headers?: Record<string, string> }).headers
  if (!h) return undefined
  for (const [k, v] of Object.entries(h)) if (k.toLowerCase() === name) return v
  return undefined
}

/**
 * The step a signed request narrates as, in the vocabulary @aauth/fetch
 * renders (`--explain`, `--debug`).
 */
function stepOf(url: string, options: HttpsigOptions, cfg: AAuthClientConfig | undefined, resources: Map<string, Promise<Discovered>>, authorizationEndpoints: Set<string>): string {
  const method = ((options as { method?: string }).method ?? 'GET').toUpperCase()
  // The client polls a pending with `Prefer: wait=`; nothing else it sends does.
  if (method === 'GET' && headerOf(options, 'prefer') !== undefined) return 'consent_poll'
  let origin: string | undefined
  try {
    origin = new URL(url).origin
  } catch {
    return 'signed_request'
  }
  let psOrigin: string | undefined
  try {
    psOrigin = cfg?.psUrl ? new URL(cfg.psUrl).origin : undefined
  } catch {
    psOrigin = undefined
  }
  if (origin === psOrigin) {
    const body = (options as { body?: unknown }).body
    return typeof body === 'string' && body.includes('"resource_token"') ? 'ps_token_request' : 'ps_person_token_request'
  }
  if (authorizationEndpoints.has(url.split('?')[0])) return method === 'POST' ? 'r3_authorize_request' : 'connections_request'
  if (!resources.has(origin)) return 'signed_request'
  const { typ } = presented(options)
  if (typ === TOKEN_TYP.person) return 'retry_with_person_token'
  if (typ === TOKEN_TYP.auth) return 'retry_with_auth_token'
  return 'signed_request'
}

/** httpsig's fetch, emitting a start and done event for every request it signs. */
function narrated(onEvent: OnEvent, cfg: () => AAuthClientConfig | undefined, resources: Map<string, Promise<Discovered>>): HttpsigFetch {
  const authorizationEndpoints = new Set<string>()
  const noteEndpoints = async () => {
    for (const d of resources.values()) {
      const { l1 } = await d.catch(() => ({ l1: undefined }))
      if (l1?.authorization_endpoint) authorizationEndpoints.add(l1.authorization_endpoint.split('?')[0])
      if (l1?.connection?.endpoint) authorizationEndpoints.add(l1.connection.endpoint.split('?')[0])
    }
  }
  const wrapped = async (input: Parameters<HttpsigFetch>[0], options: HttpsigOptions) => {
    const url = input.toString()
    await noteEndpoints()
    const step = stepOf(url, options, cfg(), resources, authorizationEndpoints)
    const method = ((options as { method?: string }).method ?? 'GET').toUpperCase()
    const { typ, jwt } = presented(options)
    const token = jwt ? decodeJwtPayloadSafe(jwt) : undefined
    const tokenField =
      typ === TOKEN_TYP.person ? { person_token: token } : typ === TOKEN_TYP.auth ? { auth_token: token } : { agent_token: token }
    onEvent({ step, phase: 'start', url, method, ...tokenField })
    const wantSent = (options as { returnSent?: boolean }).returnSent === true
    const out = (await httpsigFetch(input, { ...options, returnSent: true } as HttpsigOptions & { returnSent: true })) as unknown as {
      response: Response
      sent: Parameters<typeof captureSentFromHttpsig>[0]
    }
    const sent = captureSentFromHttpsig(out.sent)
    const body = await peekResponseBody(out.response)
    onEvent({
      step,
      phase: 'done',
      status: out.response.status,
      request_headers: sent.headers,
      ...(sent.body !== undefined ? { request_body: sent.body } : {}),
      response: { headers: summarizeResponseHeaders(out.response.headers), ...(body !== undefined ? { body } : {}) },
    })
    const requirement = parsedRequirement(out.response) as { requirement?: string; resourceToken?: string } | undefined
    if (requirement?.requirement && step !== 'ps_token_request' && step !== 'ps_person_token_request' && step !== 'consent_poll') {
      onEvent({
        step: 'challenge_received',
        phase: 'info',
        requirement: requirement.requirement,
        ...(requirement.resourceToken ? { resourceToken: decodeJwtPayloadSafe(requirement.resourceToken) } : {}),
      })
    }
    return wantSent ? out : out.response
  }
  return wrapped as unknown as HttpsigFetch
}
