# @aauth/agent

The agent-side AAuth protocol library. Signs HTTP requests, obtains person tokens, handles AAuth challenge-response flows, exchanges resource tokens for auth tokens at the person server, and polls 202 deferred responses.

Renamed from `@aauth/mcp-agent`: the package contains no MCP and never did. Its only runtime dependencies are [`@aauth/protocol`](../protocol) and `@hellocoop/httpsig`.

Part of [aauth-dev/packages-js](https://github.com/aauth-dev/packages-js). Protocol spec: [dickhardt/AAuth](https://github.com/dickhardt/AAuth).

## Install

```bash
npm install @aauth/agent
```

## Usage

### `createAAuthFetch(options): FetchLike`

A fetch that runs the AAuth flow for whatever it calls, built on [the AAuth client](#the-aauth-client) — the same agent side as `@aauth/proxy` (mcp.aauth.dev). It signs every request, and:

- holds person, auth and session tokens per resource, account and mission, and opens the next call with the one it holds;
- reads the resource's `/.well-known/aauth-resource.json`. When the request is an operation in a vocabulary the resource publishes (`r3_vocabularies`: OpenAPI by method and path, MCP by `tools/call` tool name), the operation's `x-aauth-access-mode` (else the resource's `access_mode`) decides the opening credential — authorize-first at the resource's `authorization_endpoint`, a person token, per-call proposals;
- at a resource that publishes `connection`, opens with the account token (account authorization; `account` names which connected account);
- follows `AAuth-Requirement` for everything else (`person-token`, `auth-token` step-ups and per-call proposals, `interaction`), and tracks `AAuth-Budget` on held tokens.

The client is non-blocking; this fetch is not. An interaction goes to `onInteraction`, and the pending URL is polled until it settles or `maxPollDuration` (default 900 s per wait) runs out; then the call is made again with what the pending delivered.

The response is the resource's own, unread, status and headers intact — a 401 that carries no requirement this agent can satisfy included. When the flow stops short of the resource's answer (the PS refuses, the authorization endpoint refuses, nothing settles in time) the promise rejects with `AAuthFetchError` (`status`, `body`: what the refusing party said).

```ts
import { createAAuthFetch, AAuthFetchError } from '@aauth/agent'

const fetch = createAAuthFetch({
  getKeyMaterial: async () => ({
    signingKey: privateKeyJwk,
    signatureKey: { type: 'jwt', jwt: agentToken },
  }),
  // Person server. Defaults to the agent token's `ps` claim.
  personServerUrl: 'https://ps.example',
  // Optional: the mission, as the base64url SHA-256 of the approved mission
  // blob. Sent on person token requests; it then flows person token →
  // resource token → auth token.
  missionS256: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
  onInteraction: (url, code) => {
    console.log(`Visit ${url}?code=${code}`)
  },
  // Optional hints for the person server
  justification: 'Read project files',
  loginHint: 'user@example.com',
  tenant: 'acme.com',
  domainHint: 'acme.com',
  // Optional: which connected upstream account, at an account-authorization resource
  account: 'user@example.com',
})

const response = await fetch('https://resource.example/api')
```

Other options: `personServerMetadata` / `onMetadata` (a cached `/.well-known/aauth-person.json`, and the hook to persist a fetched one), `capabilities` (to the PS in the token request bodies — default `['interaction']` — and as `AAuth-Capabilities` on resource requests when given), `prompt`, `onAuthToken(token, expiresIn)`, `onPersonToken(token, resource)`, `onOpaqueToken(sessionToken)` and `opaqueToken` (seed a session token), `onEvent` (the step-by-step event stream `@aauth/fetch --explain` renders), and `tokens` (a `TokenStore`; memory by default). Request bodies are strings or `URLSearchParams`: a per-call retry presents exactly the body the proposal was approved for.

There is no `AAuth-Mission` header in protocol -11 — it and its IANA registration were removed. A mission reaches a resource only inside a PS-issued token, as the `mission_s256` claim.

### `requestPersonToken(options): Promise<PersonTokenResult>`

Requests a person token from the PS's `person_token_endpoint`. A person token identifies the person the agent acts for to one resource. A resource MUST have verified one before it issues a resource token, and the agent MUST present one on every authorization endpoint request.

```ts
import { requestPersonToken } from '@aauth/agent'

const { personToken, expiresIn } = await requestPersonToken({
  signedFetch: psSignedFetch,          // createSignedFetch(..., { signBody: true })
  personServerUrl: 'https://ps.example',
  resource: 'https://resource.example',
  missionS256: '...',                  // optional
  subagentToken: '...',                // optional — parent requesting for a sub-agent
  onInteraction: (url, code) => { /* the PS may ask the person first */ },
})
```

The request is a signed POST presenting the agent token via `Signature-Key: sig=jwt;jwt="…"`, with body `{resource, mission_s256?, subagent_token?}`. A `202` with `requirement=interaction` is polled at its `Location` like any other deferred response. Call chaining: pass `upstreamToken` (the person or auth token an upstream agent presented to you) and the body carries `upstream_token` in place of `mission_s256`; the PS issues the token for `resource` without a consent card.

Present the token in place of the agent token:

```http
Signature-Key: sig=jwt;jwt="<person token>"
```

### `createSignedFetch(getKeyMaterial, options?): FetchLike`

Creates a fetch that signs requests with HTTP Message Signatures but does not handle AAuth challenges. Use this when you only need request signing.

```ts
import { createSignedFetch } from '@aauth/agent'

const signedFetch = createSignedFetch(async () => ({
  signingKey: privateKeyJwk,
  signatureKey: { type: 'hwk' }
}), {
  capabilities: ['interaction'],
})

// For PS and AS endpoints: a request carrying a body additionally signs
// `content-digest` and `content-type`.
const psSignedFetch = createSignedFetch(getKeyMaterial, { signBody: true })
```

Set `signBody` only for PS and AS endpoints. Resources declare what they need through `additional_signature_components` in their metadata, so a blanket body mandate toward a resource would be wrong.

### `exchangeToken(options): Promise<TokenExchangeResult>`

Exchanges a resource token for an auth token at the person server. Handles metadata discovery (`/.well-known/aauth-person.json`), 202 deferred responses, and interaction polling.

```ts
import { exchangeToken } from '@aauth/agent'

const { authToken, expiresIn } = await exchangeToken({
  signedFetch: psSignedFetch,
  authServerUrl: 'https://ps.example',
  resourceToken: '...',
  justification: 'Read project files',
})
```

`presentedToken` is REQUIRED (AAuth -11, issue #152): the token the agent presented to the resource that issued the resource token — the person token on the first challenge of a grant, or the auth token on a step-up or per-call challenge. The resource token's `presented_jti` names it; `exchangeToken` checks that binding before sending, and the PS verifies the token against the resource token (and, in four-party access, passes it to the AS). Its `exp` bounds the auth token issued. `createAAuthFetch` supplies it automatically: the person token it presented, or the cached auth token that drew a step-up challenge.

A `clock_skew` refusal (AAuth -11 §Expiry and the Refresh Margin) means the presented token's `iat` is further ahead of the server's clock than its window. A fresh token from the same issuer carries the same skew, so do not refresh: `TokenExchangeError.retryAfterSeconds`, computed from the server's `Date` header, says how long to wait before presenting the same token again. `createAAuthFetch` returns such a `401` from a resource unchanged and keeps its cached token.

The auth token request has no mission parameter — the mission reaches the PS inside the resource token, which copied it from the person token.

### `fetchAuthServerMetadata(options)` / `resolveAuthServerMetadata(options)`

Fetches and validates `/.well-known/aauth-person.json`. Both `auth_token_endpoint` (renamed from `token_endpoint` in -11) and `person_token_endpoint` (new in -11) are REQUIRED; a person server publishing neither cannot complete a flow, and the document is rejected. `resolveAuthServerMetadata` returns a caller-supplied cached copy when there is one.

### `pollDeferred(options): Promise<DeferredResult>`

Polls a 202 Location URL until a terminal response. Handles `Retry-After`, `Prefer: wait`, and interaction codes.

```ts
import { pollDeferred } from '@aauth/agent'

const { response, error } = await pollDeferred({
  signedFetch,
  locationUrl: 'https://ps.example/pending/abc123',
  interactionCode: 'ABCD1234',
  onInteraction: (url, code) => { /* show to user */ },
  maxPollDuration: 900, // seconds, default 900
})
```

## The AAuth client

The full agent side of the protocol, moved from `@aauth/proxy` (aauth-dev/proxy#40). It is the same code mcp.aauth.dev runs: authorize-first at a resource's `authorization_endpoint` with a `ScopePolicy`, one held auth token per (resource, account, mission), account authorization at resources that publish `connection`, per-call proposals, `AAuth-Budget` tracking, and connections. Everything is non-blocking: an interaction comes back for the caller to put in front of the person.

```ts
import { invokeOperation, createMemoryTokenStore } from '@aauth/agent'

const cfg = { psUrl, agentPrivateJwk, agentToken, tokens: createMemoryTokenStore() }
const resource = { resource: 'api.example', origin: 'https://api.example', issuer: 'https://api.example', authorization_endpoint: 'https://api.example/authorize' }

const result = await invokeOperation(cfg, resource, {
  operationId: 'listItems',
  vocabulary: 'urn:aauth:vocabulary:openapi',
  method: 'GET',
  path: '/items',
  accessMode: 'auth-token',
  entryFor: (opId) => ({ operationId: opId }),
})
// result.kind: 'result' | 'interaction' | 'pending' | 'skipped'
```

- `invokeOperation(cfg, resource, op, opts?)` makes one non-blocking attempt; `invokeOperationComplete(...)` drives interactions to completion through a callback.
- `connectAtResource`, `pollConnection`, `listConnections`, `disconnectAll` manage the person's upstream accounts at a resource.
- `obtainPersonToken`, `adoptSettled`, `holdAccountToken`, `listTokens`, `flushTokens`, `forgetTokens` manage held tokens; `TokenStore` (`createMemoryTokenStore`, or your own) is where they live.
- `AAuthClientConfig.log` receives `aauth.call` and `token.*` events.
- `InvokeOptions.raw` hands back the operation's own response unread (`result.response`); `AAuthClientConfig.psMetadata` supplies the PS metadata; `AAuthClientConfig.httpsigFetch` stands in for httpsig's `fetch` so a host can watch every signed request. `createAAuthFetch` is built on these three.

The client has no `node:*` imports. A filesystem token store is a host concern (`@aauth/proxy` keeps `createFsTokenStore`).

## Protocol primitives

Header parsing (`parseRequirementHeader`, `buildCapabilitiesHeader`, …), `access_mode` planning, token `typ` and `dwk` constants, and JWT decoding live in [`@aauth/protocol`](../protocol), and the helpers above consume them. The client keeps its own `planAccessMode` and JWT decoding, moved with it from `@aauth/proxy`: they use `atob` rather than `Buffer`, and the reasons `planAccessMode` gives are the ones the proxy has always shown the model.

## Key Material Callback

All signing functions take a `GetKeyMaterial` callback. This decouples key management from the protocol — you provide keys however you want:

```ts
type GetKeyMaterial = () => Promise<{
  signingKey: JsonWebKey          // Ed25519 private key for HTTP signatures
  signatureKey:
    | { type: 'jwt', jwt: string }  // agent, person, or auth token
    | { type: 'hwk' }               // bare public key (pseudonym)
}>
```

For local development, use [`@aauth/local-keys`](../local-keys) to provide this callback from the OS keychain.

## License

MIT
