import type { BackendInfo } from '@aauth/local-keys'
import type { SkillSummary } from './skills.js'

/** A keystore entry as surfaced by `list` (renamed from "backend"). */
export interface KeystoreInfo {
  keystore: string
  description: string
  algorithms: string[]
}

/**
 * Add ANSI syntax colors to a pretty-printed JSON string: keys blue, strings
 * green, numbers cyan, booleans/null yellow. Caller decides whether to apply it
 * (TTY only) — colors must never reach a pipe, or `jq` would choke on them.
 */
export function colorizeJson(json: string): string {
  const RESET = '\x1b[0m'
  return json.replace(
    /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g,
    (match, str, colon, keyword, num) => {
      if (str !== undefined) {
        if (colon !== undefined) return `\x1b[34m${str}${RESET}${colon}` // key
        return `\x1b[32m${str}${RESET}` // string value
      }
      if (keyword !== undefined) return `\x1b[33m${keyword}${RESET}` // bool / null
      if (num !== undefined) return `\x1b[36m${num}${RESET}` // number
      return match
    },
  )
}

/** Map discovered backends to the `keystore` shape used in `list` output. */
export function shapeKeystores(backends: BackendInfo[]): KeystoreInfo[] {
  return backends.map((b) => ({
    keystore: b.backend,
    description: b.description,
    algorithms: b.algorithms,
  }))
}

/** The AAuth protocol spec — a URL the agent fetches itself (nothing bundled). */
export const PROTOCOL_SPEC_URL =
  'https://raw.githubusercontent.com/dickhardt/AAuth/refs/heads/main/draft-hardt-oauth-aauth-protocol.md'

/**
 * The protocol-spec pointer, appended to *every* skill output (the list and each
 * individual guide) so the agent always learns where the spec is — rather than it
 * being a separate `protocol` skill it might never open.
 */
export function withProtocolSpec(body: string): string {
  return `${body.replace(/\s+$/, '')}\n\n## AAuth protocol spec\nFetch this URL to read the full spec: ${PROTOCOL_SPEC_URL}`
}

/** Render the skill list as markdown (`#` title, `##` per skill) — agents parse this best. */
export function renderSkillListMarkdown(skills: SkillSummary[]): string {
  const lines = ['# AAuth bootstrap skills', '']
  for (const s of skills) {
    lines.push(`## ${s.name}`)
    if (s.description) lines.push(s.description)
    lines.push('')
  }
  lines.push('Run `npx @aauth/bootstrap skill <name>` to print a guide.')
  return withProtocolSpec(lines.join('\n'))
}

export function topLevelHelp(version: string): string {
  return `DESCRIPTION
  AAuth bootstrap v${version} — set up an agent provider identity for AAuth.
  Agents: run \`npx @aauth/bootstrap skill setup\` for end-to-end setup.

USAGE
  npx @aauth/bootstrap <command> [flags]

COMMANDS
  skill [name]
    Agent setup guides — start here:
      setup
        Set up an agent identity end-to-end

      github-pages
        Publish to GitHub Pages

      gitlab-pages
        Publish to GitLab Pages

      cloudflare-pages
        Publish to Cloudflare Pages

      netlify
        Publish to Netlify

  list
    List agent providers, keys, and keystores

  create <agent-provider-url> [--keystore <name>] [--algorithm <alg>] [--person-server <url>]
    Register an agent provider (generates its first key, binds a person server)

  delete <agent-provider-url>
    Delete an agent provider and its keys

  uninstall [--force]
    Remove ALL agent providers and keys (clean slate). Backs up the config
    first so setup can reuse it later. Dry-run by default — pass --force.

  token [--agent-provider <url>] [--agent-id <id>] [--local <name>] [--lifetime <s>]
    Generate an agent token

  help [command]
    Show help for a command`
}

/** Per-command help text, keyed by command name. */
export const COMMAND_HELP: Record<string, string> = {
  list: `DESCRIPTION
  List configured agent providers, their keys (with public JWKs), and the
  keystores available on this machine.

USAGE
  npx @aauth/bootstrap list

EXAMPLE
  $ npx @aauth/bootstrap list
  {
    "keystores": [
      { "keystore": "software", "description": "Software keys stored in OS keychain", "algorithms": ["Ed25519", "ES256", "ML-DSA-65"] }
    ],
    "agentProviders": [
      {
        "url": "https://descartes.github.io",
        "agentId": "aauth:local@descartes.github.io",
        "personServer": "https://person.hello.coop",
        "keys": [
          { "kid": "bd3f9c…", "keystore": "software",
            "publicJwk": { "kty": "OKP", "crv": "Ed25519", "x": "…", "alg": "Ed25519" } }
        ]
      }
    ]
  }`,

  create: `DESCRIPTION
  Register a new agent provider. One command does the whole setup:
    - generates a signing key (in the chosen keystore)
    - binds that key to the agent provider
    - binds a person server (default: person.hello.coop, unless --person-server)
  Fails if the agent provider already exists (delete it first to re-create).

  Binding fetches the person server's /.well-known/aauth-person.json and
  requires it to publish issuer, jwks_uri, auth_token_endpoint, and
  person_token_endpoint. A person server without person_token_endpoint cannot
  issue the person token an agent needs at a resource, so create fails there
  rather than binding to a server every later call would fail against.

USAGE
  npx @aauth/bootstrap create <agent-provider-url> [flags]

FLAGS
  --keystore <name>
    Which keystore to use (default: software) — run \`list\` for available keystores

  --algorithm <alg>
    An algorithm the chosen keystore supports (see \`list\`). Defaults: Ed25519
    for software, ES256 for hardware keystores. Software also takes ES256 and,
    opt-in, ML-DSA-65.

    ML-DSA-65 (software keystore only; needs Node.js 24.7.0 or later): the
    public key is an AKP JWK (RFC 9964) — kty, alg, pub; no crv or x — and
    agent tokens confirm a new RS256 (2048-bit RSA) request-signing key each.
    Resources that don't verify ML-DSA-65 reject this agent.

  --person-server <url>
    Person server to bind (default: person.hello.coop)

EXAMPLE
  $ npx @aauth/bootstrap create https://descartes.github.io
  {
    "agentProvider": "https://descartes.github.io",
    "agentId": "aauth:local@descartes.github.io",
    "personServer": "https://person.hello.coop",
    "keys": [
      { "kid": "bd3f9c…", "keystore": "software",
        "publicJwk": { "kty": "OKP", "crv": "Ed25519", "x": "…", "alg": "Ed25519",
          "aauth": { "device": "mac-mini", "created": "2026-05-22" } } }
    ]
  }

  $ npx @aauth/bootstrap create https://descartes.github.io --algorithm ML-DSA-65
  {
    …
    "keys": [
      { "kid": "2026-12-08_4c1", "keystore": "software",
        "publicJwk": { "kty": "AKP", "alg": "ML-DSA-65", "pub": "…(2603 characters)…",
          "kid": "2026-12-08_4c1", "use": "sig",
          "aauth": { "device": "mac-mini", "created": "2026-12-08" } } }
    ]
  }`,

  delete: `DESCRIPTION
  Delete an agent provider and its keys, including from hardware keystores.
  Fails if the agent provider doesn't exist. Deletes immediately (no dry-run).
  Reports the remote .well-known files that still need removing from hosting —
  it never touches remote hosting itself.

USAGE
  npx @aauth/bootstrap delete <agent-provider-url>

EXAMPLE
  $ npx @aauth/bootstrap delete https://descartes.github.io
  {
    "deleted": "https://descartes.github.io",
    "keysDeleted": 1,
    "remoteFilesToRemove": [
      "https://descartes.github.io/.well-known/jwks.json",
      "https://descartes.github.io/.well-known/aauth-agent.json"
    ],
    "hosting": { "platform": "github-pages", "repo": "descartes/descartes.github.io" }
  }`,

  uninstall: `DESCRIPTION
  Return the machine to a clean, pre-bootstrap state: delete every configured
  agent provider's keys (across all keystores) and sweep orphaned keychain
  entries. Backs up the config first (agent URL, person server, hosting, key
  metadata — never private keys) to ~/.aauth/backups/, then removes the active
  config.json while keeping the dir. \`list\` surfaces the backup so a later setup
  can reuse the same settings with fresh keys.

  Dry-run by default — it prints exactly what WOULD be removed and deletes
  nothing. Pass --force to actually perform the teardown.

  WARNING: this breaks any running agent or MCP server using these identities —
  signing fails once the keys/config are gone, and resources can no longer verify
  signatures once the published JWKS is removed. Stop dependent services first,
  and remove the remote .well-known files (reported below) before re-bootstrapping.

USAGE
  npx @aauth/bootstrap uninstall [--force]

EXAMPLE
  $ npx @aauth/bootstrap uninstall
  {
    "dryRun": true,
    "scope": "all",
    "agents": [
      {
        "agentUrl": "https://descartes.github.io",
        "keysToDelete": [ { "kid": "bd3f9c…", "backend": "software", "keyId": "…" } ],
        "remoteFilesToRemove": [
          "https://descartes.github.io/.well-known/jwks.json",
          "https://descartes.github.io/.well-known/aauth-agent.json"
        ],
        "hosting": { "platform": "github-pages", "repo": "descartes/descartes.github.io" }
      }
    ],
    "orphanedKeychainUrls": [],
    "willBackUpConfig": true,
    "hint": "Nothing was deleted. Re-run with --force to delete the keys — the config is backed up first so setup can reuse it later."
  }`,

  token: `DESCRIPTION
  Generate an agent token — the credential that names this agent to its person server.
  With one agent provider configured it needs no arguments — the agent provider and
  its agent-id come from config. Output is the agent token (\`signatureKey\`) plus
  the ephemeral private key (\`signingKey\`) you sign requests with — the token's \`cnf\`
  binds to its public half. With an ML-DSA-65 agent provider key, \`signingKey\` is
  a new RS256 key (2048-bit RSA) for each token.

  The agent token is not what a resource wants. At a resource it has not used, an
  agent first POSTs this agent token to its person server's \`person_token_endpoint\`
  with the resource URL, and presents the person token it gets back — the person
  server, not the agent, is what asserts to the resource whom the agent acts for.

USAGE
  npx @aauth/bootstrap token [flags]

FLAGS
  --agent-provider <url>
    Pick the agent provider (default: the sole one in config)

  --agent-id <id>
    Override the agent id (default: the resolved provider's agent)

  --local <name>
    Override just the local-part → aauth:<name>@<host>

  --lifetime <seconds>
    Token lifetime (default: 3600)

EXAMPLE
  $ npx @aauth/bootstrap token
  {
    "signingKey": { "kty": "OKP", "crv": "Ed25519", "x": "…", "d": "…", "alg": "Ed25519" },
    "signatureKey": { "type": "jwt", "jwt": "eyJhbGci…" }
  }`,

  skill: `DESCRIPTION
  Print agent setup guides — how to generate keys and publish your agent identity.

USAGE
  npx @aauth/bootstrap skill [name]

  No name   List available skills (markdown)
  <name>    Print that skill's full instructions (markdown)

EXAMPLE
  $ npx @aauth/bootstrap skill
  # AAuth bootstrap skills

  ## setup
  Set up an AAuth agent provider identity — generate a signing key, bind a
  person server, and publish to a hosting platform

  ## github-pages
  Publish AAuth agent metadata and public keys to GitHub Pages (username.github.io)
  …`,

  help: `DESCRIPTION
  Show help for a command.

USAGE
  npx @aauth/bootstrap help [command]`,
}
