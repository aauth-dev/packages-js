import { describe, it, expect } from 'vitest'
import type { BackendInfo } from '@aauth/local-keys'
import {
  shapeKeystores,
  renderSkillListMarkdown,
  withProtocolSpec,
  topLevelHelp,
  COMMAND_HELP,
  colorizeJson,
} from './render.js'
import type { SkillSummary } from './skills.js'

describe('shapeKeystores', () => {
  it('maps BackendInfo to the keystore output shape', () => {
    const backends: BackendInfo[] = [
      { backend: 'software', description: 'OS keychain', algorithms: ['Ed25519', 'ES256'], deviceId: 'local' },
      { backend: 'secure-enclave', description: 'macOS Secure Enclave', algorithms: ['ES256'], deviceId: 'local' },
    ]
    expect(shapeKeystores(backends)).toEqual([
      { keystore: 'software', description: 'OS keychain', algorithms: ['Ed25519', 'ES256'] },
      { keystore: 'secure-enclave', description: 'macOS Secure Enclave', algorithms: ['ES256'] },
    ])
  })

  it('returns an empty array for no backends', () => {
    expect(shapeKeystores([])).toEqual([])
  })
})

describe('renderSkillListMarkdown', () => {
  const skills: SkillSummary[] = [
    { name: 'setup', description: 'Set up an agent identity', when: '' },
    { name: 'github-pages', description: 'Publish to GitHub Pages', when: '' },
  ]

  it('renders a markdown title and a ## heading per skill (not bold, not JSON)', () => {
    const md = renderSkillListMarkdown(skills)
    expect(md).toContain('# AAuth bootstrap skills')
    expect(md).toContain('## setup')
    expect(md).toContain('Set up an agent identity')
    expect(md).toContain('## github-pages')
    expect(md).not.toContain('**setup**')
    expect(md.trimStart().startsWith('[')).toBe(false) // not a JSON array
  })

  it('points at `skill <name>`', () => {
    expect(renderSkillListMarkdown(skills)).toContain('skill <name>')
  })

  it('folds the protocol spec URL into the list (no separate protocol skill)', () => {
    const md = renderSkillListMarkdown(skills)
    expect(md).toContain('## AAuth protocol spec')
    expect(md).toContain('draft-hardt-oauth-aauth-protocol.md')
  })
})

describe('withProtocolSpec', () => {
  it('appends the spec-URL footer to a skill guide body (every skill carries it)', () => {
    const out = withProtocolSpec('# setup\n\nDo the thing.\n')
    expect(out).toContain('# setup')
    expect(out).toContain('Do the thing.')
    expect(out).toContain('## AAuth protocol spec')
    expect(out).toContain('draft-hardt-oauth-aauth-protocol.md')
    // footer comes after the body, with one blank line between
    expect(out).toMatch(/Do the thing\.\n\n## AAuth protocol spec\n/)
  })
})

describe('help text', () => {
  it('top-level help shows the version and the v1 commands', () => {
    const help = topLevelHelp('1.2.3')
    expect(help).toContain('v1.2.3')
    for (const cmd of ['list', 'create', 'delete', 'token', 'skill', 'help']) {
      expect(help).toContain(cmd)
    }
    // GLOBAL section was dropped; --version/--help are silent aliases.
    expect(help).not.toContain('GLOBAL')
  })

  it('has per-command help for every v1 command', () => {
    for (const cmd of ['list', 'create', 'delete', 'token', 'skill', 'help']) {
      expect(COMMAND_HELP[cmd]).toBeTruthy()
      expect(COMMAND_HELP[cmd]).toContain('DESCRIPTION')
    }
  })

  it('result-bearing commands include an EXAMPLE with a sample response', () => {
    for (const cmd of ['list', 'create', 'delete', 'token', 'skill']) {
      expect(COMMAND_HELP[cmd]).toContain('EXAMPLE')
      expect(COMMAND_HELP[cmd]).toContain('$ npx @aauth/bootstrap')
    }
  })

  it('every JWK shown carries a fully-specified alg — never the polymorphic EdDSA', () => {
    for (const cmd of Object.keys(COMMAND_HELP)) {
      expect(COMMAND_HELP[cmd]).not.toMatch(/"alg":\s*"EdDSA"/)
    }
    // The Ed25519 examples are still there — this isn't passing by deletion.
    expect(COMMAND_HELP.list).toMatch(/"alg":\s*"Ed25519"/)
    expect(COMMAND_HELP.create).toMatch(/"alg":\s*"Ed25519"/)
    expect(COMMAND_HELP.token).toMatch(/"alg":\s*"Ed25519"/)
  })

  it('`create` help documents the opt-in --algorithm ML-DSA-65 and its AKP public key', () => {
    expect(COMMAND_HELP.create).toContain('--algorithm ML-DSA-65')
    expect(COMMAND_HELP.create).toMatch(/software keystore only/)
    expect(COMMAND_HELP.create).toContain('24.7.0')
    expect(COMMAND_HELP.create).toMatch(/"kty": "AKP", "alg": "ML-DSA-65", "pub":/)
    expect(COMMAND_HELP.create).toMatch(/RS256/)
    expect(COMMAND_HELP.list).toContain('"ML-DSA-65"')
  })

  it('`token` help says the person token, not the agent token, is what a resource sees', () => {
    expect(COMMAND_HELP.token).toContain('person_token_endpoint')
    expect(COMMAND_HELP.token).toMatch(/person token/)
    expect(COMMAND_HELP.token).toMatch(/not what a resource wants/)
  })

  it('`create` help states that a person server must publish person_token_endpoint', () => {
    expect(COMMAND_HELP.create).toContain('person_token_endpoint')
    expect(COMMAND_HELP.create).toContain('auth_token_endpoint')
    // The -10 name is gone from the narration.
    expect(COMMAND_HELP.create).not.toMatch(/(?<![a-z_])token_endpoint/)
  })
})

describe('colorizeJson', () => {
  const json = JSON.stringify({ a: 'hi', n: 42, b: true, z: null }, null, 2)

  it('adds ANSI codes', () => {
    const out = colorizeJson(json)
    expect(out).toContain('\x1b[') // has color
    expect(out).not.toBe(json)
  })

  it('is purely additive — stripping ANSI yields the original JSON', () => {
    const stripped = colorizeJson(json).replace(/\x1b\[[0-9]*m/g, '')
    expect(stripped).toBe(json)
    expect(JSON.parse(stripped)).toEqual({ a: 'hi', n: 42, b: true, z: null })
  })
})
