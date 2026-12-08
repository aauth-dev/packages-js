#!/usr/bin/env node
// se-helper smoke test, run by hardware-keys.yml on each darwin build.
//
//   node hardware-keys/scripts/se-helper-smoke.mjs <se-helper> [--expect-ml-dsa true|false]
//
// 1. `capabilities`; with --expect-ml-dsa, fail unless "ML-DSA-65" matches.
// 2. For each algorithm the Mac supports: generate a throwaway key, check
//    public-key and list, sign a ~3 KB message with sign-message (and, for
//    ES256, a SHA-256 hash with sign), verify with node:crypto, delete, and
//    check list no longer has it. Keys are always deleted, even on failure.
// 3. When ML-DSA-65 is unsupported, check that `generate --alg ML-DSA-65`
//    fails with exit 1 and an error on stderr.
import { spawnSync } from 'node:child_process'
import { createHash, randomBytes, verify } from 'node:crypto'
import assert from 'node:assert/strict'

const [helper, ...rest] = process.argv.slice(2)
if (!helper) {
  console.error('usage: se-helper-smoke.mjs <se-helper> [--expect-ml-dsa true|false]')
  process.exit(2)
}
const expectIdx = rest.indexOf('--expect-ml-dsa')
const expectMLDSA = expectIdx >= 0 ? rest[expectIdx + 1] === 'true' : undefined

function call(args, input) {
  const r = spawnSync(helper, args, { input: input ?? '', encoding: 'utf-8', timeout: 30000 })
  if (r.error) throw r.error
  return r
}

function run(args, input) {
  const r = call(args, input)
  if (r.status !== 0) {
    throw new Error(`se-helper ${args.join(' ')} exited ${r.status}: ${r.stderr.trim()}`)
  }
  return JSON.parse(r.stdout.trim())
}

function verifySig(alg, msg, jwk, sigB64) {
  const sig = Buffer.from(sigB64, 'base64url')
  if (alg === 'ES256') {
    return verify('sha256', msg, { key: jwk, format: 'jwk', dsaEncoding: 'ieee-p1363' }, sig)
  }
  return verify(null, msg, { key: jwk, format: 'jwk' }, sig)
}

function roundTrip(alg) {
  const label = `aauth-smoke-${alg.toLowerCase()}-${randomBytes(4).toString('hex')}`
  try {
    const gen = run(['generate', label, '--alg', alg])
    assert.equal(gen.label, label)
    assert.equal(gen.algorithm, alg)
    if (alg === 'ES256') {
      assert.deepEqual(Object.keys(gen.publicJwk).sort(), ['alg', 'crv', 'kty', 'use', 'x', 'y'])
      assert.equal(gen.publicJwk.kty, 'EC')
    } else {
      assert.deepEqual(Object.keys(gen.publicJwk).sort(), ['alg', 'kty', 'pub'])
      assert.equal(gen.publicJwk.kty, 'AKP')
      assert.equal(gen.publicJwk.alg, 'ML-DSA-65')
      assert.equal(Buffer.from(gen.publicJwk.pub, 'base64url').length, 1952)
    }

    const pk = run(['public-key', label])
    assert.deepEqual(pk, gen, 'public-key matches generate')

    const listed = run(['list']).find((k) => k.label === label)
    assert.deepEqual(listed, { label, algorithm: alg, backend: 'secure-enclave' })

    const msg = Buffer.from(randomBytes(2200).toString('base64url')) // ~3 KB
    const sm = run(['sign-message', label], msg)
    assert.equal(sm.algorithm, alg)
    assert.equal(sm.signatureLength, alg === 'ES256' ? 64 : 3309)
    assert.ok(verifySig(alg, msg, pk.publicJwk, sm.signature), `${alg} sign-message verifies`)
    const tampered = Buffer.from(msg)
    tampered[0] ^= 1
    assert.ok(!verifySig(alg, tampered, pk.publicJwk, sm.signature), 'tampered message fails')

    const hash = createHash('sha256').update(msg).digest('hex')
    if (alg === 'ES256') {
      const s = run(['sign', label, hash])
      assert.ok(verifySig(alg, msg, pk.publicJwk, s.signature), 'ES256 sign (hash) verifies')
    } else {
      const r = call(['sign', label, hash])
      assert.equal(r.status, 1, 'sign refuses an ML-DSA-65 key')
      assert.match(r.stderr, /^error: .*ML-DSA-65/)
    }
    console.log(`${alg}: generate, public-key, list, sign-message${alg === 'ES256' ? ', sign' : ''} ok (signature ${sm.signatureLength} B)`)
  } finally {
    const del = call(['delete', label])
    assert.equal(del.status, 0, `delete ${label}: ${del.stderr}`)
  }
  assert.ok(!run(['list']).some((k) => k.label === label), 'deleted key is gone from list')
  const gone = call(['public-key', label])
  assert.equal(gone.status, 1)
  console.log(`${alg}: delete ok`)
}

const caps = run(['capabilities'])
console.log('capabilities:', JSON.stringify(caps))
assert.equal(typeof caps.ES256, 'boolean')
assert.equal(typeof caps['ML-DSA-65'], 'boolean')
if (expectMLDSA !== undefined) {
  assert.equal(caps['ML-DSA-65'], expectMLDSA, `expected ML-DSA-65: ${expectMLDSA}`)
}

if (caps.ES256) roundTrip('ES256')
if (caps['ML-DSA-65']) {
  roundTrip('ML-DSA-65')
} else {
  const label = `aauth-smoke-unsupported-${randomBytes(4).toString('hex')}`
  const r = call(['generate', label, '--alg', 'ML-DSA-65'])
  if (r.status === 0) call(['delete', label])
  assert.equal(r.status, 1, 'generate --alg ML-DSA-65 fails when unsupported')
  assert.equal(r.stdout, '')
  console.log('ML-DSA-65 unsupported; generate says:', r.stderr.trim())
}
console.log('se-helper smoke test passed')
