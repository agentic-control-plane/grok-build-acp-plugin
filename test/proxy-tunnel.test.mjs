// The hook's calls to ACP through a CONNECT proxy and a company CA, end to
// end through decide(), plus source checks that keep every call on acpFetch.
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { decide } from '../hook.mjs'
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy } from './_net-stubs.mjs'

const TLS = { skip: CERT ? false : NO_CERT_REASON }
const HOOK = join(dirname(fileURLToPath(import.meta.url)), '..', 'hook.mjs')

let gateway
let proxy
let respond = () => ({ status: 200, json: { decision: 'allow' } })
const ALLOW = respond

before(async () => {
  proxy = await startConnectProxy()
  if (CERT) gateway = await startTlsGateway((req, body) => respond(req, body))
})

after(() => {
  gateway?.close()
  proxy?.close()
})

// Isolated HOME with ~/.acp/network.json written first (or not at all).
// Unattended tier, so an unreachable gateway denies rather than proceeding.
function makeEnv(network) {
  const home = mkdtempSync(join(tmpdir(), 'grok-acp-net-'))
  mkdirSync(join(home, '.acp'), { recursive: true })
  // A machine that has reached ACP before: the unreachable posture applies.
  writeFileSync(join(home, '.acp', 'first-contact'), '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n')
  if (network) writeFileSync(join(home, '.acp', 'network.json'), JSON.stringify(network))
  return {
    HOME: home,
    ACP_BEARER_TOKEN: 'gsk_test',
    ACP_GOVERN_BASE: gateway?.base ?? 'https://localhost:1',
    ACP_AGENT_TIER: 'background',
  }
}

function prePayload(command = 'npm test') {
  return { hookEventName: 'pre_tool_use', cwd: '/tmp/project', toolName: 'run_terminal_command', toolInput: { command } }
}

function postPayload() {
  return { hookEventName: 'post_tool_use', cwd: '/tmp/project', toolName: 'run_terminal_command', toolInput: { command: 'npm test' }, toolOutput: 'ok' }
}

test('a. proxy and caFile: the pre-tool check goes through the tunnel and is allowed', TLS, async () => {
  respond = ALLOW
  const connectsBefore = proxy.connects.length
  const seenBefore = gateway.seen.length
  const { out, deny } = await decide(prePayload(), makeEnv({ proxy: proxy.url, caFile: CERT }))
  assert.equal(out.decision, 'allow')
  assert.ok(!deny)
  const connects = proxy.connects.slice(connectsBefore)
  assert.ok(connects.length >= 1)
  assert.ok(connects.every((c) => c.target === `localhost:${gateway.port}`))
  const seen = gateway.seen.slice(seenBefore)
  assert.equal(seen.length, 1)
  assert.equal(seen[0].method, 'POST')
  assert.equal(seen[0].url, '/govern/tool-use')
  assert.equal(seen[0].headers.authorization, 'Bearer gsk_test')
})

test('b. a policy deny through the tunnel is a deny', TLS, async () => {
  respond = () => ({ status: 200, json: { decision: 'deny', reason: 'blast radius' } })
  try {
    const { out, deny } = await decide(prePayload('rm -rf /'), makeEnv({ proxy: proxy.url, caFile: CERT }))
    assert.equal(deny, true)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('Denied by policy: blast radius'), out.reason)
  } finally {
    respond = ALLOW
  }
})

test('c. the post-tool record goes through the tunnel too', TLS, async () => {
  respond = () => ({ status: 200, json: { action: 'pass' } })
  try {
    const seenBefore = gateway.seen.length
    await decide(postPayload(), makeEnv({ proxy: proxy.url, caFile: CERT }))
    const seen = gateway.seen.slice(seenBefore)
    assert.equal(seen.length, 1)
    assert.equal(seen[0].method, 'POST')
    assert.equal(seen[0].url, '/govern/tool-output')
  } finally {
    respond = ALLOW
  }
})

test('d. a proxy refusal with no direct route denies the unattended tier as unreachable and names the proxy, never a credential', TLS, async () => {
  respond = ALLOW
  proxy.status = 407
  try {
    const proxyUrl = `http://acpuser:proxysecret@127.0.0.1:${proxy.port}`
    const env = { ...makeEnv({ proxy: proxyUrl, caFile: CERT }), ACP_GOVERN_BASE: 'https://127.0.0.1:1' }
    const { out, deny } = await decide(prePayload(), env)
    assert.equal(deny, true)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('Gateway unreachable (proxy 127.0.0.1:'), out.reason)
    assert.ok(out.reason.includes('HTTP 407'), out.reason)
    assert.ok(out.reason.includes('direct connection also failed'), out.reason)
    assert.ok(!out.reason.includes('Key rejected'), out.reason)
    assert.ok(!out.reason.includes('gsk_test'), out.reason)
    assert.ok(!out.reason.includes('proxysecret'), out.reason)
    assert.ok(!out.reason.includes('acpuser'), out.reason)
  } finally {
    proxy.status = 200
  }
})

test('d2. a proxy refusal (407): the policy check goes direct and is allowed', TLS, async () => {
  respond = ALLOW
  const connectsBefore = proxy.connects.length
  const seenBefore = gateway.seen.length
  proxy.status = 407
  try {
    const { out, deny } = await decide(prePayload(), makeEnv({ proxy: proxy.url, caFile: CERT }))
    assert.equal(out.decision, 'allow')
    assert.ok(!deny)
  } finally {
    proxy.status = 200
  }
  assert.ok(proxy.connects.length > connectsBefore, 'the proxy was asked first')
  assert.equal(gateway.seen.length - seenBefore, 1, 'the check arrived directly')
})

test('d3. a proxy refusal (403) with no direct route: the interactive tier fails open as unreachable, not as a rejected key', TLS, async () => {
  respond = ALLOW
  proxy.status = 403
  try {
    const env = { ...makeEnv({ proxy: proxy.url, caFile: CERT }), ACP_GOVERN_BASE: 'https://127.0.0.1:1', ACP_AGENT_TIER: 'interactive' }
    const { out, deny, warn } = await decide(prePayload(), env)
    assert.ok(!deny)
    assert.equal(out.decision, 'allow')
    assert.ok(warn.includes('UNGOVERNED: gateway unreachable (proxy 127.0.0.1:'), warn)
    assert.ok(warn.includes('HTTP 403'), warn)
    assert.ok(!warn.includes('KEY REJECTED'), warn)
  } finally {
    proxy.status = 200
  }
})

test('d4. proxy refused, and ACP rejects the key on the direct attempt: the key-rejected outcome', TLS, async () => {
  respond = () => ({ status: 401, json: { ok: false, reason: 'unauthenticated' } })
  const seenBefore = gateway.seen.length
  proxy.status = 407
  try {
    const { out, deny } = await decide(prePayload(), makeEnv({ proxy: proxy.url, caFile: CERT }))
    assert.equal(deny, true)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('Key rejected (HTTP 401)'), out.reason)
  } finally {
    proxy.status = 200
    respond = ALLOW
  }
  assert.equal(gateway.seen.length - seenBefore, 1, 'the check arrived directly, once')
})

for (const status of [401, 403]) {
  test(`d5. proxy refused, and a ${status} block page on the direct attempt: the unreachable outcome, not a rejected key`, TLS, async () => {
    respond = () => ({ status, raw: '<html>Blocked by your network administrator</html>', type: 'text/html' })
    proxy.status = 407
    try {
      const { out, deny } = await decide(prePayload(), makeEnv({ proxy: proxy.url, caFile: CERT }))
      assert.equal(deny, true)
      assert.equal(out.decision, 'deny')
      assert.ok(out.reason.includes('Gateway unreachable'), out.reason)
      assert.ok(out.reason.includes(`direct connection got HTTP ${status} that is not from ACP`), out.reason)
      assert.ok(!out.reason.includes('Key rejected'), out.reason)
      assert.ok(!out.reason.includes('gsk_test'), out.reason)
    } finally {
      proxy.status = 200
      respond = ALLOW
    }
  })
}

test('d6. through a working proxy (the normal path), a 401 without ACP\'s body is still the key-rejected outcome, as before', TLS, async () => {
  respond = () => ({ status: 401, raw: '', type: 'text/plain' })
  const connectsBefore = proxy.connects.length
  try {
    const { out, deny } = await decide(prePayload(), makeEnv({ proxy: proxy.url, caFile: CERT }))
    assert.equal(deny, true)
    assert.ok(out.reason.includes('Key rejected (HTTP 401)'), out.reason)
  } finally {
    respond = ALLOW
  }
  assert.ok(proxy.connects.length > connectsBefore, 'the check went through the proxy')
})

test('e. caFile only: allowed, direct, and the proxy sees nothing', TLS, async () => {
  respond = ALLOW
  const connectsBefore = proxy.connects.length
  const { out } = await decide(prePayload(), makeEnv({ proxy: null, caFile: CERT }))
  assert.equal(out.decision, 'allow')
  assert.equal(proxy.connects.length, connectsBefore)
})

test('f. no network.json: the untrusted stub certificate makes the gateway unreachable', TLS, async () => {
  respond = ALLOW
  const { out, deny } = await decide(prePayload(), makeEnv())
  assert.equal(deny, true)
  assert.equal(out.decision, 'deny')
  assert.ok(out.reason.includes('Gateway unreachable'), out.reason)
})

// Source checks: the block between the acp-net markers is the only place
// allowed to call the platform fetch, and the tunnel modules load lazily.
const source = readFileSync(HOOK, 'utf8')

test('hook.mjs calls fetch( only inside the acp-net block', () => {
  const begin = source.indexOf('// acp-net:begin')
  const end = source.indexOf('// acp-net:end')
  assert.ok(begin >= 0 && end > begin, 'acp-net markers present')
  const code = (text) => text.split('\n').filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line)).join('\n')
  const outside = code(source.slice(0, begin) + source.slice(end))
  assert.doesNotMatch(outside, /(?<![\w.$])fetch\(/)
  // Inside: the bare path in acpFetch and the direct fallback in tunnelFetch.
  assert.equal(code(source.slice(begin, end)).match(/(?<![\w.$])fetch\(/g)?.length, 2)
})

test('hook.mjs has no static import of http, https, tls or net', () => {
  assert.doesNotMatch(source, /^\s*import\s[^'"]*\bfrom\s*['"](node:)?(http|https|tls|net)['"]/m)
  assert.doesNotMatch(source, /^\s*import\s*['"](node:)?(http|https|tls|net)['"]/m)
})
