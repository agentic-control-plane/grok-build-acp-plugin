// Network route for calls to ACP: proxy tunnel, company CA, and the
// untouched bare fetch when neither is configured.
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import {
  acpFetch, parseProxy, noProxyMatch, readNetworkFile, resolveNetwork, routeFor,
} from '../hook.mjs'
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy } from './_net-stubs.mjs'

const TLS = { skip: CERT ? false : NO_CERT_REASON }
const ALLOW = () => ({ status: 200, json: { decision: 'allow' } })

let gateway
let proxy
let respond = ALLOW

before(async () => {
  proxy = await startConnectProxy()
  if (CERT) gateway = await startTlsGateway((req, body) => respond(req, body))
})

after(() => {
  gateway?.close()
  proxy?.close()
})

function netDir(config) {
  const dir = mkdtempSync(join(tmpdir(), 'acp-net-dir-'))
  if (config !== undefined) writeFileSync(join(dir, 'network.json'), JSON.stringify(config))
  return dir
}

function makeInit(extra = {}) {
  return {
    method: 'POST',
    headers: { Authorization: 'Bearer gsk_test', 'Content-Type': 'application/json' },
    body: JSON.stringify({ a: 'é' }),
    ...extra,
  }
}

test('1. proxy and caFile from network.json: tunnelled, trusted, request intact', TLS, async () => {
  respond = () => ({ status: 200, json: { decision: 'allow' }, headers: { 'x-acp-test': 'tunnelled' } })
  const dir = netDir({ proxy: proxy.url, caFile: CERT, source: 'test', writtenAt: new Date().toISOString() })
  const connectsBefore = proxy.connects.length
  const seenBefore = gateway.seen.length
  const init = makeInit()
  const res = await acpFetch(`${gateway.base}/govern/tool-use?x=1&y=two`, init, { env: {}, dir })
  assert.equal(res.status, 200)
  assert.ok(res.ok)
  assert.equal(res.headers.get('x-acp-test'), 'tunnelled')
  assert.equal((await res.json()).decision, 'allow')

  const connects = proxy.connects.slice(connectsBefore)
  assert.equal(connects.length, 1)
  assert.equal(connects[0].target, `localhost:${gateway.port}`)
  assert.equal(connects[0].auth, undefined)

  const seen = gateway.seen.slice(seenBefore)
  assert.equal(seen.length, 1)
  assert.equal(seen[0].url, '/govern/tool-use?x=1&y=two')
  assert.equal(seen[0].method, 'POST')
  assert.equal(seen[0].headers.authorization, 'Bearer gsk_test')
  assert.equal(seen[0].body, init.body)
  assert.equal(Number(seen[0].headers['content-length']), Buffer.byteLength(init.body, 'utf8'))
})

test('2. HTTPS_PROXY wins over the file and carries Basic proxy auth; a 4xx is a response', TLS, async () => {
  respond = () => ({ status: 429, json: { decision: 'deny' } })
  const dir = netDir({ proxy: 'http://127.0.0.1:1', caFile: CERT })
  const connectsBefore = proxy.connects.length
  const env = { HTTPS_PROXY: `http://us%40er:p%3Ass@127.0.0.1:${proxy.port}` }
  const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env, dir })
  assert.equal(res.status, 429)
  assert.equal(res.ok, false)
  assert.equal((await res.json()).decision, 'deny')
  const connects = proxy.connects.slice(connectsBefore)
  assert.equal(connects.length, 1)
  assert.equal(connects[0].auth, `Basic ${Buffer.from('us@er:p:ss').toString('base64')}`)
})

test('3. NO_PROXY match goes direct, still trusting caFile', TLS, async () => {
  respond = ALLOW
  const dir = netDir({ proxy: proxy.url, caFile: CERT })
  const connectsBefore = proxy.connects.length
  const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: { NO_PROXY: 'example.com, localhost' }, dir })
  assert.equal(res.status, 200)
  assert.equal(proxy.connects.length, connectsBefore)
})

test('4. a proxy refusal (407) falls back to a direct connection', TLS, async () => {
  respond = ALLOW
  const dir = netDir({ proxy: proxy.url, caFile: CERT })
  const seenBefore = gateway.seen.length
  const connectsBefore = proxy.connects.length
  proxy.status = 407
  try {
    const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir })
    assert.equal(res.status, 200)
  } finally {
    proxy.status = 200
  }
  assert.equal(proxy.connects.length - connectsBefore, 1, 'the proxy was asked once')
  assert.equal(gateway.seen.length - seenBefore, 1, 'the request arrived directly')
})

test('4b. a proxy refusal (403) with no direct route names the proxy and both failures', TLS, async () => {
  const dir = netDir({ proxy: proxy.url, caFile: CERT })
  const connectsBefore = proxy.connects.length
  proxy.status = 403
  try {
    await assert.rejects(
      acpFetch('https://127.0.0.1:1/govern/tool-use', makeInit(), { env: {}, dir }),
      (err) => {
        assert.match(err.message, /proxy 127\.0\.0\.1:\d+ refused the connection \(HTTP 403\); direct connection also failed/)
        assert.equal(err.httpStatus, undefined, 'a proxy refusal is never an answer from ACP')
        return true
      },
    )
  } finally {
    proxy.status = 200
  }
  assert.equal(proxy.connects.length - connectsBefore, 1)
})

test('5. an unreachable proxy falls back to a direct connection', TLS, async () => {
  respond = ALLOW
  const dir = netDir({ proxy: 'http://127.0.0.1:1', caFile: CERT })
  const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir })
  assert.equal(res.status, 200)
})

test('6. init.signal abort rejects with an AbortError', TLS, async () => {
  respond = () => null
  const dir = netDir({ proxy: proxy.url, caFile: CERT })
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 150)
  try {
    await assert.rejects(
      acpFetch(`${gateway.base}/govern/tool-use`, makeInit({ signal: controller.signal }), { env: {}, dir }),
      (err) => err.name === 'AbortError',
    )
  } finally {
    clearTimeout(timer)
    respond = ALLOW
  }
})

test('7. without caFile an untrusted certificate is refused', TLS, async () => {
  respond = ALLOW
  const dir = netDir({ proxy: proxy.url, caFile: null })
  await assert.rejects(
    acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir }),
    /secure connection to localhost failed \((DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/,
  )
})

test('8. nothing configured is the bare platform fetch with the same url and init', async () => {
  const original = globalThis.fetch
  const calls = []
  globalThis.fetch = async (...args) => { calls.push(args); return new Response('{}', { status: 200 }) }
  try {
    // (a) no env, no network.json, https URL
    const emptyDir = netDir()
    const url = 'https://govern.example.test/govern/tool-use'
    const init = makeInit()
    await acpFetch(url, init, { env: {}, dir: emptyDir })
    assert.equal(calls.length, 1)
    assert.equal(calls[0][0], url)
    assert.equal(calls[0][1], init)
    assert.equal(routeFor(url, resolveNetwork({}, emptyDir)), null)

    // (b) a proxy is set, but an http:// URL is never routed
    const connectsBefore = proxy.connects.length
    const httpUrl = 'http://127.0.0.1:9/govern/tool-use'
    const init2 = makeInit()
    await acpFetch(httpUrl, init2, { env: { HTTPS_PROXY: proxy.url }, dir: emptyDir })
    assert.equal(calls.length, 2)
    assert.equal(calls[1][0], httpUrl)
    assert.equal(calls[1][1], init2)
    assert.equal(proxy.connects.length, connectsBefore)
  } finally {
    globalThis.fetch = original
  }
})

test('9. a 204 from the gateway comes back as status 204', TLS, async () => {
  respond = () => ({ status: 204 })
  try {
    const dir = netDir({ proxy: proxy.url, caFile: CERT })
    const res = await acpFetch(`${gateway.base}/govern/tool-output`, makeInit(), { env: {}, dir })
    assert.equal(res.status, 204)
  } finally {
    respond = ALLOW
  }
})

test('10. units: parseProxy, noProxyMatch, readNetworkFile', () => {
  assert.equal(parseProxy('https://p:1'), null)
  assert.equal(parseProxy('socks5://p:1'), null)
  assert.equal(parseProxy(''), null)
  assert.deepEqual(parseProxy('proxy.corp:8080'), { host: 'proxy.corp', port: 8080, auth: null, label: 'proxy.corp:8080' })
  const withAuth = parseProxy('http://u:secret@proxy.corp:3128')
  assert.equal(withAuth.label, 'proxy.corp:3128')
  assert.ok(!withAuth.label.includes('secret'))

  assert.equal(noProxyMatch('govern.agenticcontrolplane.com', 443, '.agenticcontrolplane.com'), true)
  assert.equal(noProxyMatch('govern.agenticcontrolplane.com', 443, 'agenticcontrolplane.com:8443'), false)
  assert.equal(noProxyMatch('govern.agenticcontrolplane.com', 443, '*'), true)
  assert.equal(noProxyMatch('notagenticcontrolplane.com', 443, 'agenticcontrolplane.com'), false)

  const none = { proxy: null, caFile: null }
  assert.deepEqual(readNetworkFile(netDir()), none, 'missing file')

  const bad = netDir()
  writeFileSync(join(bad, 'network.json'), '{ not json')
  assert.deepEqual(readNetworkFile(bad), none, 'bad JSON')

  const real = netDir({ proxy: 'http://proxy.corp:3128', caFile: '/etc/ssl/company.pem' })
  const linked = mkdtempSync(join(tmpdir(), 'acp-net-link-'))
  mkdirSync(linked, { recursive: true })
  symlinkSync(join(real, 'network.json'), join(linked, 'network.json'))
  assert.deepEqual(readNetworkFile(linked), none, 'symlinked network.json')

  const relative = netDir({ proxy: 'http://proxy.corp:3128', caFile: 'relative/company.pem' })
  assert.deepEqual(readNetworkFile(relative), { proxy: 'http://proxy.corp:3128', caFile: null }, 'relative caFile dropped')
})

test('11. unreachable proxy and no caFile: the bare fetch goes direct, its failure is named, aborts pass through', async () => {
  const original = globalThis.fetch
  const dir = netDir({ proxy: 'http://127.0.0.1:1', caFile: null })
  const url = 'https://govern.example.test/govern/tool-use'
  try {
    const calls = []
    globalThis.fetch = async (...args) => { calls.push(args); return new Response('{}', { status: 200 }) }
    const init = makeInit()
    const res = await acpFetch(url, init, { env: {}, dir })
    assert.equal(res.status, 200)
    assert.equal(calls.length, 1)
    assert.equal(calls[0][0], url)
    assert.equal(calls[0][1], init)

    globalThis.fetch = async () => {
      const e = new TypeError('fetch failed')
      e.cause = { code: 'ECONNREFUSED' }
      throw e
    }
    // A fresh ~/.acp: the direct 200 above started a proxy skip in `dir`.
    await assert.rejects(
      acpFetch(url, makeInit(), { env: {}, dir: netDir({ proxy: 'http://127.0.0.1:1', caFile: null }) }),
      /proxy 127\.0\.0\.1:1 unreachable \(.+\); direct connection also failed \(ECONNREFUSED\)/,
    )

    globalThis.fetch = async () => { const e = new Error('aborted'); e.name = 'AbortError'; throw e }
    await assert.rejects(acpFetch(url, makeInit(), { env: {}, dir }), (err) => err.name === 'AbortError')

    globalThis.fetch = async () => { const e = new Error('timed out'); e.name = 'TimeoutError'; throw e }
    await assert.rejects(acpFetch(url, makeInit(), { env: {}, dir }), (err) => err.name === 'TimeoutError')
  } finally {
    globalThis.fetch = original
  }
})

test('12. a caFile over the size cap is not read', TLS, async () => {
  respond = ALLOW
  // The real certificate, padded past 4 MB: trusted only if the file were read.
  const big = join(netDir(), 'big.pem')
  writeFileSync(big, readFileSync(CERT, 'utf8') + '\n'.repeat(4 * 1024 * 1024 + 1))
  const dir = netDir({ proxy: null, caFile: big })
  await assert.rejects(
    acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir }),
    /secure connection to localhost failed/,
  )
  // The same certificate at normal size is trusted, so the cap is what refused it.
  const res = await acpFetch(`${gateway.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: CERT }) })
  assert.equal(res.status, 200)
})
