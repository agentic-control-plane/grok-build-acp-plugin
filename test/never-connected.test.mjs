// A machine that has never had an answer from ACP (no ~/.acp/first-contact)
// proceeds on every tier when the gateway cannot be reached, with a
// rate-limited "not protected yet" notice and a lapse line. After the first
// verdict, the unreachable posture applies unchanged.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { decide, HOOK_VERSION, notProtectedMessage } from '../hook.mjs'

const SEED = '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n'

// The exact notice for a timed-out check (no certificate sentence).
const TIMEOUT_NOTICE = "[ACP] This machine isn't protected yet: ACP has never been reached from here (request timed out). "
  + 'This call was not checked by ACP; it is listed in ~/.acp/lapse.log. '
  + 'Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer.'

// handler(req, res) answers; null = a dead gateway that accepts and never answers.
async function withGateway(handler, fn) {
  const server = createServer((req, res) => {
    req.resume()
    if (handler) req.on('end', () => handler(req, res))
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`)
  } finally {
    server.closeAllConnections()
    server.close()
  }
}

const dead = (fn) => withGateway(null, fn)
const reply = (status, body) => (req, res) => {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

function tmpHome({ firstContact = false } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'grok-acp-never-'))
  mkdirSync(join(home, '.acp'), { recursive: true })
  if (firstContact) writeFileSync(join(home, '.acp', 'first-contact'), SEED)
  return home
}

function env(home, base, extra = {}) {
  return { HOME: home, ACP_BEARER_TOKEN: 'gsk_test', ACP_GOVERN_BASE: base, ACP_CHECK_TIMEOUT_MS: '300', ...extra }
}

function payload(permissionMode = 'bypassPermissions') {
  return {
    // No sessionId: the session counters live under the real home directory.
    hookEventName: 'pre_tool_use',
    cwd: '/tmp/project',
    permissionMode,
    toolName: 'run_terminal_command',
    toolInput: { command: 'npm test' },
  }
}

const fc = (home) => join(home, '.acp', 'first-contact')
const lapses = (home) => readFileSync(join(home, '.acp', 'lapse.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l))

test('1-3. dead gateway, never connected, unattended: allowed with the notice at most every 10 minutes', async () => {
  const home = tmpHome()
  await dead(async (base) => {
    const first = await decide(payload(), env(home, base))
    assert.equal(first.out.decision, 'allow')
    assert.ok(!first.deny)
    assert.match(first.warn, /This machine isn't protected yet/)
    assert.equal(first.warn, TIMEOUT_NOTICE)
    const lines = lapses(home)
    assert.equal(lines.length, 1)
    assert.equal(lines[0].posture, 'never-connected')
    assert.equal(lines[0].kind, 'UNGOVERNED')
    assert.equal(lines[0].tier, 'background')
    assert.ok(!existsSync(fc(home)), 'a failed check is not an answer')

    const second = await decide(payload(), env(home, base))
    assert.equal(second.out.decision, 'allow')
    assert.equal(second.warn, undefined)
    assert.equal(lapses(home).length, 2)

    writeFileSync(join(home, '.acp', 'notices', 'not-protected'), new Date(Date.now() - 11 * 60 * 1000).toISOString())
    const third = await decide(payload(), env(home, base))
    assert.equal(third.out.decision, 'allow')
    assert.match(third.warn, /This machine isn't protected yet/)
  })
})

test('4. dead gateway, first-contact present, unattended: denied as before', async () => {
  const home = tmpHome({ firstContact: true })
  const r = await dead((base) => decide(payload(), env(home, base)))
  assert.equal(r.deny, true)
  assert.equal(r.out.decision, 'deny')
  assert.match(r.out.reason, /stays blocked/)
  assert.equal(readFileSync(fc(home), 'utf8'), SEED)
})

test('5. the first verdict writes first-contact once; after that a dead gateway denies', async () => {
  const home = tmpHome()
  const ok = await withGateway(reply(200, { decision: 'allow' }), (base) => decide(payload(), env(home, base)))
  assert.equal(ok.out.decision, 'allow')
  const raw = readFileSync(fc(home), 'utf8')
  assert.ok(raw.endsWith('\n'))
  assert.equal(raw.trim().split('\n').length, 1)
  const rec = JSON.parse(raw)
  assert.ok(!Number.isNaN(Date.parse(rec.at)))
  assert.equal(rec.client, `grok-build-hook/${HOOK_VERSION}`)

  const down = await dead((base) => decide(payload(), env(home, base)))
  assert.equal(down.deny, true)
  assert.match(down.out.reason, /stays blocked/)

  await new Promise((r) => setTimeout(r, 5))
  await withGateway(reply(200, { decision: 'allow' }), (base) => decide(payload(), env(home, base)))
  assert.equal(readFileSync(fc(home), 'utf8'), raw)
})

test('5b. a deny verdict also counts as an answer', async () => {
  const home = tmpHome()
  const r = await withGateway(reply(200, { decision: 'deny', reason: 'no' }), (base) => decide(payload(), env(home, base)))
  assert.equal(r.out.decision, 'deny')
  assert.ok(existsSync(fc(home)))
})

test('6. 401 on a never-connected machine: the rejected-key result, and no first-contact', async () => {
  const home = tmpHome()
  const r = await withGateway(reply(401, { error: 'invalid key' }), (base) => decide(payload(), env(home, base)))
  assert.equal(r.out.decision, 'deny')
  assert.equal(r.deny, true)
  assert.match(r.out.reason, /Key rejected \(HTTP 401\)/)
  assert.match(r.out.reason, /~\/\.acp\/credentials/)
  assert.doesNotMatch(r.out.reason, /unreachable/i)
  assert.ok(!existsSync(fc(home)))
})

test('7. 503 on a never-connected machine, unattended: allowed with the notice', async () => {
  const home = tmpHome()
  const r = await withGateway(reply(503, { error: 'down' }), (base) => decide(payload(), env(home, base)))
  assert.equal(r.out.decision, 'allow')
  assert.ok(!r.deny)
  assert.match(r.warn, /isn't protected yet: ACP has never been reached from here \(HTTP 503/)
  assert.ok(!existsSync(fc(home)))
})

test('7b. 404 / 407 / 429 on a never-connected machine, unattended: allowed with the notice, no first-contact', async () => {
  for (const status of [404, 407, 429]) {
    const home = tmpHome()
    const r = await withGateway(reply(status, { error: 'x' }), (base) => decide(payload(), env(home, base)))
    assert.equal(r.out.decision, 'allow', String(status))
    assert.ok(!r.deny)
    assert.match(r.warn, /^\[ACP\] This machine isn't protected yet/)
    assert.ok(!existsSync(fc(home)))
    assert.equal(lapses(home)[0].posture, 'never-connected')
  }
})

test('7c. a 200 HTML page (captive portal) on a never-connected machine: allowed with the notice, no first-contact', async () => {
  const home = tmpHome()
  const portal = (req, res) => { res.statusCode = 200; res.setHeader('content-type', 'text/html'); res.end('<html><body>Sign in to the network</body></html>') }
  const r = await withGateway(portal, (base) => decide(payload(), env(home, base)))
  assert.equal(r.out.decision, 'allow')
  assert.ok(!r.deny)
  assert.match(r.warn, /^\[ACP\] This machine isn't protected yet/)
  assert.ok(!existsSync(fc(home)))
  assert.equal(lapses(home)[0].posture, 'never-connected')
})

test('8. operator fail-closed keeps unattended tiers denied on a never-connected machine', async () => {
  await dead(async (base) => {
    const fileHome = tmpHome()
    writeFileSync(join(fileHome, '.acp', 'failmode'), 'closed\n')
    const byFile = await decide(payload(), env(fileHome, base))
    assert.equal(byFile.deny, true)
    assert.match(byFile.out.reason, /stays blocked/)

    const byEnv = await decide(payload(), env(tmpHome(), base, { ACP_FAIL_MODE: 'closed' }))
    assert.equal(byEnv.deny, true)
    assert.match(byEnv.out.reason, /stays blocked/)
  })
})

test('9. interactive tier, never connected: allowed with the not-protected notice, not UNGOVERNED', async () => {
  const home = tmpHome()
  const r = await dead((base) => decide(payload('default'), env(home, base)))
  assert.equal(r.out.decision, 'allow')
  assert.match(r.warn, /isn't protected yet/)
  assert.doesNotMatch(r.warn, /UNGOVERNED/)
})

test('10. first-contact as a directory reads as connected', async () => {
  const home = tmpHome()
  mkdirSync(fc(home))
  const r = await dead((base) => decide(payload(), env(home, base)))
  assert.equal(r.deny, true)
  assert.match(r.out.reason, /stays blocked/)
})

test('10b. a first-contact check that errors (not ENOENT) reads as connected', async () => {
  // ~/.acp is a plain file, so looking up ~/.acp/first-contact fails with ENOTDIR.
  const home = mkdtempSync(join(tmpdir(), 'grok-acp-never-'))
  writeFileSync(join(home, '.acp'), 'not a directory')
  const r = await dead((base) => decide(payload(), env(home, base)))
  assert.equal(r.deny, true)
  assert.match(r.out.reason, /stays blocked/)
})

test('11. a refused connection names the system error code in the notice', async () => {
  const port = await withGateway(null, async (base) => Number(new URL(base).port))
  const home = tmpHome()
  const r = await decide(payload(), env(home, `http://127.0.0.1:${port}`))
  assert.equal(r.out.decision, 'allow')
  assert.match(r.warn, /never been reached from here \([^)]*ECONNREFUSED\)/)
  assert.doesNotMatch(r.warn, /certificate was not trusted/)
  assert.match(lapses(home)[0].detail, /ECONNREFUSED/)
})

test('12. an untrusted certificate adds the company-certificate sentence', () => {
  const msg = notProtectedMessage('fetch failed: SELF_SIGNED_CERT_IN_CHAIN')
  assert.equal(msg,
    "[ACP] This machine isn't protected yet: ACP has never been reached from here (fetch failed: SELF_SIGNED_CERT_IN_CHAIN). "
    + 'This call was not checked by ACP; it is listed in ~/.acp/lapse.log. '
    + 'Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer. '
    + "The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate.")
  assert.equal(notProtectedMessage('request timed out'), TIMEOUT_NOTICE)
})

test('13. ACP_FAIL_MODE other than open/closed is ignored and the failmode file decides', async () => {
  await dead(async (base) => {
    const closedHome = tmpHome()
    writeFileSync(join(closedHome, '.acp', 'failmode'), 'closed\n')
    const bogus = await decide(payload(), env(closedHome, base, { ACP_FAIL_MODE: 'sometimes' }))
    assert.equal(bogus.deny, true)
    assert.match(bogus.out.reason, /stays blocked/)

    // An explicit "open" in the environment wins over the file.
    const openHome = tmpHome()
    writeFileSync(join(openHome, '.acp', 'failmode'), 'closed\n')
    const open = await decide(payload(), env(openHome, base, { ACP_FAIL_MODE: 'open' }))
    assert.equal(open.out.decision, 'allow')
    assert.match(open.warn, /isn't protected yet/)
  })
})

test('14. a 429 / 403 carrying an ACP deny on a never-connected machine: the verdict applies and first-contact is written', async () => {
  for (const status of [429, 403]) {
    const home = tmpHome()
    const r = await withGateway(reply(status, { decision: 'deny', reason: 'rate' }), (base) => decide(payload(), env(home, base)))
    assert.equal(r.deny, true, String(status))
    assert.match(r.out.reason, /Denied by policy: rate/)
    assert.doesNotMatch(r.out.reason, /Key rejected|unreachable/i)
    assert.ok(existsSync(fc(home)), String(status))
    assert.ok(!existsSync(join(home, '.acp', 'lapse.log')))
  }
})

test('14b. a 4xx carrying an ACP ask on a never-connected machine: held for approval, first-contact written', async () => {
  const home = tmpHome()
  const r = await withGateway(reply(429, { decision: 'ask', reason: 'needs a human' }), (base) => decide(payload('default'), env(home, base)))
  assert.equal(r.deny, true)
  assert.match(r.out.reason, /Approval required: needs a human/)
  assert.ok(existsSync(fc(home)))
})

test('15. a 403 block page with no verdict on a never-connected machine: unchanged, no first-contact', async () => {
  const home = tmpHome()
  const page = (req, res) => { res.statusCode = 403; res.setHeader('content-type', 'text/html'); res.end('<html><body>Blocked by policy</body></html>') }
  const r = await withGateway(page, (base) => decide(payload(), env(home, base)))
  assert.equal(r.deny, true)
  assert.match(r.out.reason, /Key rejected \(HTTP 403\)/)
  assert.ok(!existsSync(fc(home)))

  const emptyHome = tmpHome()
  const empty = (req, res) => { res.statusCode = 429; res.end() }
  const e = await withGateway(empty, (base) => decide(payload(), env(emptyHome, base)))
  assert.equal(e.out.decision, 'allow')
  assert.match(e.warn, /isn't protected yet/)
  assert.ok(!existsSync(fc(emptyHome)))
})

test('16. never connected but ~/.acp is not writable: unattended tiers blocked as today', async (t) => {
  if (process.getuid?.() === 0) { t.diagnostic('root ignores directory permissions'); return }
  const home = tmpHome()
  writeFileSync(join(home, '.acp', 'lapse.log'), '')
  chmodSync(join(home, '.acp', 'lapse.log'), 0o666)
  chmodSync(join(home, '.acp'), 0o555)
  try {
    const r = await dead((base) => decide(payload(), env(home, base)))
    assert.equal(r.deny, true)
    assert.match(r.out.reason, /stays blocked/)
    assert.equal(readFileSync(join(home, '.acp', 'lapse.log'), 'utf8'), '')
  } finally {
    chmodSync(join(home, '.acp'), 0o755)
  }
})

test('16b. never connected but the lapse line cannot be written: unattended tiers blocked as today', async () => {
  const home = tmpHome()
  mkdirSync(join(home, '.acp', 'lapse.log'))
  const r = await dead((base) => decide(payload(), env(home, base)))
  assert.equal(r.deny, true)
  assert.match(r.out.reason, /stays blocked/)
})

test('17. an unreadable ~/.acp/failmode counts as closed: unattended tiers blocked', async (t) => {
  if (process.getuid?.() === 0) { t.diagnostic('root ignores file permissions'); return }
  const home = tmpHome()
  writeFileSync(join(home, '.acp', 'failmode'), 'open\n')
  chmodSync(join(home, '.acp', 'failmode'), 0o000)
  try {
    const r = await dead((base) => decide(payload(), env(home, base)))
    assert.equal(r.deny, true)
    assert.match(r.out.reason, /stays blocked/)
    assert.ok(!existsSync(join(home, '.acp', 'lapse.log')) || !readFileSync(join(home, '.acp', 'lapse.log'), 'utf8').includes('never-connected'))
  } finally {
    chmodSync(join(home, '.acp', 'failmode'), 0o644)
  }
})
