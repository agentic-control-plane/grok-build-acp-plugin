#!/usr/bin/env node
/**
 * Agentic Control Plane hook for Grok Build (xAI).
 *
 * Grok Build hooks are one-shot shell commands: the harness invokes the
 * command per lifecycle event with a camelCase JSON payload on stdin and
 * reads a decision from stdout. This command handles:
 *
 *   pre_tool_use              -> POST {ACP_GOVERN}/govern/tool-use
 *   post_tool_use (+failure)  -> POST {ACP_GOVERN}/govern/tool-output
 *   stop                      -> session receipt (gatewaystack-connect#606)
 *
 * OUTPUT CONTRACT (verified in the open-source hook runner,
 * crates/codegen/xai-grok-hooks/src/runner/mod.rs, 2026-08-19):
 *   - PreToolUse gates parse ONLY the top-level `decision` field:
 *     "deny" (+ `reason`) blocks; "allow" or absent allows; any other value
 *     is an unknown-decision error. Claude's `hookSpecificOutput.
 *     permissionDecision` is NOT parsed (xAI's own example emits it for
 *     forward-compatibility only), and Claude's legacy "approve"/"block"
 *     values are unknown-decision errors. There is NO "ask" decision.
 *   - Exit code 2 is an alternate deny channel (first stderr line becomes
 *     the reason); a stdout deny is honored regardless of exit code. We
 *     emit both on deny — belt and braces.
 *   - Everything else about a failing hook (timeout, crash, bad JSON) is
 *     FAIL-OPEN by Grok's design. Our unattended fail-closed posture below
 *     therefore rides on the deny channel, not on erroring out.
 *
 * ASK MAPPING: Grok has no ask decision (docs.x.ai/build/features/hooks:
 * "Only an explicit deny blocks"; exit 0 allows, exit 2 denies), and a hook
 * allow does not reach the human — it only declines to deny, after which
 * Grok's own gate auto-approves reads, searches and allow-listed shell
 * commands. An ACP `ask` therefore fails CLOSED in every permission mode:
 * deny, with the ACP reason and the console approval link. Never allow.
 *
 * Unreachability posture (gatewaystack-connect#385, never-brick): interactive
 * sessions fail OPEN with a loud UNGOVERNED warning and a ~/.acp/lapse.log
 * entry; unattended tiers fail CLOSED — nobody is watching, so the block is
 * the safety net. Policy denies are unaffected; this posture only covers the
 * inability to ASK the policy.
 *
 * Never-connected: until the policy check has returned a verdict once on this
 * machine (recorded in ~/.acp/first-contact), an unreachable gateway lets the
 * call proceed on every tier with a rate-limited "not protected yet" notice
 * and a lapse line. An operator fail-closed choice (ACP_FAIL_MODE or
 * ~/.acp/failmode, or a failmode file that cannot be read) turns that off, as
 * does an ~/.acp that cannot be written; a rejected key (401/403) is
 * unaffected. A 4xx that carries an ACP deny or ask is a verdict, not an outage.
 */

import { accessSync, appendFileSync, lstatSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync, unlinkSync, openSync, fstatSync, closeSync, writeSync, fchmodSync, renameSync, constants } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

// acp-net:begin
// Network route for calls to ACP.
//
// Default: the platform fetch, untouched. Only when a proxy or an extra CA
// file is configured does a request leave through the code below: an
// HTTPS-over-CONNECT tunnel built from node:http and node:tls (no
// dependencies), loaded lazily so the default path pays nothing for it.
//
// Sources, in order:
//   1. HTTPS_PROXY / https_proxy (NO_PROXY / no_proxy is honoured)
//   2. ~/.acp/network.json, written by the installer:
//      { "proxy": "http://host:port" | null, "caFile": "<abs path>" | null,
//        "source": "...", "writtenAt": "<ISO time>" }
// NODE_EXTRA_CA_CERTS is honoured by Node itself. When network.json names a
// caFile, its certificates are trusted in addition to Node's roots (and the
// NODE_EXTRA_CA_CERTS file, which Node drops once a custom list is passed).
//
// Proxy timing. The proxy gets NET_PROXY_CONNECT_MS to accept the TCP
// connection (a laptop that left the office network still has the office
// proxy in network.json, and fails here fast). Once connected, it may take
// until NET_PROXY_ANSWER_SHARE of the caller's budget, counted from the start
// of the request, to answer the CONNECT; the rest is left for one direct
// attempt. A proxy that answers the CONNECT with a refusal (407, 403, any
// non-2xx) also gets one direct attempt; a refusal from the proxy is never
// ACP's own answer. The caller's abort signal still bounds everything.
//
// Failed-proxy memory. The hook is a new process for every tool call, so the
// memory is a small file, ~/.acp/proxy-skip.json (owner-only, best-effort).
// After a proxy failure, if ACP itself answered the direct attempt (a 2xx, or
// an error whose body has ACP's JSON shape), later calls skip that proxy and
// go direct for NET_PROXY_SKIP_MS. Any other direct outcome ends the skip.
// A change to network.json ends it too.

// How long the proxy gets to accept the TCP connection before the request
// goes direct instead.
const NET_PROXY_CONNECT_MS = 1000;
// Once connected, the proxy has until this share of the caller's budget
// (from the start of the request) to answer the CONNECT.
const NET_PROXY_ANSWER_SHARE = 0.5;
// The budget assumed when a caller passes none: the per-request timeout most
// of the hook's calls to ACP use.
const NET_DEFAULT_BUDGET_MS = 4000;
// After a proxy failure, when ACP answered the direct attempt, go direct for this long.
const NET_PROXY_SKIP_MS = 60_000;
const NET_SKIP_FILE = "proxy-skip.json";
const NET_SKIP_MAX_BYTES = 4096;
// An error body longer than this is not read for ACP's JSON shape.
const NET_SHAPE_MAX_BYTES = 64 * 1024;

// A CA file larger than this is not read: a certificate bundle is far
// smaller, and a synchronous read of a huge file or a device would stall
// the hook past its own timeout.
const NET_CA_MAX_BYTES = 4 * 1024 * 1024;

function netAbortError() {
  const e = new Error("This operation was aborted");
  e.name = "AbortError";
  return e;
}

function netBareHost(hostname) {
  return String(hostname).toLowerCase().replace(/^\[|\]$/g, "");
}

// "http://user:pass@host:port" -> { host, port, auth, label }, or null when
// empty, malformed, or not an http:// proxy. `label` never carries credentials.
export function parseProxy(raw) {
  if (typeof raw !== "string" || raw.trim() === "") return null;
  const text = raw.trim();
  try {
    const u = new URL(text.includes("://") ? text : `http://${text}`);
    if (u.protocol !== "http:" || !u.hostname) return null;
    const host = netBareHost(u.hostname);
    const port = Number(u.port) || 80;
    const auth = u.username
      ? "Basic " + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64")
      : null;
    return { host, port, auth, label: `${host}:${port}` };
  } catch {
    return null;
  }
}

// NO_PROXY: comma-separated; "*" matches everything; an entry matches the
// host itself and its subdomains; an optional ":port" must match too.
export function noProxyMatch(hostname, port, noProxy) {
  if (typeof noProxy !== "string" || noProxy.trim() === "") return false;
  const host = netBareHost(hostname);
  for (const part of noProxy.split(",")) {
    let entry = part.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    let entryPort = "";
    const m = entry.match(/^([^:]*|\[.*\]):(\d+)$/);
    if (m) { entry = m[1]; entryPort = m[2]; }
    entry = netBareHost(entry).replace(/^\*?\./, "");
    if (!entry) continue;
    if (entryPort && entryPort !== String(port)) continue;
    if (host === entry || host.endsWith(`.${entry}`)) return true;
  }
  return false;
}

// ~/.acp/network.json -> { proxy, caFile }. Anything unexpected (missing,
// not a regular file, bad JSON, relative caFile) reads as "not configured".
export function readNetworkFile(dir) {
  try {
    const p = join(dir, "network.json");
    if (!lstatSync(p).isFile()) return { proxy: null, caFile: null };
    const j = JSON.parse(readFileSync(p, "utf8"));
    if (!j || typeof j !== "object" || Array.isArray(j)) return { proxy: null, caFile: null };
    return {
      proxy: typeof j.proxy === "string" && j.proxy.trim() ? j.proxy.trim() : null,
      caFile: typeof j.caFile === "string" && isAbsolute(j.caFile) ? j.caFile : null,
    };
  } catch {
    return { proxy: null, caFile: null };
  }
}

function netPickEnv(env, names) {
  for (const n of names) {
    const v = env?.[n];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

// -> { proxy: {host,port,auth,label} | null, noProxy, caFile, extraCaFile, dir }
export function resolveNetwork(env = process.env, dir = join(homedir(), ".acp")) {
  const file = readNetworkFile(dir);
  return {
    proxy: parseProxy(netPickEnv(env, ["HTTPS_PROXY", "https_proxy"])) ?? parseProxy(file.proxy ?? ""),
    noProxy: netPickEnv(env, ["NO_PROXY", "no_proxy"]),
    caFile: file.caFile,
    extraCaFile: netPickEnv(env, ["NODE_EXTRA_CA_CERTS"]) || null,
    dir,
  };
}

// null = use the platform fetch exactly as before. Otherwise the route for
// this URL: { proxy | null, caFile | null, extraCaFile, host, port, path, dir }.
export function routeFor(url, net) {
  let u;
  try { u = new URL(String(url)); } catch { return null; }
  if (u.protocol !== "https:" || !net) return null;
  const port = Number(u.port) || 443;
  const proxy = net.proxy && !noProxyMatch(u.hostname, port, net.noProxy) ? net.proxy : null;
  if (!proxy && !net.caFile) return null;
  return {
    proxy, caFile: net.caFile ?? null, extraCaFile: net.extraCaFile ?? null,
    host: netBareHost(u.hostname), port, path: `${u.pathname}${u.search}`,
    dir: net.dir ?? null,
  };
}

async function netLoadCa(route) {
  if (!route.caFile) return undefined; // Node's own trust list, NODE_EXTRA_CA_CERTS included
  const tls = await import("node:tls");
  const ca = [...tls.rootCertificates];
  for (const f of [route.extraCaFile, route.caFile]) {
    if (!f) continue;
    try {
      // Regular files of bundle size only (symlinks followed): never a FIFO or device.
      const st = statSync(f);
      if (!st.isFile() || st.size > NET_CA_MAX_BYTES) continue;
      ca.push(readFileSync(f, "utf8"));
    } catch { /* unreadable: keep the rest */ }
  }
  return ca;
}

// Identifies the network.json in force: a skip recorded under another one
// does not apply.
function netFileKey(dir) {
  try {
    const s = lstatSync(join(dir, "network.json"));
    return `${s.mtimeMs}:${s.size}:${s.ino}`;
  } catch {
    return "none";
  }
}

// True when the proxy-skip file says to go direct past `label` at time `now`.
// Only a small regular file is read (no symlink, FIFO or device). Never throws.
function netSkipActive(dir, label, now) {
  if (!dir) return false;
  let fd = null;
  try {
    const p = join(dir, NET_SKIP_FILE);
    if (!lstatSync(p).isFile()) return false;
    fd = openSync(p, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > NET_SKIP_MAX_BYTES) return false;
    const j = JSON.parse(readFileSync(fd, "utf8"));
    return !!j && j.proxy === label && j.network === netFileKey(dir) &&
      typeof j.until === "number" && now < j.until && j.until - now <= NET_PROXY_SKIP_MS;
  } catch {
    return false;
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
  }
}

// Records the skip, owner-only. Written to a new temp file in the same
// directory (O_EXCL, so nothing planted there is opened) and renamed over
// the target, so a link at the target is replaced, never written through.
// Best-effort: a failure leaves no skip and removes the temp file. Never throws.
function netSkipStart(dir, label, now) {
  if (!dir) return;
  let fd = null;
  let tmp = null;
  try {
    tmp = join(dir, `${NET_SKIP_FILE}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`);
    fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    try { fchmodSync(fd, 0o600); } catch { /* best-effort */ }
    writeSync(fd, JSON.stringify({ proxy: label, until: now + NET_PROXY_SKIP_MS, network: netFileKey(dir) }));
    closeSync(fd);
    fd = null;
    renameSync(tmp, join(dir, NET_SKIP_FILE));
    tmp = null;
  } catch {
    /* best-effort */
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
    if (tmp !== null) try { unlinkSync(tmp); } catch { /* never created */ }
  }
}

function netSkipEnd(dir) {
  if (!dir) return;
  try { unlinkSync(join(dir, NET_SKIP_FILE)); } catch { /* none to end */ }
}

// True when a direct answer came from ACP: a 2xx, or a body that is a JSON
// object with `ok` false or a string `reason`, `error` or `code`. Reads at
// most NET_SHAPE_MAX_BYTES of a clone (more = not ACP's), so the caller
// still gets the whole body. Never throws.
async function netFromAcp(res) {
  if (res.ok) return true;
  let reader = null;
  try {
    if (Number(res.headers.get("content-length")) > NET_SHAPE_MAX_BYTES) return false;
    const body = res.clone().body;
    if (!body) return false;
    reader = body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > NET_SHAPE_MAX_BYTES) return false;
      chunks.push(value);
    }
    reader = null;
    const j = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return !!j && typeof j === "object" && !Array.isArray(j) &&
      (j.ok === false || ["reason", "error", "code"].some((k) => typeof j[k] === "string"));
  } catch {
    return false;
  } finally {
    // Stop reading the clone; the caller's copy is unaffected.
    if (reader) reader.cancel().catch(() => {});
  }
}

// Resolves to the tunnel socket once the proxy answers 2xx. `answerBy` is the
// clock time by which the CONNECT must be answered.
function netProxyConnect(http, route, signal, answerBy) {
  return new Promise((resolve, reject) => {
    const target = `${route.host.includes(":") ? `[${route.host}]` : route.host}:${route.port}`;
    const req = http.request({
      host: route.proxy.host, port: route.proxy.port, method: "CONNECT", path: target, agent: false,
      headers: { Host: target, ...(route.proxy.auth ? { "Proxy-Authorization": route.proxy.auth } : {}) },
    });
    let done = false;
    let timer = null;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    const giveUp = (what) => {
      req.destroy();
      const e = new Error(`proxy ${route.proxy.label} ${what}`);
      e.proxyUnreachable = true;
      finish(reject, e);
    };
    timer = setTimeout(() => giveUp("did not accept the connection"), Math.max(0, Math.min(NET_PROXY_CONNECT_MS, answerBy - Date.now())));
    req.once("socket", (s) => {
      s.once("connect", () => {
        if (done) return;
        clearTimeout(timer);
        timer = setTimeout(() => giveUp("did not answer"), Math.max(0, answerBy - Date.now()));
      });
    });
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("connect", (res, socket, head) => {
      if (res.statusCode < 200 || res.statusCode > 299) {
        socket.destroy();
        const e = new Error(`proxy ${route.proxy.label} refused the connection (HTTP ${res.statusCode})`);
        e.proxyRefused = true;
        finish(reject, e);
        return;
      }
      if (head && head.length) socket.unshift(head);
      finish(resolve, socket);
    });
    req.once("error", (err) => {
      const e = new Error(`proxy ${route.proxy.label} unreachable (${err?.code || err?.message || "error"})`);
      e.proxyUnreachable = true;
      finish(reject, e);
    });
    req.end();
  });
}

function netTlsConnect(tls, isIP, route, rawSocket, ca, signal) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: route.host, port: route.port,
      ...(isIP(route.host) ? {} : { servername: route.host }),
      ...(rawSocket ? { socket: rawSocket } : {}),
      ...(ca ? { ca } : {}),
      ALPNProtocols: ["http/1.1"],
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { socket.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    socket.once("secureConnect", () => finish(resolve, socket));
    socket.once("error", (err) => {
      socket.destroy();
      finish(reject, new Error(`secure connection to ${route.host} failed (${err?.code || err?.message || "error"})`));
    });
  });
}

function netRequest(http, socket, init, route, signal) {
  return new Promise((resolve, reject) => {
    const headers = {};
    const given = init.headers ?? {};
    const pairs = typeof given.entries === "function" && typeof given.get === "function" ? [...given.entries()] : Object.entries(given);
    for (const [k, v] of pairs) headers[k] = String(v);
    const body = init.body == null ? null : Buffer.from(String(init.body), "utf8");
    if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) headers["Content-Length"] = String(body.length);
    const req = http.request({
      host: route.host, port: route.port, defaultPort: 443,
      method: init.method || "GET", path: route.path, headers,
      // No `agent` key here: Node uses createConnection only when no agent is
      // set (agent: false would make a new agent that dials the host itself).
      createConnection: () => socket,
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("error", (err) => finish(reject, new Error(`request to ${route.host} failed (${err?.code || err?.message || "error"})`)));
    req.once("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.once("error", (err) => finish(reject, new Error(`response from ${route.host} failed (${err?.code || err?.message || "error"})`)));
      res.once("end", () => {
        const code = Number(res.statusCode);
        const status = code >= 200 && code <= 599 ? code : 502;
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          try { if (v !== undefined) h.set(k, Array.isArray(v) ? v.join(", ") : String(v)); } catch { /* skip a header fetch would reject */ }
        }
        const payload = status === 204 || status === 205 || status === 304 ? null : Buffer.concat(chunks);
        let response;
        try { response = new Response(payload, { status, statusText: res.statusMessage || "", headers: h }); }
        catch { response = new Response(payload, { status, headers: h }); }
        finish(resolve, response);
      });
    });
    req.end(body ?? undefined);
  });
}

// fetch-shaped: resolves to a real Response; rejects with an Error whose
// message says which hop failed, or with name "AbortError" when init.signal fires.
// Supports what the hook uses: method, headers, a string body, signal.
// `opts.budgetMs` is the caller's total time limit for this request (its
// abort timer), which sets the proxy's answer window; `opts.now` is the
// clock for the proxy-skip memory (tests).
export async function tunnelFetch(url, init = {}, route, opts = {}) {
  const startedAt = Date.now();
  const budgetMs = Number(opts?.budgetMs) > 0 ? Number(opts.budgetMs) : NET_DEFAULT_BUDGET_MS;
  const now = typeof opts?.now === "function" ? opts.now : Date.now;
  const signal = init.signal;
  if (signal?.aborted) throw netAbortError();
  const [http, tls, net] = await Promise.all([import("node:http"), import("node:tls"), import("node:net")]);
  const ca = await netLoadCa(route);
  let rawSocket = null;
  let proxyNote = "";
  let skipping = false;
  if (route.proxy) {
    if (netSkipActive(route.dir, route.proxy.label, now())) {
      skipping = true;
      proxyNote = `proxy ${route.proxy.label} failed recently and is skipped`;
    } else {
      try {
        const answerMs = Math.min(budgetMs, Math.max(NET_PROXY_CONNECT_MS, budgetMs * NET_PROXY_ANSWER_SHARE));
        rawSocket = await netProxyConnect(http, route, signal, startedAt + answerMs);
      } catch (err) {
        // The caller gave up: report that. The proxy could not be reached (off
        // the office network), did not answer in time, or refused the tunnel
        // (it does not carry this host): go direct once with what is left of
        // the budget. If that fails too, the error names both.
        if (!err?.proxyUnreachable && !err?.proxyRefused) throw err;
        proxyNote = err.message;
      }
    }
  }
  if (!proxyNote) {
    const socket = await netTlsConnect(tls, net.isIP, route, rawSocket, ca, signal);
    return await netRequest(http, socket, init, route, signal);
  }
  // One direct attempt after a proxy failure (or while the proxy is skipped).
  let res;
  try {
    res = route.caFile
      ? await netRequest(http, await netTlsConnect(tls, net.isIP, route, null, ca, signal), init, route, signal)
      : await fetch(url, init);
  } catch (direct) {
    netSkipEnd(route.dir);
    if (direct?.name === "AbortError" || direct?.name === "TimeoutError") throw direct;
    throw new Error(`${proxyNote}; direct connection also failed (${direct?.cause?.code || direct?.message || "error"})`);
  }
  // Skip the proxy only once ACP itself has answered directly; any other
  // answer ends a skip, so the next call tries the proxy again.
  const fromAcp = await netFromAcp(res);
  if (!fromAcp) netSkipEnd(route.dir);
  else if (!skipping) netSkipStart(route.dir, route.proxy.label, now());
  // Off the proxy, a 401/403 that is not ACP's may be a firewall's block
  // page, not ACP rejecting the key: report it as a failed connection.
  if ((res.status === 401 || res.status === 403) && !fromAcp) {
    throw new Error(`${proxyNote}; direct connection got HTTP ${res.status} that is not from ACP`);
  }
  return res;
}

// Drop-in for fetch(url, init) on every call to ACP. `opts.budgetMs` is the
// caller's time limit for the request (see tunnelFetch). `opts.env` /
// `opts.dir` are for callers that carry their own environment or ~/.acp
// location, and tests; `opts.now` is for tests.
let netCached;
export function acpFetch(url, init, opts) {
  let route = null;
  try {
    const own = opts && (opts.env !== undefined || opts.dir !== undefined);
    const net = own ? resolveNetwork(opts.env ?? process.env, opts.dir ?? join(homedir(), ".acp")) : (netCached ??= resolveNetwork());
    route = routeFor(url, net);
  } catch {
    route = null;
  }
  if (!route) return fetch(url, init);
  return tunnelFetch(url, init, route, opts);
}
// acp-net:end

export const HOOK_VERSION = '0.3.0'

/** 200 KB ceiling on tool output sent for post-hoc scanning (matches the backend). */
const POST_HOOK_PAYLOAD_CEILING = 200 * 1024

/** Hook decision budget: control-plane calls answer fast or get out of the way.
 * Keep well under the registered hook timeout (30s in hooks/acp.json) so the
 * fail posture below decides the outcome, not Grok's own fail-open timeout. */
const CHECK_TIMEOUT_MS = 4000

const ACP_DIR = join(homedir(), '.acp')

function acpDir(env = process.env) {
  return env.HOME ? join(env.HOME, '.acp') : ACP_DIR
}

function readToken(env = process.env) {
  if (env.ACP_BEARER_TOKEN) return env.ACP_BEARER_TOKEN
  // Same order as the other harness plugins' credential lookup — keep in sync.
  for (const file of ['credentials', 'proxy-key']) {
    try {
      const value = readFileSync(join(acpDir(env), file), 'utf8').trim()
      if (value) return value
    } catch { /* absent or unreadable — try the next path */ }
  }
  return null
}

function lapseLine(fields, env = process.env) {
  try {
    const dir = acpDir(env)
    mkdirSync(dir, { recursive: true })
    appendFileSync(
      join(dir, 'lapse.log'),
      JSON.stringify({ at: new Date().toISOString(), client: 'grok-build-hook', ...fields }) + '\n',
    )
  } catch { /* the lapse log is best-effort — never block a call on it */ }
}

// --- Never-connected posture. ~/.acp/first-contact is written once, the first
// time the pre-call policy check returns a verdict, and shared by every ACP
// hook on the machine. Until it exists, an unreachable gateway lets calls
// proceed on every tier with a rate-limited notice; after, the fail posture
// below applies unchanged. ---
const FIRST_CONTACT_FILE = 'first-contact'
const NOT_PROTECTED_NOTICE_MS = 10 * 60 * 1000

// True only when <dir>/first-contact is cleanly absent. Any other error reads as "connected".
function neverConnected(dir) {
  try { lstatSync(join(dir, FIRST_CONTACT_FILE)); return false }
  catch (e) { return e?.code === 'ENOENT' }
}

// Called when the policy check returns a verdict. Writes once; never throws; never rewrites.
function markFirstContact(dir, client) {
  try {
    lstatSync(join(dir, FIRST_CONTACT_FILE))
    return
  } catch (e) {
    if (e?.code !== 'ENOENT') return
  }
  try {
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, FIRST_CONTACT_FILE), JSON.stringify({ at: new Date().toISOString(), client }) + '\n', { flag: 'wx' })
  } catch { /* already there, or not writable: never touch the call path */ }
}

// True when the notice should be shown now: at most once per 10 minutes per machine.
// Fails toward showing: an unwritable marker repeats the notice, it never hides it.
function claimNotProtectedNotice(dir, now = Date.now()) {
  const marker = join(dir, 'notices', 'not-protected')
  try {
    let last = 0
    try { last = Date.parse(readFileSync(marker, 'utf8').trim()) || 0 } catch { /* absent */ }
    if (last <= now && now - last < NOT_PROTECTED_NOTICE_MS) return false
    mkdirSync(join(dir, 'notices'), { recursive: true })
    writeFileSync(marker, new Date(now).toISOString())
    return true
  } catch {
    return true
  }
}

// Operator's explicit choice. Same read order as the other ACP hooks: env first, then the file.
// Used only to switch the never-connected rule off.
function operatorFailClosed(dir, env = process.env) {
  const v = String(env.ACP_FAIL_MODE || '').trim().toLowerCase()
  if (v === 'open' || v === 'closed') return v === 'closed'
  try { return readFileSync(join(dir, 'failmode'), 'utf8').trim().toLowerCase() === 'closed' }
  // Missing file: no choice made. A file that exists but cannot be read may
  // say "closed", so it counts as closed.
  catch (e) { return e?.code !== 'ENOENT' }
}

// Writes the never-connected lapse line. True only when ~/.acp is writable (so
// the first verdict can ever write first-contact) and the line was written;
// otherwise the machine could stay "never connected" for good, and the caller
// applies today's outage posture instead.
function logNeverConnected(fields, env = process.env) {
  try {
    const dir = acpDir(env)
    mkdirSync(dir, { recursive: true })
    accessSync(dir, constants.W_OK)
    appendFileSync(
      join(dir, 'lapse.log'),
      JSON.stringify({ at: new Date().toISOString(), client: 'grok-build-hook', ...fields, posture: 'never-connected' }) + '\n',
    )
    return true
  } catch {
    return false
  }
}

export function notProtectedMessage(detail) {
  const cert = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|certificate/i.test(String(detail))
  return `[ACP] This machine isn't protected yet: ACP has never been reached from here (${detail}). `
    + 'This call was not checked by ACP; it is listed in ~/.acp/lapse.log. '
    + 'Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer.'
    + (cert ? " The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate." : '')
}

// Reason text for a failed policy check: today's text, plus the system error code when there is one
// ("fetch failed" alone tells the user nothing; "fetch failed: SELF_SIGNED_CERT_IN_CHAIN" does).
function failureDetail(err, timeoutText, fallback = 'network error') {
  if (err?.name === 'AbortError' || err?.name === 'TimeoutError') return timeoutText
  const msg = err?.message || fallback
  const code = err?.cause?.code
  return typeof code === 'string' && !msg.includes(code) ? `${msg}: ${code}` : msg
}

// True the first time the workspace-deleted notice is asked for in a session,
// false after (gatewaystack-connect#1693, ported from claude-code-acp-plugin
// 0.29.3). With no session id, at most once per 24h via a timestamp marker.
// Fails toward showing the notice: an unwritable marker means it repeats,
// not vanishes.
const DELETED_NOTICE_WINDOW_MS = 24 * 60 * 60 * 1000
function firstDeletedNoticeThisSession(sessionId, env = process.env) {
  const dir = join(acpDir(env), 'notices')
  const id = String(sessionId ?? '').replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120)
  try {
    mkdirSync(dir, { recursive: true })
    if (!id || id === 'unknown') {
      const marker = join(dir, 'workspace-deleted.no-session')
      let last = 0
      try { last = Date.parse(readFileSync(marker, 'utf8').trim()) || 0 } catch { /* absent */ }
      if (Date.now() - last < DELETED_NOTICE_WINDOW_MS) return false
      writeFileSync(marker, new Date().toISOString())
      return true
    }
    writeFileSync(join(dir, `workspace-deleted.${id}`), new Date().toISOString(), { flag: 'wx' })
    return true
  } catch (e) {
    return e?.code !== 'EEXIST'
  }
}

const KEY_FIX = 'Fix: re-run the installer (curl -sf https://agenticcontrolplane.com/install.sh | bash) or create a key at https://cloud.agenticcontrolplane.com/settings/api-keys and save it: echo \'gsk_...\' > ~/.acp/credentials'
const DELETED_FIX = 'The ACP workspace this machine was connected to has been deleted. To remove ACP from this machine: acp-uninstall (older installs without it: curl -sf https://agenticcontrolplane.com/uninstall.sh | bash). To keep using ACP, re-run the installer: curl -sf https://agenticcontrolplane.com/install.sh | bash'

/** Modes where a human answers prompts. Everything else has an empty chair. */
const ATTENDED_MODES = new Set(['default', 'plan'])

/**
 * Tier resolution, in trust order: explicit env, config file, CI markers,
 * then the payload's own permissionMode — `bypassPermissions` and `dontAsk`
 * mean no human is answering prompts (fail-closed posture). `auto` keeps a
 * human at the terminal (the classifier only auto-answers), so it stays
 * interactive for the unreachability posture even though asks fail closed.
 */
function resolveTier(env = process.env, config = {}, permissionMode) {
  if (env.ACP_AGENT_TIER) return env.ACP_AGENT_TIER
  if (config.agent_tier) return config.agent_tier
  if (env.CI) return 'background'
  if (permissionMode === 'bypassPermissions' || permissionMode === 'dontAsk') return 'background'
  return 'interactive'
}

/** Read a field under both Grok's camelCase and Claude's snake_case. */
const pick = (obj, ...keys) => {
  for (const k of keys) if (obj?.[k] !== undefined) return obj[k]
  return undefined
}

/**
 * Grok-native → canonical tool names (the inverse of the alias table in
 * Grok's own hooks guide). The gateway's content floors key on the canonical
 * vocabulary — sending `run_terminal_command` verbatim sailed a hardline
 * `rm -rf /` straight past the floor in live verification (2026-08-19), so
 * the canonical name goes in `tool_name` and the native name rides along as
 * `client_tool_name` for audit fidelity. Unknown names (including MCP
 * `server__tool` forms) pass through unchanged.
 */
const CANONICAL_TOOL = {
  run_terminal_command: 'Bash',
  read_file: 'Read',
  search_replace: 'Edit',
  grep: 'Grep',
  list_dir: 'Glob',
  web_search: 'WebSearch',
  spawn_subagent: 'Task',
}

/** Canonicalize event spellings: "pre_tool_use" / "PreToolUse" / "preToolUse". */
function canonEvent(value) {
  const flat = String(value ?? '').replace(/[_-]/g, '').toLowerCase()
  const map = {
    pretooluse: 'PreToolUse',
    posttooluse: 'PostToolUse',
    posttoolusefailure: 'PostToolUseFailure',
    stop: 'Stop',
    subagentstop: 'SubagentStop',
    sessionstart: 'SessionStart',
    permissiondenied: 'PermissionDenied',
  }
  return map[flat] ?? (value || 'PreToolUse')
}

function normalize(payload, env = process.env) {
  return {
    event: canonEvent(
      pick(payload, 'hookEventName', 'hook_event_name', 'event') ?? env.GROK_HOOK_EVENT,
    ),
    toolName: pick(payload, 'toolName', 'tool_name', 'tool') ?? 'unknown',
    toolInput: pick(payload, 'toolInput', 'tool_input', 'input') ?? {},
    toolOutput: pick(payload, 'toolOutput', 'tool_output', 'result', 'output'),
    toolUseId: pick(payload, 'toolUseId', 'tool_use_id'),
    sessionId: pick(payload, 'sessionId', 'session_id') ?? env.GROK_SESSION_ID,
    cwd: pick(payload, 'cwd', 'workspaceRoot', 'workspace_root') ?? env.GROK_WORKSPACE_ROOT ?? process.cwd(),
    permissionMode: pick(payload, 'permissionMode', 'permission_mode'),
  }
}

/**
 * Encode a decision in Grok's vocabulary, with Claude's camelCase
 * `hookSpecificOutput` alongside for forward-compatibility (the pattern
 * xAI's own example hook uses; unknown stdout keys are tolerated).
 */
function encodeDeny(reason, event) {
  return {
    decision: 'deny',
    reason,
    hookSpecificOutput: {
      hookEventName: event,
      permissionDecision: 'deny',
      permissionDecisionReason: reason,
    },
  }
}

const ALLOW = { decision: 'allow' }

/**
 * Operational overrides live in ~/.acp/config.json (govern_base, console_base,
 * agent_tier, shadow, check_timeout_ms). Env wins when present — Grok passes
 * the environment through, and per-hook `env` maps can set these too.
 */
function readConfig(env = process.env) {
  try {
    return JSON.parse(readFileSync(join(acpDir(env), 'config.json'), 'utf8'))
  } catch { return {} }
}

async function post(base, headers, path, payload, timeoutMs, env = process.env) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    // Bare fetch unless a proxy or company CA is configured (see acp-net above).
    const url = `${base}${path}`
    const init = { method: 'POST', headers, body: JSON.stringify(payload), signal: controller.signal }
    const res = await acpFetch(url, init, { env, dir: acpDir(env), budgetMs: timeoutMs })
    if (!res.ok) {
      // Tagged so the retry can tell "the server answered with a status" from
      // "the request never landed". Re-rolling a 429 would deepen the rate
      // limit it is reporting.
      const err = new Error(`HTTP ${res.status}${res.statusText ? ` ${res.statusText}` : ''}`)
      err.httpStatus = res.status
      if (res.status >= 400 && res.status < 500) {
        // A 4xx body may carry a machine-readable `code` (workspace_deleted).
        const errBody = await res.json().catch(() => null)
        // A 4xx that carries an ACP deny or ask (a rate limit, a policy 403)
        // is a verdict: hand it back to be applied like any other answer.
        if (errBody?.decision === 'deny' || errBody?.decision === 'ask') return errBody
        if (typeof errBody?.code === 'string') err.acpCode = errBody.code
      }
      throw err
    }
    return await res.json()
  } finally {
    clearTimeout(timer)
  }
}

// --- Session receipt bookkeeping. Each hook invocation is a fresh process,
// so counts live in a per-session file; a stats failure must never affect a
// call, so every touch is wrapped. ---
function statsPath(sessionId) {
  return join(ACP_DIR, 'grok-sessions', `${String(sessionId).replace(/[^\w-]/g, '_')}.json`)
}

function bump(sessionId, field) {
  if (!sessionId) return
  try {
    mkdirSync(join(ACP_DIR, 'grok-sessions'), { recursive: true })
    const p = statsPath(sessionId)
    let s = { calls: 0, denied: 0, asked: 0, notices: 0 }
    try { s = JSON.parse(readFileSync(p, 'utf8')) } catch { /* first call this session */ }
    s[field] = (s[field] ?? 0) + 1
    writeFileSync(p, JSON.stringify(s))
  } catch { /* bookkeeping only */ }
}

export function buildReceiptMessage(stats, sessionId, consoleBase = 'https://cloud.agenticcontrolplane.com') {
  if (!stats || !(stats.calls > 0)) return null
  const parts = [`${stats.calls} tool call${stats.calls === 1 ? '' : 's'} governed`]
  if (stats.denied > 0) parts.push(`${stats.denied} denied`)
  if (stats.asked > 0) parts.push(`${stats.asked} held for approval`)
  if (stats.notices > 0) parts.push(`${stats.notices} shadow notice${stats.notices === 1 ? '' : 's'}`)
  const url = `${consoleBase}/sessions/${encodeURIComponent(String(sessionId))}`
  return `[ACP] Session receipt: ${parts.join(' · ')} — review this session: ${url}`
}

export async function decide(payload, env = process.env) {
  const call = normalize(payload, env)
  const config = readConfig(env)
  const tier = resolveTier(env, config, call.permissionMode)
  const token = readToken(env)

  if (!token) {
    // Loud, once per invocation, plus a durable lapse line — an uncredentialed
    // control plane must never be mistaken for a live one. Grok has no
    // systemMessage channel, so the warning rides stderr into the scrollback.
    lapseLine({ kind: 'UNGOVERNED', reason: 'no-credentials', tool: call.toolName, session: call.sessionId })
    const warn = '[ACP] ⚠ UNGOVERNED: no credential (ACP_BEARER_TOKEN or ~/.acp/credentials) — '
      + 'tool calls run WITHOUT policy checks and ACP has no record of them. '
      + 'Connect at https://cloud.agenticcontrolplane.com'
    return { out: ALLOW, warn }
  }

  const govern = (env.ACP_GOVERN_BASE ?? env.ACP_API_BASE ?? config.govern_base ?? 'https://govern.agenticcontrolplane.com').replace(/\/$/, '')
  const headers = {
    'Authorization': `Bearer ${token}`,
    'Content-Type': 'application/json',
    'X-GS-Client': `grok-build-hook/${HOOK_VERSION}`,
  }
  const timeoutMs = Number(env.ACP_CHECK_TIMEOUT_MS) || Number(config.check_timeout_ms) || CHECK_TIMEOUT_MS
  const base = {
    tool_name: CANONICAL_TOOL[call.toolName] ?? call.toolName,
    client_tool_name: call.toolName,
    tool_input: call.toolInput,
    session_id: call.sessionId,
    cwd: call.cwd,
    hook_event_name: call.event,
    agent_tier: tier,
  }

  if (call.event === 'Stop' || call.event === 'SubagentStop') {
    // Session end: emit the receipt to stderr (scrollback) and clear the
    // counter file. Never emit a Stop-gate decision — a receipt must not be
    // able to block the agent from stopping.
    try {
      const p = statsPath(call.sessionId)
      const s = JSON.parse(readFileSync(p, 'utf8'))
      unlinkSync(p)
      const line = buildReceiptMessage(s, call.sessionId, env.ACP_CONSOLE_BASE ?? config.console_base)
      return line ? { out: {}, warn: line } : { out: {} }
    } catch { return { out: {} } }
  }

  if (call.event === 'PostToolUse' || call.event === 'PostToolUseFailure') {
    let outputStr = typeof call.toolOutput === 'string' ? call.toolOutput : JSON.stringify(call.toolOutput ?? '')
    if (Buffer.byteLength(outputStr, 'utf8') > POST_HOOK_PAYLOAD_CEILING) {
      outputStr = outputStr.slice(0, POST_HOOK_PAYLOAD_CEILING)
    }
    let data
    try {
      data = await post(govern, headers, '/govern/tool-output', { ...base, tool_output: outputStr }, timeoutMs, env)
    } catch {
      // Post-hoc scanning is observability: silent pass-through, the call
      // already ran. The pre-call check is where unreachability gets loud.
      return { out: {} }
    }
    if (data.action === 'block') {
      // Grok's PreToolUse is its only blocking tool event — a post-hoc block
      // can't stop anything here, so it degrades to a loud audit line. The
      // gateway still has the full record.
      bump(call.sessionId, 'denied')
      return { out: {}, warn: `[ACP] Flagged after the fact: ${data.reason ?? 'policy'} — recorded in the audit log.` }
    }
    if (typeof data.notice === 'string' && data.notice.trim() && !/^(off|0|false)$/i.test(env.ACP_SHADOW ?? config.shadow ?? '')) {
      // Shadow-mode counterfactual (#607): advisory, arrives with action "pass".
      bump(call.sessionId, 'notices')
      return { out: {}, warn: data.notice }
    }
    return { out: {} }
  }

  // PreToolUse resolves against the pre-call policy.
  let data
  try {
    try {
      data = await post(govern, headers, '/govern/tool-use', base, timeoutMs, env)
    } catch (first) {
      // Retry once before applying the fail posture (gatewaystack-connect#690):
      // slow answers are cold starts, so the retry lands on a warm instance.
      // Retry only a transport failure — an HTTP status is the server answering.
      if (first?.httpStatus !== undefined) throw first
      data = await post(govern, headers, '/govern/tool-use', base, timeoutMs, env)
    }
  } catch (error) {
    // A 401/403 is NOT the gateway being down — it is this machine's key being
    // revoked, mistyped, or from a deleted workspace. Reading it as "gateway
    // unreachable" left a user running ungoverned for hours believing it was
    // our outage. Same tier posture as an outage (interactive fails open,
    // unattended stays blocked), but the message names the cause and the fix.
    // `code: "workspace_deleted"`: the owner deleted the workspace on purpose —
    // say so once per session with how to remove ACP, then proceed silently.
    // (gatewaystack-connect#1693, ported from claude-code-acp-plugin 0.29.3.)
    const status = error?.httpStatus
    if (status === 401 || status === 403) {
      const deleted = error.acpCode === 'workspace_deleted'
      const fix = deleted ? DELETED_FIX : KEY_FIX
      if (tier === 'interactive') {
        lapseLine({ kind: 'UNGOVERNED', tool: call.toolName, tier, detail: `key rejected (HTTP ${status})` }, env)
        if (deleted && !firstDeletedNoticeThisSession(call.sessionId, env)) return { out: ALLOW }
        const warn = `[ACP] ⚠ KEY REJECTED (HTTP ${status}): the key in ~/.acp/credentials is revoked or invalid — this call proceeded UNGOVERNED and unlogged, and every call will until it is fixed. ${fix}`
        return { out: ALLOW, warn }
      }
      return {
        out: encodeDeny(
          `[ACP] Key rejected (HTTP ${status}) — the key in ~/.acp/credentials is revoked or invalid; ${tier} tier stays blocked until it is fixed. ${fix}`,
          call.event),
        deny: true,
      }
    }
    const detail = failureDetail(error, 'request timed out')
    const dir = acpDir(env)
    if (!operatorFailClosed(dir, env) && neverConnected(dir)
      && logNeverConnected({ kind: 'UNGOVERNED', tool: call.toolName, tier, detail }, env)) {
      // ACP has never answered from this machine (typically a proxy or
      // firewall in the way): proceed on every tier with a rate-limited notice.
      return claimNotProtectedNotice(dir) ? { out: ALLOW, warn: notProtectedMessage(detail) } : { out: ALLOW }
    }
    if (tier === 'interactive') {
      lapseLine({ kind: 'UNGOVERNED', tool: call.toolName, tier, detail }, env)
      const warn = `[ACP] ⚠ UNGOVERNED: gateway unreachable (${detail}) — ${call.toolName} proceeded WITHOUT policy check. Lapse logged to ~/.acp/lapse.log.`
      return { out: ALLOW, warn }
    }
    return {
      out: encodeDeny(
        `[ACP] Gateway unreachable (${detail}) — ${tier} tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`,
        call.event),
      deny: true,
    }
  }

  if (data?.decision === 'allow' || data?.decision === 'deny' || data?.decision === 'ask') {
    markFirstContact(acpDir(env), headers['X-GS-Client'])
  }

  bump(call.sessionId, 'calls')
  if (data.decision === 'deny') {
    bump(call.sessionId, 'denied')
    return { out: encodeDeny(`[ACP] Denied by policy: ${data.reason ?? 'policy did not return a reason'}`, call.event), deny: true }
  }
  if (data.decision === 'ask') {
    bump(call.sessionId, 'asked')
    // Grok has no ask decision and a hook "allow" only declines to deny: the
    // call then falls through to Grok's own gate, which auto-approves reads,
    // searches and allow-listed shell commands — so an allow here would turn
    // a policy ask into a silent allow. Fail closed in every mode; the reason
    // carries the ACP verdict and the place to approve it.
    const where = ATTENDED_MODES.has(call.permissionMode)
      ? 'Grok hooks cannot prompt, so the call is held'
      : `nobody is at the prompt in ${call.permissionMode ?? 'this'} mode, so the call is held`
    const reason = `[ACP] Approval required: ${data.reason ?? 'approval required'} — ${where}. Approve it: ${(env.ACP_CONSOLE_BASE ?? config.console_base ?? 'https://cloud.agenticcontrolplane.com')}/activity`
    return { out: encodeDeny(reason, call.event), deny: true }
  }
  if (data.warning) return { out: ALLOW, warn: String(data.warning) }
  return { out: ALLOW }
}

export async function runHook(fallbackEvent) {
  let raw = ''
  for await (const chunk of process.stdin) raw += chunk
  let payload = {}
  try { payload = JSON.parse(raw) } catch { /* empty or non-JSON stdin — still answer */ }
  if (fallbackEvent && payload.hookEventName === undefined && payload.hook_event_name === undefined) {
    payload.hookEventName = fallbackEvent
  }

  let result
  try {
    result = await decide(payload)
  } catch (error) {
    // A hook crash must never take the harness down with it: fail open with
    // a loud trace rather than let an unhandled rejection decide anything.
    lapseLine({ kind: 'HOOK_ERROR', detail: error?.message })
    result = { out: ALLOW, warn: `[ACP] hook error (${error?.message ?? 'unknown'}) — call proceeded WITHOUT policy check` }
  }
  // On deny, stderr's first line doubles as the reason for the exit-2 channel.
  if (result.deny) {
    process.stderr.write((result.out.reason ?? 'denied by ACP') + '\n')
  } else if (result.warn) {
    process.stderr.write(result.warn + '\n')
  }
  process.stdout.write(JSON.stringify(result.out) + '\n')
  // Exit 2 is Grok's alternate deny channel; the stdout deny is authoritative
  // either way, so this only hardens against stdout parse edge cases.
  if (result.deny) process.exitCode = 2
}

// Only run the CLI when invoked directly — tests import decide() without I/O.
// Compare real paths, not a hand-built URL: a path with spaces, a symlink or a
// Windows path never matched `file://${argv[1]}`, and a hook that silently
// exits 0 is an allow.
function isEntryPoint() {
  const script = process.argv[1]
  if (!script) return false
  try {
    return realpathSync(script) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    try { return pathToFileURL(script).href === import.meta.url } catch { return false }
  }
}

if (isEntryPoint()) {
  runHook()
}
