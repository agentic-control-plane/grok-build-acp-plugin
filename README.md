# @agenticcontrolplane/grok-build

![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen) ![license](https://img.shields.io/badge/license-MIT-blue)

[Agentic Control Plane](https://agenticcontrolplane.com) governance hook for **Grok Build** (xAI's coding agent). Every tool call is checked against your workspace policy before it runs. Grok Build fires `PreToolUse` hooks in every permission mode, so the check also runs in `--always-approve`.

Before any tool runs, ACP is consulted via `/govern/tool-use`; after it runs, the output goes to `/govern/tool-output` for audit and PII scan. Session end emits a receipt with a review link.

## Install

```bash
curl -fsSL https://agenticcontrolplane.com/install.sh | bash -s -- --only=grok
```

The installer detects Grok Build, places the hook at `~/.acp/hooks/grok-build/hook.mjs`, and registers it in `~/.grok/hooks/acp.json` (user-global, so there is no per-project trust prompt).

**Verify it:** In a fresh Grok Build session, ask the agent to run `pwd` using `run_terminal_command`. Check the decision in [Activity → Calls](https://cloud.agenticcontrolplane.com/activity). The session-end receipt also links to the review. If the command ran but ACP reported `UNGOVERNED`, it wasn’t a successful policy check.

### Manual install

```bash
mkdir -p ~/.acp/hooks/grok-build ~/.grok/hooks
curl -fsSL https://raw.githubusercontent.com/agentic-control-plane/grok-build-acp-plugin/main/hook.mjs \
  -o ~/.acp/hooks/grok-build/hook.mjs
curl -fsSL https://raw.githubusercontent.com/agentic-control-plane/grok-build-acp-plugin/main/hooks/acp.json \
  -o ~/.grok/hooks/acp.json
```

Credentials live at `~/.acp/credentials` (the installer provisions them; or paste a workspace key from [cloud.agenticcontrolplane.com](https://cloud.agenticcontrolplane.com)).

## What it does

| Grok event | ACP call | Effect |
|---|---|---|
| `PreToolUse` | `POST /govern/tool-use` | `deny` blocks the call (top-level `decision:"deny"` + exit 2, both channels); `ask` resolves by mode (below); `allow` proceeds |
| `PostToolUse` / `PostToolUseFailure` | `POST /govern/tool-output` | Audit + PII scan; a post-hoc block degrades to a loud audit line (Grok's only blocking tool event is `PreToolUse`) |
| `Stop` | none | Session receipt in the scrollback with a console review link |

**Tool-name mapping.** Grok's native names (`run_terminal_command`, `read_file`, `search_replace`, …) are mapped to the canonical vocabulary before the policy check so content floors fire. For example, `rm -rf /` hits the hardline floor under the native name. The native name is preserved as `client_tool_name` in the audit record. Unknown and MCP (`server__tool`) names pass through.

## The ask decision

Grok Build's hook contract has no `ask`. A gate hook can only deny or decline to deny ([docs](https://docs.x.ai/build/features/hooks): "Only an explicit `deny` blocks"; exit 0 allows, exit 2 denies). A hook allow does not reach the human: the call falls through to Grok's own permission gate, which auto-approves reads, searches and allow-listed shell commands. Letting an ACP `ask` through would therefore turn a policy ask into a silent allow.

So an ACP `ask` fails **closed in every permission mode** (`default`, `plan`, `auto`, `bypassPermissions`, headless): the call is denied with the ACP reason and the console link (`hook.mjs`, `data.decision === 'ask'`). Approve it on the dashboard and re-run, or set an allow rule for the tool.

## Failure posture

Grok Build hooks are **fail-open by design**: a timed-out, crashed, or malformed hook logs and allows. This hook sets its own posture instead of inheriting Grok's. If the gateway is unreachable:

- **Interactive sessions** (`default`/`plan`/`auto`) fail **open**, loudly: `[ACP] ⚠ UNGOVERNED` on stderr and a durable line in `~/.acp/lapse.log`.
- **Unattended tiers** (`bypassPermissions`, `dontAsk`, or `CI` set) fail **closed**. A headless run with none of those signals counts as interactive. Nobody is watching, so the block is the safety net.
- On a machine that has never had an answer from ACP (no `~/.acp/first-contact`), every tier proceeds with a "not protected yet" notice and a `lapse.log` line, unless `ACP_FAIL_MODE=closed` or `~/.acp/failmode` says `closed` (or cannot be read), or `~/.acp` cannot be written. Runners whose home directory does not persist between jobs (fresh CI runners, containers) never keep `first-contact`, so set `ACP_FAIL_MODE=closed` there to keep unattended runs blocked when ACP cannot be reached.
- There is one retry on transport failure before the posture applies (cold starts answer on the second try). HTTP error statuses are the server answering and are never retried.
- The registered hook timeout (30s) sits far above the internal 4s decision budget, so this hook's posture decides the outcome, not Grok's fail-open timer.

`--always-approve` bypasses Grok's own prompts but not this hook, because Grok fires deny rules and PreToolUse hooks in every mode.

## Configuration

Environment (or `~/.acp/config.json` with snake_case keys, for setups where env doesn't reach hooks):

| Env | Config key | Default |
|---|---|---|
| `ACP_BEARER_TOKEN` | none | `~/.acp/credentials` |
| `ACP_GOVERN_BASE` | `govern_base` | `https://govern.agenticcontrolplane.com` |
| `ACP_CONSOLE_BASE` | `console_base` | `https://cloud.agenticcontrolplane.com` |
| `ACP_AGENT_TIER` | `agent_tier` | resolved from `permissionMode` / CI |
| `ACP_CHECK_TIMEOUT_MS` | `check_timeout_ms` | `4000` |
| `ACP_SHADOW` | `shadow` | shadow-mode notices on |

## Tests

```bash
node --test test/*.test.mjs
```

Offline tests against a mock gateway cover payload parsing in both vocabularies, deny/ask/allow, both fail postures, retry behavior, tool-name mapping and receipts.

## Which ACP?

This is the **Agentic Control Plane**. Grok Build also speaks Zed's **Agent Client Protocol** (`grok agent stdio`), an editor-integration protocol that shares the acronym. [Disambiguation.](https://agenticcontrolplane.com/acp-vs-acp)

## Proxies and company certificates

If your network sends HTTPS through a proxy, ACP uses it. It reads `HTTPS_PROXY` (and `NO_PROXY`) first, then the proxy the installer saved in `~/.acp/network.json`. If your company inspects HTTPS with its own certificate, set `NODE_EXTRA_CA_CERTS` to that certificate file, or let the installer save it. With none of these set, nothing changes.

## License

MIT
