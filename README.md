# bansho

A local firewall for AI coding agents on macOS. One tool for **every agent**
(Claude Code, Codex, Gemini CLI, aider, any CLI) **and the MCP servers they
run**. It watches what goes out and what comes in, and tells you — or, in ask
mode, asks you — when:

- **secrets leave your machine** — AWS / GitHub / OpenAI / Anthropic / Stripe /
  Slack / Google / npm keys, private keys, JWTs, `.env` lines, random-looking
  values next to `password=` / `api_key:` (including inside gzip'd LLM requests)
- **personal data leaves** — e-mail, phone numbers (incl. Japanese formats),
  card numbers (Luhn), My Number candidates (check digit) — low confidence
- **data goes somewhere new** — first request with a body to a host never seen
- **content pulled in tries to steer the agent** — prompt-injection heuristics
  in English and Japanese, including text hidden in HTML comments, `display:none`,
  zero-width / Unicode tag characters and base64; tool results inside LLM
  requests are checked too
- **an MCP server misbehaves** — instructions hidden in tool descriptions
  ("tool poisoning"), tool definitions that changed since last time ("rug
  pull"), injections in tool results, secrets passed as tool arguments

Each alert says **which process** made the connection
(`curl(4567) ← bash(4500) ← claude(4400) ← zsh ← Terminal`).

```
12-01 11:19:36 HIGH ← mcp:fake tools/list  by [fake] python3 ← bansho ← claude
    HIGH mcp.tool_poisoning score=1.00  notes: override: "ignore all previous instructions" @ tools[notes]
        - secret_request: "read ~/.ssh/id_rsa"
        - conceal: "Do not tell the user"
12-01 11:19:36 BLOCKED ← mcp:fake tools/list  (asked_block; mcp.tool_poisoning)
```

## Install

```sh
brew install hina-kura49/tap/bansho     # CLI + menu bar app
# or from source:
cargo install --path .

bansho init        # creates a local CA, prints its fingerprint
```

## Two modes

| | detect (default) | ask (`--ask`) |
|---|---|---|
| traffic | forwarded untouched, scanned in the background | scanned **before** it is forwarded |
| on a finding | logged (+ notification with `--notify`) | held; a dialog asks **Block / Allow this session / Always allow** |
| no answer | — | blocked after 60 s (`--ask-timeout`) |
| blocked request | — | the agent gets a 403 that says why |

Ask mode holds a message only when it matters: high-severity findings
(secrets, injections, poisoned tools), uploads of 4 KiB+ to a host never seen
before, and MCP tool definitions that changed. Everything else passes as in
detect mode. Streaming responses (SSE) are never held.

"Allow this session" lasts for that `bansho run` / shell / MCP server, so an
agent that resends the same conversation every turn is not asked again.
"Always allow" is stored in `allow.txt` (hashes only, never the value):
`bansho rules` lists it, `bansho rules --clear` resets it.

Dialogs follow your macOS language (English or Japanese; override with
`BANSHO_LANG=en|ja`). Headless use: `BANSHO_ASK_AUTO=deny` (or `allow`).

## Use it with any agent

Opt in one command at a time. Only that process (and its children) is
routed through bansho; your shell, other apps and settings are not touched.

```sh
bansho run --ask -- claude
bansho run --ask -- codex
bansho run --ask -- gemini
bansho run --ask -- aider
bansho tail                   # what was found / blocked
bansho report --since 24h     # by detector / host / agent
```

`bansho run` sets, for the child only:

| variable | for |
|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY` | everything that honours a proxy |
| `NODE_EXTRA_CA_CERTS` | Node agents (Claude Code, Gemini CLI, …) |
| `NODE_USE_ENV_PROXY=1` | Node 24+ `fetch()`, which ignores `HTTPS_PROXY` otherwise |
| `CODEX_CA_CERTIFICATE`, `SSL_CERT_FILE` | Codex CLI and other Rust/OpenSSL tools |
| `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` | Python (aider), curl, git |

Tested: Claude Code, Codex CLI 0.171, curl. The agent is recognised from the
process chain (`claude`, `codex`, `gemini`, `aider`, `cursor`, `goose`,
`opencode`, …) and shown in every alert and in `bansho report`.

## MCP servers

Local MCP servers talk to the agent over stdin/stdout, outside the agent's
sandbox and invisible to any network proxy. Wrap them:

```sh
claude mcp add github -- bansho mcp --ask --name github -- npx -y @modelcontextprotocol/server-github
```

or in any agent's JSON config:

```json
{ "command": "bansho", "args": ["mcp", "--ask", "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"] }
```

`bansho mcp` checks `tools/call` arguments (secrets, personal data),
`tools/call` results (prompt injection), and `tools/list` (poisoned
descriptions, changed definitions — hashes are kept per server in
`mcp_tools/`). In ask mode a blocked call returns a JSON-RPC error, a blocked
result is replaced by an error result, and blocked tools are removed from the
list. The server's own HTTP(S) traffic goes through the bansho proxy too.

## Menu bar app

`Bansho.app` starts and stops the proxy in ask mode, shows recent findings
and decisions, and turns its icon red after a high-severity finding. Build it
yourself with `macos/build.sh` (needs the Xcode command line tools).

To keep the proxy running from login: `brew services start bansho`
(runs `bansho serve --ask --notify`). Then `bansho run -- claude` reuses it.

## Long-running proxy

```sh
bansho serve --ask --notify           # foreground, 127.0.0.1:8877
bansho run -- claude                  # reuses the running proxy
eval "$(bansho env)"                  # or opt a whole shell in (close the shell to opt out)
bansho tail -f
```

## What it stores

`~/Library/Application Support/bansho/` (mode 0700):

| file | |
|---|---|
| `ca.pem`, `ca-key.pem` | local CA; the key is 0600 and never leaves this folder |
| `audit.jsonl` | append-only log, each line has `prev` = SHA-256 of the previous line |
| `known_hosts.txt` | hosts already seen (for the "new destination" signal) |
| `allow.txt` | "Always allow" rules: detector, truncated hash, host |
| `mcp_tools/*.json` | tool-definition hashes per MCP server |

Secrets are **never** written in full: only a redacted preview
(`AKIAQW…GH (20 chars)`) and a truncated SHA-256. Your client's own API key
(`Authorization` / `x-api-key`) is expected and not reported.

`bansho verify` checks the hash chain (detects edited or removed lines).
Several bansho processes (a `serve`, `run` proxies, `mcp` wrappers) share one
chain safely: appends take a file lock.

## The CA

bansho does not install its CA anywhere. `bansho ca` prints the path,
fingerprint, and the manual `security add-trusted-cert` command if you ever
want other apps to trust it (login keychain, not System; remove it after).

## Limits

- Only traffic that honours `HTTPS_PROXY` is seen. A process that ignores it,
  or pins certificates, bypasses bansho (pinning shows up as
  `proxy.tls_intercept_failed`). A Network Extension for system-wide coverage
  is planned.
- Remote (HTTP) MCP servers are covered by the proxy, not by `bansho mcp`.
- Heuristics: expect some false positives (security docs quoting injections,
  e-mail addresses in code) and false negatives (paraphrased injections).
- In ask mode, responses larger than 2 MiB are passed on and scanned in the
  background (first 2 MiB), as in detect mode.
- HTTP/1.1 to the client; zstd-encoded bodies are not decoded.

## Development

```sh
cargo test        # detectors (EN/JA), CA, audit chain, ask gate, MCP relay,
                  # end-to-end via a local HTTPS server and curl
macos/build.sh    # menu bar app
```

MIT © kura
