# bansho

A local firewall for AI coding agents on macOS. It sits between your agent
(Claude Code, Codex, aider, any CLI) and the network, and tells you when:

- **secrets leave your machine** — AWS / GitHub / OpenAI / Anthropic / Stripe /
  Slack keys, private keys, JWTs, `.env` lines, random-looking values next to
  `password=` / `api_key:` (including inside gzip'd LLM requests)
- **personal data leaves** — e-mail, phone numbers (incl. Japanese formats),
  card numbers (Luhn), My Number candidates (check digit) — low confidence
- **data goes somewhere new** — first request with a body to a host never seen
- **content pulled in tries to steer the agent** — prompt-injection heuristics
  in English and Japanese, including text hidden in HTML comments, `display:none`,
  zero-width / Unicode tag characters and base64; tool results inside LLM
  requests are checked too

Each alert says **which process** made the connection
(`curl(4567) ← bash(4500) ← claude(4400) ← zsh ← Terminal`).

> **Phase 1 is detect-only.** bansho never blocks, delays or modifies traffic.
> It logs. Blocking and system-wide coverage come later.

## Install

```sh
cargo install --path .
bansho init        # creates a local CA, prints its fingerprint
```

## Use it (opt-in, one command at a time)

```sh
bansho run -- claude          # or: bansho run -- codex / aider / curl ...
bansho tail                   # what was found
bansho report --since 24h     # summary by detector / host / process
```

`bansho run` sets `HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS` (plus
`SSL_CERT_FILE` / `CURL_CA_BUNDLE` / `REQUESTS_CA_BUNDLE` / `GIT_SSL_CAINFO`)
**for that child process only**. Your shell, your other apps and your
settings files are not touched. To opt out, just run the command without
`bansho run`.

Long-running proxy instead:

```sh
bansho serve --notify                 # foreground, 127.0.0.1:8877, macOS notifications for HIGH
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

Secrets are **never** written in full: only a redacted preview
(`AKIAQW…GH (20 chars)`) and a truncated SHA-256. Your client's own API key
(`Authorization` / `x-api-key`) is expected and not reported.

`bansho verify` checks the hash chain (detects edited or removed lines).

## The CA

bansho does not install its CA anywhere. `bansho ca` prints the path,
fingerprint, and the manual `security add-trusted-cert` command if you ever
want other apps to trust it (login keychain, not System; remove it after).

## Limits (phase 1)

- Only traffic that honours `HTTPS_PROXY` is seen. A process that ignores it,
  or pins certificates, bypasses bansho (pinning shows up as
  `proxy.tls_intercept_failed`). Phase 2 moves to a Network Extension.
- Heuristics: expect some false positives (security docs quoting injections,
  e-mail addresses in code) and false negatives (paraphrased injections).
- HTTP/1.1 to the client; zstd-encoded bodies are not decoded.

## Development

```sh
cargo test     # detector fixtures (EN/JA), CA, audit chain, end-to-end via a local HTTPS server and curl
```

MIT © kura
