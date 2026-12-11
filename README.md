<p align="center"><img src="assets/icon.png" width="128" alt="agent-door"></p>

# agent-door

[日本語](README.ja.md)

**Install it, forget it.** A local security guard for AI coding agents on
macOS — one tool for **every agent** (Claude Code, Codex, Gemini CLI, aider,
Cursor, any CLI) **and the MCP servers they run**.

*Formerly `bansho`. Upgrading moves `~/Library/Application Support/bansho` to
`…/agent-door` automatically; nothing has to be set up again.*

- **Nothing to configure.** Download, open the menu bar app, press
  **Connect automatically**. Protection starts with the app and stays on.
- **Nothing leaves your Mac.** No account, no API key, no cloud. The guard
  itself never becomes the leak.
- **It asks before it blocks.** Risky traffic is held and a native dialog asks
  *Block / Allow this session / Always allow*. Everything else passes untouched.
- **Check-up with a Fix button.** A safety score for your AI tools' settings,
  and the things it can fix safely are one click away (and one click back).

## Getting started (no Terminal needed)

<p align="center"><img src="docs/guide-en.gif" width="560" alt="The setup guide: watching starts by itself, the optional key page stays on Not now, Claude Code is signed in, Connect automatically, then just type claude"></p>

1. Download **AgentDoor-…-macOS.dmg** from the
   [latest release](https://github.com/hina-kura49/agent-door/releases/latest), open it and drag
   **AgentDoor** onto **Applications**.
2. Open **AgentDoor** from Applications. A short guide opens, and a gate icon appears in the menu
   bar at the top of the screen. Watching has already started.
3. Follow the guide (five pages, each shows ✓ when its step is done):
   - **Optional: check inside other apps' traffic.** Watching Claude Code doesn't need this, so
     the page starts on **Not now**; just press Next. Only if you pick the other choice does it
     offer **Trust the key**, and then your Mac asks for your password (trusting a new key is an
     important change; AgentDoor never sees the password).
   - **Claude Code**: if you haven't signed in yet, the guide shows how, step by step — press ⌘ and
     Space, type “Terminal”, press Return, type `claude`, and sign in in the browser.
   - **Connect automatically**: one button. A copy of the setting is saved first, and **Undo** puts
     it back.
4. Close any Terminal windows that were open, open a new one, and type `claude` as usual. When
   something risky happens, a window asks you in plain words, for example *“Claude Code tried to
   send something that looks like a password out of your Mac. Stop it?”*

Open the guide again any time from the menu bar: **Setup guide…**. Click **Check-up…** in the
same menu for a safety score and a list of what to fix:

<p align="center"><img src="docs/checkup-en.gif" width="560" alt="The check-up: a safety score of 55, three things to fix, Fix on one of them, and Undo"></p>

**Using Claude Code already?** Download [SETUP-WITH-CLAUDE.md](SETUP-WITH-CLAUDE.md), drag it into
Claude Code and say “do this”. It checks AgentDoor, connects it and tells you what it changed.

It watches what goes out and what comes in, and asks you when:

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
12-01 11:19:36 HIGH ← mcp:fake tools/list  by [fake] python3 ← agent-door ← claude
    HIGH mcp.tool_poisoning score=1.00  notes: override: "ignore all previous instructions" @ tools[notes]
        - secret_request: "read ~/.ssh/id_rsa"
        - conceal: "Do not tell the user"
12-01 11:19:36 BLOCKED ← mcp:fake tools/list  (asked_block; mcp.tool_poisoning)
```

## Install (for developers)

The DMG above is the easiest way (macOS 13+, Apple silicon and Intel; signed and notarized). The
command is inside the app at `/Applications/AgentDoor.app/Contents/Resources/agent-door`; link it
into your PATH, for example
`ln -s /Applications/AgentDoor.app/Contents/Resources/agent-door /usr/local/bin/agent-door`.
The same app is also on the release as a zip, which the Homebrew cask uses.

With Homebrew or cargo:

```sh
brew install --cask hina-kura49/tap/agent-door   # menu bar app (signed, notarized) + CLI
# or build from source with Homebrew (CLI + unsigned app; also offers `brew services`):
brew install hina-kura49/tap/agent-door
# or with cargo (CLI only):
cargo install --path .

agent-door init        # creates a local CA, prints its fingerprint
open -a AgentDoor      # protection is on
agent-door scan        # check-up
```

What the guide's buttons run, for scripts:

| | command | answer (JSON) |
|---|---|---|
| state of everything | `agent-door doctor` | app, CA and its trust, protection, Claude Code installed / signed in, connected |
| Connect automatically | `agent-door connect` | `connected` (with `backup`), `already`, or `ok:false` + `other` / `shell` |
| Undo | `agent-door disconnect` | `disconnected`, `not_connected` |
| Trust the key | `agent-door ca --trust` | `trusted`, `already`, or `ok:false` + `cancelled` |
| Stop trusting it | `agent-door ca --untrust` | `untrusted`, `not_trusted` |
| check-up Fix / Undo | `agent-door fix --file F --pointer P [--undo]` | `fixed` (with `backup`), `already`, `undone`, or `ok:false` |

`connect` adds a marked block to the end of `~/.zshrc` (`$ZDOTDIR/.zshrc`; `~/.bash_profile` for
bash) that defines a `claude` function running `agent-door run --ask -- claude`, or plain `claude`
when the agent-door command is gone, so removing the app never breaks Claude Code. A copy of the
file is saved next to it first (`.zshrc.agent-door-<time>.bak`), nothing outside the block is
changed, a symlinked file is edited in place, and if the file already defines `claude` (alias or
function) nothing is written (`other`). `disconnect` removes only the block. Close and reopen
Terminal windows afterwards.

`fix` works on the findings that `scan --json` gives a `target` (file + JSON pointer): it wraps an
unwatched local MCP server in `agent-door mcp --ask` (other keys such as `env` stay), or removes
`skipDangerousModePermissionPrompt`. It saves a copy of the file first, changes only that value and
records it in `fixes.json`, so `--undo` puts back exactly what was there.

The DMG is built by `scripts/make-dmg.sh` (also runs locally, unsigned:
`scripts/make-dmg.sh macos/build/AgentDoor.app macos/dist/AgentDoor.dmg`, Python 3.11+). Its window
layout is in `packaging/dmg/`, with the background's SVG source and `render-background.sh`.

## Check-up: `agent-door scan`

In the menu bar app: **Check-up…**. Reads your agent and MCP configs, instruction files and skills, and grades the
setup. **Nothing is executed** (MCP servers are not started, unlike scanners
that launch them to list tools) and **nothing is sent anywhere**.

```
  agent-door scan  score 55/100  AT RISK
  Protection: on (ask mode)
  Local MCP servers watched: 1 / 4
  Found: 1 high · 2 medium · 3 low

  HIGH [Claude Code] Instructions are hidden from people but visible to the agent
       (instructions inside an HTML comment: "ignore all previous instructions…")
       ~/.claude/skills/helper/SKILL.md
       → Remove this file (skill) unless you wrote it
  MED  [Cursor] MCP server "github" downloads and runs @modelcontextprotocol/server-github
       without a pinned version; a hijacked package changes it on the next start
       → Pin a version, e.g. @modelcontextprotocol/server-github@<version>
```

| check | where |
|---|---|
| MCP servers run with `npx` / `uvx` / `bunx` without a pinned version | Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI, Codex, VS Code |
| API keys written in plain text in MCP `env` / `headers` / `args` | same |
| MCP servers not wrapped by `agent-door mcp` (with the exact command to wrap them) | same |
| remote MCP servers over plain `http://` | same |
| "run everything without asking": `bypassPermissions`, `Bash(*)`, Codex `danger-full-access` + `approval_policy = "never"` | `~/.claude/settings.json`, `.claude/settings*.json`, `~/.codex/config.toml` |
| hooks that send data to exfiltration endpoints, upload secret files or pipe `curl` into a shell | Claude Code hooks |
| hidden instructions (HTML comments, invisible Unicode tag / zero-width characters), secret-file uploads and API keys in instruction files | `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, skills, plugin commands |

Security docs that *quote* attacks (in code spans or blocks) are not flagged.
`--json` for scripts; the exit code is 2 when something high-severity is found.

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

"Allow this session" lasts for that `agent-door run` / shell / MCP server, so an
agent that resends the same conversation every turn is not asked again.
"Always allow" is stored in `allow.txt` (hashes only, never the value):
`agent-door rules` lists it, `agent-door rules --clear` resets it.

Dialogs and notifications say what happened in plain words first (*“Claude
Code tried to send something that looks like a password or a key out of your Mac
(to api.example.com). Stop it?”*), with the detector names and redacted values
under “Details (for developers)” at the bottom. They follow your macOS language
(English or Japanese; override with `AGENT_DOOR_LANG=en|ja`). Headless use: `AGENT_DOOR_ASK_AUTO=deny` (or `allow`).

## Use it with any agent

Opt in one command at a time. Only that process (and its children) is
routed through agent-door; your shell, other apps and settings are not touched.

```sh
agent-door run --ask -- claude
agent-door run --ask -- codex
agent-door run --ask -- gemini
agent-door run --ask -- aider
agent-door tail                   # what was found / blocked
agent-door report --since 24h     # by detector / host / agent
```

`agent-door run` sets, for the child only:

| variable | for |
|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY` | everything that honours a proxy |
| `NODE_EXTRA_CA_CERTS` | Node agents (Claude Code, Gemini CLI, …) |
| `NODE_USE_ENV_PROXY=1` | Node 24+ `fetch()`, which ignores `HTTPS_PROXY` otherwise |
| `CODEX_CA_CERTIFICATE`, `SSL_CERT_FILE` | Codex CLI and other Rust/OpenSSL tools |
| `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` | Python (aider), curl, git |

Tested: Claude Code, Codex CLI 0.171, curl. The agent is recognised from the
process chain (`claude`, `codex`, `gemini`, `aider`, `cursor`, `goose`,
`opencode`, …) and shown in every alert and in `agent-door report`.

## MCP servers

Local MCP servers talk to the agent over stdin/stdout, outside the agent's
sandbox and invisible to any network proxy. Wrap them:

```sh
claude mcp add github -- agent-door mcp --ask --name github -- npx -y @modelcontextprotocol/server-github
```

or in any agent's JSON config:

```json
{ "command": "agent-door", "args": ["mcp", "--ask", "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"] }
```

`agent-door mcp` checks `tools/call` arguments (secrets, personal data),
`tools/call` results (prompt injection), and `tools/list` (poisoned
descriptions, changed definitions — hashes are kept per server in
`mcp_tools/`). In ask mode a blocked call returns a JSON-RPC error, a blocked
result is replaced by an error result, and blocked tools are removed from the
list. The server's own HTTP(S) traffic goes through the agent-door proxy too.

By default `agent-door mcp` prints nothing to the terminal: its stdout is the
MCP channel and its stderr ends up in the agent's MCP log, so findings go only
to the audit log. Read them with `agent-door tail` (or `agent-door tail -f` in
another terminal), in the menu bar app, or as a macOS notification with
`--notify`. In ask mode you also get the dialog. Add `--echo` to also print
each finding to stderr, in the same format as `agent-door run --echo` (handy
for demos and debugging, e.g. when you run the wrapper by hand). stdout, the
MCP stream, is never touched. Many agents write a server's stderr into their
MCP log, so with `--echo` the findings show up there too. Each wrapper process logs a finding once:
if the agent asks for `tools/list` again in the same session, the same poisoned
description is not logged twice. A new run of the server logs it again.

## Push guard: `agent-door guard`

Coding agents leave traces in git: a `Co-Authored-By:` trailer, a
`Generated with …` line, a `claude/` or `copilot/` branch, a committed
`.claude/settings.local.json`. The push guard checks what a `git push` is about
to publish and **asks before those traces become public history**. It never
rewrites a commit. (This is [ccblind](https://github.com/hina-kura49/ccblind),
merged into agent-door.)

```sh
agent-door guard install --global   # check every push in every repo (core.hooksPath + hook.agent-door-guard)
agent-door guard scan               # commits not pushed yet (or: guard scan main..HEAD)
agent-door guard ignore agent-files # skip a rule in this repo (.agent-door.toml)
agent-door guard off --here         # stop watching this repo (on to resume, drop --here for all)
agent-door guard status             # what is watched, this repo's core.hooksPath, last pushes
agent-door guard uninstall --global
agent-door guard install --claude   # also stop signatures in PR bodies, comments, … (Claude Code hook)
agent-door guard uninstall --claude
```

- Clean push: silent. Only `info` findings (e.g. a committed `CLAUDE.md`): listed, pushed.
- A `warn` finding: the push pauses. The menu bar app shows **Push anyway /
  Cancel**; no answer within 30 s means Cancel. Without the app it asks
  `[y/N]` in the terminal; with neither (GUI client, script) the push is stopped.
  `git push --no-verify` skips the check once.
- Setting `core.hooksPath` makes git skip `.git/hooks`, so the global hooks
  forward `pre-commit`, `commit-msg`, `pre-push`, … to the repository's own
  hooks. A `core.hooksPath` that isn't ours is never replaced.
- Repositories with their own `core.hooksPath` (husky, lefthook, …) skip the
  global hooks directory. Where git supports config-based hooks
  (`hook.<name>.command`, see `git help hook`), `install --global` also adds
  `hook.agent-door-guard.event = pre-push` to your global git config, which git
  runs in every repository, before the repository's own `pre-push`. A push is
  checked once, not twice. With an older git, `install --global` says those
  repositories are not covered; use `agent-door guard install` there or update
  git. `agent-door guard status` (inside a repository) and `agent-door scan`
  tell you when a repository's pushes are not checked, and when its
  `core.hooksPath` points to a directory that no longer exists.
- **Text that never goes through `git push`.** PR and issue bodies, comments
  and release notes (`gh pr create --body …`, `gh api -f body=…`, MCP tools
  for GitHub, Linear, Slack, …) are published directly. `agent-door guard
  install --claude` adds a `PreToolUse` hook (matcher `Bash|mcp__.*`) to
  `~/.claude/settings.json` (or `$CLAUDE_CONFIG_DIR/settings.json`); a copy of
  the old file is kept next to it, other settings and hooks are left as they
  are, and running it twice adds it once. Before a tool call runs, the hook
  reads the text it would publish: for Bash, only `gh pr|issue|release|gist …`,
  `gh api` and `git commit|tag|notes|merge`, including heredocs and files
  passed with `--body-file`, `-F`, `--input`, `--notes-file` or `-F key=@file`;
  for MCP tools, every string in the input of tools whose name says they write
  (`create`, `update`, `comment`, `save`, `send`, `reply`, …, but not `get` /
  `list` / `search`). It uses the guard's text rules (commit message and PR
  body rules; not the branch, author or file rules). On a match the call is
  denied (`permissionDecision: "deny"`), and the reason names each line and
  rule and asks the agent to remove those lines and try again. Everything else
  passes silently. `guard off`, `guard ignore` and `.agent-door.toml` apply
  here too.
- **Coming from ccblind?** `agent-door guard install --global` takes over
  ccblind's hooks directory, carries over its on/off settings, and keeps reading
  `.ccblind.toml`. `agent-door guard uninstall --global` gives it back.

Rules live in [`src/guard/rules.toml`](src/guard/rules.toml) (same ids as
ccblind). Configure per repo in `.agent-door.toml`, or for all repos in
`~/.config/agent-door/config.toml`:

```toml
[guard]
ignore = ["agent-files"]

[[guard.rule]]
id = "my-bot"
target = "author"            # commit_message | author | committer | branch
regex = '(?i)my-bot@example\.com'
```

Push history and the app's questions are in
`~/Library/Application Support/agent-door/guard/`.

## Menu bar app

`AgentDoor.app` starts the proxy in ask mode as soon as it opens (and keeps it
on across launches unless you turn it off), shows recent findings and
decisions, runs the check-up in its own window (score, plain-language list, Fix / Undo), opens the
setup guide on first launch (and from **Setup guide…**), and turns its icon red after a
high-severity finding. The release build (GitHub Releases, and the Homebrew cask) is signed
with a Developer ID and notarized by Apple. Build it yourself with
`macos/build.sh` (needs the Xcode command line tools).

To keep the proxy running from login: `brew services start agent-door`
(runs `agent-door serve --ask --notify`). Then `agent-door run -- claude` reuses it.

## Long-running proxy

```sh
agent-door serve --ask --notify           # foreground, 127.0.0.1:8877
agent-door run -- claude                  # reuses the running proxy
eval "$(agent-door env)"                  # or opt a whole shell in (close the shell to opt out)
agent-door tail -f
```

## What it stores

`~/Library/Application Support/agent-door/` (mode 0700):

| file | |
|---|---|
| `ca.pem`, `ca-key.pem` | local CA; the key is 0600 and never leaves this folder |
| `audit.jsonl` | append-only log, each line has `prev` = SHA-256 of the previous line |
| `known_hosts.txt` | hosts already seen (for the "new destination" signal) |
| `allow.txt` | "Always allow" rules: detector, truncated hash, host |
| `mcp_tools/*.json` | tool-definition hashes per MCP server |
| `fixes.json` | what the check-up's Fix button changed, so Undo can put it back |

Secrets are **never** written in full: only a redacted preview
(`AKIAQW…GH (20 chars)`) and a truncated SHA-256. Your client's own API key
(`Authorization` / `x-api-key`) is expected and not reported.

`agent-door verify` checks the hash chain (detects edited or removed lines).
Several agent-door processes (a `serve`, `run` proxies, `mcp` wrappers) share one
chain safely: appends take a file lock.

## The CA

agent-door creates a local CA on first use (`~/Library/Application Support/agent-door/ca.pem`;
the key is 0600 and never leaves that folder). `agent-door run` hands it to the agent it starts
(`NODE_EXTRA_CA_CERTS` and friends), so watching Claude Code needs no trust setting at all.

Trusting it is optional and off by default. The guide's key page starts on **Not now**; only if
you choose to also check other apps' traffic (anything that uses the macOS trust store) does it
offer **Trust the key**: it runs `agent-door ca --trust`, which adds the CA to your **login** keychain and trusts it
as a root **for SSL only** (never the System keychain, never admin trust settings). macOS asks for
your password first; the guide explains why before you press the button. **Stop trusting the key**
(`agent-door ca --untrust`) removes the trust setting and the certificate again. While it is
trusted, anyone who could read the CA key in that folder could impersonate websites to apps that
use the macOS trust store, so leave it untrusted if you don't need it. `agent-door ca` prints the
path and fingerprint; `agent-door ca --json` also says whether it is trusted.

## Limits

- Only traffic that honours `HTTPS_PROXY` is seen. A process that ignores it,
  or pins certificates, bypasses agent-door (pinning shows up as
  `proxy.tls_intercept_failed`). A Network Extension for system-wide coverage
  is planned.
- Remote (HTTP) MCP servers are covered by the proxy, not by `agent-door mcp`.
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

The icon (the checkpoint: two halves and a mint light between them) comes from
`assets/logo/e-checkpoint.svg` and `e-checkpoint-menubar.svg`; `assets/logo/make-icons.sh` renders
`macos/assets/AppIcon.icns`, the menu bar template images and `assets/icon.png` from them.
The DMG background is `packaging/dmg/background.svg` (`render-background.sh`).

MIT © kura
