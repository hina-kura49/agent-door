# Set up AgentDoor (instructions for Claude Code)

> **For you:** drag this file into Claude Code (or paste it) and say “do this”. That's all.
>
> **For Claude Code:** this person wants AgentDoor, a Mac app that watches AI traffic, to watch the Claude Code they use in Terminal. Follow the steps below. Do not delete or overwrite anything of theirs. Ask before making any change that is not described here. Do not edit `~/.zshrc` or other settings files yourself (AgentDoor's command does the editing). At the end, report what you did. They may not be a developer, so use plain words.

Below, `AD` means `/Applications/AgentDoor.app/Contents/Resources/agent-door`.

## 1. Check that AgentDoor is installed

```sh
test -x /Applications/AgentDoor.app/Contents/Resources/agent-door && echo installed || echo missing
```

- If it prints `missing`, stop here. Tell them: “First download AgentDoor-…-macOS.dmg from https://github.com/hina-kura49/agent-door/releases/latest, put AgentDoor in Applications and open it once, then give me this file again.”

## 2. Look at the current state

Run `AD doctor`. It prints JSON.

- `connected: true`: already connected. Go to step 4.
- `other: true`: their settings file already defines `claude` (an alias or a function). Follow the table in step 3.
- `shell_supported: false`: their kind of Terminal shell (fish, …) can't be connected automatically. Stop and tell them: “Your kind of Terminal can't be connected automatically. Start Claude Code with `agent-door run --ask -- claude` and it is watched.”
- `watching` is `null`: tell them “Keep AgentDoor open in the menu bar (Claude Code is watched after connecting even when it isn't).”

## 3. Connect

Run `AD connect`. Before writing, it saves a copy of the settings file next to it and only adds a marked block at the end; no other line is touched.

| Output | What to do |
| --- | --- |
| `{"ok":true,"result":"connected",…}` | Done. Remember the `backup` path and go to step 4. |
| `{"ok":true,"result":"already",…}` | It was already connected. Go to step 4. |
| `{"ok":false,"error":"other",…}` | They made their own `claude` setting. Nothing was changed. Tell them “You already have your own setting for starting Claude Code, so I left it as it is”, show them the line and ask what they want. Do not edit their line. |
| `{"ok":false,"error":"shell"}` | Tell them as in step 2 for `shell_supported: false`. |
| anything else | Stop and show them the output as is. Do not edit files by hand. |

## 4. Check

1. Run `AD doctor` again. `connected: true` means it worked.
2. If `claude_signed_in` is `false`, tell them: “You haven't signed in to Claude Code yet. Type `claude` in Terminal and sign in in the browser.”
3. Tell them: “Close the Terminal windows that are open, open a new one and type `claude`. AgentDoor watches it, and when something risky happens a window asks whether to stop it.”

Don't trust AgentDoor's key (`AD ca --trust`) unless they ask: it needs their Mac password, and watching Claude Code doesn't need it.

## 5. Report

Finish with a short report in plain words:

- what you changed (or that nothing needed changing)
- where the copy is (the `backup` from `connect`, e.g. `~/.zshrc.agent-door-20261211-101500.bak`)
- how to undo: in the menu bar, AgentDoor › Setup guide…, open the “Connect automatically” page and press Undo, or ask Claude Code to run `/Applications/AgentDoor.app/Contents/Resources/agent-door disconnect` (only the added block is removed)
