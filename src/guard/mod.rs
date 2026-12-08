//! Push guard: finds AI signatures (Co-Authored-By trailers, "Generated
//! with" lines, agent branches, committed agent files) in what a `git push`
//! is about to publish, and pauses the push to ask first.
//!
//! This is ccblind, ported to Rust and folded into agent-door. Files:
//!
//! ```text
//! ~/.config/agent-door/hooks/                 global hooks (core.hooksPath)
//! ~/.claude/settings.json                     hooks.PreToolUse entry (guard install --claude)
//! ~/.config/agent-door/config.toml            [guard] ignore / [[guard.rule]] for every repo
//! <repo>/.agent-door.toml                     [guard] for one repo (.ccblind.toml is read too)
//! <data>/guard/state.json                     {"disabled": false, "disabled_repos": [...]}
//! <data>/guard/events.jsonl                   one line per checked push
//! <data>/guard/requests/<id>.json             a paused push waiting for an answer
//! <data>/guard/requests/<id>.answer           {"decision": "push" | "cancel"}, written by the app
//! <data>/guard/app.alive                      touched by the menu bar app every second
//! ```
//!
//! `<data>` is `~/Library/Application Support/agent-door` (or `$AGENT_DOOR_HOME`).

pub mod claude;
pub mod cli;
pub mod config;
pub mod git;
pub mod hooks;
pub mod rules;
pub mod scan;
pub mod watch;

use std::path::PathBuf;

fn home() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

/// `~/.config/agent-door`: global hooks and the user config.
pub fn config_dir() -> PathBuf {
    home().join(".config").join("agent-door")
}

/// `~/.config/ccblind`, read for compatibility and when taking over.
pub fn ccblind_config_dir() -> PathBuf {
    home().join(".config").join("ccblind")
}

/// `<agent-door data>/guard`: state, push history, questions for the app.
pub fn data_dir() -> PathBuf {
    crate::ca::data_dir().join("guard")
}
