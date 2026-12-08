//! `agent-door guard …` subcommands.

use super::{claude, config, git, hooks, rules, scan, watch};
use clap::Subcommand;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Subcommand, Debug)]
pub enum GuardCmd {
    /// Check commits for AI signatures (default: commits not pushed yet).
    Scan {
        /// Revision range, e.g. main..HEAD.
        range: Option<String>,
        /// Exit 1 when a warning is found.
        #[arg(long)]
        strict: bool,
        /// Print findings as JSON on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Check every push: add a pre-push hook to this repo, or with --global
    /// to every repo (git config --global core.hooksPath, plus the
    /// config-based hook hook.agent-door-guard where git supports it). Takes
    /// over from `ccblind install --global` if it is set up. With --claude:
    /// add a Claude Code PreToolUse hook (~/.claude/settings.json) that stops
    /// AI signatures in PR bodies, comments and commit messages before the
    /// tool runs.
    Install {
        #[arg(long, conflicts_with = "claude")]
        global: bool,
        #[arg(long)]
        claude: bool,
    },
    /// Remove the hook (with --global: the global hooks directory and the
    /// config-based hook; with --claude: the Claude Code hook).
    Uninstall {
        #[arg(long, conflicts_with = "claude")]
        global: bool,
        #[arg(long)]
        claude: bool,
    },
    /// Turn watching on for every repo, or just this one.
    On {
        #[arg(long)]
        here: bool,
    },
    /// Turn watching off for every repo, or just this one.
    Off {
        #[arg(long)]
        here: bool,
    },
    /// Show what is watched and the last pushes.
    Status,
    /// Skip a rule in this repo (adds it to [guard] ignore in .agent-door.toml).
    Ignore {
        #[arg(value_name = "RULE-ID")]
        rule: String,
    },
    /// List the rules in effect here.
    Rules,
    /// Called by the git hooks (`guard hook pre-push <remote> <url>`) and by
    /// Claude Code (`guard hook pre-tool-use`, hook input on stdin).
    #[command(hide = true)]
    Hook {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn cwd() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Run a guard subcommand; returns the exit code.
pub fn run(cmd: GuardCmd) -> i32 {
    let mut err = std::io::stderr();
    match run_in(&cwd(), cmd, &mut std::io::stdout(), &mut err) {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(err, "agent-door guard: {e:#}");
            2
        }
    }
}

pub fn run_in(
    dir: &Path,
    cmd: GuardCmd,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<i32> {
    match cmd {
        GuardCmd::Scan {
            range,
            strict,
            json,
        } => {
            let rs = hooks::rules_for(dir)?;
            let range = match range {
                Some(r) => vec![r],
                None => git::default_range(dir),
            };
            let findings = scan::scan(
                &rs,
                &git::commits(dir, &range)?,
                git::current_branch(dir)?.as_deref(),
                &git::committed_paths(dir, &range)?,
            );
            if json {
                writeln!(out, "{}", serde_json::to_string(&findings)?)?;
            } else {
                scan::print_text(&findings, err);
            }
            Ok(i32::from(
                strict && findings.iter().any(|f| f.severity == "warn"),
            ))
        }
        GuardCmd::Install { claude: true, .. } => claude::install(err),
        GuardCmd::Install { global: true, .. } => hooks::install_global(err),
        GuardCmd::Install { .. } => hooks::install_repo(dir, err),
        GuardCmd::Uninstall { claude: true, .. } => claude::uninstall(err),
        GuardCmd::Uninstall { global: true, .. } => hooks::uninstall_global(err),
        GuardCmd::Uninstall { .. } => hooks::uninstall_repo(dir, err),
        GuardCmd::On { here } => set(dir, true, here, err),
        GuardCmd::Off { here } => set(dir, false, here, err),
        GuardCmd::Status => {
            let state = watch::load_state();
            writeln!(
                out,
                "global hooks: {}",
                if hooks::global_installed() {
                    format!("installed ({})", hooks::global_hooks_dir().display())
                } else {
                    "not installed (agent-door guard install --global)".into()
                }
            )?;
            writeln!(
                out,
                "config hook: {}",
                if hooks::config_hook_installed() {
                    format!(
                        "installed (hook.{}; covers repositories with their own core.hooksPath)",
                        hooks::CONFIG_HOOK
                    )
                } else if hooks::config_hooks_supported() {
                    "not installed (agent-door guard install --global)".into()
                } else {
                    "not supported by this git (repositories with their own core.hooksPath are not covered)".into()
                }
            )?;
            writeln!(
                out,
                "Claude Code hook: {}",
                if claude::installed() {
                    format!("installed ({})", claude::settings_path().display())
                } else {
                    "not installed (agent-door guard install --claude)".into()
                }
            )?;
            if let Some(rh) = hooks::repo_hooks_path(dir) {
                writeln!(out, "this repository's core.hooksPath: {}", rh.path)?;
                if !rh.exists {
                    writeln!(
                        out,
                        "  warning: {} does not exist, so none of this repository's hook scripts run",
                        rh.resolved.display()
                    )?;
                }
                writeln!(
                    out,
                    "  push guard here: {}",
                    if hooks::config_hook_active(dir) {
                        "on (config hook)"
                    } else {
                        "not covered (git skips the global hooks directory here)"
                    }
                )?;
            }
            writeln!(
                out,
                "watching every push: {}",
                if watch::globally_disabled(&state) {
                    "off"
                } else {
                    "on"
                }
            )?;
            for r in watch::disabled_repos(&state) {
                writeln!(out, "  off for {r}")?;
            }
            let events = watch::read_events(5);
            if !events.is_empty() {
                writeln!(out, "recent pushes:")?;
            }
            for e in events.iter().rev() {
                let repo = e["repo"].as_str().unwrap_or("");
                let name = Path::new(repo)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                writeln!(
                    out,
                    "  {}  {:<20} {:<16} {} finding(s), {}",
                    e["time"].as_str().unwrap_or(""),
                    name,
                    e["branch"].as_str().unwrap_or(""),
                    e["findings"].as_array().map_or(0, |a| a.len()),
                    e["decision"].as_str().unwrap_or("")
                )?;
            }
            Ok(0)
        }
        GuardCmd::Ignore { rule } => {
            let repo = git::toplevel(dir)?;
            if config::add_ignore(&rule, &repo)? {
                writeln!(
                    err,
                    "agent-door guard: {rule} is now ignored in {}",
                    repo.join(config::REPO_FILE).display()
                )?;
            } else {
                writeln!(err, "agent-door guard: {rule} was already ignored here")?;
            }
            if !rules::builtin().iter().any(|r| r.id == rule) {
                writeln!(err, "  note: {rule} is not a built-in rule id")?;
            }
            Ok(0)
        }
        GuardCmd::Rules => {
            for r in hooks::rules_for(dir)? {
                writeln!(
                    out,
                    "{:<22} {:<5} {:<7} {}",
                    r.id,
                    r.severity,
                    r.confidence,
                    r.targets.join(",")
                )?;
            }
            Ok(0)
        }
        GuardCmd::Hook { args } => {
            let event = args.first().map(String::as_str);
            if !matches!(event, Some("pre-push" | "pre-tool-use")) {
                writeln!(
                    err,
                    "usage: agent-door guard hook pre-push <remote> <url>\n       \
                     agent-door guard hook pre-tool-use < hook-input.json"
                )?;
                return Ok(2);
            }
            let mut stdin = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut stdin);
            if event == Some("pre-tool-use") {
                return Ok(claude::pre_tool_use(&stdin, out));
            }
            Ok(hooks::pre_push(dir, &args[1..], &stdin, err))
        }
    }
}

fn set(dir: &Path, on: bool, here: bool, err: &mut dyn Write) -> anyhow::Result<i32> {
    let repo = if here {
        Some(git::toplevel(dir)?)
    } else {
        None
    };
    watch::set_watched(on, repo.as_deref())?;
    writeln!(
        err,
        "agent-door guard: watching {} for {}",
        if on { "on" } else { "off" },
        repo.map_or("every repository".into(), |r| r.display().to_string())
    )?;
    Ok(0)
}
