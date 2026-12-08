//! Git hooks: the per-repo pre-push hook, the global hooks directory
//! (taking over from ccblind when it is installed), the global config-based
//! hook (`hook.agent-door-guard.*`), and the pre-push check.

use super::scan::Finding;
use super::{config, git, rules, scan, watch};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const REPO_MARK: &str = "# agent-door guard: per-repo hook";
pub const GLOBAL_MARK: &str = "# agent-door guard: global hook";
/// ccblind's marks, to recognise its hooks.
pub const CCBLIND_REPO_MARK: &str = "# installed by ccblind";
pub const CCBLIND_GLOBAL_MARK: &str = "# installed by ccblind (global)";

/// Setting core.hooksPath turns off every hook in .git/hooks, so the global
/// directory forwards these to the repository's own hook when it has one.
/// (reference-transaction and post-index-change run very often and are left out.)
pub const PASS_THROUGH: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "post-rewrite",
    "pre-auto-gc",
    "sendemail-validate",
];

/// Name of the config-based hook (`hook.<name>.event` / `hook.<name>.command`
/// in the global git config). Git runs config-based hooks even in repositories
/// with their own core.hooksPath (husky and the like), which the global hooks
/// directory can't reach.
pub const CONFIG_HOOK: &str = "agent-door-guard";
/// Set by the config-based hook's command, so the check knows how it was run.
const VIA_ENV: &str = "AGENT_DOOR_GUARD_VIA";

pub fn global_hooks_dir() -> PathBuf {
    super::config_dir().join("hooks")
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The agent-door binary the hooks should call. A Homebrew Cellar path is
/// replaced by the stable `<prefix>/bin` link so upgrades don't break it.
pub fn door_exe() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("agent-door"));
    let s = exe.display().to_string();
    if let Some(i) = s.find("/Cellar/agent-door/") {
        let link = PathBuf::from(format!("{}/bin/agent-door", &s[..i]));
        if link.exists() {
            return link;
        }
    }
    exe
}

fn write_script(p: &Path, body: &str) -> std::io::Result<()> {
    if let Some(d) = p.parent() {
        fs::create_dir_all(d)?;
    }
    fs::write(p, body)?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o755))
}

fn contains(p: &Path, mark: &str) -> bool {
    fs::read_to_string(p).is_ok_and(|t| t.contains(mark))
}

// --- per-repo hook -----------------------------------------------------------

fn repo_hook_script(exe: &Path) -> String {
    format!(
        "#!/bin/sh\n{REPO_MARK}\n\
         door={}\n\
         if [ -x \"$door\" ]; then exec \"$door\" guard hook pre-push \"$@\"; fi\n\
         if command -v agent-door >/dev/null 2>&1; then exec agent-door guard hook pre-push \"$@\"; fi\n\
         exit 0\n",
        sh_quote(&exe.display().to_string())
    )
}

/// `.git/hooks/pre-push` (the common dir, so worktrees share it).
fn repo_hook_path(dir: &Path) -> git::Result<PathBuf> {
    let common = PathBuf::from(git::run(dir, &["rev-parse", "--git-common-dir"])?);
    let common = if common.is_absolute() {
        common
    } else {
        dir.join(common)
    };
    Ok(common.join("hooks").join("pre-push"))
}

pub fn install_repo(dir: &Path, err: &mut dyn Write) -> anyhow::Result<i32> {
    let p = repo_hook_path(dir)?;
    if p.exists() && !contains(&p, REPO_MARK) && !contains(&p, CCBLIND_REPO_MARK) {
        writeln!(
            err,
            "agent-door guard: {} already exists and is not ours; add this line to it:\n  agent-door guard hook pre-push \"$@\" || exit 1",
            p.display()
        )?;
        return Ok(1);
    }
    write_script(&p, &repo_hook_script(&door_exe()))?;
    writeln!(err, "agent-door guard: installed {}", p.display())?;
    if let Ok(hp) = git::run(dir, &["config", "core.hooksPath"])
        && !same_dir(&hp, &global_hooks_dir())
    {
        writeln!(
            err,
            "  note: core.hooksPath is set to {hp}, so git won't run .git/hooks here;\n  add `agent-door guard hook pre-push \"$@\" || exit 1` to {hp}/pre-push instead"
        )?;
    }
    Ok(0)
}

pub fn uninstall_repo(dir: &Path, err: &mut dyn Write) -> anyhow::Result<i32> {
    let p = repo_hook_path(dir)?;
    if contains(&p, REPO_MARK) {
        fs::remove_file(&p)?;
        writeln!(err, "agent-door guard: removed {}", p.display())?;
    }
    Ok(0)
}

// --- global hooks directory --------------------------------------------------

fn pre_push_script(exe: &Path) -> String {
    format!(
        "#!/bin/sh\n{GLOBAL_MARK}\n\
         # Checks the push for AI signatures, then runs this repository's own pre-push hook.\n\
         door={}\n\
         if [ -x \"$door\" ]; then exec \"$door\" guard hook pre-push \"$@\"; fi\n\
         if command -v agent-door >/dev/null 2>&1; then exec agent-door guard hook pre-push \"$@\"; fi\n\
         own=\"$(git rev-parse --git-common-dir 2>/dev/null)/hooks/pre-push\"\n\
         if [ -x \"$own\" ]; then exec \"$own\" \"$@\"; fi\n\
         exit 0\n",
        sh_quote(&exe.display().to_string())
    )
}

fn pass_through_script(name: &str) -> String {
    format!(
        "#!/bin/sh\n{GLOBAL_MARK}\n\
         # Runs this repository's own {name} hook, if it has one.\n\
         own=\"$(git rev-parse --git-common-dir 2>/dev/null)/hooks/{name}\"\n\
         if [ -x \"$own\" ]; then exec \"$own\" \"$@\"; fi\n\
         exit 0\n"
    )
}

fn global_get(key: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["config", "--global", "--get", key])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

fn global_set(args: &[&str]) -> anyhow::Result<()> {
    let st = Command::new("git")
        .args(["config", "--global"])
        .args(args)
        .status()?;
    anyhow::ensure!(
        st.success(),
        "git config --global {} failed",
        args.join(" ")
    );
    Ok(())
}

fn expand(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => dirs::home_dir().unwrap_or_default().join(rest),
        None => PathBuf::from(p),
    }
}

fn same_dir(a: &str, b: &Path) -> bool {
    let a = expand(a);
    let ca = fs::canonicalize(&a).unwrap_or(a);
    let cb = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    ca == cb
}

/// A hooks directory written by `ccblind install --global`.
pub fn is_ccblind_dir(dir: &str) -> bool {
    contains(&expand(dir).join("pre-push"), CCBLIND_GLOBAL_MARK)
}

/// Is the global core.hooksPath ours?
pub fn global_installed() -> bool {
    global_get("core.hooksPath").is_some_and(|c| same_dir(&c, &global_hooks_dir()))
}

// --- config-based hook -------------------------------------------------------

/// The shell one-liner for `hook.agent-door-guard.command`. Git appends
/// `"$@"` (remote name and URL) to it and feeds the push lines on stdin. Like
/// the hook scripts it does nothing if agent-door has been removed.
pub fn config_hook_command(exe: &Path) -> String {
    format!(
        "door={}; [ -x \"$door\" ] || door=agent-door; \
         command -v \"$door\" >/dev/null 2>&1 || exit 0; \
         {VIA_ENV}=config; export {VIA_ENV}; \
         exec \"$door\" guard hook pre-push",
        sh_quote(&exe.display().to_string())
    )
}

/// `git hook list pre-push` in `dir`: the names of the config-based hooks git
/// will run (disabled ones are listed as `disabled\t<name>`), and
/// `hook from hookdir` for a script. None when git has no `git hook list`.
fn hook_list(dir: &Path, env: &[(&str, &Path)]) -> Option<Vec<String>> {
    let out = Command::new("git")
        .args(["hook", "list", "pre-push"])
        .envs(env.iter().copied())
        .current_dir(dir)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // exit 1 just means "no hooks for this event"
    matches!(out.status.code(), Some(0 | 1))
        .then(|| text.lines().map(|l| l.trim().to_string()).collect())
}

/// Does this git run config-based hooks? Asked of git itself, with a probe
/// hook in a throwaway global config, rather than guessed from the version.
/// (Outside a repository git ignores hooks given with `-c`, so a file it is.)
pub fn config_hooks_supported() -> bool {
    let tmp = std::env::temp_dir();
    let probe = tmp.join(format!("agent-door-hook-probe-{}", std::process::id()));
    if fs::write(
        &probe,
        "[hook \"agent-door-probe\"]\n\tevent = pre-push\n\tcommand = true\n",
    )
    .is_err()
    {
        return false;
    }
    let found = hook_list(&tmp, &[("GIT_CONFIG_GLOBAL", &probe)])
        .is_some_and(|l| l.iter().any(|n| n == "agent-door-probe"));
    let _ = fs::remove_file(&probe);
    found
}

/// Is `hook.agent-door-guard.command` in the global git config?
pub fn config_hook_installed() -> bool {
    global_get(&format!("hook.{CONFIG_HOOK}.command")).is_some()
}

/// Will git run the config-based hook on a push from `dir`? (Installed,
/// supported by this git, and not disabled for the repository.)
pub fn config_hook_active(dir: &Path) -> bool {
    hook_list(dir, &[]).is_some_and(|l| l.iter().any(|n| n == CONFIG_HOOK))
}

fn install_config_hook(exe: &Path) -> anyhow::Result<()> {
    global_set(&[
        "--replace-all",
        &format!("hook.{CONFIG_HOOK}.event"),
        "pre-push",
    ])?;
    global_set(&[
        "--replace-all",
        &format!("hook.{CONFIG_HOOK}.command"),
        &config_hook_command(exe),
    ])
}

/// Remove `hook.agent-door-guard.*` from the global config. True if it was there.
fn uninstall_config_hook() -> bool {
    Command::new("git")
        .args(["config", "--global", "--remove-section"])
        .arg(format!("hook.{CONFIG_HOOK}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// A repository's own core.hooksPath (set in its config, not the global one).
#[derive(Debug, Clone, PartialEq)]
pub struct RepoHooksPath {
    /// As git reads it (`~` expanded).
    pub path: String,
    /// The directory it points to (relative paths are relative to the work tree).
    pub resolved: PathBuf,
    pub exists: bool,
}

pub fn repo_hooks_path(dir: &Path) -> Option<RepoHooksPath> {
    let out = git::run(
        dir,
        &[
            "config",
            "--type=path",
            "--show-scope",
            "--get",
            "core.hooksPath",
        ],
    )
    .ok()?;
    let (scope, path) = out.split_once('\t')?;
    if matches!(scope, "global" | "system") || path.is_empty() {
        return None;
    }
    let p = PathBuf::from(path);
    let resolved = if p.is_absolute() {
        p
    } else {
        git::toplevel(dir).ok()?.join(p)
    };
    Some(RepoHooksPath {
        path: path.to_string(),
        exists: resolved.is_dir(),
        resolved,
    })
}

pub fn install_global(err: &mut dyn Write) -> anyhow::Result<i32> {
    let d = global_hooks_dir();
    let cur = global_get("core.hooksPath");
    let mut took_over = None;
    if let Some(cur) = &cur
        && !same_dir(cur, &d)
    {
        if is_ccblind_dir(cur) {
            took_over = Some(cur.clone());
        } else {
            writeln!(
                err,
                "agent-door guard: core.hooksPath is already set globally to {cur}\n  \
                 agent-door won't replace it. Either:\n  \
                 - add this line to {cur}/pre-push:  agent-door guard hook pre-push \"$@\" || exit 1\n  \
                 - or unset it and run `agent-door guard install --global` again:\n      \
                 git config --global --unset core.hooksPath"
            )?;
            return Ok(1);
        }
    }
    let exe = door_exe();
    let mut scripts = vec![("pre-push".to_string(), pre_push_script(&exe))];
    scripts.extend(
        PASS_THROUGH
            .iter()
            .map(|n| (n.to_string(), pass_through_script(n))),
    );
    for (name, body) in scripts {
        let p = d.join(&name);
        if p.exists() && !contains(&p, GLOBAL_MARK) {
            writeln!(
                err,
                "agent-door guard: {} is not ours; left as is",
                p.display()
            )?;
            continue;
        }
        write_script(&p, &body)?;
    }
    global_set(&["core.hooksPath", &d.display().to_string()])?;

    if let Some(old) = &took_over {
        // Carry over what was turned off in ccblind, once.
        let mut state = watch::load_state();
        if !watch::state_path().exists() {
            let cc = watch::load_state_from(&super::ccblind_config_dir().join("state.json"));
            for key in ["disabled", "disabled_repos"] {
                if let Some(v) = cc.get(key) {
                    state.insert(key.into(), v.clone());
                }
            }
        }
        state.insert("previous_hooks_path".into(), json!(old));
        watch::save_state(&state)?;
        writeln!(
            err,
            "agent-door guard: took over from ccblind (core.hooksPath was {old}).\n  \
             Settings from ccblind were carried over; .ccblind.toml files keep working.\n  \
             You can quit CCBlindBar and remove ccblind (`pipx uninstall ccblind`) when you like;\n  \
             `agent-door guard uninstall --global` puts ccblind's hooks back."
        )?;
    }
    writeln!(
        err,
        "agent-door guard: watching every push (git config --global core.hooksPath {})",
        d.display()
    )?;
    if config_hooks_supported() {
        install_config_hook(&exe)?;
        writeln!(
            err,
            "  and git config --global hook.{CONFIG_HOOK}.event pre-push, so repositories\n  \
             with their own core.hooksPath (e.g. husky) are checked too"
        )?;
    } else {
        writeln!(
            err,
            "  repositories with their own core.hooksPath (e.g. husky) are not covered:\n  \
             this git has no config-based hooks (hook.<name>.command). Update git and run\n  \
             `agent-door guard install --global` again, or use `agent-door guard install` there"
        )?;
    }
    Ok(0)
}

pub fn uninstall_global(err: &mut dyn Write) -> anyhow::Result<i32> {
    if uninstall_config_hook() {
        writeln!(
            err,
            "agent-door guard: removed hook.{CONFIG_HOOK} from your global git config"
        )?;
    }
    let d = global_hooks_dir();
    let cur = global_get("core.hooksPath");
    let mut state = watch::load_state();
    match &cur {
        Some(c) if same_dir(c, &d) => {
            let prev = state
                .get("previous_hooks_path")
                .and_then(|v| v.as_str())
                .map(String::from);
            match prev {
                Some(p) if is_ccblind_dir(&p) => {
                    global_set(&["core.hooksPath", &p])?;
                    writeln!(
                        err,
                        "agent-door guard: core.hooksPath points to ccblind's hooks again ({p})"
                    )?;
                }
                _ => {
                    global_set(&["--unset", "core.hooksPath"])?;
                    writeln!(
                        err,
                        "agent-door guard: removed core.hooksPath from your global git config"
                    )?;
                }
            }
            if state.remove("previous_hooks_path").is_some() {
                watch::save_state(&state)?;
            }
        }
        Some(c) => writeln!(
            err,
            "agent-door guard: core.hooksPath points to {c}, not agent-door; left as is"
        )?,
        None => {}
    }
    if let Ok(entries) = fs::read_dir(&d) {
        for e in entries.flatten() {
            if contains(&e.path(), GLOBAL_MARK) {
                let _ = fs::remove_file(e.path());
            }
        }
        let _ = fs::remove_dir(&d);
    }
    Ok(0)
}

// --- the pre-push check ------------------------------------------------------

fn zero(sha: &str) -> bool {
    sha.chars().all(|c| c == '0')
}

/// `<local ref> <local sha> <remote ref> <remote sha>` lines from pre-push stdin.
pub fn parse_push_lines(text: &str) -> Vec<[String; 4]> {
    text.lines()
        .filter_map(|l| {
            let p: Vec<&str> = l.split_whitespace().collect();
            (p.len() == 4).then(|| [p[0], p[1], p[2], p[3]].map(String::from))
        })
        .collect()
}

/// Revisions this push publishes, as `git log` arguments. None for a deletion.
pub fn push_range(dir: &Path, local_sha: &str, remote_sha: &str) -> Option<Vec<String>> {
    if zero(local_sha) {
        return None;
    }
    let known = !zero(remote_sha)
        && git::run(
            dir,
            &["cat-file", "-e", &format!("{remote_sha}^{{commit}}")],
        )
        .is_ok();
    Some(if known {
        vec![format!("{remote_sha}..{local_sha}")]
    } else {
        // a new branch, or the remote has commits we never fetched
        vec![local_sha.into(), "--not".into(), "--remotes".into()]
    })
}

pub fn rules_for(dir: &Path) -> anyhow::Result<Vec<rules::Rule>> {
    let repo = git::toplevel(dir).ok();
    let cfg = config::load(repo.as_deref())?;
    rules::compile(&config::apply(rules::builtin(), &cfg))
}

/// Findings for everything the push publishes, and the pushed branch names.
pub fn scan_push(dir: &Path, lines: &[[String; 4]]) -> anyhow::Result<(Vec<Finding>, Vec<String>)> {
    let rs = rules_for(dir)?;
    let mut found: Vec<Finding> = Vec::new();
    let mut branches = Vec::new();
    for [_, local_sha, remote_ref, remote_sha] in lines {
        let Some(range) = push_range(dir, local_sha, remote_sha) else {
            continue;
        };
        let branch = remote_ref.strip_prefix("refs/heads/").map(String::from);
        if let Some(b) = &branch {
            branches.push(b.clone());
        }
        let commits = git::commits(dir, &range)?;
        let paths = git::committed_paths(dir, &range)?;
        for f in scan::scan(&rs, &commits, branch.as_deref(), &paths) {
            if !found.contains(&f) {
                found.push(f);
            }
        }
    }
    Ok((found, branches))
}

/// The repository's own hook in .git/hooks, unless it is one of ours (or
/// ccblind's, which agent-door replaces).
fn own_hook(dir: &Path, name: &str) -> Option<PathBuf> {
    let common = PathBuf::from(git::run(dir, &["rev-parse", "--git-common-dir"]).ok()?);
    let p = if common.is_absolute() {
        common
    } else {
        dir.join(common)
    }
    .join("hooks")
    .join(name);
    let meta = fs::metadata(&p).ok()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return None;
    }
    if let (Ok(a), Ok(b)) = (
        fs::canonicalize(p.parent()?),
        fs::canonicalize(global_hooks_dir()),
    ) && a == b
    {
        return None;
    }
    let text = fs::read_to_string(&p).unwrap_or_default();
    if text.contains(REPO_MARK) || text.contains(GLOBAL_MARK) || text.contains(CCBLIND_REPO_MARK) {
        return None;
    }
    Some(p)
}

/// True when git ran us from agent-door's hooks directory (not from a line
/// someone added to their own hook).
fn via_global_dir(dir: &Path) -> bool {
    git::run(dir, &["config", "core.hooksPath"]).is_ok_and(|c| same_dir(&c, &global_hooks_dir()))
}

fn blocked_help() -> &'static str {
    "  - push anyway once:        git push --no-verify\n  \
     - skip a rule here:        agent-door guard ignore <rule-id>\n  \
     - stop watching this repo: agent-door guard off --here"
}

fn timeout() -> f64 {
    std::env::var("AGENT_DOOR_GUARD_TIMEOUT")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(watch::ASK_TIMEOUT)
}

/// Ask whether to push: the menu bar app if it is running, else the
/// terminal. Returns (decision, via).
fn decide(
    info: &Map<String, Value>,
    findings: &[Finding],
    timeout: f64,
    err: &mut dyn Write,
) -> (String, &'static str) {
    if watch::app_running() {
        return (watch::ask_app(info, findings, timeout), "app");
    }
    scan::print_text(findings, err);
    let remote = info["remote"].as_str().unwrap_or("");
    match watch::ask_tty(
        &format!("agent-door guard: push to {remote} anyway? [y/N] "),
        timeout,
    ) {
        None => ("blocked".into(), "none"),
        Some(a) => (a, "terminal"),
    }
}

/// `agent-door guard hook pre-push <remote> <url>` with git's stdin.
///
/// One push can reach us twice: from the config-based hook, and from a hook
/// script (the global hooks directory, the per-repo hook, or a line in a husky
/// hook). The config-based hook checks; a script checks only when git won't
/// run the config-based hook for this repository.
pub fn pre_push(dir: &Path, args: &[String], stdin: &[u8], err: &mut dyn Write) -> i32 {
    let remote = args.first().cloned().unwrap_or_default();
    let url = args.get(1).cloned().unwrap_or_default();
    let via_config = std::env::var(VIA_ENV).is_ok_and(|v| v == "config");
    let check = via_config || !config_hook_active(dir);
    if check
        && let Ok(repo) = git::toplevel(dir)
        && watch::is_watched(&repo)
    {
        let rc = check_push(
            dir,
            &repo,
            &remote,
            &url,
            &String::from_utf8_lossy(stdin),
            err,
        );
        if rc != 0 {
            return rc;
        }
    }
    // git runs the hook scripts itself after the config-based hook.
    if via_config || !via_global_dir(dir) {
        return 0;
    }
    let Some(own) = own_hook(dir, "pre-push") else {
        return 0;
    };
    let child = Command::new(&own)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else {
        return 1;
    };
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(stdin);
    }
    child.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1)
}

pub fn check_push(
    dir: &Path,
    repo: &Path,
    remote: &str,
    url: &str,
    stdin: &str,
    err: &mut dyn Write,
) -> i32 {
    let (findings, branches) = match scan_push(dir, &parse_push_lines(stdin)) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(err, "agent-door guard: {e:#} (push not checked)");
            return 0;
        }
    };
    let timeout = timeout();
    let mut info = Map::new();
    info.insert("repo".into(), json!(repo.display().to_string()));
    info.insert("remote".into(), json!(remote));
    info.insert("url".into(), json!(url));
    info.insert("branch".into(), json!(branches.join(", ")));
    let warn = findings.iter().any(|f| f.severity == "warn");
    let (decision, via) = if findings.is_empty() {
        ("clean".to_string(), "")
    } else if !warn {
        scan::print_text(&findings, err); // info only: mention it, don't stop the push
        ("info".to_string(), "")
    } else {
        decide(&info, &findings, timeout, err)
    };
    let mut event = info.clone();
    event.insert("time".into(), json!(watch::now_iso()));
    event.insert("findings".into(), json!(findings));
    event.insert("decision".into(), json!(decision));
    event.insert("via".into(), json!(via));
    let _ = watch::record_event(&Value::Object(event));
    let why = match decision.as_str() {
        "clean" | "info" | "push" => return 0,
        "cancel" => "push cancelled".to_string(),
        "timeout" => format!("push cancelled (no answer within {timeout} s)"),
        _ => "push stopped: AI signatures found and there is nobody to ask (no menu bar app, no terminal)".to_string(),
    };
    if via == "app" {
        scan::print_text(&findings, err);
    }
    let _ = writeln!(err, "agent-door guard: {why}\n{}", blocked_help());
    1
}
