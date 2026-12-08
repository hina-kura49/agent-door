//! Push guard, end to end: real git repositories and pushes in a temporary
//! HOME, the global hooks, and a fake menu bar app answering requests.

use serde_json::Value;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;
use tempfile::TempDir;

const DOOR: &str = env!("CARGO_BIN_EXE_agent-door");
const SIGNED: &str = "Add login\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n";

struct Env {
    tmp: TempDir,
}

impl Env {
    fn new() -> Self {
        let e = Env {
            tmp: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(e.home()).unwrap();
        e
    }

    fn home(&self) -> PathBuf {
        self.tmp.path().join("home")
    }

    fn guard_dir(&self) -> PathBuf {
        self.tmp.path().join("data").join("guard")
    }

    /// A command with a clean environment: nothing from the real HOME, git
    /// config or agent-door data can leak in or be changed.
    fn cmd(&self, prog: &str, dir: &Path) -> Command {
        let mut c = Command::new(prog);
        c.env_clear()
            .current_dir(dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.home().join(".config"))
            .env("AGENT_DOOR_HOME", self.tmp.path().join("data"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Me")
            .env("GIT_AUTHOR_EMAIL", "me@example.com")
            .env("GIT_COMMITTER_NAME", "Me")
            .env("GIT_COMMITTER_EMAIL", "me@example.com")
            .env("AGENT_DOOR_GUARD_TIMEOUT", "5");
        // No controlling terminal: the guard must never wait on /dev/tty here.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        c
    }

    fn git(&self, dir: &Path, args: &[&str]) -> Output {
        self.cmd("git", dir).args(args).output().unwrap()
    }

    fn git_ok(&self, dir: &Path, args: &[&str]) -> String {
        let o = self.git(dir, args);
        assert!(o.status.success(), "git {args:?}: {}", text(&o.stderr));
        text(&o.stdout).trim().to_string()
    }

    fn door(&self, dir: &Path, args: &[&str]) -> Output {
        self.cmd(DOOR, dir).args(args).output().unwrap()
    }

    /// A bare remote and a clone of it with one pushed commit.
    fn repo(&self, name: &str) -> PathBuf {
        let bare = self.tmp.path().join(format!("{name}.git"));
        let work = self.tmp.path().join(name);
        self.git_ok(
            self.tmp.path(),
            &[
                "-c",
                "init.defaultBranch=main",
                "init",
                "--bare",
                bare.to_str().unwrap(),
            ],
        );
        self.git_ok(
            self.tmp.path(),
            &[
                "clone",
                "-q",
                bare.to_str().unwrap(),
                work.to_str().unwrap(),
            ],
        );
        self.git_ok(&work, &["checkout", "-q", "-b", "main"]);
        self.commit(&work, "README.md", "Initial commit");
        self.git_ok(
            &work,
            &["push", "-q", "--no-verify", "-u", "origin", "main"],
        );
        work
    }

    fn commit(&self, dir: &Path, file: &str, msg: &str) {
        let p = dir.join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let old = std::fs::read_to_string(&p).unwrap_or_default();
        std::fs::write(&p, format!("{old}x\n")).unwrap();
        self.git_ok(dir, &["add", file]);
        self.git_ok(dir, &["commit", "-q", "-m", msg]);
    }

    fn push(&self, dir: &Path) -> Output {
        self.git(dir, &["push", "origin", "HEAD"])
    }

    fn events(&self) -> Vec<Value> {
        std::fs::read_to_string(self.guard_dir().join("events.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn last_decision(&self) -> String {
        self.events().last().unwrap()["decision"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn global_hooks_path(&self) -> Option<String> {
        let o = self.git(
            self.tmp.path(),
            &["config", "--global", "--get", "core.hooksPath"],
        );
        o.status
            .success()
            .then(|| text(&o.stdout).trim().to_string())
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// A stand-in for the menu bar app: keeps app.alive fresh and answers every
/// request with `decision` (or never, with None). Returns the requests seen.
struct FakeApp {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Vec<Value>>>,
}

impl FakeApp {
    fn start(guard: PathBuf, decision: Option<&'static str>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        std::fs::create_dir_all(&guard).unwrap();
        std::fs::write(guard.join("app.alive"), "").unwrap();
        let handle = std::thread::spawn(move || {
            let mut seen: Vec<Value> = Vec::new();
            while !s.load(Ordering::SeqCst) {
                let _ = std::fs::write(guard.join("app.alive"), "");
                let reqs = guard.join("requests");
                for e in std::fs::read_dir(&reqs).into_iter().flatten().flatten() {
                    let p = e.path();
                    if p.extension().is_none_or(|x| x != "json") {
                        continue;
                    }
                    let Ok(v) = std::fs::read_to_string(&p)
                        .map_err(|_| ())
                        .and_then(|t| serde_json::from_str::<Value>(&t).map_err(|_| ()))
                    else {
                        continue;
                    };
                    if seen.iter().any(|x| x["id"] == v["id"]) {
                        continue;
                    }
                    if let Some(d) = decision {
                        let ans = p.with_extension("answer");
                        std::fs::write(&ans, format!("{{\"decision\": \"{d}\"}}")).unwrap();
                    }
                    seen.push(v);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            seen
        });
        FakeApp {
            stop,
            handle: Some(handle),
        }
    }

    fn finish(mut self, guard: &Path) -> Vec<Value> {
        self.stop.store(true, Ordering::SeqCst);
        let seen = self.handle.take().unwrap().join().unwrap();
        let _ = std::fs::remove_file(guard.join("app.alive"));
        seen
    }
}

#[test]
fn scan_ignore_and_ccblind_config() {
    let env = Env::new();
    let repo = env.repo("scan");
    env.commit(&repo, "a.txt", SIGNED);

    let o = env.door(&repo, &["guard", "scan", "--json"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let f: Vec<Value> = serde_json::from_slice(&o.stdout).unwrap();
    let ids: Vec<&str> = f.iter().map(|x| x["rule_id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["claude-coauthor", "anthropic-email"]);
    assert_eq!(f[0]["field"], "commit_message");

    // Human output goes to stderr; --strict fails on warnings.
    let o = env.door(&repo, &["guard", "scan", "--strict"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).contains("2 AI signatures before push"));

    // ignore keeps whatever else is in .agent-door.toml
    std::fs::write(
        repo.join(".agent-door.toml"),
        "# my settings\n[other]\nkeep = true\n",
    )
    .unwrap();
    let o = env.door(&repo, &["guard", "ignore", "claude-coauthor"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let cfg = std::fs::read_to_string(repo.join(".agent-door.toml")).unwrap();
    assert!(cfg.contains("# my settings") && cfg.contains("keep = true"));
    assert!(cfg.contains("[guard]") && cfg.contains("\"claude-coauthor\""));
    let o = env.door(&repo, &["guard", "ignore", "claude-coauthor"]);
    assert!(text(&o.stderr).contains("already ignored"));
    assert_eq!(
        env.door(&repo, &["guard", "ignore", "no such"])
            .status
            .code(),
        Some(2)
    );

    // ccblind's repo config is honoured too.
    std::fs::write(
        repo.join(".ccblind.toml"),
        "ignore = [\"anthropic-email\"]\n",
    )
    .unwrap();
    let o = env.door(&repo, &["guard", "scan", "--json"]);
    assert_eq!(text(&o.stdout).trim(), "[]");

    // Custom rules in [[guard.rule]].
    std::fs::write(
        repo.join(".agent-door.toml"),
        "[[guard.rule]]\nid = \"my-bot\"\ntarget = \"commit_message\"\nregex = '(?i)add login'\n",
    )
    .unwrap();
    let o = env.door(&repo, &["guard", "scan", "--json"]);
    let f: Vec<Value> = serde_json::from_slice(&o.stdout).unwrap();
    assert!(f.iter().any(|x| x["rule_id"] == "my-bot"));
}

#[test]
fn global_hooks_pause_and_ask() {
    let env = Env::new();
    let repo = env.repo("app");

    let o = env.door(&repo, &["guard", "install", "--global"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let hooks = env.home().join(".config/agent-door/hooks");
    assert_eq!(
        env.global_hooks_path().as_deref(),
        Some(hooks.to_str().unwrap())
    );
    assert!(hooks.join("pre-push").exists() && hooks.join("commit-msg").exists());

    // The repository's own hooks still run through the pass-through scripts.
    let own = repo.join(".git/hooks/pre-commit");
    std::fs::write(
        &own,
        "#!/bin/sh\ntouch \"$(git rev-parse --show-toplevel)/.ran\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&own, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    env.commit(&repo, "b.txt", "Clean commit");
    assert!(repo.join(".ran").exists());

    // Clean: silent.
    let o = env.push(&repo);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(!text(&o.stderr).contains("agent-door"));
    assert_eq!(env.last_decision(), "clean");

    // Only info findings (a committed CLAUDE.md): mentioned, pushed.
    env.commit(&repo, "CLAUDE.md", "Add notes");
    let o = env.push(&repo);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stderr).contains("agent-files"));
    assert_eq!(env.last_decision(), "info");

    // A signature with nobody to ask (no app, no terminal): stopped.
    env.commit(&repo, "c.txt", SIGNED);
    let o = env.push(&repo);
    assert!(!o.status.success());
    let err = text(&o.stderr);
    assert!(err.contains("nobody to ask"), "{err}");
    assert!(err.contains("git push --no-verify"));
    assert_eq!(env.last_decision(), "blocked");

    // The app says Cancel.
    let app = FakeApp::start(env.guard_dir(), Some("cancel"));
    let o = env.push(&repo);
    let seen = app.finish(&env.guard_dir());
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("push cancelled"));
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0]["remote"], "origin");
    assert_eq!(seen[0]["branch"], "main");
    assert_eq!(seen[0]["findings"][0]["rule_id"], "claude-coauthor");
    assert!(seen[0]["expires"].as_f64().is_some());
    assert_eq!(env.last_decision(), "cancel");

    // No answer in time: cancelled.
    let app = FakeApp::start(env.guard_dir(), None);
    let o = env
        .cmd("git", &repo)
        .env("AGENT_DOOR_GUARD_TIMEOUT", "1")
        .args(["push", "origin", "HEAD"])
        .output()
        .unwrap();
    app.finish(&env.guard_dir());
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("no answer within 1 s"));
    assert_eq!(env.last_decision(), "timeout");
    // the request is cleaned up either way
    let left = std::fs::read_dir(env.guard_dir().join("requests"))
        .unwrap()
        .count();
    assert_eq!(left, 0);

    // The app says Push anyway.
    let app = FakeApp::start(env.guard_dir(), Some("push"));
    let o = env.push(&repo);
    app.finish(&env.guard_dir());
    assert!(o.status.success(), "{}", text(&o.stderr));
    let last = env.events().last().unwrap().clone();
    assert_eq!(last["decision"], "push");
    assert_eq!(last["via"], "app");

    // Watching off for this repo: pushes go through unchecked.
    env.commit(&repo, "d.txt", SIGNED);
    let n = env.events().len();
    assert!(
        env.door(&repo, &["guard", "off", "--here"])
            .status
            .success()
    );
    assert!(env.push(&repo).status.success());
    assert_eq!(env.events().len(), n);
    assert!(env.door(&repo, &["guard", "on", "--here"]).status.success());

    // The repository's own pre-push hook still runs (and can stop a push).
    env.commit(&repo, "e.txt", "Clean again");
    let own = repo.join(".git/hooks/pre-push");
    std::fs::write(&own, "#!/bin/sh\necho own-hook-ran >&2\nexit 1\n").unwrap();
    std::fs::set_permissions(&own, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let o = env.push(&repo);
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("own-hook-ran"));

    let o = env.door(&repo, &["guard", "status"]);
    assert!(text(&o.stdout).contains("global hooks: installed"));

    assert!(
        env.door(&repo, &["guard", "uninstall", "--global"])
            .status
            .success()
    );
    assert_eq!(env.global_hooks_path(), None);
    assert!(!hooks.exists());
}

#[test]
fn takes_over_from_ccblind_and_gives_it_back() {
    let env = Env::new();
    let cc = env.home().join(".config/ccblind");
    std::fs::create_dir_all(cc.join("hooks")).unwrap();
    std::fs::write(
        cc.join("hooks/pre-push"),
        "#!/bin/sh\n# installed by ccblind (global)\nexit 0\n",
    )
    .unwrap();
    std::fs::write(
        cc.join("state.json"),
        r#"{"disabled": false, "disabled_repos": ["/somewhere/private"], "command": ["/x/python"]}"#,
    )
    .unwrap();
    let ccdir = cc.join("hooks").display().to_string();
    env.git_ok(
        env.tmp.path(),
        &["config", "--global", "core.hooksPath", &ccdir],
    );

    let o = env.door(env.tmp.path(), &["guard", "install", "--global"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stderr).contains("took over from ccblind"));
    let ours = env.home().join(".config/agent-door/hooks");
    assert_eq!(
        env.global_hooks_path().as_deref(),
        Some(ours.to_str().unwrap())
    );
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(env.guard_dir().join("state.json")).unwrap())
            .unwrap();
    assert_eq!(state["disabled_repos"][0], "/somewhere/private");
    assert_eq!(state["previous_hooks_path"], ccdir.as_str());

    // Installing again is harmless.
    assert!(
        env.door(env.tmp.path(), &["guard", "install", "--global"])
            .status
            .success()
    );

    let o = env.door(env.tmp.path(), &["guard", "uninstall", "--global"]);
    assert!(o.status.success());
    assert_eq!(env.global_hooks_path().as_deref(), Some(ccdir.as_str()));
    assert!(cc.join("hooks/pre-push").exists());
}

#[test]
fn leaves_someone_elses_hooks_path_alone() {
    let env = Env::new();
    let other = env.tmp.path().join("husky");
    std::fs::create_dir_all(&other).unwrap();
    let other = other.display().to_string();
    env.git_ok(
        env.tmp.path(),
        &["config", "--global", "core.hooksPath", &other],
    );
    let o = env.door(env.tmp.path(), &["guard", "install", "--global"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).contains("won't replace it"));
    assert_eq!(env.global_hooks_path().as_deref(), Some(other.as_str()));
    // and uninstall doesn't touch it either
    env.door(env.tmp.path(), &["guard", "uninstall", "--global"]);
    assert_eq!(env.global_hooks_path().as_deref(), Some(other.as_str()));
}

#[test]
fn per_repo_hook() {
    let env = Env::new();
    let repo = env.repo("one");
    let o = env.door(&repo, &["guard", "install"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(repo.join(".git/hooks/pre-push").exists());
    assert_eq!(env.global_hooks_path(), None);

    env.commit(&repo, "a.txt", SIGNED);
    let o = env.push(&repo);
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("nobody to ask"));

    // A pushed agent branch name is found too.
    env.git_ok(&repo, &["reset", "-q", "--hard", "HEAD~1"]);
    env.git_ok(&repo, &["checkout", "-q", "-b", "claude/fix"]);
    env.commit(&repo, "b.txt", "Clean");
    let app = FakeApp::start(env.guard_dir(), Some("push"));
    let o = env.push(&repo);
    let seen = app.finish(&env.guard_dir());
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(seen[0]["findings"][0]["rule_id"], "agent-branch");

    assert!(env.door(&repo, &["guard", "uninstall"]).status.success());
    assert!(!repo.join(".git/hooks/pre-push").exists());

    // A hook that isn't ours is never overwritten.
    std::fs::write(repo.join(".git/hooks/pre-push"), "#!/bin/sh\nexit 0\n").unwrap();
    assert_eq!(
        env.door(&repo, &["guard", "install"]).status.code(),
        Some(1)
    );
}

/// Does the git on PATH run config-based hooks (hook.<name>.command)?
fn git_has_config_hooks(env: &Env) -> bool {
    // inside a repository, where git honours hooks given with -c
    let dir = env.tmp.path().join("probe");
    env.git_ok(env.tmp.path(), &["init", "-q", dir.to_str().unwrap()]);
    let o = env.git(
        &dir,
        &[
            "-c",
            "hook.probe.event=pre-push",
            "-c",
            "hook.probe.command=true",
            "hook",
            "list",
            "pre-push",
        ],
    );
    text(&o.stdout).lines().any(|l| l.trim() == "probe")
}

#[test]
fn config_hook_covers_repos_with_their_own_hooks_path() {
    let env = Env::new();
    // (a) husky-like: core.hooksPath in the repository, with a pre-push of its
    // own that also calls agent-door (as `guard install` suggests for husky).
    let husky_repo = env.repo("husky");
    let husky = husky_repo.join(".husky/_");
    std::fs::create_dir_all(&husky).unwrap();
    std::fs::write(
        husky.join("pre-push"),
        "#!/bin/sh\necho \"husky-pre-push $1 $(wc -l < /dev/stdin | tr -d ' ')\" >&2\n",
    )
    .unwrap();
    std::fs::set_permissions(
        husky.join("pre-push"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    env.git_ok(&husky_repo, &["config", "core.hooksPath", ".husky/_"]);
    // (b) core.hooksPath pointing nowhere (a moved checkout).
    let stale = env.repo("stale");
    env.git_ok(
        &stale,
        &["config", "core.hooksPath", "/nonexistent/old/.husky/_"],
    );
    // (c) no core.hooksPath of its own.
    let plain = env.repo("plain");

    let supported = git_has_config_hooks(&env);
    if std::env::var_os("AGENT_DOOR_REQUIRE_CONFIG_HOOKS").is_some() {
        assert!(supported, "this git has no config-based hooks");
    }
    let o = env.door(&plain, &["guard", "install", "--global"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let cmd = env.git(
        env.tmp.path(),
        &[
            "config",
            "--global",
            "--get",
            "hook.agent-door-guard.command",
        ],
    );
    let status = text(&env.door(&stale, &["guard", "status"]).stdout);
    assert!(status.contains("this repository's core.hooksPath: /nonexistent/old/.husky/_"));
    assert!(status.contains("does not exist"), "{status}");

    if !supported {
        // Older git: the old behaviour, and a hint.
        assert!(text(&o.stderr).contains("no config-based hooks"));
        assert!(!cmd.status.success());
        assert!(status.contains("not covered"), "{status}");
        env.commit(&husky_repo, "a.txt", SIGNED);
        assert!(env.push(&husky_repo).status.success());
        assert!(env.events().is_empty());
        eprintln!("note: this git has no config-based hooks; checked the fallback only");
        return;
    }
    assert!(
        text(&o.stderr).contains("checked too"),
        "{}",
        text(&o.stderr)
    );
    assert!(cmd.status.success());
    assert!(status.contains("config hook: installed"), "{status}");
    assert!(status.contains("push guard here: on"), "{status}");

    for (repo, name) in [(&husky_repo, "husky"), (&stale, "stale"), (&plain, "plain")] {
        let n = env.events().len();
        env.commit(repo, "a.txt", SIGNED);
        let o = env.push(repo);
        let err = text(&o.stderr);
        assert!(!o.status.success(), "{name}: {err}");
        assert_eq!(err.matches("nobody to ask").count(), 1, "{name}: {err}");
        let ev = env.events();
        assert_eq!(ev.len(), n + 1, "{name}: checked once");
        // remote/url come from the arguments, the branch from stdin
        let last = ev.last().unwrap();
        assert_eq!(last["remote"], "origin", "{name}");
        assert_eq!(last["branch"], "main", "{name}");
        assert_eq!(last["findings"][0]["rule_id"], "claude-coauthor", "{name}");
        if name == "husky" {
            // husky's own pre-push still runs, with git's arguments and stdin
            assert!(err.contains("husky-pre-push origin 1"), "{err}");
        }

        // Answered "push" in the app: one question, one event.
        let app = FakeApp::start(env.guard_dir(), Some("push"));
        let o = env.push(repo);
        let seen = app.finish(&env.guard_dir());
        assert!(o.status.success(), "{name}: {}", text(&o.stderr));
        assert_eq!(seen.len(), 1, "{name}: asked once");
        assert_eq!(env.events().len(), n + 2, "{name}");
    }

    // A husky hook that calls agent-door itself doesn't check a second time.
    std::fs::write(
        husky.join("pre-push"),
        format!("#!/bin/sh\n{DOOR} guard hook pre-push \"$@\" || exit 1\n"),
    )
    .unwrap();
    let n = env.events().len();
    env.commit(&husky_repo, "b.txt", SIGNED);
    let o = env.push(&husky_repo);
    assert_eq!(text(&o.stderr).matches("nobody to ask").count(), 1);
    assert_eq!(env.events().len(), n + 1);

    // Turned off for one repository in git itself: the hook script checks.
    env.git_ok(
        &plain,
        &["config", "hook.agent-door-guard.enabled", "false"],
    );
    let n = env.events().len();
    env.commit(&plain, "b.txt", SIGNED);
    let o = env.push(&plain);
    assert_eq!(text(&o.stderr).matches("nobody to ask").count(), 1);
    assert_eq!(env.events().len(), n + 1);

    let o = env.door(&plain, &["guard", "uninstall", "--global"]);
    assert!(o.status.success());
    assert!(text(&o.stderr).contains("removed hook.agent-door-guard"));
    let cmd = env.git(
        env.tmp.path(),
        &["config", "--global", "--get-regexp", "^hook\\."],
    );
    assert_eq!(text(&cmd.stdout), "");
    assert_eq!(env.global_hooks_path(), None);
}

// --- Claude Code PreToolUse hook ---------------------------------------------

// Test data: the signatures an agent leaves, which the hook must catch.
const TEST_GENERATED_LINE: &str = "Generated with [Claude Code](https://claude.com/claude-code)";
const TEST_COAUTHOR_LINE: &str = "Co-Authored-By: Claude <noreply@anthropic.com>";

impl Env {
    /// Run `agent-door guard hook pre-tool-use` with this hook input; returns
    /// the parsed answer (None when the call is let through).
    fn pre_tool_use(&self, cwd: &Path, tool: &str, input: Value) -> Option<Value> {
        use std::io::Write as _;
        let hook_input = serde_json::json!({
            "session_id": "test",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
        });
        let mut child = self
            .cmd(DOOR, cwd)
            .args(["guard", "hook", "pre-tool-use"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(hook_input.to_string().as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        let out = text(&o.stdout);
        (!out.trim().is_empty()).then(|| serde_json::from_str(out.trim()).unwrap())
    }
}

fn denied_for(answer: &Option<Value>, rule: &str) -> bool {
    let Some(a) = answer else { return false };
    let o = &a["hookSpecificOutput"];
    o["hookEventName"] == "PreToolUse"
        && o["permissionDecision"] == "deny"
        && o["permissionDecisionReason"]
            .as_str()
            .is_some_and(|r| r.contains(rule) && r.contains("Remove those lines"))
}

#[test]
fn claude_hook_stops_signatures_in_published_text() {
    let env = Env::new();
    let repo = env.repo("pub");
    let bash = |c: String| serde_json::json!({ "command": c });

    // (a) gh pr create with the line in --body
    let a = env.pre_tool_use(
        &repo,
        "Bash",
        bash(format!(
            "gh pr create --title x --body \"Summary\n\n\u{1f916} {TEST_GENERATED_LINE}\""
        )),
    );
    assert!(denied_for(&a, "claude-generated-line"), "{a:?}");
    let reason = a.unwrap()["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(reason.contains("Generated with [Claude Code]"), "{reason}");

    // (b) the trailer in a --body-file (relative to cwd)
    std::fs::write(
        repo.join("body.md"),
        format!("Fix it\n\n{TEST_COAUTHOR_LINE}\n"),
    )
    .unwrap();
    let b = env.pre_tool_use(
        &repo,
        "Bash",
        bash("gh pr create -t x --body-file body.md".into()),
    );
    assert!(denied_for(&b, "claude-coauthor"), "{b:?}");
    // an unreadable file is let through
    assert!(
        env.pre_tool_use(
            &repo,
            "Bash",
            bash("gh pr create -t x --body-file missing.md".into())
        )
        .is_none()
    );

    // (c) a heredoc commit message
    let c = env.pre_tool_use(
        &repo,
        "Bash",
        bash(format!(
            "git commit -m \"$(cat <<'EOF'\nAdd login\n\n{TEST_COAUTHOR_LINE}\nEOF\n)\""
        )),
    );
    assert!(denied_for(&c, "claude-coauthor"), "{c:?}");

    // (d) clean or unrelated calls pass
    for cmd in [
        "gh pr create --title x --body \"Adds login\"",
        "ls -la",
        // not a publishing command, even with the line in it
        &format!("echo '{TEST_GENERATED_LINE}' | grep -c Generated"),
    ] {
        assert!(
            env.pre_tool_use(&repo, "Bash", bash(cmd.into())).is_none(),
            "{cmd}"
        );
    }
    assert!(
        env.pre_tool_use(&repo, "Read", serde_json::json!({ "file_path": "/x" }))
            .is_none()
    );

    // (e) an MCP tool that writes
    let e = env.pre_tool_use(
        &repo,
        "mcp__linear__save_comment",
        serde_json::json!({ "issueId": "X-1", "body": format!("Done.\n\n{TEST_GENERATED_LINE}") }),
    );
    assert!(denied_for(&e, "claude-generated-line"), "{e:?}");
    // ... and one that only reads
    assert!(
        env.pre_tool_use(
            &repo,
            "mcp__linear__list_comments",
            serde_json::json!({ "query": TEST_GENERATED_LINE })
        )
        .is_none()
    );

    // Existing ways to switch it off apply: a repo ignore, then guard off.
    std::fs::write(
        repo.join(".agent-door.toml"),
        "[guard]\nignore = [\"claude-generated-line\"]\n",
    )
    .unwrap();
    assert!(
        env.pre_tool_use(
            &repo,
            "mcp__linear__save_comment",
            serde_json::json!({ "body": TEST_GENERATED_LINE })
        )
        .is_none()
    );
    assert!(
        env.door(&repo, &["guard", "off", "--here"])
            .status
            .success()
    );
    assert!(
        env.pre_tool_use(&repo, "Bash", bash("git commit -F body.md".into()))
            .is_none()
    );

    // Garbage on stdin: let through.
    let o = env
        .cmd(DOOR, &repo)
        .args(["guard", "hook", "pre-tool-use"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(o.stdout.is_empty());
}

#[test]
fn install_claude_hook_in_settings() {
    let env = Env::new();
    let dir = env.home().join(".claude");
    std::fs::create_dir_all(&dir).unwrap();
    let settings = dir.join("settings.json");
    // the layout Claude Code itself writes (JSON.stringify with 2 spaces)
    let original = r#"{
  "model": "opus",
  "permissions": {
    "allow": [
      "Bash(ls:*)"
    ]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "my-own-hook"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "say done"
          }
        ]
      }
    ]
  }
}
"#;
    std::fs::write(&settings, original).unwrap();

    for _ in 0..2 {
        let o = env.door(env.tmp.path(), &["guard", "install", "--claude"]);
        assert!(o.status.success(), "{}", text(&o.stderr));
    }
    let t = std::fs::read_to_string(&settings).unwrap();
    assert_eq!(t.matches("guard hook pre-tool-use").count(), 1, "{t}");
    let v: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(v["model"], "opus");
    assert_eq!(v["permissions"]["allow"][0], "Bash(ls:*)");
    assert_eq!(v["hooks"]["Stop"][0]["hooks"][0]["command"], "say done");
    let pre = v["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre[0]["hooks"][0]["command"], "my-own-hook");
    assert_eq!(pre[1]["matcher"], "Bash|mcp__.*");
    // key order is kept
    assert!(t.find("\"model\"").unwrap() < t.find("\"permissions\"").unwrap());
    // a copy of the original was kept
    let baks: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".bak"))
        .collect();
    assert_eq!(baks.len(), 1);
    assert_eq!(std::fs::read_to_string(baks[0].path()).unwrap(), original);

    let o = env.door(env.tmp.path(), &["guard", "status"]);
    assert!(text(&o.stdout).contains("Claude Code hook: installed"));

    // The installed command works as Claude Code would run it.
    let cmd = pre[1]["hooks"][0]["command"].as_str().unwrap().to_string();
    let input = serde_json::json!({
        "cwd": env.tmp.path(),
        "tool_name": "Bash",
        "tool_input": { "command": format!("gh issue comment 1 --body '{TEST_GENERATED_LINE}'") },
    });
    let mut child = env
        .cmd("sh", env.tmp.path())
        .args(["-c", &cmd])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write as _;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
    }
    let o = child.wait_with_output().unwrap();
    assert!(text(&o.stdout).contains("\"deny\""), "{}", text(&o.stdout));

    let o = env.door(env.tmp.path(), &["guard", "uninstall", "--claude"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(std::fs::read_to_string(&settings).unwrap(), original);
    let o = env.door(env.tmp.path(), &["guard", "status"]);
    assert!(text(&o.stdout).contains("Claude Code hook: not installed"));

    // No settings.json yet: created with just the hook.
    std::fs::remove_file(&settings).unwrap();
    assert!(
        env.door(env.tmp.path(), &["guard", "install", "--claude"])
            .status
            .success()
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(v["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    // Broken JSON is never overwritten.
    std::fs::write(&settings, "{ not json").unwrap();
    let o = env.door(env.tmp.path(), &["guard", "install", "--claude"]);
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(std::fs::read_to_string(&settings).unwrap(), "{ not json");
}
