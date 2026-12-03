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
