//! `agent-door connect` / `disconnect` / `doctor` on a startup file in a
//! temporary HOME. The real ~/.zshrc is never touched.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const DOOR: &str = env!("CARGO_BIN_EXE_agent-door");

fn door(home: &Path, shell: &str, args: &[&str]) -> (Value, bool) {
    let out = Command::new(DOOR)
        .args(args)
        .env("HOME", home)
        .env("SHELL", shell)
        .env_remove("ZDOTDIR")
        .env("AGENT_DOOR_HOME", home.join("data"))
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&out.stdout)));
    (v, out.status.success())
}

fn connect(home: &Path) -> (Value, bool) {
    door(
        home,
        "/bin/zsh",
        &["connect", "--cli", "/Apps/AgentDoor.app/agent-door"],
    )
}

fn backups(home: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(home)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.to_string_lossy().contains(".agent-door-")
                && p.extension().is_some_and(|e| e == "bak")
        })
        .collect();
    v.sort();
    v
}

#[test]
fn connect_appends_a_block_and_keeps_a_copy() {
    let tmp = TempDir::new().unwrap();
    let rc = tmp.path().join(".zshrc");
    let orig = "export PATH=\"$HOME/bin:$PATH\"\nalias ll='ls -l'\n";
    std::fs::write(&rc, orig).unwrap();

    let (v, ok) = connect(tmp.path());
    assert!(ok, "{v}");
    assert_eq!(v["result"], "connected");
    let text = std::fs::read_to_string(&rc).unwrap();
    assert!(
        text.starts_with(orig),
        "what was there stays first and unchanged"
    );
    assert!(text.contains("# >>> agent-door >>>"));
    assert!(text.contains("'/Apps/AgentDoor.app/agent-door' run --ask -- claude \"$@\""));
    assert!(text.contains("command claude \"$@\""));

    let baks = backups(tmp.path());
    assert_eq!(baks.len(), 1);
    assert_eq!(std::fs::read_to_string(&baks[0]).unwrap(), orig);
    assert_eq!(
        std::fs::canonicalize(v["backup"].as_str().unwrap()).unwrap(),
        std::fs::canonicalize(&baks[0]).unwrap()
    );
}

#[test]
fn second_connect_adds_nothing() {
    let tmp = TempDir::new().unwrap();
    let rc = tmp.path().join(".zshrc");
    std::fs::write(&rc, "export A=1\n").unwrap();
    connect(tmp.path());
    let once = std::fs::read_to_string(&rc).unwrap();
    let (v, ok) = connect(tmp.path());
    assert!(ok);
    assert_eq!(v["result"], "already");
    assert_eq!(std::fs::read_to_string(&rc).unwrap(), once);
    assert_eq!(once.matches("# >>> agent-door >>>").count(), 1);
    assert_eq!(backups(tmp.path()).len(), 1, "no copy when nothing changes");
}

#[test]
fn leaves_an_existing_claude_definition_alone() {
    for own in [
        "alias claude='claude --model opus'\n",
        "claude() {\n  command claude --verbose \"$@\"\n}\n",
        "function claude { echo hi; }\n",
    ] {
        let tmp = TempDir::new().unwrap();
        let rc = tmp.path().join(".zshrc");
        std::fs::write(&rc, own).unwrap();
        let (v, ok) = connect(tmp.path());
        assert!(!ok);
        assert_eq!(v["error"], "other", "{own:?}");
        assert_eq!(std::fs::read_to_string(&rc).unwrap(), own);
        assert!(backups(tmp.path()).is_empty());
    }
}

#[test]
fn disconnect_restores_the_file() {
    let tmp = TempDir::new().unwrap();
    let rc = tmp.path().join(".zshrc");
    let orig = "# my settings\nexport A=1\n";
    std::fs::write(&rc, orig).unwrap();
    connect(tmp.path());
    // Something the person adds after connecting is kept too.
    let mut text = std::fs::read_to_string(&rc).unwrap();
    text.push_str("export LATER=1\n");
    std::fs::write(&rc, &text).unwrap();

    let (v, ok) = door(tmp.path(), "/bin/zsh", &["disconnect"]);
    assert!(ok, "{v}");
    assert_eq!(v["result"], "disconnected");
    assert_eq!(
        std::fs::read_to_string(&rc).unwrap(),
        format!("{orig}export LATER=1\n")
    );

    let (v, _) = door(tmp.path(), "/bin/zsh", &["disconnect"]);
    assert_eq!(v["result"], "not_connected");
}

#[test]
fn connect_then_disconnect_round_trips_exactly() {
    let tmp = TempDir::new().unwrap();
    let rc = tmp.path().join(".zshrc");
    let orig = "export A=1\n\n# end\n";
    std::fs::write(&rc, orig).unwrap();
    connect(tmp.path());
    door(tmp.path(), "/bin/zsh", &["disconnect"]);
    assert_eq!(std::fs::read_to_string(&rc).unwrap(), orig);
}

#[test]
fn creates_the_file_when_missing_and_writes_through_symlinks() {
    let tmp = TempDir::new().unwrap();
    let (v, ok) = connect(tmp.path());
    assert!(ok);
    assert!(v["backup"].is_null());
    assert!(
        std::fs::read_to_string(tmp.path().join(".zshrc"))
            .unwrap()
            .starts_with("# >>> agent-door")
    );

    // A linked ~/.zshrc (dotfile managers) stays a link; the real file changes.
    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("dotfiles-zshrc");
    std::fs::write(&real, "export A=1\n").unwrap();
    std::os::unix::fs::symlink(&real, tmp.path().join(".zshrc")).unwrap();
    connect(tmp.path());
    assert!(
        std::fs::symlink_metadata(tmp.path().join(".zshrc"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        std::fs::read_to_string(&real)
            .unwrap()
            .contains("agent-door")
    );
}

#[test]
fn bash_uses_bash_profile_and_other_shells_are_refused() {
    let tmp = TempDir::new().unwrap();
    let (v, ok) = door(
        tmp.path(),
        "/bin/bash",
        &["connect", "--cli", "/x/agent-door"],
    );
    assert!(ok, "{v}");
    assert!(tmp.path().join(".bash_profile").exists());
    let (v, ok) = door(tmp.path(), "/opt/homebrew/bin/fish", &["connect"]);
    assert!(!ok);
    assert_eq!(v["error"], "shell");
}

#[test]
fn the_block_works_in_zsh() {
    // With the agent-door command present, `claude` goes through it; without it,
    // plain claude runs.
    let tmp = TempDir::new().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let fake_door = bin.join("door");
    std::fs::write(&fake_door, "#!/bin/sh\necho \"door $*\"\n").unwrap();
    let fake_claude = bin.join("claude");
    std::fs::write(&fake_claude, "#!/bin/sh\necho \"plain $*\"\n").unwrap();
    for f in [&fake_door, &fake_claude] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    door(
        tmp.path(),
        "/bin/zsh",
        &["connect", "--cli", fake_door.to_str().unwrap()],
    );
    let run = |rc: &Path| {
        let out = Command::new("/bin/zsh")
            .args(["-c", &format!("source '{}'; claude hello", rc.display())])
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let rc = tmp.path().join(".zshrc");
    assert_eq!(run(&rc), "door run --ask -- claude hello");
    std::fs::remove_file(&fake_door).unwrap();
    assert_eq!(run(&rc), "plain hello");
}

#[test]
fn doctor_reports_claude_and_connection() {
    let tmp = TempDir::new().unwrap();
    let (v, _) = door(tmp.path(), "/bin/zsh", &["doctor"]);
    assert_eq!(v["claude_installed"], false);
    assert_eq!(v["connected"], false);
    std::fs::write(
        tmp.path().join(".claude.json"),
        r#"{"oauthAccount":{"emailAddress":"a@example.com"}}"#,
    )
    .unwrap();
    connect(tmp.path());
    let (v, _) = door(tmp.path(), "/bin/zsh", &["doctor"]);
    assert_eq!(v["claude_installed"], true);
    assert_eq!(v["claude_signed_in"], true);
    assert_eq!(v["connected"], true);
    assert_eq!(v["other"], false);
}
