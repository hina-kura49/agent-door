//! The check-up's "Fix" button: `scan --json` gives a target, `fix` changes
//! only that value (with a copy of the file), `fix --undo` puts it back.
//! Everything happens in a temporary HOME.

use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

const DOOR: &str = env!("CARGO_BIN_EXE_agent-door");

fn door(home: &Path, args: &[&str]) -> Value {
    let out = Command::new(DOOR)
        .args(args)
        .env("HOME", home)
        .env("AGENT_DOOR_HOME", home.join("data"))
        .env("AGENT_DOOR_LANG", "en")
        .current_dir({
            let p = home.join("project");
            std::fs::create_dir_all(&p).unwrap();
            p
        })
        .output()
        .unwrap();
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&out.stdout)))
}

fn targets(home: &Path, id: &str) -> Vec<(String, String)> {
    let v = door(home, &["scan", "--json"]);
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["id"] == id)
        .filter_map(|i| {
            Some((
                i["target"]["file"].as_str()?.to_string(),
                i["target"]["pointer"].as_str()?.to_string(),
            ))
        })
        .collect()
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn wraps_an_unwatched_server_and_undoes_it() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join(".claude.json");
    let orig = json!({
        "numStartups": 3,
        "mcpServers": {"github": {"type": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.0.0"], "env": {"X": "1"}}},
        "projects": {"/Users/a/app": {"mcpServers": {"local": {"command": "node", "args": ["server.js"]}}}}
    });
    std::fs::write(&cfg, serde_json::to_string_pretty(&orig).unwrap() + "\n").unwrap();

    let t = targets(tmp.path(), "mcp.unwatched");
    assert_eq!(t.len(), 2, "{t:?}");
    assert!(
        t.iter()
            .any(|(_, p)| p == "/projects/~1Users~1a~1app/mcpServers/local")
    );

    for (file, pointer) in &t {
        let r = door(tmp.path(), &["fix", "--file", file, "--pointer", pointer]);
        assert_eq!(r["result"], "fixed", "{r}");
        assert!(Path::new(r["backup"].as_str().unwrap()).exists());
    }
    let now = read(&cfg);
    assert_eq!(now["numStartups"], 3, "other settings are kept");
    assert_eq!(now["mcpServers"]["github"]["args"][0], "mcp");
    assert_eq!(now["mcpServers"]["github"]["env"]["X"], "1");
    assert_eq!(
        now["projects"]["/Users/a/app"]["mcpServers"]["local"]["args"],
        json!(["mcp", "--ask", "--name", "local", "--", "node", "server.js"])
    );
    assert!(targets(tmp.path(), "mcp.unwatched").is_empty());

    // Fixing twice changes nothing.
    let (file, pointer) = &t[0];
    assert_eq!(
        door(tmp.path(), &["fix", "--file", file, "--pointer", pointer])["result"],
        "already"
    );

    for (file, pointer) in &t {
        let r = door(
            tmp.path(),
            &["fix", "--undo", "--file", file, "--pointer", pointer],
        );
        assert_eq!(r["result"], "undone", "{r}");
    }
    assert_eq!(read(&cfg), orig);
    assert!(std::fs::read_to_string(&cfg).unwrap().ends_with("}\n"));
}

#[test]
fn removes_the_skip_prompt_setting_and_puts_it_back() {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join(".claude")).unwrap();
    let settings = tmp.path().join(".claude/settings.json");
    let orig =
        json!({"model": "opus", "skipDangerousModePermissionPrompt": true, "env": {"A": "1"}});
    std::fs::write(&settings, serde_json::to_string_pretty(&orig).unwrap()).unwrap();

    let t = targets(tmp.path(), "agent.skip_danger_prompt");
    assert_eq!(t.len(), 1);
    let (file, pointer) = &t[0];
    assert_eq!(
        door(tmp.path(), &["fix", "--file", file, "--pointer", pointer])["result"],
        "fixed"
    );
    assert_eq!(read(&settings), json!({"model": "opus", "env": {"A": "1"}}));
    assert_eq!(
        door(
            tmp.path(),
            &["fix", "--undo", "--file", file, "--pointer", pointer]
        )["result"],
        "undone"
    );
    assert_eq!(read(&settings)["skipDangerousModePermissionPrompt"], true);
    assert_eq!(read(&settings)["model"], "opus");
}

#[test]
fn refuses_what_it_cannot_fix_and_broken_files() {
    let tmp = TempDir::new().unwrap();
    let f = tmp.path().join("c.json");
    std::fs::write(&f, r#"{"model": "opus"}"#).unwrap();
    let r = door(
        tmp.path(),
        &["fix", "--file", f.to_str().unwrap(), "--pointer", "/model"],
    );
    assert_eq!(r["error"], "unsupported");
    std::fs::write(&f, "{ not json").unwrap();
    let r = door(
        tmp.path(),
        &["fix", "--file", f.to_str().unwrap(), "--pointer", "/a"],
    );
    assert_eq!(r["error"], "invalid");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "{ not json");
}
