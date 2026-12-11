//! `agent-door fix`: the check-up's "Fix" button, for the few findings that
//! can be fixed safely:
//!
//! - `mcp.unwatched`: wrap a local MCP server in `agent-door mcp --ask`;
//! - `agent.skip_danger_prompt`: remove `skipDangerousModePermissionPrompt`.
//!
//! Every change saves a copy of the file first, touches only the one value
//! the finding points at, and is written to `fixes.json` in the data
//! directory so `agent-door fix --undo` can put that value back.

use serde_json::{Map, Value, json};
use std::fs;
use std::path::Path;

fn base(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

/// Whether an MCP server entry is already wrapped by `agent-door mcp`.
pub fn is_wrapped(server: &Value) -> bool {
    server
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| base(c) == "agent-door")
        && server
            .get("args")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            == Some("mcp")
}

/// The server entry with its command wrapped. Other keys (env, type, …) stay.
pub fn wrap(server: &Value, name: &str, cli: &Path) -> Option<Value> {
    let obj = server.as_object()?;
    let command = obj.get("command")?.as_str()?.to_string();
    let mut args: Vec<Value> = vec![
        "mcp".into(),
        "--ask".into(),
        "--name".into(),
        name.into(),
        "--".into(),
        command.into(),
    ];
    if let Some(a) = obj.get("args").and_then(Value::as_array) {
        args.extend(a.iter().cloned());
    }
    let mut out = Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "command" => {
                out.insert(k.clone(), cli.display().to_string().into());
            }
            "args" => {}
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
        if k == "command" {
            out.insert("args".into(), Value::Array(args.clone()));
        }
    }
    Some(Value::Object(out))
}

/// The server entry without the `agent-door mcp` wrapper.
pub fn unwrap(server: &Value) -> Option<Value> {
    if !is_wrapped(server) {
        return None;
    }
    let obj = server.as_object()?;
    let args = obj.get("args")?.as_array()?;
    let sep = args.iter().position(|a| a == "--")?;
    let rest = &args[sep + 1..];
    let command = rest.first()?.clone();
    let mut out = Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "command" => {
                out.insert("command".into(), command.clone());
                out.insert("args".into(), Value::Array(rest[1..].to_vec()));
            }
            "args" => {}
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Some(Value::Object(out))
}

/// Split a JSON pointer into its parent and last key.
fn split(pointer: &str) -> Option<(&str, String)> {
    let i = pointer.rfind('/')?;
    Some((
        &pointer[..i],
        pointer[i + 1..].replace("~1", "/").replace("~0", "~"),
    ))
}

fn read_json(file: &Path) -> Result<(Value, bool), &'static str> {
    let text = fs::read_to_string(file).map_err(|_| "unreadable")?;
    let v = serde_json::from_str(&text).map_err(|_| "invalid")?;
    Ok((v, text.ends_with('\n')))
}

fn save(file: &Path, v: &Value, newline: bool) -> Result<String, &'static str> {
    let old = fs::read_to_string(file).map_err(|_| "unreadable")?;
    let bak = crate::connect::backup(file, &old).map_err(|_| "write_failed")?;
    let mut text = serde_json::to_string_pretty(v).map_err(|_| "write_failed")?;
    if newline {
        text.push('\n');
    }
    crate::connect::write(file, &text).map_err(|_| "write_failed")?;
    Ok(bak.display().to_string())
}

fn log_path(data: &Path) -> std::path::PathBuf {
    data.join("fixes.json")
}

fn read_log(data: &Path) -> Vec<Value> {
    fs::read_to_string(log_path(data))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn write_log(data: &Path, log: &[Value]) {
    let _ = fs::create_dir_all(data);
    let _ = fs::write(
        log_path(data),
        serde_json::to_string_pretty(log).unwrap_or_default(),
    );
}

/// Fix the value at `pointer` in `file`. JSON answers: `fixed` (with
/// `backup`), `already`, or `ok:false` with `unreadable` / `invalid` /
/// `missing` / `unsupported` / `write_failed`.
pub fn fix(file: &Path, pointer: &str, cli: &Path, data: &Path) -> Value {
    let (mut v, newline) = match read_json(file) {
        Ok(x) => x,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let Some((parent, key)) = split(pointer) else {
        return json!({"ok": false, "error": "missing"});
    };
    let Some(before) = v.pointer(pointer).cloned() else {
        return json!({"ok": false, "error": "missing"});
    };
    let after: Option<Value> = if before.get("command").is_some() {
        if is_wrapped(&before) {
            return json!({"ok": true, "result": "already"});
        }
        match wrap(&before, &key, cli) {
            Some(w) => Some(w),
            None => return json!({"ok": false, "error": "unsupported"}),
        }
    } else if key == "skipDangerousModePermissionPrompt" && before == Value::Bool(true) {
        None
    } else {
        return json!({"ok": false, "error": "unsupported"});
    };
    let Some(Value::Object(map)) = v.pointer_mut(if parent.is_empty() { "" } else { parent })
    else {
        return json!({"ok": false, "error": "missing"});
    };
    match &after {
        Some(a) => {
            map.insert(key.clone(), a.clone());
        }
        None => {
            map.shift_remove(&key);
        }
    }
    let bak = match save(file, &v, newline) {
        Ok(b) => b,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let mut log = read_log(data);
    log.push(json!({
        "file": file, "pointer": pointer, "before": before, "after": after,
        "backup": bak, "time": chrono::Local::now().to_rfc3339(),
    }));
    write_log(data, &log);
    json!({"ok": true, "result": "fixed", "backup": bak})
}

/// Undo [`fix`] for the value at `pointer`: unwrap the server, or put the
/// removed setting back. JSON answers: `undone` (with `backup`),
/// `nothing_to_undo`, or `ok:false`.
pub fn undo(file: &Path, pointer: &str, data: &Path) -> Value {
    let (mut v, newline) = match read_json(file) {
        Ok(x) => x,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let Some((parent, key)) = split(pointer) else {
        return json!({"ok": false, "error": "missing"});
    };
    let mut log = read_log(data);
    let idx = log.iter().rposition(|e| {
        e["file"].as_str() == Some(&file.display().to_string()) && e["pointer"] == pointer
    });
    let current = v.pointer(pointer).cloned();
    let restored: Value = match (&current, idx.map(|i| &log[i])) {
        // Unchanged since the fix: put back exactly what was there.
        (Some(cur), Some(e)) if !e["after"].is_null() && *cur == e["after"] => e["before"].clone(),
        (None, Some(e)) if e["after"].is_null() => e["before"].clone(),
        // Changed since (or fixed by hand): unwrap if it is wrapped.
        (Some(cur), _) => match unwrap(cur) {
            Some(u) => u,
            None => return json!({"ok": true, "result": "nothing_to_undo"}),
        },
        (None, _) => return json!({"ok": true, "result": "nothing_to_undo"}),
    };
    let Some(Value::Object(map)) = v.pointer_mut(parent) else {
        return json!({"ok": false, "error": "missing"});
    };
    map.insert(key, restored);
    let bak = match save(file, &v, newline) {
        Ok(b) => b,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    if let Some(i) = idx {
        log.remove(i);
        write_log(data, &log);
    }
    json!({"ok": true, "result": "undone", "backup": bak})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_keeps_other_keys_and_unwrap_reverses() {
        let s =
            json!({"type": "stdio", "command": "npx", "args": ["-y", "pkg@1"], "env": {"A": "1"}});
        let w = wrap(&s, "gh", Path::new("/A/agent-door")).unwrap();
        assert_eq!(
            w,
            json!({"type": "stdio", "command": "/A/agent-door",
                   "args": ["mcp", "--ask", "--name", "gh", "--", "npx", "-y", "pkg@1"], "env": {"A": "1"}})
        );
        assert!(is_wrapped(&w));
        assert_eq!(unwrap(&w).unwrap(), s);
        assert!(unwrap(&s).is_none());
    }

    #[test]
    fn split_unescapes() {
        assert_eq!(
            split("/projects/~1Users~1a/mcpServers/x").unwrap(),
            ("/projects/~1Users~1a/mcpServers", "x".to_string())
        );
    }
}
