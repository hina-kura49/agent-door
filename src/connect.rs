//! "Connect automatically": make `claude` typed in Terminal go through agent-door.
//!
//! `agent-door connect` appends a small block to the shell's startup file
//! (`~/.zshrc`, or `$ZDOTDIR/.zshrc`; `~/.bash_profile` for bash). The block
//! defines a `claude` function that runs `agent-door run --ask -- claude`, or
//! plain `claude` when the agent-door command is gone (so deleting the app
//! never breaks Claude Code). Rules:
//!
//! - a copy of the file is saved next to it before every change;
//! - nothing outside our marked block is ever changed;
//! - if the file already defines `claude` itself (alias or function), it is
//!   left alone and the answer is `other`;
//! - `disconnect` removes only our block.
//!
//! The menu bar app, `SETUP-WITH-CLAUDE.md` and people all use the same JSON
//! answers: `{"ok":true,"result":"connected"}` and so on.

use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const BEGIN: &str = "# >>> agent-door >>>";
pub const END: &str = "# <<< agent-door <<<";

/// Where the menu bar app keeps the command.
pub const APP_CLI: &str = "/Applications/AgentDoor.app/Contents/Resources/agent-door";

/// The block that goes at the end of the startup file. `cli` is the agent-door
/// command to use; it is quoted for the shell.
pub fn block(cli: &Path) -> String {
    let quoted = shell_quote(&cli.to_string_lossy());
    format!(
        "{BEGIN}\n\
         # Added by AgentDoor (\"Connect automatically\"): Claude Code started from this\n\
         # shell goes through agent-door. Undo: AgentDoor's guide, or `agent-door disconnect`.\n\
         claude() {{\n\
         \x20 if [ -x {quoted} ]; then\n\
         \x20   {quoted} run --ask -- claude \"$@\"\n\
         \x20 else\n\
         \x20   command claude \"$@\"\n\
         \x20 fi\n\
         }}\n\
         {END}\n"
    )
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Byte range of our block (from the begin marker through the end marker's
/// line), if the text has one.
fn find_block(text: &str) -> Option<(usize, usize)> {
    let mut pos = 0;
    let mut start = None;
    for line in text.split_inclusive('\n') {
        let t = line.trim_end_matches(['\n', '\r']).trim();
        if start.is_none() && t == BEGIN {
            start = Some(pos);
        } else if let Some(s) = start
            && t == END
        {
            return Some((s, pos + line.len()));
        }
        pos += line.len();
    }
    None
}

/// Whether the text has our block.
pub fn has_block(text: &str) -> bool {
    find_block(text).is_some()
}

/// Whether the text defines `claude` itself, outside our block: an alias or a
/// function (`claude()`, `function claude`).
pub fn defines_claude_elsewhere(text: &str) -> bool {
    let outside = match find_block(text) {
        Some((s, e)) => format!("{}{}", &text[..s], &text[e..]),
        None => text.to_string(),
    };
    let re =
        regex::Regex::new(r"^\s*(alias\s+(-\S+\s+)*claude=|function\s+claude\b|claude\s*\(\s*\))")
            .expect("valid regex");
    outside.lines().any(|l| {
        let l = l.trim_start();
        !l.starts_with('#') && re.is_match(l)
    })
}

/// The text with our block added at the end. A blank line separates it from
/// what was there.
pub fn add_block(text: &str, cli: &Path) -> String {
    let mut out = text.to_string();
    if !out.is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str(&block(cli));
    out
}

/// The text without our block (and the blank line [`add_block`] put before it).
pub fn remove_block(text: &str) -> String {
    let Some((s, e)) = find_block(text) else {
        return text.to_string();
    };
    let mut before = text[..s].to_string();
    if before.ends_with("\n\n") {
        before.pop();
    } else if before == "\n" {
        before.clear();
    }
    format!("{before}{}", &text[e..])
}

/// Which startup file to use for this shell, or `None` for a shell we don't
/// know (fish, …). `shell` is `$SHELL`, `zdotdir` is `$ZDOTDIR`.
pub fn rc_path(home: &Path, shell: Option<&str>, zdotdir: Option<&str>) -> Option<PathBuf> {
    let name = shell
        .and_then(|s| s.rsplit('/').next())
        .filter(|s| !s.is_empty())
        .unwrap_or("zsh");
    match name {
        "zsh" => Some(
            zdotdir
                .filter(|z| !z.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.to_path_buf())
                .join(".zshrc"),
        ),
        "bash" => Some(home.join(".bash_profile")),
        _ => None,
    }
}

/// The startup file for the current user and shell.
pub fn current_rc() -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    rc_path(
        &home,
        std::env::var("SHELL").ok().as_deref(),
        std::env::var("ZDOTDIR").ok().as_deref(),
    )
}

/// The agent-door command to put in the block: the app's copy when it is
/// installed, otherwise this very program.
pub fn default_cli() -> PathBuf {
    let app = PathBuf::from(APP_CLI);
    if app.is_file() {
        return app;
    }
    std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .unwrap_or(app)
}

fn read(path: &Path) -> io::Result<Option<String>> {
    match fs::read(path) {
        Ok(b) => String::from_utf8(b)
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8 text")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write through symlinks (dotfile managers link `~/.zshrc`), keeping the
/// file's permissions, via a temporary file and a rename.
pub(crate) fn write(path: &Path, text: &str) -> io::Result<()> {
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = target.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rc".into());
    let tmp = dir.join(format!(".{name}.agent-door-tmp"));
    fs::write(&tmp, text)?;
    if let Ok(meta) = fs::metadata(&target) {
        let _ = fs::set_permissions(&tmp, meta.permissions());
    }
    fs::rename(&tmp, &target)
}

/// Save a copy next to the file; returns its path.
pub(crate) fn backup(path: &Path, text: &str) -> io::Result<PathBuf> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rc".into());
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = target.parent().unwrap_or(Path::new("."));
    let mut bak = dir.join(format!("{name}.agent-door-{stamp}.bak"));
    let mut n = 1;
    while bak.exists() {
        bak = dir.join(format!("{name}.agent-door-{stamp}-{n}.bak"));
        n += 1;
    }
    fs::write(&bak, text)?;
    Ok(bak)
}

fn fail(error: &str, rc: &Path) -> Value {
    json!({"ok": false, "error": error, "file": rc})
}

/// Add the block to `rc`. Answers (JSON): `connected` (with `backup` when the
/// file existed), `already`, or `ok:false` with `other` / `unreadable` /
/// `write_failed`.
pub fn connect(rc: &Path, cli: &Path) -> Value {
    let text = match read(rc) {
        Ok(t) => t,
        Err(e) => {
            return json!({"ok": false, "error": "unreadable", "file": rc, "detail": e.to_string()});
        }
    };
    let current = text.clone().unwrap_or_default();
    if defines_claude_elsewhere(&current) {
        return fail("other", rc);
    }
    if let Some((s, e)) = find_block(&current)
        && current[s..e] == block(cli)
    {
        return json!({"ok": true, "result": "already", "file": rc});
    }
    let bak = match &text {
        Some(t) => match backup(rc, t) {
            Ok(b) => Some(b),
            Err(e) => {
                return json!({"ok": false, "error": "write_failed", "file": rc, "detail": e.to_string()});
            }
        },
        None => None,
    };
    // An old block (say, pointing at another copy of the command) is replaced.
    let new = add_block(&remove_block(&current), cli);
    if let Err(e) = write(rc, &new) {
        return json!({"ok": false, "error": "write_failed", "file": rc, "detail": e.to_string()});
    }
    json!({"ok": true, "result": "connected", "file": rc, "backup": bak})
}

/// Remove the block from `rc`. Answers: `disconnected` (with `backup`),
/// `not_connected`, or `ok:false`.
pub fn disconnect(rc: &Path) -> Value {
    let text = match read(rc) {
        Ok(Some(t)) => t,
        Ok(None) => return json!({"ok": true, "result": "not_connected", "file": rc}),
        Err(e) => {
            return json!({"ok": false, "error": "unreadable", "file": rc, "detail": e.to_string()});
        }
    };
    if !has_block(&text) {
        return json!({"ok": true, "result": "not_connected", "file": rc});
    }
    let bak = match backup(rc, &text) {
        Ok(b) => b,
        Err(e) => {
            return json!({"ok": false, "error": "write_failed", "file": rc, "detail": e.to_string()});
        }
    };
    if let Err(e) = write(rc, &remove_block(&text)) {
        return json!({"ok": false, "error": "write_failed", "file": rc, "detail": e.to_string()});
    }
    json!({"ok": true, "result": "disconnected", "file": rc, "backup": bak})
}

/// Where Claude Code's installers put the `claude` command.
const CLAUDE_COMMANDS: &[&str] = &[
    ".local/bin/claude",
    ".claude/local/claude",
    ".npm-global/bin/claude",
    ".volta/bin/claude",
    ".bun/bin/claude",
    "/opt/homebrew/bin/claude",
    "/usr/local/bin/claude",
];

/// Whether Claude Code looks installed, and whether someone has signed in.
/// Only checks that files exist and that `~/.claude.json` has an
/// `oauthAccount` entry; no tokens are read.
pub fn claude_state(home: &Path) -> (bool, bool) {
    let config = home.join(".claude.json");
    let installed = config.exists() || CLAUDE_COMMANDS.iter().any(|c| home.join(c).exists());
    let signed_in = fs::metadata(&config)
        .ok()
        .filter(|m| m.len() < 64 * 1024 * 1024)
        .and_then(|_| fs::read_to_string(&config).ok())
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .is_some_and(|v| v.get("oauthAccount").is_some_and(|a| a.is_object()));
    (installed, signed_in)
}

/// The state of things, for the guide and for SETUP-WITH-CLAUDE.md.
/// `watching` is the proxy's mode on the default port, if it answers.
pub fn doctor(home: &Path, rc: Option<&Path>, cli: &Path, watching: Option<String>) -> Value {
    let (claude_installed, claude_signed_in) = claude_state(home);
    let text = rc.and_then(|r| read(r).ok().flatten()).unwrap_or_default();
    json!({
        "app_installed": Path::new("/Applications/AgentDoor.app").is_dir(),
        "cli": cli,
        "ca": crate::ca::data_dir().join("ca.pem").is_file(),
        "ca_trusted": crate::keychain::is_trusted(&crate::ca::data_dir().join("ca.pem")),
        "watching": watching,
        "claude_installed": claude_installed,
        "claude_signed_in": claude_signed_in,
        "shell_file": rc,
        "shell_supported": rc.is_some(),
        "connected": has_block(&text),
        "other": defines_claude_elsewhere(&text),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc_for_each_shell() {
        let h = Path::new("/Users/a");
        assert_eq!(
            rc_path(h, Some("/bin/zsh"), None).unwrap(),
            h.join(".zshrc")
        );
        assert_eq!(
            rc_path(h, Some("/bin/zsh"), Some("/Users/a/.config/zsh")).unwrap(),
            Path::new("/Users/a/.config/zsh/.zshrc")
        );
        assert_eq!(rc_path(h, None, None).unwrap(), h.join(".zshrc"));
        assert_eq!(
            rc_path(h, Some("/bin/bash"), None).unwrap(),
            h.join(".bash_profile")
        );
        assert!(rc_path(h, Some("/opt/homebrew/bin/fish"), None).is_none());
    }

    #[test]
    fn finds_other_definitions() {
        assert!(defines_claude_elsewhere("alias claude='claude --foo'\n"));
        assert!(defines_claude_elsewhere("  claude () { echo; }\n"));
        assert!(defines_claude_elsewhere("function claude {\n}\n"));
        assert!(!defines_claude_elsewhere(
            "# alias claude=x\nexport PATH=$PATH:~/.claude\n"
        ));
        assert!(!defines_claude_elsewhere("alias claudex=1\n"));
        // Our own block does not count.
        assert!(!defines_claude_elsewhere(&add_block("", Path::new("/x"))));
    }

    #[test]
    fn add_then_remove_round_trips() {
        for orig in ["", "export A=1\n", "export A=1\n\n", "# hi\nexport B=2\n"] {
            let added = add_block(orig, Path::new("/a b/agent-door"));
            assert!(has_block(&added));
            assert_eq!(remove_block(&added), orig, "{orig:?}");
        }
    }

    #[test]
    fn block_quotes_the_path() {
        let b = block(Path::new("/it's/agent-door"));
        assert!(b.contains(r"'/it'\''s/agent-door' run --ask -- claude"));
        assert!(b.contains("command claude \"$@\""));
    }
}
