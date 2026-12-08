//! Claude Code PreToolUse hook: stops AI signatures in text that a tool call
//! is about to publish or record (PR and issue bodies, comments, release
//! notes, commit and tag messages), which never pass through `git push`.
//!
//! `agent-door guard hook pre-tool-use` reads the hook input on stdin and,
//! when it finds a signature, prints a `permissionDecision: "deny"` answer
//! whose reason names the line and the rule, so the agent can remove the line
//! and try again. Anything else (other tools, other commands, unreadable
//! input) is let through without a word.

use super::{git, hooks, rules, watch};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// What `guard install --claude` puts in `hooks.PreToolUse`.
pub const MATCHER: &str = "Bash|mcp__.*";
/// Recognises our hook command in settings.json.
const HOOK_ARGS: &str = "guard hook pre-tool-use";
/// Rule targets that are free text, as opposed to authors, branches or paths.
const TEXT_TARGETS: &[&str] = &["commit_message", "pr_body"];
/// Larger files given with --body-file and the like are not read.
const MAX_FILE: u64 = 1 << 20;

/// `gh` and `git` subcommands that publish or record text.
static PUBLISHING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        \bgh\s+(?:pr\s+(?:create|edit|comment|review|merge)
                |issue\s+(?:create|edit|comment)
                |release\s+(?:create|edit)
                |gist\s+(?:create|edit)
                |api)\b
        |\bgit\b[^|;&\n]*?\s(?:commit|tag|notes|merge)\b",
    )
    .unwrap()
});

/// Words in an MCP tool name (`mcp__<server>__<tool>`) that say it writes
/// somewhere, and words that say it only reads (which win: `list_comments`).
const WRITE_WORDS: &[&str] = &[
    "create", "update", "edit", "comment", "save", "send", "reply", "review", "post", "publish",
    "submit", "write", "add", "upsert", "merge",
];
const READ_WORDS: &[&str] = &[
    "get", "list", "read", "search", "find", "fetch", "query", "view", "download", "export",
];

/// `save_comment`, `slack_send_message`, `createPullRequest` → true;
/// `list_comments`, `get_issue` → false.
fn writing_tool(action: &str) -> bool {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in action.chars() {
        if (c == '_' || c == '-' || c.is_uppercase()) && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        if c.is_alphanumeric() {
            cur.push(c.to_ascii_lowercase());
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    has(WRITE_WORDS) && !has(READ_WORDS)
}

/// A line that matched a rule.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub rule_id: String,
    pub line: String,
}

/// Rules that apply to free text, with the user's ignores applied.
pub fn text_rules(dir: &Path) -> anyhow::Result<Vec<rules::Rule>> {
    Ok(hooks::rules_for(dir)?
        .into_iter()
        .filter(|r| {
            r.regex.is_some() && r.severity == "warn" && TEXT_TARGETS.iter().any(|t| r.targets(t))
        })
        .collect())
}

/// Each line, and the same line with shell quoting around it removed, so
/// that `-m "…\n\nCo-Authored-By: …"` matches the line-anchored rules too.
fn candidate_lines(text: &str) -> Vec<String> {
    let unescaped = text.replace("\\n", "\n");
    let mut out: Vec<String> = Vec::new();
    for l in text.lines().chain(unescaped.lines()) {
        for v in [
            l.to_string(),
            l.trim()
                .trim_matches(|c| matches!(c, '"' | '\'' | '`'))
                .trim()
                .to_string(),
        ] {
            if !v.is_empty() && !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

pub fn scan_text(rules: &[rules::Rule], text: &str) -> Vec<Hit> {
    let mut hits: Vec<Hit> = Vec::new();
    let lines = candidate_lines(text);
    for r in rules {
        let Some(re) = &r.regex else { continue };
        // the shortest matching variant reads best (no quoting, one line)
        let found = lines
            .iter()
            .filter(|l| re.is_match(l))
            .min_by_key(|l| l.len());
        if let Some(l) = found {
            let line: String = l.trim().chars().take(120).collect();
            if !hits.iter().any(|h| h.rule_id == r.id) {
                hits.push(Hit {
                    rule_id: r.id.clone(),
                    line,
                });
            }
        }
    }
    hits
}

/// Split a command line into words, roughly as sh does (quotes, backslashes).
fn words(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut chars = cmd.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                    started = true;
                }
            }
            (None, c) if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')') => {
                if started || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            (None, c) => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Files whose contents a publishing command sends: `--body-file`, `-F`,
/// `--file`, `--input`, `--notes-file`, and `gh api -F key=@file`.
fn file_args(cmd: &str) -> Vec<String> {
    const FLAGS: &[&str] = &[
        "--body-file",
        "-F",
        "--file",
        "--input",
        "--notes-file",
        "--field",
        "-f",
        "--raw-field",
    ];
    let w = words(cmd);
    let mut out = Vec::new();
    let mut push = |v: &str| {
        let v = v.split_once("=@").map_or(v, |(_, f)| f);
        let v = v.strip_prefix('@').unwrap_or(v);
        if !v.is_empty() && v != "-" && !v.contains('=') {
            out.push(v.to_string());
        }
    };
    let mut i = 0;
    while i < w.len() {
        let a = &w[i];
        if let Some((flag, v)) = a.split_once('=')
            && FLAGS.contains(&flag)
            && flag.starts_with("--")
        {
            push(v);
        } else if FLAGS.contains(&a.as_str()) {
            if let Some(v) = w.get(i + 1) {
                push(v);
                i += 1;
            }
        } else if let Some(v) = a.strip_prefix("-F").filter(|v| !v.is_empty()) {
            push(v);
        }
        i += 1;
    }
    out
}

fn read_small(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn expand(p: &str, cwd: &Path) -> PathBuf {
    let p = match p.strip_prefix("~/") {
        Some(rest) => dirs::home_dir().unwrap_or_default().join(rest),
        None => PathBuf::from(p),
    };
    if p.is_absolute() { p } else { cwd.join(p) }
}

fn strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| strings(x, out)),
        _ => {}
    }
}

/// The text a tool call would publish, or None when it publishes nothing.
pub fn published_text(tool: &str, input: &Value, cwd: &Path) -> Option<String> {
    if tool == "Bash" {
        let cmd = input.get("command")?.as_str()?;
        if !PUBLISHING.is_match(cmd) {
            return None;
        }
        let mut text = cmd.to_string();
        for f in file_args(cmd) {
            if let Some(body) = read_small(&expand(&f, cwd)) {
                text.push('\n');
                text.push_str(&body);
            }
        }
        return Some(text);
    }
    let name = tool.strip_prefix("mcp__")?;
    let action = name.rsplit("__").next().unwrap_or(name);
    if !writing_tool(action) {
        return None;
    }
    let mut parts = Vec::new();
    strings(input, &mut parts);
    Some(parts.join("\n"))
}

fn watched(cwd: &Path) -> bool {
    match git::toplevel(cwd) {
        Ok(repo) => watch::is_watched(&repo),
        Err(_) => !watch::globally_disabled(&watch::load_state()),
    }
}

fn reason(hits: &[Hit]) -> String {
    let mut s = String::from(
        "agent-door guard: this text carries AI signatures that would be published:\n",
    );
    for h in hits {
        s.push_str(&format!(
            "  - line `{}` matches rule {}\n",
            h.line, h.rule_id
        ));
    }
    s.push_str("Remove those lines (keep everything else as it is) and run the tool call again.");
    s
}

/// The hook's answer for one PreToolUse input: Some(JSON to print) to deny,
/// None to let the call through.
pub fn decide(input: &Value) -> Option<Value> {
    let tool = input.get("tool_name")?.as_str()?;
    let tool_input = input.get("tool_input")?;
    let cwd = input
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())?;
    let text = published_text(tool, tool_input, &cwd)?;
    if !watched(&cwd) {
        return None;
    }
    let rules = text_rules(&cwd).ok()?;
    let hits = scan_text(&rules, &text);
    if hits.is_empty() {
        return None;
    }
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason(&hits),
        }
    }))
}

/// `agent-door guard hook pre-tool-use`: always exits 0; a denial is the
/// JSON on stdout.
pub fn pre_tool_use(stdin: &[u8], out: &mut dyn Write) -> i32 {
    let Ok(input) = serde_json::from_slice::<Value>(stdin) else {
        return 0;
    };
    if let Some(answer) = decide(&input) {
        let _ = writeln!(out, "{answer}");
    }
    0
}

// --- ~/.claude/settings.json -------------------------------------------------

/// `$CLAUDE_CONFIG_DIR/settings.json`, else `~/.claude/settings.json`.
pub fn settings_path() -> PathBuf {
    std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".claude"))
        .join("settings.json")
}

fn hook_command(exe: &Path) -> String {
    format!(
        "door='{}'; [ -x \"$door\" ] || door=agent-door; \
         command -v \"$door\" >/dev/null 2>&1 || exit 0; \
         exec \"$door\" {HOOK_ARGS}",
        exe.display().to_string().replace('\'', "'\\''")
    )
}

fn is_ours(h: &Value) -> bool {
    h.get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| c.contains(HOOK_ARGS))
}

/// Is our hook in this settings.json value?
pub fn installed_in(settings: &Value) -> bool {
    settings
        .pointer("/hooks/PreToolUse")
        .and_then(Value::as_array)
        .is_some_and(|groups| {
            groups.iter().any(|g| {
                g.get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|hs| hs.iter().any(is_ours))
            })
        })
}

pub fn installed() -> bool {
    fs::read_to_string(settings_path())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .is_some_and(|v| installed_in(&v))
}

/// Remove our hook entries; drops groups (and `PreToolUse`, `hooks`) left empty.
fn remove_ours(settings: &mut Map<String, Value>) {
    let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return;
    };
    if let Some(groups) = hooks.get_mut("PreToolUse").and_then(Value::as_array_mut) {
        for g in groups.iter_mut() {
            if let Some(hs) = g.get_mut("hooks").and_then(Value::as_array_mut) {
                hs.retain(|h| !is_ours(h));
            }
        }
        groups.retain(|g| {
            g.get("hooks")
                .and_then(Value::as_array)
                .is_none_or(|hs| !hs.is_empty())
        });
        if groups.is_empty() {
            hooks.remove("PreToolUse");
        }
    }
    if hooks.is_empty() {
        settings.remove("hooks");
    }
}

fn add_ours(settings: &mut Map<String, Value>, exe: &Path) -> anyhow::Result<()> {
    let hooks = settings
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("\"hooks\" in settings.json is not an object"))?;
    let groups = hooks
        .entry("PreToolUse")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("\"hooks.PreToolUse\" in settings.json is not a list"))?;
    groups.push(json!({
        "matcher": MATCHER,
        "hooks": [{ "type": "command", "command": hook_command(exe), "timeout": 30 }],
    }));
    Ok(())
}

/// Read settings.json, change it, and write it back if it changed (keeping
/// a copy of the old file next to it). Returns whether it changed.
fn edit_settings(
    path: &Path,
    change: impl FnOnce(&mut Map<String, Value>) -> anyhow::Result<()>,
    err: &mut dyn Write,
) -> anyhow::Result<bool> {
    let old = match fs::read_to_string(path) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let mut v: Value = match &old {
        Some(t) if !t.trim().is_empty() => serde_json::from_str(t).map_err(|e| {
            anyhow::anyhow!("{} is not valid JSON ({e}); left as is", path.display())
        })?,
        _ => json!({}),
    };
    let map = v
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("{} is not a JSON object; left as is", path.display()))?;
    let before = map.clone();
    change(map)?;
    if *map == before {
        return Ok(false);
    }
    let mut text = serde_json::to_string_pretty(&v)?;
    if old.as_deref().is_none_or(|t| t.ends_with('\n')) {
        text.push('\n');
    }
    if let Some(d) = path.parent() {
        fs::create_dir_all(d)?;
    }
    if old.is_some() {
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let bak = path.with_file_name(format!("settings.json.agent-door-{stamp}.bak"));
        fs::copy(path, &bak)?;
        writeln!(err, "agent-door guard: saved a copy as {}", bak.display())?;
    }
    let tmp = path.with_file_name(".settings.json.agent-door.tmp");
    fs::write(&tmp, text)?;
    if let Ok(meta) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp, meta.permissions());
    }
    fs::rename(&tmp, path)?;
    Ok(true)
}

pub fn install(err: &mut dyn Write) -> anyhow::Result<i32> {
    let path = settings_path();
    let exe = hooks::door_exe();
    let changed = edit_settings(
        &path,
        |m| {
            remove_ours(m);
            add_ours(m, &exe)
        },
        err,
    )?;
    writeln!(
        err,
        "agent-door guard: {} the Claude Code hook in {} (PreToolUse, matcher {MATCHER});\n  \
         PR bodies, comments, release notes and commit messages with AI signatures are stopped\n  \
         before Claude Code runs the tool. Restart open Claude Code sessions to pick it up.",
        if changed { "added" } else { "already have" },
        path.display()
    )?;
    Ok(0)
}

pub fn uninstall(err: &mut dyn Write) -> anyhow::Result<i32> {
    let path = settings_path();
    if !path.exists() {
        return Ok(0);
    }
    if edit_settings(
        &path,
        |m| {
            remove_ours(m);
            Ok(())
        },
        err,
    )? {
        writeln!(
            err,
            "agent-door guard: removed the Claude Code hook from {}",
            path.display()
        )?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin_text_rules() -> Vec<rules::Rule> {
        rules::compile(&rules::builtin())
            .unwrap()
            .into_iter()
            .filter(|r| {
                r.regex.is_some()
                    && r.severity == "warn"
                    && TEXT_TARGETS.iter().any(|t| r.targets(t))
            })
            .collect()
    }

    #[test]
    fn only_text_rules() {
        let ids: Vec<String> = builtin_text_rules().into_iter().map(|r| r.id).collect();
        assert!(ids.contains(&"claude-coauthor".to_string()));
        assert!(ids.contains(&"claude-generated-line".to_string()));
        assert!(!ids.contains(&"agent-branch".to_string()));
        assert!(!ids.contains(&"ai-bot-account".to_string()));
        assert!(!ids.contains(&"agent-files".to_string()));
    }

    #[test]
    fn inline_message_with_escaped_newlines() {
        // test data: a signature as an agent would write it
        let cmd = r#"git commit -m "Fix\n\nCo-Authored-By: Claude Opus <noreply@anthropic.com>""#;
        let hits = scan_text(&builtin_text_rules(), cmd);
        assert!(
            hits.iter().any(|h| h.rule_id == "claude-coauthor"),
            "{hits:?}"
        );
    }

    #[test]
    fn which_commands_publish() {
        let p = |c: &str| published_text("Bash", &json!({ "command": c }), Path::new("/"));
        assert!(p("gh pr create --title x --body y").is_some());
        assert!(p("cd a && gh issue comment 3 -b hi").is_some());
        assert!(p("git -C repo commit -m x").is_some());
        assert!(p("gh api repos/o/r/issues -f body=x").is_some());
        assert!(p("ls -la").is_none());
        assert!(p("gh pr view 3").is_none());
        assert!(p("git status").is_none());
        let m = |t: &str| published_text(t, &json!({ "body": "x" }), Path::new("/"));
        assert!(m("mcp__linear__save_comment").is_some());
        assert!(m("mcp__github__create_pull_request").is_some());
        assert!(m("mcp__linear__list_issues").is_none());
        assert!(m("mcp__linear__list_comments").is_none());
        assert!(m("mcp__claude_ai_Slack__slack_send_message").is_some());
        assert!(m("mcp__claude_ai_Slack__slack_read_channel").is_none());
        assert!(m("mcp__x__createPullRequest").is_some());
        assert!(m("Read").is_none());
    }

    #[test]
    fn file_arguments() {
        assert_eq!(
            file_args("gh pr create --body-file '/tmp/a b.md' -t x"),
            ["/tmp/a b.md"]
        );
        assert_eq!(file_args("git commit -F msg.txt"), ["msg.txt"]);
        assert_eq!(file_args("git commit -Fmsg.txt"), ["msg.txt"]);
        assert_eq!(file_args("gh api x --input=body.json"), ["body.json"]);
        assert_eq!(
            file_args("gh api x -F body=@note.md -f title=y"),
            ["note.md"]
        );
        assert!(file_args("gh pr create --body-file -").is_empty());
    }

    #[test]
    fn settings_edits_keep_the_rest() {
        let mut v = json!({
            "model": "x",
            "hooks": { "PreToolUse": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "mine" } ] } ] }
        });
        let m = v.as_object_mut().unwrap();
        add_ours(m, Path::new("/bin/agent-door")).unwrap();
        remove_ours(m);
        add_ours(m, Path::new("/bin/agent-door")).unwrap();
        assert!(installed_in(&v));
        let groups = v.pointer("/hooks/PreToolUse").unwrap().as_array().unwrap();
        assert_eq!(groups.len(), 2);
        remove_ours(v.as_object_mut().unwrap());
        assert!(!installed_in(&v));
        assert_eq!(v["model"], "x");
        assert_eq!(
            v.pointer("/hooks/PreToolUse/0/hooks/0/command").unwrap(),
            "mine"
        );
    }
}
