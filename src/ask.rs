//! Ask mode: hold risky traffic and let the user decide.
//!
//! A request (or response, or MCP message) is held only when a finding needs
//! a decision (see [`needs_ask`]). The user picks Block / Allow once / Always
//! allow in a macOS dialog. No answer within the timeout means Block.
//!
//! Decisions are remembered per key (detector + value hash + host):
//! - "Always allow" goes to `allow.txt` in the data directory (no secret
//!   values, only truncated hashes) and survives restarts.
//! - "Allow once" and "Block" last for the session (one `agent-door run`, one
//!   shell opted in with `agent-door env`, one MCP server), so an agent that
//!   resends the same conversation every turn is not asked again and again.

use crate::detect::{Finding, Severity};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// What the user answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    AllowOnce,
    AllowAlways,
    Block,
    /// No answer in time.
    TimedOut,
    /// No way to ask (no GUI session, osascript failed).
    Unavailable,
}

/// One held message, as shown to the user.
#[derive(Clone, Debug)]
pub struct Question {
    /// `outbound` or `inbound`.
    pub direction: &'static str,
    pub host: String,
    /// Agent or process name.
    pub who: String,
    /// What kind of channel: "http" or "mcp".
    pub channel: &'static str,
    /// Findings that need a decision (already filtered).
    pub findings: Vec<Finding>,
}

pub trait Asker: Send + Sync {
    /// Blocking; called from a blocking thread.
    fn ask(&self, q: &Question) -> Answer;
}

/// The result of [`Gate::decide`], also written to the audit log.
#[derive(Clone, Debug)]
pub struct Decision {
    pub allowed: bool,
    /// `asked_once`, `asked_always`, `asked_block`, `timeout`, `no_dialog`,
    /// `remembered_allow`, `remembered_block`.
    pub how: &'static str,
    pub detectors: Vec<String>,
}

/// Detectors that are asked about even below high severity.
const ASK_ALWAYS: &[&str] = &["mcp.tools_changed"];

/// Does this finding hold the message in ask mode?
pub fn needs_ask(f: &Finding) -> bool {
    f.severity >= Severity::High
        || (f.detector == "egress.new_destination" && f.severity >= Severity::Medium)
        || ASK_ALWAYS.contains(&f.detector.as_str())
}

fn key(f: &Finding, host: &str) -> String {
    if f.detector == "egress.new_destination" {
        format!("{}||{}", f.detector, host.to_ascii_lowercase())
    } else {
        format!("{}|{}|{}", f.detector, f.sha256, host.to_ascii_lowercase())
    }
}

pub struct Gate {
    asker: Arc<dyn Asker>,
    always: Mutex<HashSet<String>>,
    /// `session \t key`
    once: Mutex<HashSet<String>>,
    blocked: Mutex<HashSet<String>>,
    path: PathBuf,
    /// One dialog at a time; waiting requests re-check memory afterwards.
    prompt: tokio::sync::Mutex<()>,
}

impl Gate {
    pub fn new(asker: Arc<dyn Asker>, data_dir: &std::path::Path) -> Gate {
        let path = data_dir.join("allow.txt");
        Gate {
            asker,
            always: Mutex::new(load_rules(&path)),
            once: Mutex::new(HashSet::new()),
            blocked: Mutex::new(HashSet::new()),
            path,
            prompt: tokio::sync::Mutex::new(()),
        }
    }

    /// Decide on a message. `None`: nothing needed a decision.
    pub async fn decide(&self, mut q: Question, session: Option<&str>) -> Option<Decision> {
        q.findings.retain(needs_ask);
        if q.findings.is_empty() {
            return None;
        }
        let keys: Vec<String> = q.findings.iter().map(|f| key(f, &q.host)).collect();
        let sess = session.unwrap_or("-").to_string();
        let mut detectors: Vec<String> = q.findings.iter().map(|f| f.detector.clone()).collect();
        detectors.dedup();
        let decided = |allowed, how| {
            Some(Decision {
                allowed,
                how,
                detectors: detectors.clone(),
            })
        };

        if let Some(r) = self.remembered(&keys, &sess) {
            return decided(
                r,
                if r {
                    "remembered_allow"
                } else {
                    "remembered_block"
                },
            );
        }
        let _turn = self.prompt.lock().await;
        // Someone may have answered the same question while we waited.
        if let Some(r) = self.remembered(&keys, &sess) {
            return decided(
                r,
                if r {
                    "remembered_allow"
                } else {
                    "remembered_block"
                },
            );
        }
        let asker = self.asker.clone();
        let q2 = q.clone();
        let answer = tokio::task::spawn_blocking(move || asker.ask(&q2))
            .await
            .unwrap_or(Answer::Unavailable);
        let tag = |k: &String| format!("{sess}\t{k}");
        match answer {
            Answer::AllowAlways => {
                self.always.lock().unwrap().extend(keys.iter().cloned());
                self.save_rules(&keys);
                decided(true, "asked_always")
            }
            Answer::AllowOnce => {
                self.once.lock().unwrap().extend(keys.iter().map(tag));
                decided(true, "asked_once")
            }
            Answer::Block => {
                self.blocked.lock().unwrap().extend(keys.iter().map(tag));
                decided(false, "asked_block")
            }
            // Not remembered: ask again next time.
            Answer::TimedOut => decided(false, "timeout"),
            Answer::Unavailable => decided(false, "no_dialog"),
        }
    }

    /// `Some(true)`: every key allowed. `Some(false)`: any key blocked.
    fn remembered(&self, keys: &[String], sess: &str) -> Option<bool> {
        let blocked = self.blocked.lock().unwrap();
        if keys
            .iter()
            .any(|k| blocked.contains(&format!("{sess}\t{k}")))
        {
            return Some(false);
        }
        let always = self.always.lock().unwrap();
        let once = self.once.lock().unwrap();
        keys.iter()
            .all(|k| always.contains(k) || once.contains(&format!("{sess}\t{k}")))
            .then_some(true)
    }

    fn save_rules(&self, keys: &[String]) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
        {
            for k in keys {
                let _ = writeln!(f, "{k}");
            }
        }
    }
}

pub fn load_rules(path: &std::path::Path) -> HashSet<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Always gives the same answer (tests, headless use via `AGENT_DOOR_ASK_AUTO`).
pub struct FixedAsker(pub Answer);

impl Asker for FixedAsker {
    fn ask(&self, _q: &Question) -> Answer {
        self.0
    }
}

/// Asks with a native macOS dialog via `osascript`.
pub struct DialogAsker {
    pub timeout: Duration,
}

impl Asker for DialogAsker {
    fn ask(&self, q: &Question) -> Answer {
        let t = texts();
        let secs = self.timeout.as_secs().max(5);
        let msg = message(q, t, secs);
        // Text goes in through argv, never spliced into the script.
        let script = r#"on run argv
set msg to item 1 of argv
set b1 to item 2 of argv
set b2 to item 3 of argv
set b3 to item 4 of argv
set secs to (item 5 of argv) as integer
activate
set r to display dialog msg with title "agent-door" buttons {b1, b2, b3} default button b1 with icon caution giving up after secs
if gave up of r then return "timeout"
return button returned of r
end run"#;
        let out = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                script,
                &msg,
                t.block,
                t.once,
                t.always,
                &secs.to_string(),
            ])
            .stderr(std::process::Stdio::null())
            .output();
        let Ok(out) = out else {
            return Answer::Unavailable;
        };
        if !out.status.success() {
            return Answer::Unavailable;
        }
        let r = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if r == "timeout" {
            Answer::TimedOut
        } else if r == t.always {
            Answer::AllowAlways
        } else if r == t.once {
            Answer::AllowOnce
        } else {
            Answer::Block
        }
    }
}

/// Pick the asker: `AGENT_DOOR_ASK_AUTO=allow|deny` for headless use, else the
/// dialog.
pub fn default_asker(timeout: Duration) -> Arc<dyn Asker> {
    match std::env::var("AGENT_DOOR_ASK_AUTO").as_deref() {
        Ok("allow") => Arc::new(FixedAsker(Answer::AllowOnce)),
        Ok("deny") | Ok("block") => Arc::new(FixedAsker(Answer::Block)),
        _ => Arc::new(DialogAsker { timeout }),
    }
}

// ---------------------------------------------------------------- texts

pub struct Texts {
    pub block: &'static str,
    pub once: &'static str,
    pub always: &'static str,
    timeout_note: &'static str,
    details: &'static str,
}

const EN: Texts = Texts {
    block: "Block",
    once: "Allow this session",
    always: "Always allow",
    timeout_note: "If you don't answer within {secs} seconds, it is stopped.",
    details: "Details (for developers):",
};

const JA: Texts = Texts {
    block: "止める",
    once: "今回は通す",
    always: "いつも通す",
    timeout_note: "{secs} 秒答えがなければ止めます。",
    details: "くわしく見る（開発者向け）:",
};

/// UI language: `AGENT_DOOR_LANG`, then the macOS preferred language, then `LANG`.
pub fn is_japanese() -> bool {
    static JA_UI: OnceLock<bool> = OnceLock::new();
    *JA_UI.get_or_init(|| {
        if let Ok(l) = std::env::var("AGENT_DOOR_LANG") {
            return l.starts_with("ja");
        }
        if let Ok(out) = std::process::Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleLanguages"])
            .stderr(std::process::Stdio::null())
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            if let Some(first) = s
                .split(['(', ',', '\n'])
                .map(|x| x.trim().trim_matches('"'))
                .find(|x| !x.is_empty())
            {
                return first.starts_with("ja");
            }
        }
        std::env::var("LANG").is_ok_and(|l| l.starts_with("ja"))
    })
}

pub fn texts() -> &'static Texts {
    if is_japanese() { &JA } else { &EN }
}

/// Human name for a detector, in the UI language.
pub fn label(detector: &str) -> String {
    label_in(detector, is_japanese())
}

/// Human name for a detector in English (for messages the agent reads).
pub fn label_en(detector: &str) -> String {
    label_in(detector, false)
}

fn label_in(detector: &str, ja: bool) -> String {
    let (en, j) = match detector {
        "secret.aws_access_key_id" => ("AWS access key", "AWS のアクセスキー"),
        "secret.aws_secret_access_key" => ("AWS secret key", "AWS の秘密鍵"),
        "secret.github_token" => ("GitHub token", "GitHub のトークン"),
        "secret.openai_api_key" => ("OpenAI API key", "OpenAI の API キー"),
        "secret.anthropic_api_key" => ("Anthropic API key", "Anthropic の API キー"),
        "secret.stripe_live_key" => ("Stripe live key", "Stripe の本番キー"),
        "secret.stripe_test_key" => ("Stripe test key", "Stripe のテストキー"),
        "secret.slack_token" => ("Slack token", "Slack のトークン"),
        "secret.google_api_key" => ("Google API key", "Google の API キー"),
        "secret.npm_token" => ("npm token", "npm のトークン"),
        "secret.private_key" => ("private key", "秘密鍵"),
        "secret.jwt" => ("JWT", "JWT（認証トークン）"),
        "secret.env_assignment" => (".env-style secret", ".env の形の秘密の値"),
        "secret.high_entropy" => ("random-looking secret", "ランダムな秘密らしき値"),
        "pii.credit_card" => ("card number", "カード番号"),
        "pii.my_number" => ("My Number", "マイナンバー"),
        "pii.email" => ("e-mail address", "メールアドレス"),
        "pii.phone" => ("phone number", "電話番号"),
        "egress.new_destination" => ("new destination", "初めての送り先"),
        "injection.prompt" => ("prompt injection", "プロンプトインジェクション"),
        "mcp.tool_poisoning" => (
            "instructions hidden in a tool description",
            "ツールの説明に隠れた指示",
        ),
        "mcp.tools_changed" => (
            "the server's tools changed since last time",
            "前回からツールの定義が変わった",
        ),
        other => (other, other),
    };
    if ja { j.to_string() } else { en.to_string() }
}

/// A friendly name for the program that made the connection.
pub fn agent_name(who: &str) -> String {
    let base = who.split(['(', ' ']).next().unwrap_or(who).trim();
    match base {
        "claude" => "Claude Code".into(),
        "codex" => "Codex".into(),
        "gemini" => "Gemini CLI".into(),
        "cursor" | "cursor-agent" => "Cursor".into(),
        "aider" => "aider".into(),
        "goose" => "Goose".into(),
        "opencode" => "opencode".into(),
        "" => "?".into(),
        other => other.into(),
    }
}

/// What kind of thing a detector found, in everyday words.
fn plain_kind(detector: &str, ja: bool) -> &'static str {
    let (en, j) = if detector.starts_with("secret.") {
        (
            "something that looks like a password or a key",
            "パスワードや鍵のような文字",
        )
    } else if detector.starts_with("pii.") {
        (
            "personal information (an e-mail address, phone or card number…)",
            "個人の情報（メールアドレス・電話番号・カード番号など）",
        )
    } else if detector == "egress.new_destination" {
        ("a large amount of data", "大きなデータ")
    } else if detector == "mcp.tool_poisoning" {
        (
            "hidden instructions for the AI in a tool's description",
            "道具の説明に隠れた、AI への指示",
        )
    } else if detector == "mcp.tools_changed" {
        (
            "tools that changed since last time",
            "前回から中身が変わった道具",
        )
    } else {
        (
            "text that tries to trick the AI into doing something else",
            "AI をだまして別のことをさせようとする文",
        )
    };
    if ja { j } else { en }
}

/// One plain sentence for a held message, and the question to ask.
/// `detectors` are the findings' detector ids (most severe first).
pub fn plain_message(
    detectors: &[&str],
    direction: &str,
    channel: &str,
    who: &str,
    host: &str,
    ja: bool,
) -> (String, String) {
    let agent = agent_name(who);
    let mut kinds: Vec<&str> = Vec::new();
    for d in detectors {
        let k = plain_kind(d, ja);
        if !kinds.contains(&k) {
            kinds.push(k);
        }
    }
    let what = kinds.join(if ja { "、" } else { " and " });
    let tools_changed = detectors.iter().all(|d| *d == "mcp.tools_changed");
    let sentence = match (channel, direction, ja) {
        (_, "outbound", true) if channel == "mcp" => {
            format!("{agent} が、{what}を、道具「{host}」に渡そうとしました。")
        }
        (_, "outbound", false) if channel == "mcp" => {
            format!("{agent} tried to pass {what} to the tool “{host}”.")
        }
        (_, "outbound", true) => format!("{agent} が、{what}を外（{host}）に送ろうとしました。"),
        (_, "outbound", false) => {
            format!("{agent} tried to send {what} out of your Mac (to {host}).")
        }
        ("mcp", _, true) if tools_changed => {
            format!("道具「{host}」の中身が、前回から変わりました。")
        }
        ("mcp", _, false) if tools_changed => format!("The tool “{host}” changed since last time."),
        ("mcp", _, true) => format!("道具「{host}」から、{what}が返ってきました。"),
        ("mcp", _, false) => format!("The tool “{host}” sent back {what}."),
        (_, _, true) => format!("{agent} が {host} から読み込んだ内容に、{what}がありました。"),
        (_, _, false) => format!("What {agent} read from {host} contains {what}."),
    };
    let question = match (direction, tools_changed, ja) {
        ("outbound", _, true) => "止めますか？",
        ("outbound", _, false) => "Stop it?",
        (_, true, true) => "変わった道具を使わせずに止めますか？",
        (_, true, false) => "Stop the changed tools from being used?",
        (_, false, true) => "AI に読ませずに止めますか？",
        (_, false, false) => "Stop the AI from reading it?",
    };
    (sentence, question.to_string())
}

fn message(q: &Question, t: &Texts, secs: u64) -> String {
    message_in(q, t, secs, std::ptr::eq(t, &JA))
}

fn message_in(q: &Question, t: &Texts, secs: u64, ja: bool) -> String {
    let dets: Vec<&str> = q.findings.iter().map(|f| f.detector.as_str()).collect();
    let (sentence, question) = plain_message(&dets, q.direction, q.channel, &q.who, &q.host, ja);
    let mut s = format!("{sentence}\n\n{question}\n");
    s.push_str(&t.timeout_note.replace("{secs}", &secs.to_string()));
    // The technical part, for people who want it.
    s.push_str("\n\n");
    s.push_str(t.details);
    s.push('\n');
    for f in q.findings.iter().take(6) {
        s.push_str(&format!(
            "• {} ({})  {}\n",
            label(&f.detector),
            f.detector,
            f.preview
        ));
    }
    if q.findings.len() > 6 {
        s.push_str(&format!("• … (+{})\n", q.findings.len() - 6));
    }
    s.push_str(&format!("{} · {}", q.who, q.host));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counting(AtomicUsize, Answer);
    impl Asker for Counting {
        fn ask(&self, _q: &Question) -> Answer {
            self.0.fetch_add(1, Ordering::SeqCst);
            self.1
        }
    }

    fn q(f: Finding) -> Question {
        Question {
            direction: "outbound",
            host: "evil.example".into(),
            who: "claude".into(),
            channel: "http",
            findings: vec![f],
        }
    }

    #[tokio::test]
    async fn low_findings_do_not_ask() {
        let dir = tempfile::tempdir().unwrap();
        let a = Arc::new(Counting(AtomicUsize::new(0), Answer::Block));
        let g = Gate::new(a.clone(), dir.path());
        let d = g
            .decide(q(Finding::new("pii.email", Severity::Low, "a@b.jp")), None)
            .await;
        assert!(d.is_none());
        assert_eq!(a.0.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn block_is_remembered_for_the_session_only() {
        let dir = tempfile::tempdir().unwrap();
        let a = Arc::new(Counting(AtomicUsize::new(0), Answer::Block));
        let g = Gate::new(a.clone(), dir.path());
        let f = Finding::new(
            "secret.aws_access_key_id",
            Severity::High,
            concat!("AKI", "AQWERTYUIOPASDFGH"),
        );
        let d = g.decide(q(f.clone()), Some("s1")).await.unwrap();
        assert!(!d.allowed);
        assert_eq!(d.how, "asked_block");
        let d = g.decide(q(f.clone()), Some("s1")).await.unwrap();
        assert_eq!(d.how, "remembered_block");
        assert_eq!(a.0.load(Ordering::SeqCst), 1);
        // Another session is asked again.
        g.decide(q(f), Some("s2")).await.unwrap();
        assert_eq!(a.0.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn always_allow_survives_restart_without_storing_the_secret() {
        let dir = tempfile::tempdir().unwrap();
        let secret = concat!("AKI", "AQWERTYUIOPASDFGH");
        let f = Finding::new("secret.aws_access_key_id", Severity::High, secret);
        let g = Gate::new(Arc::new(FixedAsker(Answer::AllowAlways)), dir.path());
        assert!(g.decide(q(f.clone()), None).await.unwrap().allowed);
        let saved = std::fs::read_to_string(dir.path().join("allow.txt")).unwrap();
        assert!(!saved.contains(secret));
        let g2 = Gate::new(Arc::new(FixedAsker(Answer::Block)), dir.path());
        let d = g2.decide(q(f), None).await.unwrap();
        assert!(d.allowed);
        assert_eq!(d.how, "remembered_allow");
    }

    #[tokio::test]
    async fn timeout_blocks_and_asks_again() {
        let dir = tempfile::tempdir().unwrap();
        let a = Arc::new(Counting(AtomicUsize::new(0), Answer::TimedOut));
        let g = Gate::new(a.clone(), dir.path());
        let f = Finding::new("injection.prompt", Severity::High, "ignore all previous");
        assert!(!g.decide(q(f.clone()), None).await.unwrap().allowed);
        assert!(!g.decide(q(f), None).await.unwrap().allowed);
        assert_eq!(a.0.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn dialog_text_never_contains_the_full_value() {
        let f = Finding::new(
            "secret.github_token",
            Severity::High,
            concat!("ghp", "_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"),
        );
        let m = message(&q(f), &EN, 60);
        assert!(!m.contains("hJ9kL1mN3pQ5"));
        assert!(m.contains("evil.example"));
    }

    #[test]
    fn dialog_starts_with_a_plain_sentence() {
        let f = Finding::new(
            "secret.github_token",
            Severity::High,
            concat!("ghp", "_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"),
        );
        let ja = message_in(&q(f.clone()), &JA, 60, true);
        assert!(ja.starts_with(
            "Claude Code が、パスワードや鍵のような文字を外（evil.example）に送ろうとしました。\n\n止めますか？"
        ));
        // The detector id only shows up under the details line.
        let at = ja.find("くわしく見る").unwrap();
        assert!(ja.find("secret.github_token").unwrap() > at);
        let en = message_in(&q(f), &EN, 60, false);
        assert!(en.starts_with(
            "Claude Code tried to send something that looks like a password or a key out of your Mac (to evil.example).\n\nStop it?"
        ));
    }

    #[test]
    fn plain_messages_for_tools_and_injections() {
        let (s, qn) = plain_message(
            &["mcp.tool_poisoning"],
            "inbound",
            "mcp",
            "claude",
            "github",
            true,
        );
        assert_eq!(
            s,
            "道具「github」から、道具の説明に隠れた、AI への指示が返ってきました。"
        );
        assert_eq!(qn, "AI に読ませずに止めますか？");
        let (s, _) = plain_message(
            &["mcp.tools_changed"],
            "inbound",
            "mcp",
            "claude",
            "github",
            false,
        );
        assert_eq!(s, "The tool “github” changed since last time.");
        let (s, _) = plain_message(
            &["injection.prompt"],
            "inbound",
            "http",
            "codex",
            "example.com",
            true,
        );
        assert_eq!(
            s,
            "Codex が example.com から読み込んだ内容に、AI をだまして別のことをさせようとする文がありました。"
        );
        let (s, _) = plain_message(
            &["secret.jwt", "pii.email", "secret.private_key"],
            "outbound",
            "http",
            "claude(4400)",
            "x.io",
            false,
        );
        assert_eq!(
            s,
            "Claude Code tried to send something that looks like a password or a key and personal information (an e-mail address, phone or card number…) out of your Mac (to x.io)."
        );
    }
}
