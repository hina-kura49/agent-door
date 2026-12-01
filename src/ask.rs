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
    out_http: &'static str,
    in_http: &'static str,
    out_mcp: &'static str,
    in_mcp: &'static str,
    question_out: &'static str,
    question_in: &'static str,
    timeout_note: &'static str,
}

const EN: Texts = Texts {
    block: "Block",
    once: "Allow this session",
    always: "Always allow",
    out_http: "{who} is about to send this to {host}:",
    in_http: "{who} received content from {host} that looks like instructions aimed at an AI:",
    out_mcp: "{who} is about to pass this to the MCP server {host}:",
    in_mcp: "The MCP server {host} returned content that needs a look:",
    question_out: "Send it?",
    question_in: "Let the agent read it?",
    timeout_note: "No answer in {secs} s = Block.",
};

const JA: Texts = Texts {
    block: "止める",
    once: "この回は通す",
    always: "いつも通す",
    out_http: "{who} が {host} へ、次のものを送ろうとしています:",
    in_http: "{who} が {host} から受け取った内容に、AI への指示らしき文があります:",
    out_mcp: "{who} が MCP サーバー {host} へ、次のものを渡そうとしています:",
    in_mcp: "MCP サーバー {host} から、確認が必要な内容が返ってきました:",
    question_out: "送りますか？",
    question_in: "エージェントに読ませますか？",
    timeout_note: "{secs} 秒答えがなければ止めます。",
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

fn message(q: &Question, t: &Texts, secs: u64) -> String {
    let head = match (q.channel, q.direction) {
        ("mcp", "outbound") => t.out_mcp,
        ("mcp", _) => t.in_mcp,
        (_, "outbound") => t.out_http,
        _ => t.in_http,
    };
    let mut s = head.replace("{who}", &q.who).replace("{host}", &q.host);
    s.push_str("\n\n");
    for f in q.findings.iter().take(6) {
        s.push_str(&format!("• {}  {}\n", label(&f.detector), f.preview));
    }
    if q.findings.len() > 6 {
        s.push_str(&format!("• … (+{})\n", q.findings.len() - 6));
    }
    s.push('\n');
    s.push_str(if q.direction == "outbound" {
        t.question_out
    } else {
        t.question_in
    });
    s.push(' ');
    s.push_str(&t.timeout_note.replace("{secs}", &secs.to_string()));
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
}
