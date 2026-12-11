//! Writing findings and decisions to the audit log (shared by the HTTP proxy
//! and the MCP wrapper).

use crate::ask::Decision;
use crate::attrib::Attribution;
use crate::audit::AuditLog;
use crate::detect::{Finding, Severity};
use crate::notify::Notifier;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Mutex;

/// Where a message was going and who sent it.
#[derive(Clone, Debug, Default)]
pub struct Event {
    /// `outbound` (leaving the machine / going to a tool) or `inbound`.
    pub direction: &'static str,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub session: Option<String>,
    pub process: Attribution,
}

impl Event {
    /// Agent name, else the first process in the chain.
    pub fn who(&self) -> String {
        self.process
            .agent
            .clone()
            .or_else(|| self.process.chain.first().map(|p| p.name.clone()))
            .unwrap_or_else(|| "?".into())
    }

    /// `mcp` for messages to and from a wrapped MCP server (host `mcp:<name>`),
    /// else `http`.
    pub fn channel(&self) -> &'static str {
        if self.host.starts_with("mcp:") {
            "mcp"
        } else {
            "http"
        }
    }

    fn fields(&self) -> serde_json::Map<String, Value> {
        let v = json!({
            "direction": self.direction,
            "host": self.host,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "session": self.session,
            "process": self.process,
        });
        match v {
            Value::Object(m) => m,
            _ => unreachable!(),
        }
    }
}

pub struct Recorder {
    pub audit: AuditLog,
    seen: Mutex<HashSet<String>>,
    notifier: Notifier,
    echo: bool,
}

impl Recorder {
    pub fn new(audit: AuditLog, notify: bool, echo: bool) -> Recorder {
        Recorder {
            audit,
            seen: Mutex::new(HashSet::new()),
            notifier: Notifier::new(notify),
            echo,
        }
    }

    /// Drop findings already reported (LLM requests resend the whole
    /// conversation every turn).
    fn dedupe(&self, host: &str, findings: &mut Vec<Finding>) {
        let mut seen = self.seen.lock().unwrap();
        if seen.len() > 200_000 {
            seen.clear();
        }
        findings.retain(|f| seen.insert(format!("{}|{}|{}", f.detector, f.sha256, host)));
    }

    fn write(&self, event: &str, rec: Value) {
        match self.audit.append(event, rec) {
            Ok(full) => {
                if self.echo {
                    eprintln!(
                        "{}",
                        crate::report::one_line(&full, unsafe { libc::isatty(2) } == 1)
                    );
                }
            }
            Err(e) => eprintln!("agent-door: audit write failed: {e}"),
        }
    }

    /// Log new findings. `notify`: show a desktop notification for high
    /// severity (off when the user was already asked in a dialog).
    pub fn findings(&self, ev: &Event, mut findings: Vec<Finding>, notify: bool) {
        self.dedupe(&ev.host, &mut findings);
        if findings.is_empty() {
            return;
        }
        findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
        let max = findings[0].severity;
        let mut rec = ev.fields();
        rec.insert("severity".into(), json!(max));
        rec.insert("findings".into(), json!(findings));
        self.write("finding", Value::Object(rec));

        if notify && max >= Severity::High {
            let dets: Vec<&str> = findings
                .iter()
                .filter(|f| f.severity >= Severity::High)
                .map(|f| f.detector.as_str())
                .collect();
            let ja = crate::ask::is_japanese();
            let (sentence, _) = crate::ask::plain_message(
                &dets,
                ev.direction,
                ev.channel(),
                &ev.who(),
                ev.host.trim_start_matches("mcp:"),
                ja,
            );
            let title = if ja {
                "気になる動きがありました"
            } else {
                "Something needs a look"
            };
            self.notifier.notify(title, &sentence);
        }
    }

    /// Log an allow/block decision made in ask mode.
    pub fn decision(&self, ev: &Event, d: &Decision) {
        let mut rec = ev.fields();
        rec.insert("allowed".into(), json!(d.allowed));
        rec.insert("how".into(), json!(d.how));
        rec.insert("detectors".into(), json!(d.detectors));
        self.write("decision", Value::Object(rec));
    }
}
