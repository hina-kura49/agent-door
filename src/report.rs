//! Human-readable views of the audit log.

use serde_json::Value;
use std::collections::BTreeMap;

fn sev_label(s: &str, color: bool) -> String {
    let (txt, code) = match s {
        "high" => ("HIGH", "1;31"),
        "medium" => ("MED ", "33"),
        "low" => ("LOW ", "36"),
        _ => ("INFO", "2"),
    };
    if color {
        format!("\x1b[{code}m{txt}\x1b[0m")
    } else {
        txt.to_string()
    }
}

fn local_time(ts: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(ts)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| ts.to_string())
}

fn who(rec: &Value) -> String {
    let p = &rec["process"];
    let chain: Vec<String> = p["chain"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(4)
                .map(|x| format!("{}({})", x["name"].as_str().unwrap_or("?"), x["pid"]))
                .collect()
        })
        .unwrap_or_default();
    let mut s = if chain.is_empty() {
        "unknown".to_string()
    } else {
        chain.join(" ← ")
    };
    if let Some(sess) = rec["session"].as_str() {
        s = format!("[{sess}] {s}");
    }
    s
}

/// One line per record (plus one indented line per finding).
pub fn one_line(rec: &Value, color: bool) -> String {
    let ts = local_time(rec["ts"].as_str().unwrap_or(""));
    match rec["event"].as_str().unwrap_or("") {
        "finding" => {
            let dir = if rec["direction"] == "inbound" {
                "←"
            } else {
                "→"
            };
            let mut out = format!(
                "{ts} {} {dir} {} {} {}  by {}",
                sev_label(rec["severity"].as_str().unwrap_or(""), color),
                rec["host"].as_str().unwrap_or("?"),
                rec["method"].as_str().unwrap_or(""),
                rec["path"].as_str().unwrap_or(""),
                who(rec)
            );
            for f in rec["findings"].as_array().into_iter().flatten() {
                let score = f["score"]
                    .as_f64()
                    .map(|s| format!(" score={s:.2}"))
                    .unwrap_or_default();
                let loc = f["location"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" @ {s}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "\n    {} {}{score}  {}{loc}",
                    sev_label(f["severity"].as_str().unwrap_or(""), color),
                    f["detector"].as_str().unwrap_or("?"),
                    f["preview"].as_str().unwrap_or(""),
                ));
                for r in f["reasons"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .skip(1)
                    .take(4)
                {
                    out.push_str(&format!("\n        - {}", r.as_str().unwrap_or("")));
                }
            }
            out
        }
        "proxy_start" => format!(
            "{ts} ---- proxy started on {} ({})",
            rec["listen"].as_str().unwrap_or("?"),
            rec["mode"].as_str().unwrap_or("detect-only")
        ),
        "decision" => {
            let allowed = rec["allowed"].as_bool().unwrap_or(false);
            let verdict = match (allowed, color) {
                (true, true) => "\x1b[32mALLOWED\x1b[0m",
                (true, false) => "ALLOWED",
                (false, true) => "\x1b[1;31mBLOCKED\x1b[0m",
                (false, false) => "BLOCKED",
            };
            let dir = if rec["direction"] == "inbound" {
                "←"
            } else {
                "→"
            };
            let what = rec["detectors"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|d| d.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            format!(
                "{ts} {verdict} {dir} {} {} {}  ({}; {what})  by {}",
                rec["host"].as_str().unwrap_or("?"),
                rec["method"].as_str().unwrap_or(""),
                rec["path"].as_str().unwrap_or(""),
                rec["how"].as_str().unwrap_or(""),
                who(rec)
            )
        }
        other => format!("{ts} {other}"),
    }
}

pub fn severity_rank(s: &str) -> u8 {
    match s {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Summary over the given records.
pub fn summary(records: &[Value], color: bool) -> String {
    let findings: Vec<&Value> = records.iter().filter(|r| r["event"] == "finding").collect();
    if findings.is_empty() {
        return "No findings in this period.\n".into();
    }
    let mut by_sev: BTreeMap<u8, usize> = BTreeMap::new();
    let mut by_det: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_host: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_who: BTreeMap<String, usize> = BTreeMap::new();
    for r in &findings {
        *by_sev
            .entry(severity_rank(r["severity"].as_str().unwrap_or("")))
            .or_default() += 1;
        *by_host
            .entry(format!(
                "{} {}",
                if r["direction"] == "inbound" {
                    "←"
                } else {
                    "→"
                },
                r["host"].as_str().unwrap_or("?")
            ))
            .or_default() += 1;
        let agent = r["process"]["agent"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| {
                r["process"]["chain"][0]["name"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string()
            });
        *by_who.entry(agent).or_default() += 1;
        for f in r["findings"].as_array().into_iter().flatten() {
            *by_det
                .entry(f["detector"].as_str().unwrap_or("?").to_string())
                .or_default() += 1;
        }
    }
    let top = |m: &BTreeMap<String, usize>| {
        let mut v: Vec<_> = m.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1));
        v.into_iter()
            .take(10)
            .map(|(k, n)| format!("  {n:>5}  {k}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let first = local_time(findings.first().unwrap()["ts"].as_str().unwrap_or(""));
    let last = local_time(findings.last().unwrap()["ts"].as_str().unwrap_or(""));
    let sev_line = [3u8, 2, 1, 0]
        .iter()
        .map(|s| {
            let name = ["info", "low", "medium", "high"][*s as usize];
            format!(
                "{} {}",
                sev_label(name, color),
                by_sev.get(s).copied().unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join("  ");
    let mut out = format!(
        "{} events with findings, {first} → {last}\n{sev_line}\n\n",
        findings.len()
    );
    out.push_str(&format!(
        "By detector:\n{}\n\nBy destination:\n{}\n\nBy process/agent:\n{}\n",
        top(&by_det),
        top(&by_host),
        top(&by_who)
    ));
    let highs: Vec<&&Value> = findings
        .iter()
        .filter(|r| r["severity"] == "high")
        .collect();
    if !highs.is_empty() {
        out.push_str("\nLatest high-severity events:\n");
        for r in highs.iter().rev().take(5).rev() {
            out.push_str(&one_line(r, color));
            out.push('\n');
        }
    }
    out
}
