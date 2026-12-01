//! Detectors. Each detector looks at a piece of text and returns findings.
//!
//! Findings never carry the matched value itself: only a redacted preview and
//! a truncated SHA-256, so the audit log does not become a second copy of the
//! secret.

pub mod injection;
pub mod pii;
pub mod secrets;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    /// e.g. `secret.aws_access_key_id`, `pii.email`, `injection.prompt`.
    pub detector: String,
    pub severity: Severity,
    /// Redacted preview, safe to show and store.
    pub preview: String,
    /// First 16 hex chars of SHA-256 of the matched value (for correlation).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// Where it was found, e.g. `body:$.messages[3].content`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    /// Human-readable reasons (mostly for injection scoring).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    /// Injection score 0.0-1.0, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
}

impl Finding {
    pub fn new(detector: &str, severity: Severity, value: &str) -> Finding {
        Finding {
            detector: detector.to_string(),
            severity,
            preview: redact(value),
            sha256: short_hash(value),
            location: String::new(),
            reasons: Vec::new(),
            score: None,
        }
    }
}

/// Truncated SHA-256 (16 hex chars). Enough to correlate, not enough to brute
/// force a long random key.
pub fn short_hash(value: &str) -> String {
    let d = Sha256::digest(value.as_bytes());
    hex::encode(&d[..8])
}

/// Show at most a few characters of the start and the end.
pub fn redact(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let n = chars.len();
    if n <= 8 {
        return format!(
            "{}… ({n} chars)",
            chars.first().map(|c| c.to_string()).unwrap_or_default()
        );
    }
    let head = if n >= 24 { 6 } else { 3 };
    let tail = if n >= 24 { 2 } else { 1 };
    let h: String = chars[..head].iter().collect();
    let t: String = chars[n - tail..].iter().collect();
    format!("{h}…{t} ({n} chars)")
}

/// Shannon entropy in bits per character.
pub fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = std::collections::HashMap::new();
    let mut total = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        total += 1;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / total as f64;
            -p * p.log2()
        })
        .sum()
}

/// Whether two byte ranges overlap.
pub(crate) fn overlaps(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_never_contains_the_middle() {
        let v = concat!("AKI", "AIOSFODNN7EXAMPLE");
        let r = redact(v);
        assert!(!r.contains("IOSFODNN7"));
        assert!(r.contains("20 chars"));
    }

    #[test]
    fn entropy_orders_sensibly() {
        assert!(entropy("aaaaaaaaaaaa") < 1.0);
        assert!(entropy("q8Zr2LmX0pVt7KcY4sWn") > 4.0);
    }
}
