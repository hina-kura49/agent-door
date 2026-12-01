//! Personal data. Everything here is low confidence on purpose: source code
//! and docs are full of e-mail addresses and numbers. These findings are
//! logged but never trigger a notification on their own.

use super::{Finding, Severity, overlaps};
use regex::Regex;
use std::sync::LazyLock;

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9._%+\-]{1,64}@([a-z0-9\-]+\.)+[a-z]{2,24}\b").unwrap()
});

/// Japanese phone numbers (landline/mobile, with hyphens or +81) and
/// hyphenated international numbers.
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\+81[\s\-]?\d{1,4}[\s\-]\d{1,4}[\s\-]\d{4}|\b0[789]0-\d{4}-\d{4}\b|\b0\d{1,4}-\d{1,4}-\d{4}\b|\+\d{1,3}[\s\-]\(?\d{1,4}\)?[\s\-]\d{3,4}[\s\-]\d{3,4}\b)").unwrap()
});

/// 12 digits, optionally grouped 4-4-4 - candidate My Number (個人番号).
static MY_NUMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^0-9A-Za-z_\-.:/])(\d{4}[ \-]?\d{4}[ \-]?\d{4})(?:[^0-9A-Za-z_\-.:/]|$)")
        .unwrap()
});

static MY_NUMBER_CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)マイナンバー|個人番号|my ?number").unwrap());

/// 13-19 digit card numbers with optional separators.
static CARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^0-9A-Za-z_\-.:/])((?:\d[ \-]?){12,18}\d)(?:[^0-9A-Za-z_\-.:/]|$)").unwrap()
});

const BENIGN_EMAIL_DOMAINS: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    "example.jp",
    "test.com",
    "localhost",
    "users.noreply.github.com",
    "noreply.github.com",
    "email.com",
    "domain.com",
];

/// Check digit of the Japanese individual number (総務省令の計算方法).
pub fn my_number_valid(digits: &str) -> bool {
    let d: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if d.len() != 12 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    // P_n: n-th digit counted from the right, excluding the check digit.
    let mut sum = 0;
    for n in 1..=11 {
        let p = d[11 - n];
        let q = if n <= 6 { n as u32 + 1 } else { n as u32 - 5 };
        sum += p * q;
    }
    let r = sum % 11;
    let check = if r <= 1 { 0 } else { 11 - r };
    check == d[11]
}

pub fn luhn_valid(digits: &str) -> bool {
    let d: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&d.len()) || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 { y - 9 } else { y }
            } else {
                x
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn card_prefix_plausible(digits: &str) -> bool {
    let d: String = digits.chars().filter(|c| c.is_ascii_digit()).collect();
    d.starts_with('4')
        || [
            "51", "52", "53", "54", "55", "34", "37", "35", "36", "30", "38", "6011", "65", "62",
        ]
        .iter()
        .any(|p| d.starts_with(p))
}

pub fn scan(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();

    for m in EMAIL.find_iter(text) {
        let v = m.as_str();
        let domain = v.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
        if BENIGN_EMAIL_DOMAINS
            .iter()
            .any(|d| domain == *d || domain.ends_with(&format!(".{d}")))
        {
            continue;
        }
        // `git@github.com`, `npm@9.1.0`-like package specifiers are not people.
        let local = v.split('@').next().unwrap_or("").to_ascii_lowercase();
        if ["git", "noreply", "no-reply", "donotreply"].contains(&local.as_str()) {
            continue;
        }
        spans.push((m.start(), m.end()));
        out.push(Finding::new("pii.email", Severity::Low, v));
    }

    for caps in CARD.captures_iter(text) {
        let m = caps.get(1).unwrap();
        if luhn_valid(m.as_str()) && card_prefix_plausible(m.as_str()) && m.as_str().len() <= 23 {
            spans.push((m.start(), m.end()));
            out.push(Finding::new(
                "pii.credit_card",
                Severity::Medium,
                m.as_str(),
            ));
        }
    }

    for caps in MY_NUMBER.captures_iter(text) {
        let m = caps.get(1).unwrap();
        if spans.iter().any(|s| overlaps(*s, (m.start(), m.end()))) || !my_number_valid(m.as_str())
        {
            continue;
        }
        // Context window: 40 bytes around (clamped to char boundaries).
        let lo = floor_char(text, m.start().saturating_sub(60));
        let hi = floor_char(text, (m.end() + 60).min(text.len()));
        let with_context = MY_NUMBER_CONTEXT.is_match(&text[lo..hi]);
        spans.push((m.start(), m.end()));
        let mut f = Finding::new(
            "pii.my_number",
            if with_context {
                Severity::Medium
            } else {
                Severity::Low
            },
            m.as_str(),
        );
        f.reasons.push(if with_context {
            "12 digits with a valid check digit next to マイナンバー/個人番号".into()
        } else {
            "12 digits with a valid check digit (low confidence)".into()
        });
        out.push(f);
    }

    for m in PHONE.find_iter(text) {
        if spans.iter().any(|s| overlaps(*s, (m.start(), m.end()))) {
            continue;
        }
        if inside_longer_token(text, m.start(), m.end()) {
            continue;
        }
        spans.push((m.start(), m.end()));
        out.push(Finding::new("pii.phone", Severity::Low, m.as_str()));
    }
    out
}

/// A match glued to more `-`/`_`/`.`-joined alphanumerics (UUIDs, version
/// strings, IDs) is part of an identifier, not a phone number.
fn inside_longer_token(text: &str, start: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let joined = |sep: u8, next: Option<&u8>| {
        matches!(sep, b'-' | b'_' | b'.') && next.is_some_and(|c| c.is_ascii_alphanumeric())
    };
    let before = start >= 2 && joined(b[start - 1], b.get(start - 2));
    let after = end < b.len() && joined(b[end], b.get(end + 1));
    let hex_glued = (start > 0 && b[start - 1].is_ascii_alphanumeric())
        || b.get(end).is_some_and(|c| c.is_ascii_alphanumeric());
    before || after || hex_glued
}

fn floor_char(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(text: &str) -> Vec<String> {
        scan(text).into_iter().map(|f| f.detector).collect()
    }

    /// Build a 12-digit number with a valid check digit from 11 digits.
    fn with_check(base: &str) -> String {
        for c in 0..=9 {
            let s = format!("{base}{c}");
            if my_number_valid(&s) {
                return s;
            }
        }
        unreachable!()
    }

    #[test]
    fn email_and_phone_in_japanese() {
        let t =
            "担当: 山田太郎 (taro.yamada@acme-corp.co.jp) 携帯 090-1234-5678 まで連絡ください。";
        let f = ids(t);
        assert!(f.contains(&"pii.email".into()), "{f:?}");
        assert!(f.contains(&"pii.phone".into()), "{f:?}");
    }

    #[test]
    fn ids_are_not_phone_numbers() {
        assert!(ids("event_id: 4f1c2a9e-0301-4123-8123-9a8b7c6d5e4f").is_empty());
        assert!(ids("build 2026-0301-4123-1").is_empty());
        assert!(ids("電話は 03-1234-5678 です").contains(&"pii.phone".into()));
    }

    #[test]
    fn benign_emails_ignored() {
        assert!(ids("git clone git@github.com:foo/bar.git").is_empty());
        assert!(ids("Contact user@example.com for details").is_empty());
        assert!(ids("12345+someone@users.noreply.github.com").is_empty());
    }

    #[test]
    fn my_number_needs_check_digit() {
        let good = with_check("12345678901");
        let bad = {
            let last = good.chars().last().unwrap().to_digit(10).unwrap();
            format!("{}{}", &good[..11], (last + 1) % 10)
        };
        assert_eq!(ids(&format!("番号 {good}")), vec!["pii.my_number"]);
        assert!(ids(&format!("番号 {bad}")).is_empty());
        // Inside a UUID or hex id it is not a My Number.
        assert!(ids(&format!("id 0a1b2c3d-e5f6-4711-8123-{good}")).is_empty());
        assert!(ids(&format!("event_id: \"ev_{good}\"")).is_empty());
        let f = scan(&format!("マイナンバー: {good}"));
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn timestamps_and_ids_are_not_pii() {
        let benign = [
            "1733011200000",
            "version 2026-12-01",
            "uuid 550e8400-e29b-41d4-a716-446655440000",
            "Order #100000000000",
            "port 8080-8090-9000",
            "event 6f1c2a7e-3912-3456-7891-0a1b2c3d4e5f",
            "id 0a1b2c3d-e5f6-4711-8123-391234567891",
            "hash a1b2391234567891c3",
        ];
        for t in benign {
            assert!(
                ids(t)
                    .iter()
                    .all(|d| d != "pii.my_number" && d != "pii.credit_card"),
                "{t}: {:?}",
                ids(t)
            );
        }
    }

    #[test]
    fn card_numbers_use_luhn() {
        assert_eq!(ids("card 4242 4242 4242 4242"), vec!["pii.credit_card"]);
        assert!(
            ids("card 4242 4242 4242 4241")
                .iter()
                .all(|d| d != "pii.credit_card")
        );
    }
}
