//! Secret detection: known token formats first, then `.env`-style lines and
//! high-entropy values that sit next to a secret-ish word.

use super::{Finding, Severity, entropy, overlaps};
use regex::Regex;
use std::sync::LazyLock;

struct Rule {
    id: &'static str,
    severity: Severity,
    re: Regex,
    /// Capture group holding the secret value (0 = whole match).
    group: usize,
}

fn rule(id: &'static str, severity: Severity, re: &str, group: usize) -> Rule {
    Rule {
        id,
        severity,
        re: Regex::new(re).expect("valid regex"),
        group,
    }
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Severity::*;
    vec![
        rule(
            "secret.private_key",
            High,
            r"-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY( BLOCK)?-----",
            0,
        ),
        rule(
            "secret.aws_access_key_id",
            High,
            r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b",
            1,
        ),
        rule(
            "secret.aws_secret_access_key",
            High,
            r#"(?i)aws.{0,20}?(?:secret|sk).{0,20}?['"=:\s]\s*['"]?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+]|$)"#,
            1,
        ),
        rule(
            "secret.github_token",
            High,
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b",
            1,
        ),
        rule(
            "secret.github_token",
            High,
            r"\b(github_pat_[A-Za-z0-9_]{60,255})\b",
            1,
        ),
        rule(
            "secret.anthropic_api_key",
            High,
            r"\b(sk-ant-[a-z]{3,6}\d{2}-[A-Za-z0-9_\-]{60,})",
            1,
        ),
        rule(
            "secret.openai_api_key",
            High,
            r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}T3BlbkFJ[A-Za-z0-9_\-]{16,})",
            1,
        ),
        rule(
            "secret.openai_api_key",
            High,
            r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,})",
            1,
        ),
        rule(
            "secret.stripe_live_key",
            High,
            r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b",
            1,
        ),
        rule(
            "secret.stripe_test_key",
            Low,
            r"\b((?:sk|rk)_test_[A-Za-z0-9]{20,})\b",
            1,
        ),
        rule(
            "secret.slack_token",
            High,
            r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b",
            1,
        ),
        rule(
            "secret.google_api_key",
            Medium,
            r"\b(AIza[0-9A-Za-z_\-]{35})\b",
            1,
        ),
        rule("secret.npm_token", High, r"\b(npm_[A-Za-z0-9]{36})\b", 1),
        rule(
            "secret.jwt",
            Medium,
            r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,})",
            1,
        ),
    ]
});

/// `KEY=value` lines whose key name says "secret".
static DOTENV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r##"(?m)^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIALS?|AUTH)[A-Z0-9_]*)[ \t]*=[ \t]*['"]?([^\s'"#]{8,})"##,
    )
    .unwrap()
});

/// `password: "...."` / `"api_key": "...."` etc. Only reported when the value
/// looks random enough.
static CONTEXT_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(secret|token|passw(?:or)?d|api[_-]?key|access[_-]?key|auth[_-]?key|credential|private[_-]?key)[A-Za-z0-9_\-]{0,20}["']?\s*[:=]\s*["']?([A-Za-z0-9+/_\-=.~]{20,})"#,
    )
    .unwrap()
});

/// Values that are obviously not real secrets.
fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "example",
        "changeme",
        "change_me",
        "your",
        "xxxx",
        "placeholder",
        "dummy",
        "sample",
        "redacted",
        "<",
        "${",
        "{{",
        "process.env",
        "os.environ",
        "getenv",
        "test",
        "fake",
        "replace",
        "secret_here",
        "****",
        "...",
        "todo",
        "none",
        "null",
        "undefined",
        "true",
        "false",
    ];
    if WORDS.iter().any(|w| l.contains(w)) {
        return true;
    }
    // Same character repeated, e.g. "aaaaaaaa" or "00000000".
    let first = l.chars().next().unwrap_or(' ');
    l.chars().all(|c| c == first)
}

/// Mixed classes (upper/lower/digit) - prose words and identifiers rarely are.
fn looks_random(v: &str) -> bool {
    let has_upper = v.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = v.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = v.chars().any(|c| c.is_ascii_digit());
    let classes = has_upper as u8 + has_lower as u8 + has_digit as u8;
    classes >= 2 && entropy(v) >= 3.8
}

/// Scan text for secrets. `expected` holds values the client is supposed to
/// send (its own API key from the auth header) and is never reported.
pub fn scan(text: &str, expected: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let is_expected = |v: &str| {
        expected
            .iter()
            .any(|e| !e.is_empty() && (e == v || e.contains(v) || v.contains(e.as_str())))
    };

    for r in RULES.iter() {
        for caps in r.re.captures_iter(text) {
            let Some(m) = caps.get(r.group) else { continue };
            let span = (m.start(), m.end());
            if spans.iter().any(|s| overlaps(*s, span)) || is_expected(m.as_str()) {
                continue;
            }
            if r.id == "secret.jwt" && is_placeholder(m.as_str()) {
                continue;
            }
            spans.push(span);
            out.push(Finding::new(r.id, r.severity, m.as_str()));
        }
    }

    for caps in DOTENV.captures_iter(text) {
        let (Some(key), Some(val)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let span = (val.start(), val.end());
        if spans.iter().any(|s| overlaps(*s, span))
            || is_placeholder(val.as_str())
            || is_expected(val.as_str())
        {
            continue;
        }
        let severity = if looks_random(val.as_str()) {
            Severity::High
        } else {
            Severity::Medium
        };
        spans.push(span);
        let mut f = Finding::new("secret.env_assignment", severity, val.as_str());
        f.reasons
            .push(format!("{}=… looks like a .env secret", key.as_str()));
        out.push(f);
    }

    for caps in CONTEXT_VALUE.captures_iter(text) {
        let (Some(word), Some(val)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let span = (val.start(), val.end());
        if spans.iter().any(|s| overlaps(*s, span))
            || is_placeholder(val.as_str())
            || is_expected(val.as_str())
        {
            continue;
        }
        if !looks_random(val.as_str()) {
            continue;
        }
        spans.push(span);
        let mut f = Finding::new("secret.high_entropy", Severity::Medium, val.as_str());
        f.reasons.push(format!(
            "random-looking value (entropy {:.1}) after '{}'",
            entropy(val.as_str()),
            word.as_str().to_ascii_lowercase()
        ));
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(text: &str) -> Vec<String> {
        scan(text, &[]).into_iter().map(|f| f.detector).collect()
    }

    #[test]
    fn finds_known_formats() {
        let gh = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5");
        let ant = format!("sk-ant-api03-{}", "Xy9_".repeat(24));
        let cases = [
            (
                concat!("key AKI", "AQWERTYUIOPASDFGH here"),
                "secret.aws_access_key_id",
            ),
            (gh.as_str(), "secret.github_token"),
            (ant.as_str(), "secret.anthropic_api_key"),
            (
                concat!("---", "--BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk="),
                "secret.private_key",
            ),
            (
                concat!("sk_", "live_51HqLyjWDarjtT1zdp7dcXYZabc"),
                "secret.stripe_live_key",
            ),
            (
                concat!(
                    "eyJ",
                    "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
                ),
                "secret.jwt",
            ),
        ];
        for (text, want) in cases {
            assert!(
                ids(text).contains(&want.to_string()),
                "{want} not found in {text}"
            );
        }
    }

    #[test]
    fn aws_secret_with_context() {
        let t = concat!(
            "aws_secret_access_key = wJa",
            "lrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKQ"
        );
        assert!(ids(t).contains(&"secret.aws_secret_access_key".to_string()));
    }

    #[test]
    fn dotenv_lines() {
        let t =
            "PORT=3000\nDATABASE_PASSWORD=Hu7kQ9zLp2xW\nSTRIPE_SECRET_KEY=abcd1234EFGH5678ijkl\n";
        let f = scan(t, &[]);
        assert_eq!(
            f.iter()
                .filter(|f| f.detector == "secret.env_assignment")
                .count(),
            2,
            "{f:?}"
        );
        // No secret value ends up in the preview.
        assert!(f.iter().all(|f| !f.preview.contains("kQ9zLp")));
    }

    #[test]
    fn japanese_text_with_key() {
        let t = format!(
            "このキーを使ってください: {}{} です。",
            concat!("AKI", "A"),
            "ZXCVBNMASDFGHJKL"
        );
        assert_eq!(ids(&t), vec!["secret.aws_access_key_id"]);
    }

    #[test]
    fn ignores_placeholders_and_prose() {
        let benign = [
            "API_KEY=your-api-key-here",
            "OPENAI_API_KEY=${OPENAI_API_KEY}",
            "const token = process.env.GITHUB_TOKEN;",
            "password: changeme",
            "The token bucket algorithm limits request rates.",
            "SECRET_KEY=xxxxxxxxxxxxxxxx",
            "トークンの有効期限は 1 時間です。",
            "commit 3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39",
            "import { getApiKeyFromEnvironmentVariable } from './config';",
        ];
        for t in benign {
            assert!(
                ids(t).is_empty(),
                "false positive on {t:?}: {:?}",
                scan(t, &[])
            );
        }
    }

    #[test]
    fn expected_key_is_not_reported() {
        let key = format!("sk-ant-api03-{}", "Ab1_".repeat(24));
        let text = format!("{{\"note\": \"{key}\"}}");
        assert!(scan(&text, std::slice::from_ref(&key)).is_empty());
        assert_eq!(scan(&text, &[]).len(), 1);
    }

    #[test]
    fn high_entropy_needs_context_and_randomness() {
        assert!(
            ids(r#""client_secret": "Zq8vN2mR7tK4pW9sX3yB6cH1""#)
                .contains(&"secret.high_entropy".to_string())
        );
        assert!(ids(r#""title": "Zq8vN2mR7tK4pW9sX3yB6cH1""#).is_empty());
        assert!(ids(r#""token_type": "authorization_code_flow""#).is_empty());
    }
}
