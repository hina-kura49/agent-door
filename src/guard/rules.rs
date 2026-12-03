//! Detection rules: the built-in `rules.toml` plus rules from config files.

use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;

/// The built-in rules, shared with ccblind (same ids, regexes and globs).
pub const BUILTIN: &str = include_str!("rules.toml");

/// A rule as written in TOML (built-in or from a config file).
#[derive(Debug, Clone, Deserialize)]
pub struct RawRule {
    pub id: String,
    pub target: Target,
    #[serde(default = "default_confidence")]
    pub confidence: String,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub globs: Vec<String>,
}

fn default_confidence() -> String {
    "medium".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Target {
    One(String),
    Many(Vec<String>),
}

impl Target {
    fn to_vec(&self) -> Vec<String> {
        match self {
            Target::One(s) => vec![s.clone()],
            Target::Many(v) => v.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub targets: Vec<String>,
    pub confidence: String,
    /// "warn" (pauses a push) or "info" (only mentioned).
    pub severity: String,
    pub regex: Option<Regex>,
    pub globs: Vec<Regex>,
}

impl Rule {
    pub fn targets(&self, t: &str) -> bool {
        self.targets.iter().any(|x| x == t)
    }
}

#[derive(Deserialize)]
struct RuleFile {
    rule: Vec<RawRule>,
}

pub fn builtin() -> Vec<RawRule> {
    toml::from_str::<RuleFile>(BUILTIN)
        .expect("built-in rules.toml parses")
        .rule
}

pub fn compile(raw: &[RawRule]) -> Result<Vec<Rule>> {
    raw.iter()
        .map(|r| {
            let regex = match r.regex.as_deref() {
                Some(s) if !s.is_empty() => {
                    Some(Regex::new(s).with_context(|| format!("rule {}", r.id))?)
                }
                _ => None,
            };
            let globs = r
                .globs
                .iter()
                .map(|g| Regex::new(&glob_to_regex(g)).with_context(|| format!("rule {}", r.id)))
                .collect::<Result<_>>()?;
            Ok(Rule {
                id: r.id.clone(),
                targets: r.target.to_vec(),
                confidence: r.confidence.clone(),
                severity: r.severity.clone().unwrap_or_else(|| "warn".into()),
                regex,
                globs,
            })
        })
        .collect()
}

/// Python's `fnmatch` semantics: `*` also matches `/`, `?` is one character,
/// `[...]` / `[!...]` are character classes, everything else is literal.
pub fn glob_to_regex(glob: &str) -> String {
    let chars: Vec<char> = glob.chars().collect();
    let mut out = String::from("(?s)^");
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '[' => {
                let mut j = i;
                if j < chars.len() && chars[j] == '!' {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                while j < chars.len() && chars[j] != ']' {
                    j += 1;
                }
                if j >= chars.len() {
                    out.push_str("\\[");
                } else {
                    let mut class: String = chars[i..j].iter().collect();
                    class = class.replace('\\', "\\\\");
                    if let Some(rest) = class.strip_prefix('!') {
                        class = format!("^{rest}");
                    } else if class.starts_with('^') {
                        class = format!("\\{class}");
                    }
                    out.push('[');
                    out.push_str(&class);
                    out.push(']');
                    i = j + 1;
                }
            }
            c => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    out.push('$');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glob(g: &str, p: &str) -> bool {
        Regex::new(&glob_to_regex(g)).unwrap().is_match(p)
    }

    #[test]
    fn builtin_rules_compile() {
        let rules = compile(&builtin()).unwrap();
        assert!(rules.len() >= 16);
        assert!(rules.iter().any(|r| r.id == "claude-coauthor"));
        assert!(
            rules
                .iter()
                .any(|r| r.id == "agent-files" && r.severity == "info")
        );
    }

    #[test]
    fn globs_follow_fnmatch() {
        assert!(glob(".claude/**", ".claude/settings.json"));
        assert!(glob(".claude/**", ".claude/a/b.md"));
        assert!(!glob(".claude/**", "x/.claude/a"));
        assert!(glob("CLAUDE.md", "CLAUDE.md"));
        assert!(!glob("CLAUDE.md", "docs/CLAUDE.md"));
        assert!(glob(".aider*", ".aider.chat.history.md"));
        assert!(glob(
            ".github/instructions/*.instructions.md",
            ".github/instructions/go.instructions.md"
        ));
        assert!(glob("a?c", "abc"));
        assert!(glob("[!x]y", "ay"));
        assert!(!glob("[!x]y", "xy"));
        assert!(glob("a.b", "a.b"));
        assert!(!glob("a.b", "axb"));
    }
}
