//! Matching rules against commits, the branch name and committed paths.

use super::git::Commit;
use super::rules::Rule;
use serde::{Deserialize, Serialize};
use std::io::Write;

/// One finding. The JSON shape is the same as ccblind's, so the menu bar app
/// (and anything that read `ccblind --json`) can read it unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub confidence: String,
    pub severity: String,
    /// Short commit hash, "branch" or "file".
    #[serde(rename = "where")]
    pub where_: String,
    pub field: String,
    pub matched: String,
}

fn first_line(s: &str, limit: usize) -> String {
    s.lines().next().unwrap_or("").chars().take(limit).collect()
}

pub fn scan(
    rules: &[Rule],
    commits: &[Commit],
    branch: Option<&str>,
    paths: &[String],
) -> Vec<Finding> {
    let mut found = Vec::new();
    for c in commits {
        let fields = [
            ("commit_message", c.message.as_str()),
            ("author", c.author.as_str()),
            ("committer", c.committer.as_str()),
        ];
        for r in rules {
            let Some(re) = &r.regex else { continue };
            for t in &r.targets {
                let Some((_, text)) = fields.iter().find(|(name, _)| name == t) else {
                    continue;
                };
                if text.is_empty() {
                    continue;
                }
                if let Some(m) = re.find(text) {
                    found.push(Finding {
                        rule_id: r.id.clone(),
                        confidence: r.confidence.clone(),
                        severity: r.severity.clone(),
                        where_: c.hash.chars().take(7).collect(),
                        field: t.clone(),
                        matched: first_line(m.as_str(), 80),
                    });
                }
            }
        }
    }

    if let Some(branch) = branch {
        for r in rules {
            if let Some(re) = &r.regex
                && r.targets("branch")
                && let Some(m) = re.find(branch)
            {
                found.push(Finding {
                    rule_id: r.id.clone(),
                    confidence: r.confidence.clone(),
                    severity: r.severity.clone(),
                    where_: "branch".into(),
                    field: "branch".into(),
                    matched: m.as_str().to_string(),
                });
            }
        }
    }

    let path_rules: Vec<&Rule> = rules
        .iter()
        .filter(|r| r.targets("committed_paths") && !r.globs.is_empty())
        .collect();
    for p in paths {
        let hits: Vec<&&Rule> = path_rules
            .iter()
            .filter(|r| r.globs.iter().any(|g| g.is_match(p)))
            .collect();
        let private = hits.iter().any(|r| r.id == "agent-files-private");
        for r in hits {
            // a private file is reported once, as the more specific rule
            if r.id == "agent-files" && private {
                continue;
            }
            found.push(Finding {
                rule_id: r.id.clone(),
                confidence: r.confidence.clone(),
                severity: r.severity.clone(),
                where_: "file".into(),
                field: "path".into(),
                matched: p.clone(),
            });
        }
    }
    found
}

/// Nothing found -> print nothing.
pub fn print_text(findings: &[Finding], out: &mut dyn Write) {
    if findings.is_empty() {
        return;
    }
    let n = findings.len();
    let _ = writeln!(
        out,
        "agent-door guard: {n} AI signature{} before push",
        if n == 1 { "" } else { "s" }
    );
    for f in findings {
        let _ = writeln!(out, "  {:<8} {:<20} {}", f.where_, f.rule_id, f.matched);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::rules;

    fn commit(author: &str, message: &str) -> Commit {
        Commit {
            hash: "0123456789abcdef".into(),
            author: author.into(),
            committer: author.into(),
            message: message.into(),
        }
    }

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn finds_the_usual_signatures() {
        let rules = rules::compile(&rules::builtin()).unwrap();
        let me = "Me <me@example.com>";
        let cases = [
            (
                "fix\n\nCo-Authored-By: Claude Opus 4 <noreply@anthropic.com>\n",
                vec!["claude-coauthor", "anthropic-email"],
            ),
            (
                "x\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)\n",
                vec!["claude-generated-line"],
            ),
            (
                "x\n\nCo-authored-by: Codex <noreply@openai.com>\n",
                vec!["codex-coauthor"],
            ),
            ("x\n\nMade-with: Cursor\n", vec!["cursor"]),
            ("x\n\nAssisted-by: Gemini 2.5\n", vec!["assisted-by"]),
            ("x\n\nAmp-Thread-ID: T-123\n", vec!["amp"]),
            ("plain message\n", vec![]),
            ("talks about Claude Code in prose\n", vec![]),
        ];
        for (msg, want) in cases {
            let f = scan(&rules, &[commit(me, msg)], None, &[]);
            assert_eq!(ids(&f), want, "{msg:?}");
        }
        let f = scan(
            &rules,
            &[commit("claude[bot] <x@users.noreply.github.com>", "x")],
            None,
            &[],
        );
        assert!(ids(&f).contains(&"ai-bot-account"));
    }

    #[test]
    fn branch_and_paths() {
        let rules = rules::compile(&rules::builtin()).unwrap();
        let paths = vec![
            "CLAUDE.md".to_string(),
            ".claude/settings.local.json".to_string(),
            "src/main.rs".to_string(),
        ];
        let f = scan(&rules, &[], Some("claude/fix-login"), &paths);
        assert_eq!(f[0].rule_id, "agent-branch");
        assert_eq!(f[0].matched, "claude/");
        let files: Vec<_> = f.iter().filter(|f| f.where_ == "file").collect();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].rule_id, "agent-files");
        assert_eq!(files[0].severity, "info");
        assert_eq!(files[1].rule_id, "agent-files-private");
        assert_eq!(files[1].severity, "warn");
        assert!(scan(&rules, &[], Some("main"), &[]).is_empty());
    }

    #[test]
    fn json_shape_matches_ccblind() {
        let f = Finding {
            rule_id: "r".into(),
            confidence: "high".into(),
            severity: "warn".into(),
            where_: "abc1234".into(),
            field: "commit_message".into(),
            matched: "m".into(),
        };
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["where"], "abc1234");
        assert_eq!(v["rule_id"], "r");
    }
}
