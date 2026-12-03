//! Reading commits, the branch name and committed paths from git.

use std::path::{Path, PathBuf};
use std::process::Command;

const LOG_FORMAT: &str = "%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%B%x1e";

#[derive(Debug)]
pub struct GitError(pub String);

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GitError {}

pub type Result<T> = std::result::Result<T, GitError>;

#[derive(Debug, Clone, PartialEq)]
pub struct Commit {
    pub hash: String,
    pub author: String,
    pub committer: String,
    pub message: String,
}

/// Run git in `dir` and return its stdout without the trailing newline.
pub fn run(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .map_err(|e| GitError(format!("could not run git: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(GitError(if err.is_empty() {
            format!("git {} failed", args.first().unwrap_or(&""))
        } else {
            err
        }));
    }
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    while s.ends_with('\n') {
        s.pop();
    }
    Ok(s)
}

pub fn toplevel(dir: &Path) -> Result<PathBuf> {
    run(dir, &["rev-parse", "--show-toplevel"]).map(PathBuf::from)
}

/// The checked-out branch, or None when HEAD is detached.
pub fn current_branch(dir: &Path) -> Result<Option<String>> {
    let b = run(dir, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    Ok((b != "HEAD").then_some(b))
}

/// Commits that are not pushed yet.
pub fn default_range(dir: &Path) -> Vec<String> {
    if run(
        dir,
        &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
    )
    .is_ok()
    {
        vec!["@{u}..HEAD".into()]
    } else {
        vec!["HEAD".into(), "--not".into(), "--remotes".into()]
    }
}

pub fn parse_log(out: &str) -> Vec<Commit> {
    out.split('\x1e')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .filter_map(|rec| {
            let mut it = rec.splitn(4, '\x1f');
            Some(Commit {
                hash: it.next()?.to_string(),
                author: it.next()?.to_string(),
                committer: it.next()?.to_string(),
                message: it.next().unwrap_or("").to_string(),
            })
        })
        .collect()
}

pub fn commits(dir: &Path, range: &[String]) -> Result<Vec<Commit>> {
    let fmt = format!("--format={LOG_FORMAT}");
    let mut args = vec!["log", fmt.as_str()];
    args.extend(range.iter().map(String::as_str));
    Ok(parse_log(&run(dir, &args)?))
}

/// Paths added, modified or renamed by the commits in `range`.
pub fn committed_paths(dir: &Path, range: &[String]) -> Result<Vec<String>> {
    let mut args = vec![
        "-c",
        "core.quotepath=off",
        "log",
        "--name-only",
        "--format=",
        "--diff-filter=AMR",
    ];
    args.extend(range.iter().map(String::as_str));
    let out = run(dir, &args)?;
    let mut paths: Vec<String> = out
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    paths.sort();
    paths.dedup();
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_log_records() {
        let out = "abc\x1fA <a@x>\x1fC <c@x>\x1fsubject\n\nbody\n\x1e\ndef\x1fB <b@x>\x1fB <b@x>\x1fone\n\x1e\n";
        let c = parse_log(out);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].hash, "abc");
        assert_eq!(c[0].committer, "C <c@x>");
        assert!(c[0].message.contains("body"));
        assert_eq!(c[1].author, "B <b@x>");
    }
}
