//! Config files: `[guard]` in `~/.config/agent-door/config.toml` and
//! `<repo>/.agent-door.toml`, plus ccblind's `~/.config/ccblind/config.toml`
//! and `<repo>/.ccblind.toml` (top-level `ignore` / `[[rule]]`) so existing
//! settings keep working.

use super::rules::RawRule;
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const REPO_FILE: &str = ".agent-door.toml";
pub const CCBLIND_REPO_FILE: &str = ".ccblind.toml";

#[derive(Debug, Default)]
pub struct Config {
    pub ignore: BTreeSet<String>,
    pub rules: Vec<RawRule>,
    /// Files that were read, for messages.
    pub sources: Vec<PathBuf>,
}

enum Layout {
    /// `[guard]` table (agent-door).
    Guard,
    /// Top level (ccblind).
    TopLevel,
}

fn files(repo: Option<&Path>) -> Vec<(PathBuf, Layout)> {
    let mut v = vec![
        (
            super::ccblind_config_dir().join("config.toml"),
            Layout::TopLevel,
        ),
        (super::config_dir().join("config.toml"), Layout::Guard),
    ];
    if let Some(r) = repo {
        v.push((r.join(CCBLIND_REPO_FILE), Layout::TopLevel));
        v.push((r.join(REPO_FILE), Layout::Guard));
    }
    v
}

pub fn load(repo: Option<&Path>) -> Result<Config> {
    let mut cfg = Config::default();
    for (path, layout) in files(repo) {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let table: toml::Table =
            toml::from_str(&text).with_context(|| format!("{}", path.display()))?;
        let section = match layout {
            Layout::TopLevel => Some(&table),
            Layout::Guard => table.get("guard").and_then(|v| v.as_table()),
        };
        cfg.sources.push(path.clone());
        let Some(section) = section else { continue };
        if let Some(list) = section.get("ignore").and_then(|v| v.as_array()) {
            cfg.ignore
                .extend(list.iter().filter_map(|v| v.as_str()).map(String::from));
        }
        if let Some(rules) = section.get("rule") {
            let rules: Vec<RawRule> = rules
                .clone()
                .try_into()
                .with_context(|| format!("{}: [[rule]]", path.display()))?;
            cfg.rules.extend(rules);
        }
    }
    Ok(cfg)
}

/// Built-in rules plus custom ones, minus ignored ids.
pub fn apply(builtin: Vec<RawRule>, cfg: &Config) -> Vec<RawRule> {
    builtin
        .into_iter()
        .chain(cfg.rules.iter().cloned())
        .filter(|r| !cfg.ignore.contains(&r.id))
        .collect()
}

pub fn valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// Add a rule id to `[guard] ignore` in `<repo>/.agent-door.toml`, keeping
/// the rest of the file as it is. Returns false if it was already there.
pub fn add_ignore(rule_id: &str, repo: &Path) -> Result<bool> {
    if !valid_rule_id(rule_id) {
        bail!("not a rule id: {rule_id:?}");
    }
    let path = repo.join(REPO_FILE);
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .with_context(|| format!("{}", path.display()))?;
    if !doc.contains_key("guard") {
        doc["guard"] = toml_edit::table();
    }
    let Some(guard) = doc["guard"].as_table_mut() else {
        bail!(
            "{}: `guard` is not a table; please edit it by hand",
            path.display()
        );
    };
    if !guard.contains_key("ignore") {
        guard["ignore"] = toml_edit::value(toml_edit::Array::new());
    }
    let Some(list) = guard["ignore"].as_array_mut() else {
        bail!(
            "{}: `guard.ignore` is not a list; please edit it by hand",
            path.display()
        );
    };
    if list.iter().any(|v| v.as_str() == Some(rule_id)) {
        return Ok(false);
    }
    list.push(rule_id);
    std::fs::write(&path, doc.to_string()).with_context(|| format!("{}", path.display()))?;
    Ok(true)
}
