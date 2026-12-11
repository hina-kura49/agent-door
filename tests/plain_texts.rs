//! Every kind of check-up finding has plain words in the menu bar app: a
//! title, why it matters and how to fix it (macos/CheckupViews.swift), so the
//! check-up window never falls back to the technical text.

use regex::Regex;

fn ids() -> Vec<String> {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/checkup.rs")).unwrap();
    let re = Regex::new(r#"self\.add\(\s*[^,]+,\s*"([a-z]+\.[a-z_]+)""#).unwrap();
    let mut v: Vec<String> = re.captures_iter(&src).map(|c| c[1].to_string()).collect();
    v.sort();
    v.dedup();
    v
}

fn body<'a>(swift: &'a str, func: &str) -> &'a str {
    let start = swift
        .find(&format!("func {func}("))
        .unwrap_or_else(|| panic!("no {func}"));
    let rest = &swift[start..];
    let end = rest.find("\n}\n").unwrap();
    &rest[..end]
}

#[test]
fn every_finding_has_plain_words_in_the_app() {
    let swift = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/macos/CheckupViews.swift"
    ))
    .unwrap();
    let ids = ids();
    assert!(ids.len() >= 15, "{ids:?}");
    for func in ["plainTitle", "plainWhy", "plainFix"] {
        let b = body(&swift, func);
        let missing: Vec<_> = ids
            .iter()
            .filter(|id| !b.contains(&format!("\"{id}\"")))
            .collect();
        assert!(missing.is_empty(), "{func} has no text for {missing:?}");
    }
}
