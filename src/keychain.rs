//! Trust agent-door's local CA in the *login* keychain, and take it back.
//!
//! `agent-door run` does not need this: it hands the CA to the agent it starts
//! (`NODE_EXTRA_CA_CERTS` and friends). Trusting it in the login keychain lets
//! other programs that use the macOS trust store accept agent-door's
//! certificates too. Only the login keychain and only the SSL policy are
//! used, never the System keychain or admin trust settings. macOS asks for the
//! user's password before it changes trust settings.

use anyhow::{Context, Result};
use sha1::{Digest, Sha1};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The user's login keychain.
pub fn login_keychain(home: &Path) -> PathBuf {
    home.join("Library/Keychains/login.keychain-db")
}

/// `security` arguments that add the CA to the login keychain and trust it
/// as a root for SSL only.
pub fn trust_args(cert: &Path, keychain: &Path) -> Vec<String> {
    vec![
        "add-trusted-cert".into(),
        "-r".into(),
        "trustRoot".into(),
        "-p".into(),
        "ssl".into(),
        "-k".into(),
        keychain.display().to_string(),
        cert.display().to_string(),
    ]
}

/// `security` arguments that drop the user trust setting for the CA.
pub fn untrust_args(cert: &Path) -> Vec<String> {
    vec!["remove-trusted-cert".into(), cert.display().to_string()]
}

/// `security` arguments that delete the CA from the login keychain.
pub fn delete_args(sha1: &str, keychain: &Path) -> Vec<String> {
    vec![
        "delete-certificate".into(),
        "-Z".into(),
        sha1.into(),
        keychain.display().to_string(),
    ]
}

/// SHA-1 of the certificate (what `security delete-certificate -Z` wants).
pub fn sha1_hex(cert_pem: &str) -> Result<String> {
    let der = crate::ca::pem_to_der(cert_pem)?;
    Ok(Sha1::digest(der.as_ref())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect())
}

fn security(args: &[String]) -> Result<std::process::Output> {
    Command::new("/usr/bin/security")
        .args(args)
        .output()
        .context("run /usr/bin/security")
}

/// Whether macOS trusts the CA (as a root, for SSL).
pub fn is_trusted(cert: &Path) -> bool {
    cert.is_file()
        && security(&[
            "verify-cert".into(),
            "-c".into(),
            cert.display().to_string(),
            "-p".into(),
            "basic".into(),
        ])
        .is_ok_and(|o| o.status.success())
}

/// Trust the CA. JSON answers: `trusted`, `already`, or `ok:false` with
/// `cancelled` (the password dialog was dismissed) / `failed`.
pub fn trust(cert: &Path, home: &Path) -> serde_json::Value {
    use serde_json::json;
    if is_trusted(cert) {
        return json!({"ok": true, "result": "already"});
    }
    match security(&trust_args(cert, &login_keychain(home))) {
        Ok(o) if o.status.success() => json!({"ok": true, "result": "trusted"}),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let cancelled = err.contains("canceled")
                || err.contains("cancelled")
                || err.contains("authorization was denied")
                || err.contains("User interaction is not allowed");
            json!({"ok": false, "error": if cancelled { "cancelled" } else { "failed" }, "detail": err})
        }
        Err(e) => json!({"ok": false, "error": "failed", "detail": e.to_string()}),
    }
}

/// Stop trusting the CA and remove it from the login keychain. The CA files
/// stay where they are (`agent-door run` keeps working). JSON answers:
/// `untrusted`, `not_trusted`, or `ok:false`.
pub fn untrust(cert: &Path, home: &Path) -> serde_json::Value {
    use serde_json::json;
    let pem = match std::fs::read_to_string(cert) {
        Ok(p) => p,
        Err(_) => return json!({"ok": true, "result": "not_trusted"}),
    };
    let was = is_trusted(cert);
    let removed = security(&untrust_args(cert)).is_ok_and(|o| o.status.success());
    let deleted = sha1_hex(&pem)
        .ok()
        .and_then(|h| security(&delete_args(&h, &login_keychain(home))).ok())
        .is_some_and(|o| o.status.success());
    if is_trusted(cert) {
        return json!({"ok": false, "error": "failed"});
    }
    if was || removed || deleted {
        json!({"ok": true, "result": "untrusted"})
    } else {
        json!({"ok": true, "result": "not_trusted"})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_login_keychain_and_ssl() {
        let home = Path::new("/Users/a");
        let args = trust_args(Path::new("/d/ca.pem"), &login_keychain(home));
        assert_eq!(
            args,
            [
                "add-trusted-cert",
                "-r",
                "trustRoot",
                "-p",
                "ssl",
                "-k",
                "/Users/a/Library/Keychains/login.keychain-db",
                "/d/ca.pem"
            ]
        );
        assert!(
            !args
                .iter()
                .any(|a| a == "-d" || a.contains("System.keychain"))
        );
        assert_eq!(
            delete_args("AB12", &login_keychain(home)),
            [
                "delete-certificate",
                "-Z",
                "AB12",
                "/Users/a/Library/Keychains/login.keychain-db"
            ]
        );
        assert_eq!(
            untrust_args(Path::new("/d/ca.pem")),
            ["remove-trusted-cert", "/d/ca.pem"]
        );
    }

    #[test]
    fn sha1_of_a_new_ca() {
        let dir = tempfile::tempdir().unwrap();
        let ca = crate::ca::Ca::load_or_create(dir.path()).unwrap();
        let pem = std::fs::read_to_string(&ca.cert_path).unwrap();
        let h = sha1_hex(&pem).unwrap();
        assert_eq!(h.len(), 40);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn a_new_ca_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let ca = crate::ca::Ca::load_or_create(dir.path()).unwrap();
        assert!(!is_trusted(&ca.cert_path));
        assert!(!is_trusted(&dir.path().join("missing.pem")));
    }
}
