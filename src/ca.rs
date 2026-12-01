//! The local certificate authority used to intercept TLS.
//!
//! The CA is created on first use in the data directory. Its private key is
//! written with mode 0600 and never leaves that directory. Nothing is added to
//! any keychain: clients opt in per process with `NODE_EXTRA_CA_CERTS` etc.

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, date_time_ymd,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
    cert_der: CertificateDer<'static>,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
    pub cert_path: PathBuf,
    pub bundle_path: PathBuf,
}

pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("AGENT_DOOR_HOME").or_else(|| std::env::var_os("BANSHO_HOME"))
    {
        return PathBuf::from(d);
    }
    let base = dirs::data_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("agent-door");
    migrate_old_dir(&base.join("bansho"), &dir);
    dir
}

/// The project was called `bansho` until 0.4.0: move its folder (CA, log
/// chain, rules) to the new name once, so nothing has to be set up again.
fn migrate_old_dir(old: &Path, new: &Path) {
    if new.exists() || !old.is_dir() {
        return;
    }
    if fs::rename(old, new).is_ok() {
        // Old CA bundle paths in long-running shells keep working.
        let _ = std::os::unix::fs::symlink(new, old);
        eprintln!("agent-door: moved {} to {}", old.display(), new.display());
    }
}

pub fn ensure_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

impl Ca {
    /// Load the CA from `dir`, creating it if missing.
    pub fn load_or_create(dir: &Path) -> Result<Ca> {
        ensure_dir(dir)?;
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca-key.pem");
        let bundle_path = dir.join("bundle.pem");

        let (cert, key, cert_pem) = if cert_path.exists() && key_path.exists() {
            let mode = fs::metadata(&key_path)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                anyhow::bail!(
                    "{} is readable by other users (mode {:o}); fix with: chmod 600 {}",
                    key_path.display(),
                    mode,
                    key_path.display()
                );
            }
            let key_pem = fs::read_to_string(&key_path)?;
            let cert_pem = fs::read_to_string(&cert_path)?;
            let key = KeyPair::from_pem(&key_pem).context("parse CA key")?;
            let params = CertificateParams::from_ca_cert_pem(&cert_pem).context("parse CA cert")?;
            // Re-signing with the same key and params yields an issuer that
            // signs leaves accepted under the stored certificate (same
            // subject and key).
            let cert = params.self_signed(&key)?;
            (cert, key, cert_pem)
        } else {
            let key = KeyPair::generate()?;
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            let user = std::env::var("USER").unwrap_or_else(|_| "local".into());
            dn.push(DnType::CommonName, format!("agent-door local CA ({user})"));
            dn.push(
                DnType::OrganizationName,
                "agent-door (local only, do not trust system-wide)",
            );
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let now = chrono::Utc::now();
            use chrono::Datelike;
            params.not_before = date_time_ymd(now.year() - 1, 1, 1);
            params.not_after = date_time_ymd(now.year() + 2, now.month() as u8, 1);
            let cert = params.self_signed(&key)?;
            let cert_pem = cert.pem();
            write_file(&key_path, key.serialize_pem().as_bytes(), 0o600)?;
            write_file(&cert_path, cert_pem.as_bytes(), 0o644)?;
            (cert, key, cert_pem)
        };

        // Bundle = our CA + the system roots, for tools that replace (not
        // extend) their trust store via SSL_CERT_FILE / CURL_CA_BUNDLE.
        let mut bundle = cert_pem.clone();
        if let Ok(sys) = fs::read_to_string("/etc/ssl/cert.pem") {
            bundle.push('\n');
            bundle.push_str(&sys);
        }
        write_file(&bundle_path, bundle.as_bytes(), 0o644)?;

        let cert_der = pem_to_der(&cert_pem)?;
        Ok(Ca {
            cert,
            key,
            cert_der,
            cache: Mutex::new(HashMap::new()),
            cert_path,
            bundle_path,
        })
    }

    /// SHA-256 fingerprint of the CA certificate (as shown by Keychain Access).
    pub fn fingerprint(&self) -> String {
        let d = Sha256::digest(self.cert_der.as_ref());
        d.iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// TLS server config presenting a leaf certificate for `host`.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if let Some(c) = self.cache.lock().unwrap().get(&host) {
            return Ok(c.clone());
        }
        let leaf_key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.clone()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.clone());
        params.distinguished_name = dn;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        let now = chrono::Utc::now();
        let before = now - chrono::Duration::days(2);
        let after = now + chrono::Duration::days(60);
        use chrono::Datelike;
        params.not_before = date_time_ymd(before.year(), before.month() as u8, before.day() as u8);
        params.not_after = date_time_ymd(after.year(), after.month() as u8, after.day() as u8);
        let leaf = params.signed_by(&leaf_key, &self.cert, &self.key)?;

        let chain = vec![leaf.der().clone(), self.cert_der.clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        // HTTP/1.1 only: every relevant client supports it and it keeps the
        // interception path simple.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        let mut cache = self.cache.lock().unwrap();
        if cache.len() > 2000 {
            cache.clear();
        }
        cache.insert(host, cfg.clone());
        Ok(cfg)
    }
}

pub fn pem_to_der(pem: &str) -> Result<CertificateDer<'static>> {
    let mut rd = std::io::BufReader::new(pem.as_bytes());
    rustls_pemfile::certs(&mut rd)
        .next()
        .context("no certificate in PEM")?
        .context("bad PEM")
}

/// Instructions printed instead of touching any keychain.
pub fn trust_instructions(ca: &Ca) -> String {
    format!(
        "CA certificate: {cert}\nSHA-256: {fp}\n\n\
agent-door never installs this CA anywhere. Per-process opt-in is the default:\n  \
agent-door run -- <command>        (sets HTTPS_PROXY + NODE_EXTRA_CA_CERTS for that command only)\n\n\
If you really want other apps to trust it, add it to your *login* keychain yourself\n\
(not System), and remove it when done:\n  \
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db {cert}\n  \
security delete-certificate -Z <SHA-1> ~/Library/Keychains/login.keychain-db\n",
        cert = ca.cert_path.display(),
        fp = ca.fingerprint()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_key_with_0600_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(dir.path()).unwrap();
        let fp = ca.fingerprint();
        let mode = fs::metadata(dir.path().join("ca-key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        ca.server_config("example.com").unwrap();
        ca.server_config("127.0.0.1").unwrap();
        let again = Ca::load_or_create(dir.path()).unwrap();
        assert_eq!(fp, again.fingerprint());
    }

    #[test]
    fn refuses_world_readable_key() {
        let dir = tempfile::tempdir().unwrap();
        Ca::load_or_create(dir.path()).unwrap();
        fs::set_permissions(
            dir.path().join("ca-key.pem"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(Ca::load_or_create(dir.path()).is_err());
    }
}
