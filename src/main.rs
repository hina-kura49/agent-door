use anyhow::{Context, Result, bail};
use bansho::{audit, ca, proxy, report};
use clap::{Parser, Subcommand};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

const DEFAULT_PORT: u16 = 8877;

#[derive(Parser)]
#[command(
    name = "bansho",
    version,
    about = "Detect-only firewall for AI agents on macOS (phase 1: logs, never blocks)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the local CA (if missing) and show how to opt in.
    Init,
    /// Run the proxy in the foreground on 127.0.0.1.
    Serve {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Show a macOS notification for high-severity findings.
        #[arg(long)]
        notify: bool,
        /// Tunnel this host without inspection (repeatable).
        #[arg(long = "no-mitm", value_name = "HOST")]
        no_mitm: Vec<String>,
    },
    /// Run one command with its traffic routed through bansho.
    ///
    /// Only the child process gets HTTPS_PROXY / NODE_EXTRA_CA_CERTS; your
    /// shell and other apps are untouched. Uses a running `bansho serve` on
    /// --port if there is one, otherwise starts a private proxy for the
    /// lifetime of the command.
    Run {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[arg(long)]
        notify: bool,
        /// Session label shown in the log (default: command name + random).
        #[arg(long)]
        label: Option<String>,
        /// Print findings to stderr while the command runs.
        #[arg(long)]
        echo: bool,
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Print `export` lines for a shell that should use a running `bansho serve`.
    Env {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[arg(long)]
        label: Option<String>,
    },
    /// Show recent findings.
    Tail {
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
        /// Keep watching for new findings.
        #[arg(short, long)]
        follow: bool,
        /// Minimum severity: info, low, medium, high.
        #[arg(long, default_value = "low")]
        min: String,
        #[arg(long)]
        session: Option<String>,
    },
    /// Summarise findings.
    Report {
        /// Period, e.g. 30m, 24h, 7d, or "all".
        #[arg(long, default_value = "24h")]
        since: String,
    },
    /// Check the audit log's hash chain.
    Verify,
    /// Show the CA certificate path, fingerprint and manual trust steps.
    Ca,
}

fn data_dir() -> PathBuf {
    ca::data_dir()
}

fn audit_path() -> PathBuf {
    data_dir().join("audit.jsonl")
}

fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none() && unsafe { libc::isatty(1) } == 1
}

fn random_suffix() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        ^ std::process::id().rotate_left(13);
    format!("{:04x}", n & 0xffff)
}

fn clean_label(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .take(48)
        .collect()
}

fn proxy_url(port: u16, label: &str) -> String {
    format!("http://{label}:x@127.0.0.1:{port}")
}

/// Is a bansho proxy answering on this port?
fn bansho_listening(port: u16) -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
    if s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf.contains("bansho is running")
}

fn child_env(port: u16, label: &str, ca: &ca::Ca) -> Vec<(String, String)> {
    let url = proxy_url(port, label);
    let ca_pem = ca.cert_path.display().to_string();
    let bundle = ca.bundle_path.display().to_string();
    vec![
        ("HTTPS_PROXY".into(), url.clone()),
        ("https_proxy".into(), url.clone()),
        ("HTTP_PROXY".into(), url.clone()),
        ("http_proxy".into(), url),
        ("NO_PROXY".into(), "localhost,127.0.0.1,::1".into()),
        ("no_proxy".into(), "localhost,127.0.0.1,::1".into()),
        // Node (Claude Code and most JS agents): adds to the built-in roots.
        ("NODE_EXTRA_CA_CERTS".into(), ca_pem),
        // Tools that replace their trust store: our CA + system roots.
        ("SSL_CERT_FILE".into(), bundle.clone()),
        ("CURL_CA_BUNDLE".into(), bundle.clone()),
        ("REQUESTS_CA_BUNDLE".into(), bundle.clone()),
        ("GIT_SSL_CAINFO".into(), bundle),
        ("BANSHO_SESSION".into(), label.into()),
    ]
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init | Cmd::Ca => {
            let ca = ca::Ca::load_or_create(&data_dir())?;
            println!("Data directory: {}", data_dir().display());
            print!("{}", ca::trust_instructions(&ca));
            println!(
                "\nTry it:\n  bansho run -- curl -s https://example.com -o /dev/null\n  bansho tail"
            );
        }
        Cmd::Serve {
            port,
            notify,
            no_mitm,
        } => {
            let mut cfg = proxy::Config::new(([127, 0, 0, 1], port).into(), data_dir());
            cfg.notify = notify;
            cfg.no_mitm = no_mitm;
            cfg.echo = true;
            let running = proxy::start(cfg).await?;
            eprintln!(
                "bansho {} listening on {} (detect-only: traffic is logged, never blocked)\n\
                 audit log: {}\n\
                 opt a command in:  bansho run -- <command>\n\
                 opt a shell in:    eval \"$(bansho env)\"   (undo: open a new shell)\n",
                env!("CARGO_PKG_VERSION"),
                running.addr,
                running.state.audit.path.display()
            );
            tokio::select! {
                _ = running.task => {}
                _ = tokio::signal::ctrl_c() => eprintln!("\nbansho: stopped"),
            }
        }
        Cmd::Run {
            port,
            notify,
            label,
            echo,
            command,
        } => {
            let label = clean_label(&label.unwrap_or_else(|| {
                let base = command[0].rsplit('/').next().unwrap_or("cmd").to_string();
                format!("{base}-{}", random_suffix())
            }));
            let dir = data_dir();
            let ca = ca::Ca::load_or_create(&dir)?;
            let before = audit::read_all(&audit_path()).map(|v| v.len()).unwrap_or(0);

            let (port, _running) = if bansho_listening(port) {
                (port, None)
            } else {
                let mut cfg = proxy::Config::new(([127, 0, 0, 1], 0).into(), dir.clone());
                cfg.notify = notify;
                cfg.echo = echo;
                let r = proxy::start(cfg).await?;
                (r.addr.port(), Some(r))
            };
            if std::env::var_os("NODE_EXTRA_CA_CERTS").is_some() {
                eprintln!(
                    "bansho: note: NODE_EXTRA_CA_CERTS was set; it is replaced for this command"
                );
            }
            eprintln!("bansho: session {label} via 127.0.0.1:{port} (detect-only)");
            let mut child = tokio::process::Command::new(&command[0])
                .args(&command[1..])
                .envs(child_env(port, &label, &ca))
                .spawn()
                .with_context(|| format!("start {}", command[0]))?;
            // Ctrl-C reaches the child through the terminal; we just wait.
            let status = loop {
                tokio::select! {
                    s = child.wait() => break s?,
                    _ = tokio::signal::ctrl_c() => continue,
                }
            };
            // Let in-flight background scans finish writing.
            tokio::time::sleep(Duration::from_millis(400)).await;
            let recs = audit::read_all(&audit_path()).unwrap_or_default();
            let mine: Vec<_> = recs
                .iter()
                .skip(before)
                .filter(|r| r["event"] == "finding" && r["session"] == label.as_str())
                .collect();
            let high = mine.iter().filter(|r| r["severity"] == "high").count();
            eprintln!(
                "bansho: {} finding event(s) in session {label} ({high} high). Details: bansho tail --session {label}",
                mine.len()
            );
            std::process::exit(status.code().unwrap_or(1));
        }
        Cmd::Env { port, label } => {
            let ca = ca::Ca::load_or_create(&data_dir())?;
            let label = clean_label(&label.unwrap_or_else(|| format!("shell-{}", random_suffix())));
            if !bansho_listening(port) {
                eprintln!(
                    "bansho: warning: nothing answering on 127.0.0.1:{port}; start `bansho serve` first"
                );
            }
            for (k, v) in child_env(port, &label, &ca) {
                println!("export {k}='{v}'");
            }
        }
        Cmd::Tail {
            lines,
            follow,
            min,
            session,
        } => {
            let min = bansho::detect::Severity::parse(&min)
                .context("--min must be info|low|medium|high")?;
            let color = use_color();
            let keep = |r: &serde_json::Value| -> bool {
                if r["event"] != "finding" {
                    return false;
                }
                let sev = bansho::detect::Severity::parse(r["severity"].as_str().unwrap_or("info"))
                    .unwrap_or(bansho::detect::Severity::Info);
                sev >= min && session.as_ref().is_none_or(|s| r["session"] == s.as_str())
            };
            let path = audit_path();
            let recs = audit::read_all(&path)?;
            let sel: Vec<_> = recs.iter().filter(|r| keep(r)).collect();
            for r in sel.iter().skip(sel.len().saturating_sub(lines)) {
                println!("{}", report::one_line(r, color));
            }
            if follow {
                let mut pos = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let mut carry = String::new();
                loop {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let Ok(mut f) = std::fs::File::open(&path) else {
                        continue;
                    };
                    let len = f.metadata()?.len();
                    if len < pos {
                        pos = 0;
                    }
                    if len == pos {
                        continue;
                    }
                    f.seek(SeekFrom::Start(pos))?;
                    let mut buf = String::new();
                    f.read_to_string(&mut buf)?;
                    pos = len;
                    carry.push_str(&buf);
                    while let Some(i) = carry.find('\n') {
                        let line: String = carry.drain(..=i).collect();
                        if let Ok(r) = serde_json::from_str::<serde_json::Value>(line.trim())
                            && keep(&r)
                        {
                            println!("{}", report::one_line(&r, color));
                        }
                    }
                }
            }
        }
        Cmd::Report { since } => {
            let recs = audit::read_all(&audit_path())?;
            let cutoff = parse_since(&since)?;
            let sel: Vec<_> = recs
                .into_iter()
                .filter(|r| match cutoff {
                    None => true,
                    Some(c) => r["ts"]
                        .as_str()
                        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                        .is_some_and(|t| t >= c),
                })
                .collect();
            print!("{}", report::summary(&sel, use_color()));
            let v = audit::verify(&audit_path())?;
            match v.broken_at {
                None => println!("\nAudit chain: OK ({} records)", v.records),
                Some((line, why)) => println!("\nAudit chain: BROKEN at line {line}: {why}"),
            }
        }
        Cmd::Verify => {
            let v = audit::verify(&audit_path())?;
            match v.broken_at {
                None => println!(
                    "OK: {} records, hash chain intact ({})",
                    v.records,
                    audit_path().display()
                ),
                Some((line, why)) => {
                    println!("BROKEN at line {line}: {why}");
                    std::process::exit(2);
                }
            }
        }
    }
    Ok(())
}

fn parse_since(s: &str) -> Result<Option<chrono::DateTime<chrono::FixedOffset>>> {
    if s == "all" {
        return Ok(None);
    }
    let (num, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = num.parse().with_context(|| format!("bad --since {s}"))?;
    let d = match unit {
        "m" => chrono::Duration::minutes(n),
        "h" => chrono::Duration::hours(n),
        "d" => chrono::Duration::days(n),
        _ => bail!("--since unit must be m, h or d"),
    };
    Ok(Some((chrono::Utc::now() - d).fixed_offset()))
}
