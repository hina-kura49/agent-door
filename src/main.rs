use agent_door::{ask, audit, ca, checkup, connect, lifeline, mcp, proxy, report};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

const DEFAULT_PORT: u16 = 8877;

#[derive(Parser)]
#[command(
    name = "agent-door",
    version,
    about = "Local firewall for AI agents on macOS: logs what they send and pull in, and with --ask holds risky traffic until you decide"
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
        /// Ask mode: hold risky traffic (secrets, injections, big uploads to
        /// new hosts) and ask in a dialog: Block / Allow this session / Always allow.
        #[arg(long)]
        ask: bool,
        /// Seconds to wait for an answer before blocking.
        #[arg(long, default_value_t = 60)]
        ask_timeout: u64,
    },
    /// Run one command with its traffic routed through agent-door.
    ///
    /// Only the child process gets HTTPS_PROXY / NODE_EXTRA_CA_CERTS; your
    /// shell and other apps are untouched. Uses a running `agent-door serve` on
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
        /// Ask mode: hold risky traffic (secrets, injections, big uploads to
        /// new hosts) and ask in a dialog: Block / Allow this session / Always allow.
        #[arg(long)]
        ask: bool,
        /// Seconds to wait for an answer before blocking.
        #[arg(long, default_value_t = 60)]
        ask_timeout: u64,
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Wrap a local (stdio) MCP server: check tool calls, tool results and
    /// tool descriptions. Use it in your agent's MCP config, e.g.
    /// `claude mcp add github -- agent-door mcp --name github -- npx -y @modelcontextprotocol/server-github`
    Mcp {
        /// Server name for the log and dialogs (default: command name).
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[arg(long)]
        notify: bool,
        /// Print findings to stderr (never stdout, the MCP channel). Most
        /// agents put a server's stderr into their MCP log.
        #[arg(long)]
        echo: bool,
        /// Ask mode: hold risky traffic (secrets, injections, big uploads to
        /// new hosts) and ask in a dialog: Block / Allow this session / Always allow.
        #[arg(long)]
        ask: bool,
        /// Seconds to wait for an answer before blocking.
        #[arg(long, default_value_t = 60)]
        ask_timeout: u64,
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Check-up of the AI agents on this Mac: MCP servers, permissions,
    /// hooks, instruction files and skills. Reads files only; nothing is run
    /// or sent anywhere.
    Scan {
        /// Project folder to check as well (default: current folder).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// List the "Always allow" rules (or remove them all with --clear).
    Rules {
        #[arg(long)]
        clear: bool,
    },
    /// Print `export` lines for a shell that should use a running `agent-door serve`.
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
    /// Show the CA certificate path and fingerprint; with --trust, trust it in
    /// your login keychain (macOS asks for your password), --untrust undoes it.
    Ca {
        /// Trust the CA in the login keychain (SSL only). Prints JSON.
        #[arg(long, conflicts_with = "untrust")]
        trust: bool,
        /// Stop trusting it and remove it from the login keychain. Prints JSON.
        #[arg(long)]
        untrust: bool,
        /// Print the state as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Make `claude` typed in Terminal go through agent-door: adds a small,
    /// marked block to ~/.zshrc (a copy of the file is saved first; nothing
    /// else is changed). Prints JSON.
    Connect {
        /// agent-door command to use (default: the app's copy, else this one).
        #[arg(long, hide = true)]
        cli: Option<PathBuf>,
    },
    /// Undo `connect`: remove only agent-door's block (a copy is saved first). Prints JSON.
    Disconnect,
    /// The state of the setup as JSON: app, CA, protection, Claude Code, connection.
    Doctor,
    /// Fix one check-up finding that has a `target` in `scan --json` (wrap an
    /// MCP server in `agent-door mcp`, or remove a risky setting). A copy of
    /// the file is saved first. Prints JSON.
    Fix {
        /// The JSON file (`target.file`).
        #[arg(long)]
        file: PathBuf,
        /// The JSON pointer (`target.pointer`).
        #[arg(long)]
        pointer: String,
        /// Put the value back as it was before the fix.
        #[arg(long)]
        undo: bool,
    },
    /// Push guard: find AI signatures (Co-Authored-By trailers, "Generated
    /// with" lines, agent branches, committed agent files) before a git push
    /// publishes them, and ask first. Formerly ccblind.
    Guard {
        #[command(subcommand)]
        cmd: agent_door::guard::cli::GuardCmd,
    },
}

fn data_dir() -> PathBuf {
    ca::data_dir()
}

fn audit_path() -> PathBuf {
    data_dir().join("audit.jsonl")
}

fn asker(ask: bool, timeout: u64) -> Option<std::sync::Arc<dyn ask::Asker>> {
    ask.then(|| ask::default_asker(Duration::from_secs(timeout)))
}

/// Proxy port to use: a running `agent-door serve` on `port`, else a private
/// proxy started in this process (kept alive by the returned handle).
async fn ensure_proxy(
    port: u16,
    ask: bool,
    ask_timeout: u64,
    notify: bool,
    echo: bool,
) -> Result<(u16, Option<proxy::Running>, bool)> {
    if let Some(mode) = door_listening(port) {
        if ask && mode != "ask" {
            eprintln!(
                "agent-door: note: the running `agent-door serve` on {port} is in {mode} mode; restart it with --ask to hold traffic"
            );
        }
        return Ok((port, None, mode == "ask"));
    }
    let mut cfg = proxy::Config::new(([127, 0, 0, 1], 0).into(), data_dir());
    cfg.notify = notify;
    cfg.echo = echo;
    cfg.asker = asker(ask, ask_timeout);
    let r = proxy::start(cfg).await?;
    Ok((r.addr.port(), Some(r), ask))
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

/// Is a agent-door proxy answering on this port? Returns its mode.
fn door_listening(port: u16) -> Option<String> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
    s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    if !buf.contains("agent-door is running") && !buf.contains("bansho is running") {
        return None;
    }
    Some(
        if buf.contains("mode=ask") {
            "ask"
        } else {
            "detect"
        }
        .to_string(),
    )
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
        // Node 24+ fetch() ignores HTTPS_PROXY unless this is set (Gemini
        // CLI and other agents built on plain fetch).
        ("NODE_USE_ENV_PROXY".into(), "1".into()),
        // Codex CLI's own setting for an extra CA bundle.
        ("CODEX_CA_CERTIFICATE".into(), bundle.clone()),
        // Tools that replace their trust store: our CA + system roots.
        ("SSL_CERT_FILE".into(), bundle.clone()),
        ("CURL_CA_BUNDLE".into(), bundle.clone()),
        ("REQUESTS_CA_BUNDLE".into(), bundle.clone()),
        ("GIT_SSL_CAINFO".into(), bundle),
        ("AGENT_DOOR_SESSION".into(), label.into()),
    ]
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // The guard runs inside git hooks: keep it synchronous and quick to start.
    if let Cmd::Guard { cmd } = cli.cmd {
        std::process::exit(agent_door::guard::cli::run(cmd));
    }
    tokio::runtime::Runtime::new()?.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Guard { .. } => unreachable!(),
        Cmd::Connect { cli } => {
            let Some(rc) = connect::current_rc() else {
                println!("{}", serde_json::json!({"ok": false, "error": "shell"}));
                std::process::exit(1);
            };
            let cli = cli.unwrap_or_else(connect::default_cli);
            let v = connect::connect(&rc, &cli);
            println!("{v}");
            if v["ok"] != true {
                std::process::exit(1);
            }
        }
        Cmd::Disconnect => {
            let Some(rc) = connect::current_rc() else {
                println!("{}", serde_json::json!({"ok": false, "error": "shell"}));
                std::process::exit(1);
            };
            let v = connect::disconnect(&rc);
            println!("{v}");
            if v["ok"] != true {
                std::process::exit(1);
            }
        }
        Cmd::Fix {
            file,
            pointer,
            undo,
        } => {
            let v = if undo {
                agent_door::fix::undo(&file, &pointer, &data_dir())
            } else {
                agent_door::fix::fix(&file, &pointer, &connect::default_cli(), &data_dir())
            };
            println!("{v}");
            if v["ok"] != true {
                std::process::exit(1);
            }
        }
        Cmd::Doctor => {
            let home = dirs::home_dir().context("no home directory")?;
            let rc = connect::current_rc();
            let v = connect::doctor(
                &home,
                rc.as_deref(),
                &connect::default_cli(),
                door_listening(DEFAULT_PORT),
            );
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Cmd::Ca {
            trust,
            untrust,
            json,
        } if trust || untrust || json => {
            let home = dirs::home_dir().context("no home directory")?;
            let ca = ca::Ca::load_or_create(&data_dir())?;
            let v = if trust {
                agent_door::keychain::trust(&ca.cert_path, &home)
            } else if untrust {
                agent_door::keychain::untrust(&ca.cert_path, &home)
            } else {
                serde_json::json!({
                    "ok": true,
                    "cert": ca.cert_path,
                    "sha256": ca.fingerprint(),
                    "trusted": agent_door::keychain::is_trusted(&ca.cert_path),
                })
            };
            println!("{v}");
            if v["ok"] != true {
                std::process::exit(1);
            }
        }
        Cmd::Init | Cmd::Ca { .. } => {
            let ca = ca::Ca::load_or_create(&data_dir())?;
            println!("Data directory: {}", data_dir().display());
            print!("{}", ca::trust_instructions(&ca));
            println!(
                "\nTry it:\n  agent-door run -- curl -s https://example.com -o /dev/null\n  agent-door tail"
            );
        }
        Cmd::Serve {
            port,
            notify,
            no_mitm,
            ask,
            ask_timeout,
        } => {
            if lifeline::requested() {
                lifeline::exit_with_parent();
            }
            let mut cfg = proxy::Config::new(([127, 0, 0, 1], port).into(), data_dir());
            cfg.notify = notify;
            cfg.no_mitm = no_mitm;
            cfg.echo = true;
            cfg.asker = asker(ask, ask_timeout);
            let running = proxy::start(cfg).await?;
            let mode = if ask {
                "ask mode: risky traffic is held until you answer"
            } else {
                "detect-only: traffic is logged, never blocked"
            };
            eprintln!(
                "agent-door {} listening on {} ({mode})\n\
                 audit log: {}\n\
                 opt a command in:  agent-door run -- <command>\n\
                 opt a shell in:    eval \"$(agent-door env)\"   (undo: open a new shell)\n",
                env!("CARGO_PKG_VERSION"),
                running.addr,
                running.state.rec.audit.path.display()
            );
            tokio::select! {
                _ = running.task => {}
                _ = tokio::signal::ctrl_c() => eprintln!("\nagent-door: stopped"),
            }
        }
        Cmd::Run {
            port,
            notify,
            label,
            echo,
            ask,
            ask_timeout,
            command,
        } => {
            let label = clean_label(&label.unwrap_or_else(|| {
                let base = command[0].rsplit('/').next().unwrap_or("cmd").to_string();
                format!("{base}-{}", random_suffix())
            }));
            let dir = data_dir();
            let ca = ca::Ca::load_or_create(&dir)?;
            let before = audit::read_all(&audit_path()).map(|v| v.len()).unwrap_or(0);

            let (port, _running, held) = ensure_proxy(port, ask, ask_timeout, notify, echo).await?;
            if std::env::var_os("NODE_EXTRA_CA_CERTS").is_some() {
                eprintln!(
                    "agent-door: note: NODE_EXTRA_CA_CERTS was set; it is replaced for this command"
                );
            }
            eprintln!(
                "agent-door: session {label} via 127.0.0.1:{port} ({})",
                if held { "ask mode" } else { "detect-only" }
            );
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
                "agent-door: {} finding event(s) in session {label} ({high} high). Details: agent-door tail --session {label}",
                mine.len()
            );
            std::process::exit(status.code().unwrap_or(1));
        }
        Cmd::Env { port, label } => {
            let ca = ca::Ca::load_or_create(&data_dir())?;
            let label = clean_label(&label.unwrap_or_else(|| format!("shell-{}", random_suffix())));
            if door_listening(port).is_none() {
                eprintln!(
                    "agent-door: warning: nothing answering on 127.0.0.1:{port}; start `agent-door serve` first"
                );
            }
            for (k, v) in child_env(port, &label, &ca) {
                println!("export {k}='{v}'");
            }
        }
        Cmd::Mcp {
            name,
            port,
            notify,
            echo,
            ask,
            ask_timeout,
            command,
        } => {
            // stdout is the MCP channel: only stderr for messages.
            let label = clean_label(
                &name.unwrap_or_else(|| command[0].rsplit('/').next().unwrap_or("mcp").to_string()),
            );
            let dir = data_dir();
            let ca = ca::Ca::load_or_create(&dir)?;
            let (port, _running, _) = ensure_proxy(port, ask, ask_timeout, notify, echo).await?;
            let code = mcp::run(mcp::McpConfig {
                env: child_env(port, &format!("mcp-{label}"), &ca),
                label,
                command,
                data_dir: dir,
                asker: asker(ask, ask_timeout),
                notify,
                echo,
            })
            .await?;
            std::process::exit(code);
        }
        Cmd::Scan { dir, json } => {
            let home = dirs::home_dir().context("no home directory")?;
            let project = match dir {
                Some(d) => d,
                None => std::env::current_dir()?,
            };
            let r = checkup::run(&home, &project);
            let watching = door_listening(DEFAULT_PORT);
            if json {
                let mut v = serde_json::to_value(&r)?;
                v["proxy"] = serde_json::json!(watching);
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print_checkup(&r, watching.as_deref(), use_color());
            }
            if r.items
                .iter()
                .any(|i| i.severity >= agent_door::detect::Severity::High)
            {
                std::process::exit(2);
            }
        }
        Cmd::Rules { clear } => {
            let path = data_dir().join("allow.txt");
            if clear {
                if path.exists() {
                    std::fs::remove_file(&path)?;
                }
                println!("Removed all \"Always allow\" rules ({}).", path.display());
            } else {
                let rules = ask::load_rules(&path);
                if rules.is_empty() {
                    println!("No \"Always allow\" rules.");
                }
                let mut rules: Vec<_> = rules.into_iter().collect();
                rules.sort();
                for r in rules {
                    let mut it = r.splitn(3, '|');
                    let (det, hash, host) = (
                        it.next().unwrap_or(""),
                        it.next().unwrap_or(""),
                        it.next().unwrap_or(""),
                    );
                    let hash = if hash.is_empty() {
                        String::new()
                    } else {
                        format!(" #{hash}")
                    };
                    println!("{host:<32} {}{hash}", ask::label(det));
                }
                println!(
                    "\nFile: {} (edit it to remove single rules)",
                    path.display()
                );
            }
        }
        Cmd::Tail {
            lines,
            follow,
            min,
            session,
        } => {
            let min = agent_door::detect::Severity::parse(&min)
                .context("--min must be info|low|medium|high")?;
            let color = use_color();
            let keep = |r: &serde_json::Value| -> bool {
                let session_ok = session.as_ref().is_none_or(|s| r["session"] == s.as_str());
                if r["event"] == "decision" {
                    return session_ok;
                }
                if r["event"] != "finding" {
                    return false;
                }
                let sev =
                    agent_door::detect::Severity::parse(r["severity"].as_str().unwrap_or("info"))
                        .unwrap_or(agent_door::detect::Severity::Info);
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

fn print_checkup(r: &checkup::Report, watching: Option<&str>, color: bool) {
    use agent_door::detect::Severity;
    let ja = ask::is_japanese();
    let t = |j: &'static str, e: &'static str| if ja { j } else { e };
    let paint = |code: &str, s: &str| {
        if color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    };
    let high = r
        .items
        .iter()
        .filter(|i| i.severity == Severity::High)
        .count();
    let medium = r
        .items
        .iter()
        .filter(|i| i.severity == Severity::Medium)
        .count();
    let low = r.items.len() - high - medium;
    let (grade, code) = if high > 0 {
        (t("危険", "AT RISK"), "1;31")
    } else if medium > 0 {
        (t("注意", "CHECK"), "1;33")
    } else {
        (t("安全", "SAFE"), "1;32")
    };
    println!();
    println!(
        "  {}  {} {}/100  {}",
        paint("1", "agent-door scan"),
        t("保護スコア", "score"),
        paint(code, &r.score.to_string()),
        paint(code, grade)
    );
    let proxy = match watching {
        Some("ask") => paint("32", t("見張り中（尋ねるモード）", "on (ask mode)")),
        Some(_) => paint("33", t("見張り中（記録だけ）", "on (detect only)")),
        None => paint("31", t("止まっています", "off")),
    };
    println!("  {}: {proxy}", t("見張り", "Protection"));
    println!(
        "  {}: {} / {}",
        t(
            "見張っている MCP サーバー（手元で動くもの）",
            "Local MCP servers watched"
        ),
        r.watched_servers,
        r.mcp_servers
    );
    println!(
        "  {}: {} {} · {} {} · {} {}",
        t("見つかったもの", "Found"),
        paint("31", &high.to_string()),
        t("危険", "high"),
        paint("33", &medium.to_string()),
        t("注意", "medium"),
        low,
        t("参考", "low")
    );
    println!();
    for i in &r.items {
        let (tag, code) = match i.severity {
            Severity::High => (t("危険", "HIGH"), "1;31"),
            Severity::Medium => (t("注意", "MED "), "1;33"),
            Severity::Low | Severity::Info => (t("参考", "LOW "), "2"),
        };
        println!("  {} [{}] {}", paint(code, tag), i.agent, i.what);
        println!("       {}", paint("2", &i.place));
        println!("       → {}", i.fix);
    }
    if r.items.is_empty() {
        println!(
            "  {}",
            t("問題は見つかりませんでした。", "No problems found.")
        );
    }
    println!();
    println!(
        "  {}",
        paint(
            "2",
            &format!(
                "{} {} {}",
                r.checked.len(),
                t(
                    "個のファイルを読みました。MCP サーバーは起動せず、どこにも送っていません。",
                    "files read. No MCP server was started, nothing was sent anywhere."
                ),
                if watching.is_none() {
                    t(
                        "見張りを始めるには: agent-door serve --ask --notify",
                        "Start protection: agent-door serve --ask --notify",
                    )
                } else {
                    ""
                }
            )
        )
    );
}
