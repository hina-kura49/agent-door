//! The local intercepting proxy.
//!
//! Detect mode (default) never blocks or modifies traffic: requests are
//! forwarded as-is, responses stream back frame by frame, and all scanning
//! runs on copies in background tasks after the bytes have been passed on.
//!
//! Ask mode (`--ask`) scans a request before forwarding it, and a text
//! response from a non-LLM host before handing it to the agent. When a
//! finding needs a decision (see [`crate::ask::needs_ask`]) the message is
//! held until the user answers; a blocked message gets a 403 with an
//! explanation instead.

use crate::ask::{self, Asker, Gate, Question};
use crate::attrib::{self, Attribution};
use crate::audit::AuditLog;
use crate::ca::Ca;
use crate::detect::{Finding, Severity, short_hash};
use crate::record::{Event, Recorder};
use crate::scan;
use anyhow::{Context as _, Result};
use bytes::Bytes;
use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use http::header::{self, HeaderMap, HeaderValue};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, BodyStream, Empty, Full, StreamBody};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::CertificateDer;
use serde_json::json;
use std::collections::HashSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::net::{TcpListener, TcpStream};

type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Inbound bodies are copied for scanning up to this size; the rest still
/// streams through untouched.
const INBOUND_COPY_CAP: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub notify: bool,
    /// Hosts that are tunnelled without interception (e.g. pinned apps).
    pub no_mitm: Vec<String>,
    /// Extra roots trusted for upstream connections (tests, corporate CAs).
    pub upstream_roots: Vec<CertificateDer<'static>>,
    /// Echo findings to stderr as they happen.
    pub echo: bool,
    /// Ask mode: hold risky traffic and ask this asker. `None`: detect only.
    pub asker: Option<Arc<dyn Asker>>,
}

impl std::fmt::Debug for dyn Asker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Asker")
    }
}

impl Config {
    pub fn new(listen: SocketAddr, data_dir: PathBuf) -> Config {
        Config {
            listen,
            data_dir,
            notify: false,
            no_mitm: Vec::new(),
            upstream_roots: Vec::new(),
            echo: false,
            asker: None,
        }
    }
}

pub struct State {
    pub cfg: Config,
    pub ca: Ca,
    pub rec: Recorder,
    pub gate: Option<Gate>,
    client: Client<HttpsConnector<HttpConnector>, ProxyBody>,
    known_hosts: Mutex<HashSet<String>>,
    known_hosts_path: PathBuf,
}

/// Hosts treated as already known on first run, so the "new destination"
/// signal is about genuinely unusual places.
const SEED_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "claude.ai",
    "claude.com",
    "platform.claude.com",
    "statsig.anthropic.com",
    "mcp-proxy.anthropic.com",
    "api.openai.com",
    "chatgpt.com",
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "downloads.claude.ai",
    "storage.googleapis.com",
    "http-intake.logs.us5.datadoghq.com",
    "sentry.io",
];

pub struct Running {
    pub addr: SocketAddr,
    pub state: Arc<State>,
    pub task: tokio::task::JoinHandle<()>,
}

/// Bind and start serving in the background.
pub async fn start(cfg: Config) -> Result<Running> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca = Ca::load_or_create(&cfg.data_dir)?;
    let audit = AuditLog::open(&cfg.data_dir.join("audit.jsonl"))?;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for r in &cfg.upstream_roots {
        roots.add(r.clone()).context("add upstream root")?;
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new())
        .pool_idle_timeout(std::time::Duration::from_secs(60))
        .build(https);

    let known_hosts_path = cfg.data_dir.join("known_hosts.txt");
    let mut known: HashSet<String> = SEED_HOSTS.iter().map(|s| s.to_string()).collect();
    if let Ok(t) = std::fs::read_to_string(&known_hosts_path) {
        known.extend(
            t.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty()),
        );
    }

    let listener = TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("bind {}", cfg.listen))?;
    let addr = listener.local_addr()?;
    let rec = Recorder::new(audit, cfg.notify, cfg.echo);
    let gate = cfg.asker.clone().map(|a| Gate::new(a, &cfg.data_dir));
    let mode = if gate.is_some() { "ask" } else { "detect-only" };
    let state = Arc::new(State {
        cfg,
        ca,
        rec,
        gate,
        client,
        known_hosts: Mutex::new(known),
        known_hosts_path,
    });
    state.rec.audit.append(
        "proxy_start",
        json!({"listen": addr.to_string(), "ca_sha256": state.ca.fingerprint(), "version": env!("CARGO_PKG_VERSION"), "mode": mode}),
    )?;

    let st = state.clone();
    let task = tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("agent-door: accept error: {e}");
                    continue;
                }
            };
            if !peer.ip().is_loopback() {
                continue; // never serve anything but this machine
            }
            let st = st.clone();
            tokio::spawn(async move { handle_client(st, stream, peer).await });
        }
    });
    Ok(Running { addr, state, task })
}

/// Per-client-connection context.
#[derive(Clone)]
struct Conn {
    state: Arc<State>,
    attrib: Shared<BoxFuture<'static, Attribution>>,
    session: Arc<Mutex<Option<String>>>,
}

async fn handle_client(state: Arc<State>, stream: TcpStream, peer: SocketAddr) {
    let _ = stream.set_nodelay(true);
    // Resolve the owning process right away, while the socket still exists.
    let port = peer.port();
    let attrib = tokio::task::spawn_blocking(move || attrib::resolve(port))
        .map(|r| r.unwrap_or_default())
        .boxed()
        .shared();
    let conn = Conn {
        state,
        attrib,
        session: Arc::new(Mutex::new(None)),
    };
    let svc = service_fn(move |req| outer(req, conn.clone()));
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades()
        .await;
}

fn full(b: impl Into<Bytes>) -> ProxyBody {
    Full::new(b.into())
        .map_err(|never: Infallible| match never {})
        .boxed()
}

fn empty() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never: Infallible| match never {})
        .boxed()
}

fn text_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    let mut r = Response::new(full(msg.to_string()));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// Session label from `Proxy-Authorization: Basic base64(label:anything)`.
fn session_label(h: &HeaderMap) -> Option<String> {
    use base64::Engine;
    let v = h.get(header::PROXY_AUTHORIZATION)?.to_str().ok()?;
    let b64 = v
        .strip_prefix("Basic ")
        .or_else(|| v.strip_prefix("basic "))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let s = String::from_utf8(raw).ok()?;
    let user = s.split(':').next()?;
    let clean: String = user
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .take(48)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        // [v6]:port
        let (h, p) = rest.split_once(']').unwrap_or((rest, ""));
        let port = p.trim_start_matches(':').parse().unwrap_or(default_port);
        return (h.to_string(), port);
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse().unwrap_or(default_port))
        }
        _ => (authority.to_string(), default_port),
    }
}

async fn outer(req: Request<Incoming>, conn: Conn) -> Result<Response<ProxyBody>, Infallible> {
    if let Some(l) = session_label(req.headers()) {
        *conn.session.lock().unwrap() = Some(l);
    }
    if req.method() == Method::CONNECT {
        let Some(authority) = req.uri().authority().map(|a| a.to_string()) else {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "CONNECT needs host:port",
            ));
        };
        let conn2 = conn.clone();
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(up) => tunnel(up, authority, conn2).await,
                Err(e) => eprintln!("agent-door: upgrade failed: {e}"),
            }
        });
        return Ok(Response::new(empty()));
    }
    // Absolute-form request for plain HTTP.
    if let (Some(scheme), Some(auth)) = (req.uri().scheme_str(), req.uri().authority()) {
        let (scheme, auth) = (scheme.to_string(), auth.to_string());
        return Ok(forward(req, conn, scheme, auth).await);
    }
    let mode = if conn.state.gate.is_some() {
        "ask"
    } else {
        "detect"
    };
    Ok(text_response(
        StatusCode::OK,
        &format!(
            "agent-door is running (AI agent proxy, mode={mode}). Use it as HTTPS_PROXY, e.g. `agent-door run -- <command>`.\n"
        ),
    ))
}

async fn tunnel(up: hyper::upgrade::Upgraded, authority: String, conn: Conn) {
    let (host, port) = split_host_port(&authority, 443);
    let state = conn.state.clone();
    let io = TokioIo::new(up);

    if state
        .cfg
        .no_mitm
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host))
    {
        if let Ok(mut upstream) = TcpStream::connect((host.as_str(), port)).await {
            let mut io = io;
            let _ = tokio::io::copy_bidirectional(&mut io, &mut upstream).await;
        }
        return;
    }

    let authority_out = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    if port == 80 {
        // Plain HTTP inside a tunnel (e.g. ws:// via CONNECT).
        let c = conn.clone();
        let svc = service_fn(move |req| {
            let (c, a) = (c.clone(), authority_out.clone());
            async move { Ok::<_, Infallible>(forward(req, c, "http".into(), a).await) }
        });
        let _ = http1::Builder::new()
            .serve_connection(io.into_inner(), svc)
            .with_upgrades()
            .await;
        return;
    }

    let cfg = match state.ca.server_config(&host) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agent-door: cannot mint certificate for {host}: {e}");
            return;
        }
    };
    let tls = match tokio_rustls::TlsAcceptor::from(cfg).accept(io).await {
        Ok(t) => t,
        Err(e) => {
            // Usually: the client does not trust our CA (not opted in, or
            // certificate pinning). Record once per host.
            let f = Finding {
                detector: "proxy.tls_intercept_failed".into(),
                severity: Severity::Info,
                preview: format!("{host}: {}", e.to_string().chars().take(120).collect::<String>()),
                sha256: short_hash(&host),
                location: String::new(),
                reasons: vec!["client rejected the agent-door certificate; traffic to this host was not inspected".into()],
                score: None,
            };
            let meta = Meta {
                host: host.clone(),
                method: "CONNECT".into(),
                path: String::new(),
                status: None,
            };
            let ev = event(&conn, "outbound", &meta).await;
            state.rec.findings(&ev, vec![f], false);
            return;
        }
    };
    let c = conn.clone();
    let svc = service_fn(move |req| {
        let (c, a) = (c.clone(), authority_out.clone());
        async move { Ok::<_, Infallible>(forward(req, c, "https".into(), a).await) }
    });
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(tls), svc)
        .with_upgrades()
        .await;
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn strip_hop_by_hop(h: &mut HeaderMap, keep_upgrade: bool) {
    // Headers named in `Connection:` are hop-by-hop too.
    let named: Vec<String> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(|s| s.trim().to_ascii_lowercase()))
        .collect();
    for n in HOP_BY_HOP.iter().map(|s| s.to_string()).chain(named) {
        if keep_upgrade && (n == "connection" || n == "upgrade") {
            continue;
        }
        h.remove(n.as_str());
    }
}

/// The client's own credentials: expected in its requests, never reported.
fn expected_credentials(h: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    for name in [
        "authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "anthropic-api-key",
        "openai-api-key",
    ] {
        for v in h.get_all(name) {
            if let Ok(s) = v.to_str() {
                let s = s.trim();
                let token = s.split_once(' ').map(|(_, t)| t.trim()).unwrap_or(s);
                out.push(token.to_string());
            }
        }
    }
    out
}

/// Path for the log: no query string, long token-like segments elided.
fn safe_path(path: &str) -> String {
    let p: String = path
        .split('/')
        .map(|seg| {
            if seg.len() >= 24
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.:=~%+".contains(c))
            {
                "…"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    p.chars().take(120).collect()
}

#[derive(Clone)]
struct Meta {
    host: String,
    method: String,
    path: String,
    status: Option<u16>,
}

async fn forward(
    mut req: Request<Incoming>,
    conn: Conn,
    scheme: String,
    authority: String,
) -> Response<ProxyBody> {
    let state = conn.state.clone();
    let is_upgrade = req.headers().contains_key(header::UPGRADE);
    let client_upgrade = is_upgrade.then(|| hyper::upgrade::on(&mut req));
    if let Some(l) = session_label(req.headers()) {
        *conn.session.lock().unwrap() = Some(l);
    }

    let (mut parts, body) = req.into_parts();
    let body = match body.collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                &format!("agent-door: reading request body failed: {e}"),
            );
        }
    };
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let uri: http::Uri = match format!("{scheme}://{authority}{pq}").parse() {
        Ok(u) => u,
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "agent-door: bad request URI"),
    };
    let (host, _) = split_host_port(&authority, 0);
    let expected = expected_credentials(&parts.headers);
    let meta = Meta {
        host: host.clone(),
        method: parts.method.to_string(),
        path: safe_path(uri.path()),
        status: None,
    };
    let content_type = header_str(&parts.headers, header::CONTENT_TYPE);
    let content_encoding = parts
        .headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    strip_hop_by_hop(&mut parts.headers, is_upgrade);
    parts.uri = uri;

    let out = Outgoing {
        meta: meta.clone(),
        path_and_query: pq.clone(),
        content_type: content_type.clone(),
        content_encoding,
        body: body.clone(),
        expected,
    };
    if state.gate.is_some() {
        // Ask mode: decide before anything leaves.
        let (findings, new_host) = outbound_findings(&out, &state).await;
        let ev = event(&conn, "outbound", &meta).await;
        let decision = ask_about(&conn, &ev, "http", &findings).await;
        let allowed = decision.as_ref().is_none_or(|d| d.allowed);
        if allowed && new_host {
            state.mark_host(&meta.host);
        }
        state.rec.findings(&ev, findings, decision.is_none());
        if let Some(d) = &decision {
            state.rec.decision(&ev, d);
            if !d.allowed {
                return blocked_response(&host, "outbound", &d.detectors, d.how);
            }
        }
    } else {
        // Detect mode: scan the copy in the background; forwarding does not wait.
        let conn = conn.clone();
        tokio::spawn(async move {
            let state = conn.state.clone();
            let (findings, new_host) = outbound_findings(&out, &state).await;
            if new_host {
                state.mark_host(&out.meta.host);
            }
            let ev = event(&conn, "outbound", &out.meta).await;
            state.rec.findings(&ev, findings, true);
        });
    }

    let up_req = Request::from_parts(parts, full(body));
    let mut resp = match state.client.request(up_req).await {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("agent-door: upstream error for {authority}: {e:?}");
            if state.cfg.echo {
                eprintln!("{msg}");
            }
            return text_response(StatusCode::BAD_GATEWAY, &msg);
        }
    };

    if resp.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(cu) = client_upgrade
    {
        let su = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            if let (Ok(c), Ok(s)) = (cu.await, su.await) {
                let (mut c, mut s) = (TokioIo::new(c), TokioIo::new(s));
                let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
            }
        });
        let (p, _) = resp.into_parts();
        return Response::from_parts(p, empty());
    }

    let (mut rparts, rbody) = resp.into_parts();
    strip_hop_by_hop(&mut rparts.headers, false);
    let rct = header_str(&rparts.headers, header::CONTENT_TYPE);
    let renc = rparts
        .headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let inspect =
        meta.method != "HEAD" && !scan::is_llm_host(&host) && scan::inbound_scannable(&rct);
    let mut meta = meta.clone();
    meta.status = Some(rparts.status.as_u16());

    if inspect && state.gate.is_some() && !rct.contains("event-stream") {
        // Ask mode: read the response (bounded) before the agent sees it.
        let mut rbody = rbody;
        let mut buf: Vec<u8> = Vec::new();
        let mut complete = false;
        while buf.len() <= INBOUND_COPY_CAP {
            match rbody.frame().await {
                Some(Ok(fr)) => {
                    if let Ok(d) = fr.into_data() {
                        buf.extend_from_slice(&d);
                    }
                }
                Some(Err(e)) => {
                    return text_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("agent-door: reading response from {host} failed: {e}"),
                    );
                }
                None => {
                    complete = true;
                    break;
                }
            }
        }
        if !complete {
            // Too large to hold: pass it on, scan the first part in the background.
            let prefix = Bytes::from(buf.clone());
            let conn2 = conn.clone();
            tokio::spawn(async move { analyze_inbound(conn2, meta, rct, renc, buf, true).await });
            let head = futures::stream::once(async move { Ok(Frame::data(prefix)) });
            let rest = BodyStream::new(rbody);
            use futures::StreamExt;
            return Response::from_parts(rparts, BodyExt::boxed(StreamBody::new(head.chain(rest))));
        }
        let host2 = host.clone();
        let (ct2, enc2, buf2) = (rct.clone(), renc.clone(), buf.clone());
        let findings = tokio::task::spawn_blocking(move || {
            scan::scan_inbound(&host2, &ct2, enc2.as_deref(), &buf2)
        })
        .await
        .unwrap_or_default();
        let ev = event(&conn, "inbound", &meta).await;
        let decision = ask_about(&conn, &ev, "http", &findings).await;
        state.rec.findings(&ev, findings, decision.is_none());
        if let Some(d) = &decision {
            state.rec.decision(&ev, d);
            if !d.allowed {
                return blocked_response(&host, "inbound", &d.detectors, d.how);
            }
        }
        return Response::from_parts(rparts, full(buf));
    }

    let body = if inspect {
        let conn = conn.clone();
        TeeBody::new(
            rbody,
            Box::new(move |buf, truncated| {
                tokio::spawn(async move {
                    analyze_inbound(conn, meta, rct, renc, buf, truncated).await
                });
            }),
        )
        .boxed()
    } else {
        rbody.boxed()
    };
    Response::from_parts(rparts, body)
}

/// A request about to leave, as needed for scanning.
struct Outgoing {
    meta: Meta,
    path_and_query: String,
    content_type: String,
    content_encoding: Option<String>,
    body: Bytes,
    expected: Vec<String>,
}

async fn event(conn: &Conn, direction: &'static str, meta: &Meta) -> Event {
    let session = conn.session.lock().unwrap().clone();
    let process = conn.attrib.clone().await;
    Event {
        direction,
        host: meta.host.clone(),
        method: meta.method.clone(),
        path: meta.path.clone(),
        status: meta.status,
        session,
        process,
    }
}

async fn ask_about(
    conn: &Conn,
    ev: &Event,
    channel: &'static str,
    findings: &[Finding],
) -> Option<ask::Decision> {
    let gate = conn.state.gate.as_ref()?;
    let q = Question {
        direction: ev.direction,
        host: ev.host.clone(),
        who: ev.who(),
        channel,
        findings: findings.to_vec(),
    };
    gate.decide(q, ev.session.as_deref()).await
}

/// What a blocked client gets instead of the real request/response.
fn blocked_response(
    host: &str,
    direction: &str,
    detectors: &[String],
    how: &str,
) -> Response<ProxyBody> {
    let what = detectors
        .iter()
        .map(|d| ask::label_en(d))
        .collect::<Vec<_>>()
        .join(", ");
    let why = match how {
        "timeout" => " (no answer in time)",
        "no_dialog" => " (no dialog could be shown)",
        "remembered_block" => " (blocked earlier in this session)",
        _ => "",
    };
    let msg = if direction == "outbound" {
        format!(
            "agent-door blocked this request to {host}: it contained {what}{why}. \
             If the value is part of the conversation, start a new conversation without it. \
             See `agent-door tail` for details."
        )
    } else {
        format!(
            "agent-door withheld this response from {host}: {what}{why}. \
             The content looked like instructions aimed at an AI agent, so it was not passed on. \
             See `agent-door tail` for details."
        )
    };
    let mut r = if scan::is_llm_host(host) {
        // LLM clients show API error messages to the user.
        let body = json!({"type": "error", "error": {"type": "permission_error", "message": msg}});
        let mut r = Response::new(full(body.to_string()));
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        r
    } else {
        text_response(StatusCode::FORBIDDEN, &msg)
    };
    *r.status_mut() = StatusCode::FORBIDDEN;
    r.headers_mut()
        .insert("x-agent-door", HeaderValue::from_static("blocked"));
    r
}

fn header_str(h: &HeaderMap, name: header::HeaderName) -> String {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

type Done = Box<dyn FnOnce(Vec<u8>, bool) + Send>;

/// Passes frames through immediately while keeping a bounded copy.
struct TeeBody {
    inner: Incoming,
    buf: Vec<u8>,
    truncated: bool,
    done: Mutex<Option<Done>>,
}

impl TeeBody {
    fn new(inner: Incoming, done: Done) -> TeeBody {
        TeeBody {
            inner,
            buf: Vec::new(),
            truncated: false,
            done: Mutex::new(Some(done)),
        }
    }
    fn finish(&mut self) {
        let d = self.done.lock().unwrap().take();
        if let Some(d) = d {
            d(std::mem::take(&mut self.buf), self.truncated);
        }
    }
}

impl Body for TeeBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    let room = INBOUND_COPY_CAP.saturating_sub(this.buf.len());
                    let take = room.min(d.len());
                    this.buf.extend_from_slice(&d[..take]);
                    if take < d.len() {
                        this.truncated = true;
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.finish();
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for TeeBody {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Scan an outgoing request. Returns the findings and whether the host is
/// new (not yet marked as known; the caller marks it once it is let through).
async fn outbound_findings(out: &Outgoing, state: &State) -> (Vec<Finding>, bool) {
    let host = out.meta.host.clone();
    let body2 = out.body.clone();
    let pq = out.path_and_query.clone();
    let ct = out.content_type.clone();
    let enc = out.content_encoding.clone();
    let expected = out.expected.clone();
    let mut findings = tokio::task::spawn_blocking(move || {
        let query = pq
            .split_once('?')
            .map(|(p, q)| format!("{p} {q}"))
            .or_else(|| Some(pq.clone()));
        scan::scan_outbound(&scan::Outbound {
            host: &host,
            query: query.as_deref(),
            content_type: &ct,
            content_encoding: enc.as_deref(),
            body: &body2,
            expected: &expected,
        })
    })
    .await
    .unwrap_or_default();

    let sends_data = !out.body.is_empty() || out.path_and_query.contains('?');
    let new_host = sends_data && !state.is_known(&out.meta.host);
    if new_host {
        let severity = if out.body.len() >= 4096 {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(Finding {
            detector: "egress.new_destination".into(),
            severity,
            preview: format!(
                "{} bytes to {} (first time seen)",
                out.body.len(),
                out.meta.host
            ),
            sha256: short_hash(&out.meta.host),
            location: String::new(),
            reasons: vec![],
            score: None,
        });
    }
    (findings, new_host)
}

async fn analyze_inbound(
    conn: Conn,
    meta: Meta,
    ct: String,
    enc: Option<String>,
    buf: Vec<u8>,
    truncated: bool,
) {
    if buf.is_empty() {
        return;
    }
    let host = meta.host.clone();
    let mut findings =
        tokio::task::spawn_blocking(move || scan::scan_inbound(&host, &ct, enc.as_deref(), &buf))
            .await
            .unwrap_or_default();
    if truncated {
        for f in &mut findings {
            f.reasons.push(format!(
                "only the first {} MiB were scanned",
                INBOUND_COPY_CAP / 1024 / 1024
            ));
        }
    }
    let ev = event(&conn, "inbound", &meta).await;
    conn.state.rec.findings(&ev, findings, true);
}

impl State {
    fn is_known(&self, host: &str) -> bool {
        self.known_hosts
            .lock()
            .unwrap()
            .contains(&host.to_ascii_lowercase())
    }

    /// Remember a host as known (returns true if it was new).
    fn mark_host(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        let mut k = self.known_hosts.lock().unwrap();
        if k.contains(&h) {
            return false;
        }
        k.insert(h.clone());
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.known_hosts_path)
        {
            let _ = writeln!(f, "{h}");
        }
        true
    }
}
