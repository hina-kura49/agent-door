//! Watch state, the push history and the ask-the-menu-bar protocol. All
//! files are plain JSON so the menu bar app can read and write them too.

use super::scan::Finding;
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// No answer within this many seconds means Cancel.
pub const ASK_TIMEOUT: f64 = 30.0;
/// The app counts as running if `app.alive` is fresher than this.
pub const ALIVE_WITHIN: Duration = Duration::from_secs(10);
/// events.jsonl is trimmed to the last N lines.
pub const EVENTS_KEEP: usize = 500;

pub fn state_path() -> PathBuf {
    super::data_dir().join("state.json")
}

pub fn events_path() -> PathBuf {
    super::data_dir().join("events.jsonl")
}

pub fn requests_dir() -> PathBuf {
    super::data_dir().join("requests")
}

pub fn alive_path() -> PathBuf {
    super::data_dir().join("app.alive")
}

/// Write atomically, so a reader never sees half a file.
pub fn write_json(path: &Path, v: &Value) -> std::io::Result<()> {
    if let Some(d) = path.parent() {
        fs::create_dir_all(d)?;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("f");
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let mut text = serde_json::to_string_pretty(v).unwrap_or_default();
    text.push('\n');
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

// --- state -------------------------------------------------------------------

pub fn load_state() -> Map<String, Value> {
    load_state_from(&state_path())
}

pub fn load_state_from(path: &Path) -> Map<String, Value> {
    fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

pub fn save_state(state: &Map<String, Value>) -> std::io::Result<()> {
    write_json(&state_path(), &Value::Object(state.clone()))
}

pub fn norm(repo: &Path) -> String {
    fs::canonicalize(repo)
        .unwrap_or_else(|_| repo.to_path_buf())
        .display()
        .to_string()
}

pub fn disabled_repos(state: &Map<String, Value>) -> Vec<String> {
    state
        .get("disabled_repos")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

pub fn globally_disabled(state: &Map<String, Value>) -> bool {
    state
        .get("disabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub fn is_watched(repo: &Path) -> bool {
    let state = load_state();
    if globally_disabled(&state) {
        return false;
    }
    let me = norm(repo);
    !disabled_repos(&state)
        .iter()
        .any(|r| norm(Path::new(r)) == me)
}

/// Turn watching on/off globally (`repo` = None) or for one repository.
pub fn set_watched(on: bool, repo: Option<&Path>) -> std::io::Result<()> {
    let mut state = load_state();
    match repo {
        None => {
            state.insert("disabled".into(), json!(!on));
        }
        Some(r) => {
            let me = norm(r);
            let mut list: Vec<String> = disabled_repos(&state)
                .into_iter()
                .filter(|x| norm(Path::new(x)) != me)
                .collect();
            if !on {
                list.push(me);
            }
            state.insert("disabled_repos".into(), json!(list));
        }
    }
    save_state(&state)
}

// --- events ------------------------------------------------------------------

pub fn now_iso() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

pub fn record_event(event: &Value) -> std::io::Result<()> {
    let p = events_path();
    if let Some(d) = p.parent() {
        fs::create_dir_all(d)?;
    }
    let mut f = fs::OpenOptions::new().create(true).append(true).open(&p)?;
    writeln!(f, "{}", serde_json::to_string(event).unwrap_or_default())?;
    drop(f);
    if let Ok(text) = fs::read_to_string(&p) {
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() > EVENTS_KEEP * 2 {
            let tmp = p.with_file_name(format!(".events.jsonl.{}.tmp", std::process::id()));
            let keep = lines[lines.len() - EVENTS_KEEP..].join("\n") + "\n";
            if fs::write(&tmp, keep).is_ok() {
                let _ = fs::rename(&tmp, &p);
            }
        }
    }
    Ok(())
}

pub fn read_events(limit: usize) -> Vec<Value> {
    let Ok(text) = fs::read_to_string(events_path()) else {
        return vec![];
    };
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(limit)..]
        .iter()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

// --- asking the menu bar app -------------------------------------------------

pub fn app_running() -> bool {
    fs::metadata(alive_path())
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < ALIVE_WITHIN)
}

fn random_id() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut out = String::new();
    for i in 0..2u8 {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(i);
        h.write_u32(std::process::id());
        h.write_u128(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out
}

/// Write a request and wait for the app's answer. Returns "push", "cancel"
/// or "timeout". The request is always removed afterwards, which is how the
/// app knows to close its panel.
pub fn ask_app(info: &Map<String, Value>, findings: &[Finding], timeout: f64) -> String {
    let id = random_id();
    let dir = requests_dir();
    let req = dir.join(format!("{id}.json"));
    let ans = dir.join(format!("{id}.answer"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let mut body = info.clone();
    body.insert("id".into(), json!(id));
    body.insert("pid".into(), json!(std::process::id()));
    body.insert("time".into(), json!(now_iso()));
    body.insert("expires".into(), json!(now + timeout));
    body.insert("findings".into(), json!(findings));
    if write_json(&req, &Value::Object(body)).is_err() {
        return "timeout".into();
    }
    let deadline = Instant::now() + Duration::from_secs_f64(timeout.max(0.0));
    let decision = loop {
        if let Ok(text) = fs::read_to_string(&ans)
            && let Ok(v) = serde_json::from_str::<Value>(&text)
            && let Some(d) = v["decision"].as_str()
            && (d == "push" || d == "cancel")
        {
            break d.to_string();
        }
        if Instant::now() >= deadline {
            break "timeout".into();
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = fs::remove_file(&req);
    let _ = fs::remove_file(&ans);
    decision
}

/// Ask y/N on the controlling terminal. None when there is no terminal.
pub fn ask_tty(prompt: &str, timeout: f64) -> Option<String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let mut tty = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/tty")
        .ok()?;
    tty.write_all(prompt.as_bytes()).ok()?;
    let fd = tty.as_raw_fd();
    let deadline = Instant::now() + Duration::from_secs_f64(timeout.max(0.0));
    let mut line = Vec::new();
    while !line.ends_with(b"\n") {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = left.as_millis().min(i32::MAX as u128) as i32;
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if n == 0 {
            let _ = tty.write_all(b"\n");
            return Some("timeout".into());
        }
        let mut buf = [0u8; 256];
        let r = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if r <= 0 {
            break;
        }
        line.extend_from_slice(&buf[..r as usize]);
    }
    let answer = String::from_utf8_lossy(&line).trim().to_lowercase();
    Some(if answer == "y" || answer == "yes" {
        "push".into()
    } else {
        "cancel".into()
    })
}
