//! Optional macOS notifications for high-severity findings.

use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Notifier {
    enabled: bool,
    last: Mutex<Option<Instant>>,
}

impl Notifier {
    pub fn new(enabled: bool) -> Notifier {
        Notifier {
            enabled,
            last: Mutex::new(None),
        }
    }

    /// Show a notification, at most one every 10 seconds.
    pub fn notify(&self, title: &str, body: &str) {
        if !self.enabled {
            return;
        }
        {
            let mut last = self.last.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
                return;
            }
            *last = Some(Instant::now());
        }
        // Pass text via argv, not by splicing it into the script source.
        let script = "on run argv\ndisplay notification (item 2 of argv) with title \"agent-door\" subtitle (item 1 of argv)\nend run";
        let _ = std::process::Command::new("/usr/bin/osascript")
            .args(["-e", script, title, body])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}
