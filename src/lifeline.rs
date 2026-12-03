//! Exit when the parent process dies.
//!
//! AgentDoor.app runs `agent-door serve` as a child. If the app goes away
//! without stopping it (SIGTERM, a crash, `kill -9`), the proxy must not keep
//! running on its own. The app sets `AGENT_DOOR_EXIT_WITH_PARENT=1`; an older
//! CLI simply ignores the variable, so the app keeps working with it.

use std::time::Duration;

/// Environment variable the menu bar app sets on its child.
pub const ENV: &str = "AGENT_DOOR_EXIT_WITH_PARENT";

/// True when the environment asks for [`exit_with_parent`].
pub fn requested() -> bool {
    std::env::var(ENV).is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Watch the current parent and exit the whole process (status 0) once it is
/// gone. Uses kqueue `EVFILT_PROC`/`NOTE_EXIT`, with a slow `getppid` poll as
/// a fallback. Returns immediately; the watching happens on its own thread.
pub fn exit_with_parent() {
    // SAFETY: getppid has no preconditions.
    let parent = unsafe { libc::getppid() };
    if parent <= 1 {
        // Already orphaned (reparented to launchd) before we started watching.
        std::process::exit(0);
    }
    std::thread::Builder::new()
        .name("lifeline".into())
        .spawn(move || {
            wait_for_exit(parent);
            std::process::exit(0);
        })
        .expect("spawn lifeline thread");
}

fn wait_for_exit(parent: libc::pid_t) {
    if kqueue_wait(parent).is_err() {
        // kqueue unavailable: poll. Reparenting means the parent is gone.
        // SAFETY: getppid has no preconditions.
        while unsafe { libc::getppid() } == parent {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// Block until `pid` exits. Ok also when it had already exited (ESRCH).
fn kqueue_wait(pid: libc::pid_t) -> std::io::Result<()> {
    // SAFETY: plain kqueue/kevent calls on a descriptor we own; the kevent
    // structs are fully initialised and outlive the calls.
    unsafe {
        let kq = libc::kqueue();
        if kq < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut change: libc::kevent = std::mem::zeroed();
        change.ident = pid as libc::uintptr_t;
        change.filter = libc::EVFILT_PROC;
        change.flags = libc::EV_ADD | libc::EV_ONESHOT;
        change.fflags = libc::NOTE_EXIT;
        if libc::kevent(kq, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(kq);
            return if err.raw_os_error() == Some(libc::ESRCH) {
                Ok(())
            } else {
                Err(err)
            };
        }
        // The parent may have exited between getppid() and registration.
        if libc::getppid() != pid {
            libc::close(kq);
            return Ok(());
        }
        let mut event: libc::kevent = std::mem::zeroed();
        loop {
            let n = libc::kevent(kq, std::ptr::null(), 0, &mut event, 1, std::ptr::null());
            if n > 0 {
                break;
            }
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                libc::close(kq);
                return Err(err);
            }
        }
        libc::close(kq);
        Ok(())
    }
}
