//! Which process opened a connection to the proxy, and its parent chain
//! (e.g. curl ← bash ← node ← claude ← zsh ← Terminal).
//!
//! Uses libproc to map the client's source port to a PID and to walk the
//! parent chain. Only executable basenames are recorded, never arguments
//! (arguments can contain secrets).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Attribution {
    /// The process that owns the client socket, then its ancestors.
    pub chain: Vec<Proc>,
    /// First known AI agent found in the chain, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

impl Attribution {
    pub fn summary(&self) -> String {
        if self.chain.is_empty() {
            return "unknown process".into();
        }
        self.chain
            .iter()
            .take(6)
            .map(|p| format!("{}({})", p.name, p.pid))
            .collect::<Vec<_>>()
            .join(" ← ")
    }
}

const AGENTS: &[&str] = &[
    "claude", "codex", "cursor", "Cursor", "aider", "gemini", "goose", "opencode", "windsurf",
    "Windsurf", "cline", "copilot", "amp", "crush", "qwen", "kiro", "zed", "Zed",
];

/// Resolve the owner of the TCP connection whose client side is
/// 127.0.0.1:`peer_port`. Uses libproc directly (no `lsof` subprocess), so it
/// is fast enough to catch short-lived clients such as `curl`.
pub fn resolve(peer_port: u16) -> Attribution {
    let me = std::process::id() as i32;
    let Some(pid) = sys::pids()
        .into_iter()
        .filter(|&p| p != me && p > 0)
        .find(|&p| sys::has_local_port(p, peer_port))
    else {
        return Attribution::default();
    };
    chain_for(pid as u32)
}

/// Build the parent chain for `pid`.
pub fn chain_for(pid: u32) -> Attribution {
    let mut chain = Vec::new();
    let mut cur = pid;
    for _ in 0..16 {
        let Some((ppid, name)) = sys::proc_info(cur as i32) else {
            break;
        };
        chain.push(Proc { pid: cur, name });
        if ppid <= 1 || ppid == cur {
            break;
        }
        cur = ppid;
    }
    if chain.is_empty() {
        chain.push(Proc {
            pid,
            name: "?".into(),
        });
    }
    let agent = chain
        .iter()
        .find(|p| {
            AGENTS
                .iter()
                .any(|a| p.name == *a || p.name.starts_with(&format!("{a}-")))
        })
        .map(|p| p.name.clone());
    Attribution { chain, agent }
}

/// Thin wrappers over libproc / sysctl (macOS).
mod sys {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    const PROC_PIDFDSOCKETINFO: i32 = 3;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;

    // Layouts from <sys/proc_info.h>; only the prefix up to the ports and
    // addresses is read. Checked by the `resolves_a_real_socket` test.
    #[repr(C)]
    struct ProcFileinfo {
        fi_openflags: u32,
        fi_status: u32,
        fi_offset: i64,
        fi_type: i32,
        fi_guardflags: u32,
    }
    #[repr(C)]
    struct VinfoStat {
        vst_dev: u32,
        vst_mode: u16,
        vst_nlink: u16,
        vst_ino: u64,
        vst_uid: u32,
        vst_gid: u32,
        times: [i64; 8],
        vst_size: i64,
        vst_blocks: i64,
        vst_blksize: i32,
        vst_flags: u32,
        vst_gen: u32,
        vst_rdev: u32,
        vst_qspare: [i64; 2],
    }
    #[repr(C)]
    struct SockbufInfo {
        cc: u32,
        hiwat: u32,
        mbcnt: u32,
        mbmax: u32,
        lowat: u32,
        flags: i16,
        timeo: i16,
    }
    #[repr(C)]
    struct InSockinfo {
        insi_fport: i32,
        insi_lport: i32,
        insi_gencnt: u64,
        insi_flags: u32,
        insi_flow: u32,
        insi_vflag: u8,
        insi_ip_ttl: u8,
        rfu_1: u32,
        insi_faddr: [u8; 16],
        insi_laddr: [u8; 16],
    }
    #[repr(C)]
    struct SocketInfo {
        soi_stat: VinfoStat,
        soi_so: u64,
        soi_pcb: u64,
        soi_type: i32,
        soi_protocol: i32,
        soi_family: i32,
        soi_options: i16,
        soi_linger: i16,
        soi_state: i16,
        soi_qlen: i16,
        soi_incqlen: i16,
        soi_qlimit: i16,
        soi_timeo: i16,
        soi_error: u16,
        soi_oobmark: u32,
        soi_rcv: SockbufInfo,
        soi_snd: SockbufInfo,
        soi_kind: i32,
        rfu_1: u32,
        pri_in: InSockinfo,
    }
    #[repr(C)]
    struct SocketFdinfo {
        pfi: ProcFileinfo,
        psi: SocketInfo,
        // The real union is larger; leave room for the kernel to fill it.
        _pad: [u8; 1024],
    }

    pub fn pids() -> Vec<i32> {
        unsafe {
            let n = libc::proc_listallpids(std::ptr::null_mut(), 0);
            if n <= 0 {
                return Vec::new();
            }
            let mut buf = vec![0i32; n as usize + 64];
            let got = libc::proc_listallpids(
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * size_of::<i32>()) as i32,
            );
            if got <= 0 {
                return Vec::new();
            }
            buf.truncate(got as usize);
            buf
        }
    }

    /// Does `pid` own a TCP socket bound locally to `port` on loopback?
    pub fn has_local_port(pid: i32, port: u16) -> bool {
        unsafe {
            let size = libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
            if size <= 0 {
                return false;
            }
            let count = size as usize / size_of::<libc::proc_fdinfo>() + 16;
            let mut fds: Vec<libc::proc_fdinfo> = vec![zeroed(); count];
            let got = libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr() as *mut c_void,
                (count * size_of::<libc::proc_fdinfo>()) as i32,
            );
            if got <= 0 {
                return false;
            }
            fds.truncate(got as usize / size_of::<libc::proc_fdinfo>());
            for fd in fds
                .iter()
                .filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32)
            {
                let mut si: SocketFdinfo = zeroed();
                let n = libc::proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    &mut si as *mut _ as *mut c_void,
                    size_of::<SocketFdinfo>() as i32,
                );
                if n <= 0 {
                    continue;
                }
                let psi = &si.psi;
                if !(psi.soi_kind == SOCKINFO_TCP || psi.soi_kind == SOCKINFO_IN)
                    || !(psi.soi_family == libc::AF_INET || psi.soi_family == libc::AF_INET6)
                {
                    continue;
                }
                let lport = u16::from_be(psi.pri_in.insi_lport as u16);
                if lport == port {
                    return true;
                }
            }
            false
        }
    }

    /// (parent pid, display name). The name is the basename of argv[0]
    /// when readable (Node CLIs such as Claude Code set it to their own
    /// name), else the kernel's process name.
    pub fn proc_info(pid: i32) -> Option<(u32, String)> {
        unsafe {
            let mut info: libc::proc_bsdinfo = zeroed();
            let n = libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                &mut info as *mut _ as *mut c_void,
                size_of::<libc::proc_bsdinfo>() as i32,
            );
            if n as usize != size_of::<libc::proc_bsdinfo>() {
                return None;
            }
            let cstr = |a: &[libc::c_char]| {
                let b: Vec<u8> = a
                    .iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| c as u8)
                    .collect();
                String::from_utf8_lossy(&b).into_owned()
            };
            let mut name = cstr(&info.pbi_name);
            if name.is_empty() {
                name = cstr(&info.pbi_comm);
            }
            if let Some(a0) = argv0(pid) {
                name = a0;
            }
            Some((info.pbi_ppid, name))
        }
    }

    fn argv0(pid: i32) -> Option<String> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut size: libc::size_t = 0;
        unsafe {
            if libc::sysctl(
                mib.as_mut_ptr(),
                3,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            ) != 0
                || size < 8
            {
                return None;
            }
            let mut buf = vec![0u8; size];
            if libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                std::ptr::null_mut(),
                0,
            ) != 0
            {
                return None;
            }
            buf.truncate(size);
            // int argc; exec_path\0; padding \0...; argv[0]\0 ...
            let rest = &buf[4..];
            let end_exec = rest.iter().position(|&b| b == 0)?;
            let start = end_exec + rest[end_exec..].iter().position(|&b| b != 0)?;
            let len = rest[start..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(rest.len() - start);
            let a0 = String::from_utf8_lossy(&rest[start..start + len]).into_owned();
            // Only the program name: never arguments, never full paths.
            let first = a0.split_whitespace().next().unwrap_or("");
            let base = first.rsplit('/').next().unwrap_or(first).to_string();
            (!base.is_empty()).then_some(base)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_chain_is_found() {
        let a = chain_for(std::process::id());
        assert_eq!(a.chain[0].pid, std::process::id());
        assert!(a.chain.len() >= 2, "{a:?}");
    }

    #[test]
    fn resolves_a_real_socket() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let _s = l.accept().unwrap();
        let port = c.local_addr().unwrap().port();
        let me = std::process::id() as i32;
        assert!(sys::has_local_port(me, port));
        // Port 1 is privileged, so no socket of ours can use it (port + 1 could
        // belong to another test running in parallel).
        assert!(!sys::has_local_port(me, 1));
    }

    #[test]
    fn resolves_another_process() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut child = std::process::Command::new("/usr/bin/nc")
            .args(["127.0.0.1", &l.local_addr().unwrap().port().to_string()])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (_s, peer) = l.accept().unwrap();
        let a = resolve(peer.port());
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(a.chain.first().map(|p| p.pid), Some(child.id()), "{a:?}");
        assert_eq!(a.chain[0].name, "nc");
    }
}
