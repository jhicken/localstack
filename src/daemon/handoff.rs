//! In-place daemon upgrade: exec the new binary in the same process so running scripts survive.
//!
//! Scripts are our children with pipes we own. `exec` keeps the pid (so they stay our children) and
//! keeps any fd without FD_CLOEXEC. Before exec we record each script's pid and pipe fds in
//! `handoff.json`; the new image re-wraps the fds, waits on the pids, and skips them in orphan cleanup.
use super::drivers::Reap;
use super::procinfo;
use super::supervisor::Sup;
use crate::paths::{self, now_ms};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Ask the serve loop to upgrade instead of shutting down.
pub fn request() {
    REQUESTED.store(true, Ordering::SeqCst);
}

pub fn requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Script {
    name: String,
    pid: i32,
    started_at: i64,
    fds: [i32; 3],
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct Handoff {
    daemon_pid: i32,
    at: i64,
    scripts: Vec<Script>,
}

fn set_cloexec(fd: i32, on: bool) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, if on { flags | libc::FD_CLOEXEC } else { flags & !libc::FD_CLOEXEC });
        }
    }
}

/// Hand running scripts to a fresh image of the installed binary. Only returns if exec failed.
pub fn exec(sup: &Arc<Sup>) -> String {
    let scripts: Vec<Script> = {
        let g = sup.lock();
        g.services
            .values()
            .filter(|m| m.cfg.kind == "process" && m.rt.status == "running")
            .filter_map(|m| Some(Script { name: m.cfg.name.clone(), pid: m.rt.pid?, started_at: m.rt.started_at?, fds: m.rt.pipes? }))
            .collect()
    };
    let h = Handoff { daemon_pid: std::process::id() as i32, at: now_ms(), scripts };
    if let Err(e) = std::fs::write(paths::handoff_file(), serde_json::to_string(&h).unwrap_or_default()) {
        return format!("cannot write handoff file: {e}");
    }
    let fds: Vec<i32> = h.scripts.iter().flat_map(|s| s.fds).collect();
    fds.iter().for_each(|&fd| set_cloexec(fd, false));
    let err = std::process::Command::new(paths::self_exe()).args(["daemon", "run"]).exec();
    fds.iter().for_each(|&fd| set_cloexec(fd, true));
    let _ = std::fs::remove_file(paths::handoff_file());
    format!("exec {}: {err}", paths::self_exe().display())
}

/// Called by the new image at boot: re-attach scripts the previous image handed over. Returns their names.
pub fn adopt(sup: &Arc<Sup>) -> HashSet<String> {
    let path = paths::handoff_file();
    let Ok(text) = std::fs::read_to_string(&path) else { return HashSet::new() };
    let _ = std::fs::remove_file(&path);
    let Ok(h) = serde_json::from_str::<Handoff>(&text) else { return HashSet::new() };
    // Only meaningful in the same process (exec keeps the pid); otherwise the fds aren't ours.
    if h.daemon_pid != std::process::id() as i32 || now_ms() - h.at > 60_000 {
        return HashSet::new();
    }
    let handed: HashSet<i32> = h.scripts.iter().map(|s| s.pid).collect();
    reap_leftovers(handed);
    let mut taken = HashSet::new();
    for s in h.scripts {
        let alive = procinfo::start_time(s.pid).is_some_and(|st| (st - s.started_at).abs() < 5_000) && s.fds.iter().all(|&fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
        let fds = s.fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        set_cloexec(s.fds[0], true);
        set_cloexec(s.fds[1], true);
        set_cloexec(s.fds[2], true);
        let gen = sup.with(&s.name, None, |m| m.gen);
        match (alive, gen) {
            (true, Some(gen)) => {
                sup.process_attach(&s.name, gen, s.pid, s.started_at, fds, Reap::Pid(s.pid));
                sup.with(&s.name, Some(gen), |m| {
                    m.want_running = true;
                    m.sys("kept running across a daemon upgrade");
                });
                sup.schedule_health(&s.name, Some(1_000));
                taken.insert(s.name);
            }
            // Config removed meanwhile, or the script died: drop the fds; orphan cleanup handles the rest.
            _ => drop(fds),
        }
    }
    taken
}


fn children() -> Vec<i32> {
    let mut buf = [0i32; 1024];
    let n = unsafe { libc::proc_listchildpids(std::process::id() as i32, buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf) as i32) };
    buf.iter().take(n.max(0) as usize).copied().filter(|&p| p > 0).collect()
}

static INHERITED: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

/// Called first thing in `daemon run`, before this image spawns anything: any child that exists
/// already was inherited from the previous image across exec.
pub fn snapshot_children() {
    *INHERITED.lock().unwrap() = children();
}

/// Short-lived helpers the previous image spawned (ps, docker, git…) are still our children after
/// exec, but nothing waits on them any more. Reap them (not the handed-over scripts) so they don't
/// linger as zombies.
fn reap_leftovers(handed: HashSet<i32>) {
    let mut left: Vec<i32> = INHERITED.lock().unwrap().drain(..).filter(|p| !handed.contains(p)).collect();
    if left.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        for _ in 0..300 {
            left.retain(|&pid| {
                let mut st = 0;
                unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) == 0 }
            });
            if left.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    });
}
