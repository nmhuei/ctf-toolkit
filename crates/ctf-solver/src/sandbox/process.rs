#[cfg(target_os = "linux")]
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use ctf_core::error::{CtfError, CtfResult};

use super::WorkerSandbox;
#[cfg(unix)]
use super::watchdog::has_non_zombie_pgrp_member;
#[cfg(target_os = "linux")]
use super::watchdog::read_proc_stat_full;

#[cfg(unix)]
#[allow(unsafe_code)]
pub fn waitid_peek_exited(pid: u32) -> std::io::Result<()> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

#[cfg(not(unix))]
pub fn waitid_peek_exited(_pid: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn collect_descendant_tree(root_pid: u32, self_pgrp: i32) -> (Vec<u32>, Vec<i32>) {
    if root_pid <= 1 {
        return (Vec::new(), Vec::new());
    }
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return (Vec::new(), Vec::new());
    };
    let mut root_start: Option<u64> = None;
    let mut by_ppid: std::collections::HashMap<u32, Vec<(u32, i32, u64)>> =
        std::collections::HashMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let Some(info) = read_proc_stat_full(pid) else {
            continue;
        };
        if pid == root_pid {
            root_start = Some(info.starttime);
        }
        by_ppid
            .entry(info.ppid)
            .or_default()
            .push((pid, info.pgrp, info.starttime));
    }
    let Some(root_starttime) = root_start else {
        return (Vec::new(), Vec::new());
    };
    let mut visited: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    let mut desc_pids: Vec<u32> = Vec::new();
    let mut desc_pgids: Vec<i32> = Vec::new();
    let mut seen_pgids: HashSet<i32> = HashSet::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);
    while let Some(curr) = queue.pop_front() {
        if let Some(children) = by_ppid.get(&curr) {
            for &(child_pid, child_pgrp, child_start) in children {
                if child_start < root_starttime || !visited.insert(child_pid) {
                    continue;
                }
                desc_pids.push(child_pid);
                if child_pgrp > 1 && child_pgrp != self_pgrp && seen_pgids.insert(child_pgrp) {
                    desc_pgids.push(child_pgrp);
                }
                queue.push_back(child_pid);
            }
        }
    }
    (desc_pids, desc_pgids)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn kill_process_tree_fallback(root_pid: u32, signal: i32) -> CtfResult<usize> {
    if root_pid <= 1 || root_pid == std::process::id() {
        return Err(CtfError::validation(
            "root_pid",
            "refusing to signal non-positive, init, or own process",
        ));
    }
    let self_pgrp = unsafe { libc::getpgrp() };
    let (desc_pids, desc_pgids) = collect_descendant_tree(root_pid, self_pgrp);
    let mut signaled = 0usize;
    for pgid in &desc_pgids {
        let rc = unsafe { libc::kill(-*pgid, signal) };
        if rc == 0 {
            signaled = signaled.saturating_add(1);
        }
    }
    for pid in &desc_pids {
        if let Ok(raw_pid) = i32::try_from(*pid) {
            let rc = unsafe { libc::kill(raw_pid, signal) };
            if rc == 0 {
                signaled = signaled.saturating_add(1);
            }
        }
    }
    if let Ok(raw_root) = i32::try_from(root_pid) {
        let rc = unsafe { libc::kill(raw_root, signal) };
        if rc == 0 {
            signaled = signaled.saturating_add(1);
        }
    }
    Ok(signaled)
}

#[cfg(not(target_os = "linux"))]
pub fn kill_process_tree_fallback(_root_pid: u32, _signal: i32) -> CtfResult<usize> {
    Ok(0)
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn is_ctf_mcp_cmdline(argv: &[String]) -> bool {
    let Some(arg0) = argv.first() else {
        return false;
    };
    let bin = Path::new(arg0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(arg0.as_str());
    let is_ctf_bin = bin == "ctf" || bin.starts_with("ctf-") || bin.starts_with("ctf_");
    is_ctf_bin
        && argv
            .iter()
            .skip(1)
            .any(|arg| matches!(arg.as_str(), "mcp" | "mcp-server" | "mcp-stdio"))
}

#[cfg(target_os = "linux")]
fn read_proc_cmdline_argv(pid: u32) -> Vec<String> {
    let Ok(bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn sweep_cgroup_subprocesses_in_dir(
    cgroup_dir: &Path,
    root_pid: u32,
    target_dir: &Path,
    min_starttime_ticks: Option<u64>,
) -> usize {
    let Ok(procs_text) = std::fs::read_to_string(cgroup_dir.join("cgroup.procs")) else {
        return 0;
    };
    let canon_target = std::fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
    if canon_target.as_os_str().is_empty() {
        return 0;
    }

    let self_pid = std::process::id();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut targets: Vec<(u32, u64)> = Vec::new();

    for line in procs_text.lines() {
        let Ok(pid) = line.trim().parse::<u32>() else {
            continue;
        };
        if pid <= 1 || pid == root_pid || pid == self_pid || !seen.insert(pid) {
            continue;
        }
        let Some(stat) = read_proc_stat_full(pid) else {
            continue;
        };
        if matches!(stat.state, 'Z' | 'X' | 'x') {
            continue;
        }
        if let Some(min_start) = min_starttime_ticks
            && stat.starttime < min_start
        {
            continue;
        }
        let argv = read_proc_cmdline_argv(pid);
        if is_ctf_mcp_cmdline(&argv) {
            continue;
        }
        let Ok(cwd) = std::fs::read_link(format!("/proc/{pid}/cwd")) else {
            continue;
        };
        let canon_cwd = std::fs::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
        if !canon_cwd.starts_with(&canon_target) && !cwd.starts_with(target_dir) {
            continue;
        }
        targets.push((pid, stat.starttime));
    }

    if targets.is_empty() {
        return 0;
    }

    let mut signaled_targets: Vec<(u32, u64)> = Vec::new();
    for &(pid, starttime) in &targets {
        if let Ok(raw_pid) = i32::try_from(pid)
            && unsafe { libc::kill(raw_pid, libc::SIGTERM) } == 0
        {
            signaled_targets.push((pid, starttime));
        }
    }
    if signaled_targets.is_empty() {
        return 0;
    }

    let deadline = Instant::now() + Duration::from_millis(150);
    let poll_step = Duration::from_millis(25);
    loop {
        let any_alive = signaled_targets.iter().any(|&(pid, starttime)| {
            read_proc_stat_full(pid)
                .is_some_and(|st| st.starttime == starttime && !matches!(st.state, 'Z' | 'X' | 'x'))
        });
        if !any_alive {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        std::thread::sleep(poll_step.min(deadline.saturating_duration_since(now)));
    }

    for &(pid, starttime) in &signaled_targets {
        if let Some(st) = read_proc_stat_full(pid)
            && st.starttime == starttime
            && !matches!(st.state, 'Z' | 'X' | 'x')
            && let Ok(raw_pid) = i32::try_from(pid)
        {
            let _ = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
        }
    }

    signaled_targets.len()
}

#[cfg(not(target_os = "linux"))]
pub fn sweep_cgroup_subprocesses_in_dir(
    _cgroup_dir: &Path,
    _root_pid: u32,
    _target_dir: &Path,
    _min_starttime_ticks: Option<u64>,
) -> usize {
    0
}

#[derive(Debug)]
pub struct ProcessGroupDropGuard {
    pid: Option<u32>,
    systemd_unit: Option<String>,
    cgroup_dir: Option<PathBuf>,
}

impl ProcessGroupDropGuard {
    pub fn new(pid: Option<u32>, systemd_unit: Option<String>) -> Self {
        let cgroup_dir = match (pid, systemd_unit.as_deref()) {
            (Some(p), Some(unit)) => WorkerSandbox::resolve_cgroup_v2_dir(p, unit),
            _ => None,
        };
        Self {
            pid,
            systemd_unit,
            cgroup_dir,
        }
    }

    pub fn with_cgroup_dir(mut self, cgroup_dir: Option<PathBuf>) -> Self {
        self.cgroup_dir = cgroup_dir;
        self
    }

    pub fn set_cgroup_dir(&mut self, cgroup_dir: Option<PathBuf>) {
        self.cgroup_dir = cgroup_dir;
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub fn systemd_unit(&self) -> Option<&str> {
        self.systemd_unit.as_deref()
    }

    pub fn cgroup_dir(&self) -> Option<&Path> {
        self.cgroup_dir.as_deref()
    }

    pub fn clear_pid(&mut self) {
        self.pid = None;
    }

    pub fn take_systemd_unit(&mut self) -> Option<String> {
        self.systemd_unit.take()
    }

    pub fn take_cgroup_dir(&mut self) -> Option<PathBuf> {
        self.cgroup_dir.take()
    }

    pub fn disarm(&mut self) {
        self.pid = None;
        self.systemd_unit = None;
        self.cgroup_dir = None;
    }
}

impl Drop for ProcessGroupDropGuard {
    fn drop(&mut self) {
        let pid = self.pid.take();
        let cgroup_dir = self.cgroup_dir.take();
        if let Some(p) = pid
            && let Ok(pgid) = i32::try_from(p)
        {
            let _ = WorkerSandbox::kill_process_group_now(pgid);
        }
        if let Some(unit) = self.systemd_unit.take() {
            WorkerSandbox::stop_systemd_scope_nonblocking(cgroup_dir.as_deref(), pid, &unit);
        }
    }
}

impl WorkerSandbox {
    pub fn wait_exit_without_reap(pid: u32) -> std::io::Result<()> {
        waitid_peek_exited(pid)
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    pub fn spawn_std_on_immortal_thread(
        cmd: Command,
        pdeathsig: i32,
        detach_tty: bool,
    ) -> std::io::Result<std::process::Child> {
        use std::os::unix::process::CommandExt;
        use std::sync::mpsc;

        type SpawnReq = (
            Command,
            i32,
            bool,
            mpsc::SyncSender<std::io::Result<std::process::Child>>,
        );
        static SPAWNER: OnceLock<mpsc::Sender<SpawnReq>> = OnceLock::new();

        let tx = SPAWNER.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<SpawnReq>();
            let _ = std::thread::Builder::new()
                .name(String::from("ctf-proc-spawner"))
                .spawn(move || {
                    while let Ok((mut child_cmd, sig, detach, reply)) = rx.recv() {
                        let parent_pid = unsafe { libc::getpid() };
                        unsafe {
                            child_cmd.pre_exec(move || {
                                if detach {
                                    if libc::setsid() == -1 && libc::setpgid(0, 0) != 0 {
                                        return Err(std::io::Error::last_os_error());
                                    }
                                } else if libc::setpgid(0, 0) != 0 {
                                    return Err(std::io::Error::last_os_error());
                                }
                                if sig > 0 {
                                    if libc::prctl(libc::PR_SET_PDEATHSIG, sig, 0, 0, 0) != 0 {
                                        return Err(std::io::Error::last_os_error());
                                    }
                                    if libc::getppid() != parent_pid {
                                        libc::_exit(128i32.saturating_add(sig));
                                    }
                                }
                                Ok(())
                            });
                        }
                        let _ = reply.send(child_cmd.spawn());
                    }
                });
            tx
        });

        let (rtx, rrx) = mpsc::sync_channel(1);
        tx.send((cmd, pdeathsig, detach_tty, rtx)).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "immortal spawner thread exited",
            )
        })?;
        rrx.recv().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "immortal spawner reply channel closed",
            )
        })?
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[allow(unsafe_code)]
    pub fn spawn_std_on_immortal_thread(
        mut cmd: Command,
        _pdeathsig: i32,
        detach_tty: bool,
    ) -> std::io::Result<std::process::Child> {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(move || {
                if detach_tty {
                    if libc::setsid() == -1 && libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn()
    }

    #[cfg(not(unix))]
    pub fn spawn_std_on_immortal_thread(
        mut cmd: Command,
        _pdeathsig: i32,
        _detach_tty: bool,
    ) -> std::io::Result<std::process::Child> {
        cmd.spawn()
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    pub fn terminate_process_group(pgid: i32, grace: Duration) -> CtfResult<()> {
        let self_pgrp = unsafe { libc::getpgrp() };
        if pgid <= 1 || pgid == self_pgrp {
            return Err(CtfError::validation(
                "pgid",
                "refusing to signal non-positive, init, or own process group",
            ));
        }
        #[cfg(target_os = "linux")]
        let (desc_pids, desc_pgids) = u32::try_from(pgid)
            .map(|root| collect_descendant_tree(root, self_pgrp))
            .unwrap_or_default();

        let target = -pgid;
        let term_rc = unsafe { libc::kill(target, libc::SIGTERM) };
        let mut pgrp_esrch = false;
        if term_rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                pgrp_esrch = true;
            } else {
                return Err(CtfError::sandbox(format!(
                    "failed to send SIGTERM to process group {pgid}: {err}"
                )));
            }
        }

        #[cfg(target_os = "linux")]
        {
            for extra_pgid in &desc_pgids {
                if *extra_pgid != pgid {
                    let _ = unsafe { libc::kill(-*extra_pgid, libc::SIGTERM) };
                }
            }
            for pid in &desc_pids {
                if let Ok(raw_pid) = i32::try_from(*pid) {
                    let _ = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
                }
            }
        }

        #[cfg(target_os = "linux")]
        let has_extra = !desc_pids.is_empty() || desc_pgids.iter().any(|&g| g != pgid);
        #[cfg(not(target_os = "linux"))]
        let has_extra = false;

        if pgrp_esrch && !has_extra {
            return Ok(());
        }

        let max_grace = grace.min(Duration::from_secs(5));
        if !max_grace.is_zero() {
            let deadline = Instant::now() + max_grace;
            let poll_step = Duration::from_millis(25);
            loop {
                let probe_rc = unsafe { libc::kill(target, 0) };
                let pgrp_gone = if probe_rc != 0 {
                    std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                } else {
                    !has_non_zombie_pgrp_member(pgid)
                };
                #[cfg(target_os = "linux")]
                let extra_gone = desc_pgids
                    .iter()
                    .all(|&g| g == pgid || !has_non_zombie_pgrp_member(g));
                #[cfg(not(target_os = "linux"))]
                let extra_gone = true;

                if pgrp_gone && extra_gone {
                    return Ok(());
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                std::thread::sleep(poll_step.min(deadline.saturating_duration_since(now)));
            }
        }

        #[cfg(target_os = "linux")]
        {
            for extra_pgid in &desc_pgids {
                if *extra_pgid != pgid {
                    let _ = unsafe { libc::kill(-*extra_pgid, libc::SIGKILL) };
                }
            }
            for pid in &desc_pids {
                if let Ok(raw_pid) = i32::try_from(*pid) {
                    let _ = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
                }
            }
        }

        let rc = unsafe { libc::kill(target, libc::SIGKILL) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(CtfError::sandbox(format!(
            "failed to terminate process group {pgid}: {err}"
        )))
    }

    #[cfg(not(unix))]
    pub fn terminate_process_group(_pgid: i32, _grace: Duration) -> CtfResult<()> {
        Ok(())
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    pub fn kill_process_group_now(pgid: i32) -> CtfResult<()> {
        let self_pgrp = unsafe { libc::getpgrp() };
        if pgid <= 1 || pgid == self_pgrp {
            return Err(CtfError::validation(
                "pgid",
                "refusing to signal non-positive, init, or own process group",
            ));
        }
        #[cfg(target_os = "linux")]
        let (desc_pids, desc_pgids) = u32::try_from(pgid)
            .map(|root| collect_descendant_tree(root, self_pgrp))
            .unwrap_or_default();

        let rc = unsafe { libc::kill(-pgid, libc::SIGKILL) };

        #[cfg(target_os = "linux")]
        {
            for extra_pgid in &desc_pgids {
                if *extra_pgid != pgid {
                    let _ = unsafe { libc::kill(-*extra_pgid, libc::SIGKILL) };
                }
            }
            for pid in &desc_pids {
                if let Ok(raw_pid) = i32::try_from(*pid) {
                    let _ = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
                }
            }
        }

        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(CtfError::sandbox(format!(
            "failed to send SIGKILL to process group {pgid}: {err}"
        )))
    }

    #[cfg(not(unix))]
    pub fn kill_process_group_now(_pgid: i32) -> CtfResult<()> {
        Ok(())
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    pub fn interrupt_process_group(pgid: i32) -> CtfResult<()> {
        let self_pgrp = unsafe { libc::getpgrp() };
        if pgid <= 1 || pgid == self_pgrp {
            return Err(CtfError::validation(
                "pgid",
                "refusing to signal non-positive, init, or own process group",
            ));
        }
        let rc = unsafe { libc::kill(-pgid, libc::SIGINT) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(CtfError::sandbox(format!(
            "failed to send SIGINT to process group {pgid}: {err}"
        )))
    }

    #[cfg(not(unix))]
    pub fn interrupt_process_group(_pgid: i32) -> CtfResult<()> {
        Ok(())
    }
}
