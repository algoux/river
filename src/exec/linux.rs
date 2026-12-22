//! Linux parent-side orchestration of one `River.exec()`.
//!
//! Everything here runs with the GIL released; failures are plain Rust
//! values and `api.rs` turns them into Python exceptions.

use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use seccompiler::BpfProgram;

use crate::cgroup;
use crate::preflight;

use super::common::{
    self, DirCleanup, ExecFailure, ExecParams, InteractOptions, InteractOutcome, InteractRole,
    Outcome, debug_enabled, log,
};
use super::{child, idmap, io, landlock, seccomp, supervise};

static WORK_SEQ: AtomicU64 = AtomicU64::new(0);

/// Step names, in the order the child executes them. The
/// `child.*` names travel to `ExecSetupError` messages; `parent.*` steps
/// mark orchestration failures around the clone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Step {
    Pdeathsig = 0,
    Idmap = 1,
    MountPrivate = 2,
    /// `bind_root` + `root_attr`, merged: the read-only root
    /// bind is one detached-clone-attr-attach dance (see child.rs).
    MountBindRoot = 3,
    MountProc = 4,
    MountDevpts = 5,
    MountShm = 6,
    MountMqueue = 7,
    MountTmp = 8,
    MountDev = 9,
    MountWork = 10,
    MountSys = 11,
    MountPivot = 12,
    NetLo = 13,
    RlimitCpu = 14,
    RlimitFsize = 15,
    RlimitNofile = 16,
    RlimitStack = 17,
    RlimitAs = 18,
    Caps = 19,
    Nnp = 20,
    Landlock = 21,
    Seccomp = 22,
    Chdir = 23,
    Stdio = 24,
    CloseFds = 25,
    Execve = 26,
}

impl Step {
    pub fn from_raw(value: u32) -> Option<Step> {
        Some(match value {
            0 => Step::Pdeathsig,
            1 => Step::Idmap,
            2 => Step::MountPrivate,
            3 => Step::MountBindRoot,
            4 => Step::MountProc,
            5 => Step::MountDevpts,
            6 => Step::MountShm,
            7 => Step::MountMqueue,
            8 => Step::MountTmp,
            9 => Step::MountDev,
            10 => Step::MountWork,
            11 => Step::MountSys,
            12 => Step::MountPivot,
            13 => Step::NetLo,
            14 => Step::RlimitCpu,
            15 => Step::RlimitFsize,
            16 => Step::RlimitNofile,
            17 => Step::RlimitStack,
            18 => Step::RlimitAs,
            19 => Step::Caps,
            20 => Step::Nnp,
            21 => Step::Landlock,
            22 => Step::Seccomp,
            23 => Step::Chdir,
            24 => Step::Stdio,
            25 => Step::CloseFds,
            26 => Step::Execve,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Step::Pdeathsig => "child.pdeathsig",
            Step::Idmap => "child.idmap",
            Step::MountPrivate => "child.mount.private",
            Step::MountBindRoot => "child.mount.bind_root",
            Step::MountProc => "child.mount.proc",
            Step::MountDevpts => "child.mount.devpts",
            Step::MountShm => "child.mount.shm",
            Step::MountMqueue => "child.mount.mqueue",
            Step::MountTmp => "child.mount.tmp",
            Step::MountDev => "child.mount.dev",
            Step::MountWork => "child.mount.work",
            Step::MountSys => "child.mount.sys",
            Step::MountPivot => "child.mount.pivot",
            Step::NetLo => "child.net.lo",
            Step::RlimitCpu => "child.rlimit.cpu",
            Step::RlimitFsize => "child.rlimit.fsize",
            Step::RlimitNofile => "child.rlimit.nofile",
            Step::RlimitStack => "child.rlimit.stack",
            Step::RlimitAs => "child.rlimit.as",
            Step::Caps => "child.caps",
            Step::Nnp => "child.nnp",
            Step::Landlock => "child.landlock",
            Step::Seccomp => "child.seccomp",
            Step::Chdir => "child.chdir",
            Step::Stdio => "child.stdio",
            Step::CloseFds => "child.close_fds",
            Step::Execve => "child.execve",
        }
    }
}

/// One 8-byte packet on the sync socket: the step that failed plus the
/// errno. `SOCK_SEQPACKET` keeps it a single message.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyncMsg {
    pub step: u32,
    pub errno: i32,
}

/// Child-side rlimits, precomputed in the parent: CPU is
/// soft=`ceil(ms/1000)` with hard=soft+1 (SIGXCPU, then SIGKILL), every
/// other touched limit is soft=hard. `None` = leave the resource alone.
#[derive(Default)]
pub struct RlimitSpec {
    pub cpu: Option<(libc::rlim_t, libc::rlim_t)>,
    /// `max(stdout_limit, stderr_limit)` over the streams bound to files —
    /// the kernel backstop for file OLE and the /work fill guard.
    pub fsize: Option<libc::rlim_t>,
    pub nofile: Option<libc::rlim_t>,
    pub stack: Option<libc::rlim_t>,
    pub as_bytes: Option<libc::rlim_t>,
}

/// The whole pre-serialized child state: strings are
/// `CString`s, argv/envp pointer arrays are pre-built (heap addresses stay
/// valid in the clone's COW copy), fds are inherited raw numbers.
pub struct ChildSpec {
    pub expected_ppid: i32,
    pub debug: bool,
    pub idmap: idmap::Idmap,
    pub rootfs_path: CString,
    pub work_src: CString,
    #[allow(dead_code)]
    pub argv: Vec<CString>,
    pub argv_ptrs: Vec<*const libc::c_char>,
    #[allow(dead_code)]
    pub envp: Vec<CString>,
    pub envp_ptrs: Vec<*const libc::c_char>,
    pub exec_candidates: Vec<CString>,
    pub cwd: CString,
    pub stdin_file: Option<CString>,
    pub stdout_file: Option<CString>,
    pub stderr_file: Option<CString>,
    pub stdin_pipe_r: RawFd,
    pub stdout_pipe_w: RawFd,
    pub stderr_pipe_w: RawFd,
    pub seccomp_programs: &'static [BpfProgram],
    pub landlock_masks: Option<landlock::Masks>,
    pub rlimits: RlimitSpec,
    pub tmpfs_opts: CString,
    pub sync_fd: RawFd,
}

/// `struct clone_args`, hand-declared: libc 0.2 has no gnu binding for
/// clone3/clone_args, so this goes through `libc::syscall`.
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
}
const _: () = assert!(std::mem::size_of::<CloneArgs>() == 64);

/// Executes one run end to end on Linux. The GIL must be released.
pub fn run(rootfs: &Path, p: &ExecParams) -> Result<Outcome, ExecFailure> {
    let debug = debug_enabled();
    let hardening_off =
        std::env::var_os("RIVER_HARDENING").is_some_and(|v| v == std::ffi::OsStr::new("off"));
    log(
        debug,
        &format!(
            "exec starting: executable={:?} cwd={:?}",
            p.executable, p.cwd
        ),
    );

    // 2. The run cgroup.
    let run_knobs = cgroup::RunKnobs {
        memory_limit_bytes: p.memory_limit_bytes,
        proc_limit: p.proc_limit,
    };
    let run_cg =
        std::sync::Arc::new(cgroup::RunCgroup::create(&run_knobs).map_err(ExecFailure::Host)?);
    log(
        debug,
        &format!("run cgroup ready: {}", run_cg.path().display()),
    );

    // 3. The host work directory and copy_in.
    let base = preflight::cached_workdir_base().map_err(ExecFailure::Host)?;
    let work_dir = base
        .join(std::process::id().to_string())
        .join(WORK_SEQ.fetch_add(1, Ordering::Relaxed).to_string());
    fs::create_dir_all(&work_dir)
        .map_err(|e| ExecFailure::Host(format!("cannot create {}: {e}", work_dir.display())))?;
    let _work_cleanup = DirCleanup(work_dir.clone());
    io::write_copy_in(&work_dir, &p.cwd, &p.copy_in).map_err(ExecFailure::Rootfs)?;
    let work_fd = io::open_work_dir(&work_dir)
        .map_err(|e| ExecFailure::Host(format!("cannot open {}: {e}", work_dir.display())))?;
    log(debug, &format!("work dir ready: {}", work_dir.display()));

    // 4. Hardening artifacts.
    let seccomp_programs: &'static [BpfProgram] = if hardening_off {
        &[]
    } else {
        let programs = seccomp::cached_programs().map_err(ExecFailure::Host)?;
        if debug {
            let sizes: Vec<String> = programs.iter().map(|p| p.len().to_string()).collect();
            log(
                debug,
                &format!("seccomp programs ({} instructions)", sizes.join(" + ")),
            );
        }
        programs
    };
    let landlock_masks = if hardening_off {
        None
    } else {
        let masks = landlock::cached_masks();
        if masks.is_none() {
            log(
                debug,
                "Landlock is unavailable (ABI 0 or ENOSYS); the filesystem hardening layer is disabled",
            );
        }
        masks
    };

    // 5. File descriptors: the sync socket and the stdio pipes.
    let (sync_parent, sync_child) = {
        let (a, b) = io::socketpair_seqpacket()
            .map_err(|e| parent_setup("parent.socketpair", e, "sync socket".to_string()))?;
        io::set_nonblock(a)
            .map_err(|e| parent_setup("parent.socketpair", e, "sync socket".to_string()))?;
        // SAFETY: each raw fd is wrapped exactly once, right after creation.
        unsafe { (OwnedFd::from_raw_fd(a), OwnedFd::from_raw_fd(b)) }
    };
    let (stdout_parent, stdout_child): (Option<OwnedFd>, Option<OwnedFd>) =
        if p.stdout_file.is_none() {
            let (r, w) =
                io::pipe().map_err(|e| parent_setup("parent.pipes", e, "stdout".to_string()))?;
            io::set_nonblock(r)
                .map_err(|e| parent_setup("parent.pipes", e, "stdout".to_string()))?;
            // SAFETY: each raw fd is wrapped exactly once, right after creation.
            (
                Some(unsafe { OwnedFd::from_raw_fd(r) }),
                Some(unsafe { OwnedFd::from_raw_fd(w) }),
            )
        } else {
            (None, None)
        };
    let (stderr_parent, stderr_child): (Option<OwnedFd>, Option<OwnedFd>) =
        if p.stderr_file.is_none() {
            let (r, w) =
                io::pipe().map_err(|e| parent_setup("parent.pipes", e, "stderr".to_string()))?;
            io::set_nonblock(r)
                .map_err(|e| parent_setup("parent.pipes", e, "stderr".to_string()))?;
            // SAFETY: each raw fd is wrapped exactly once, right after creation.
            (
                Some(unsafe { OwnedFd::from_raw_fd(r) }),
                Some(unsafe { OwnedFd::from_raw_fd(w) }),
            )
        } else {
            (None, None)
        };
    let (stdin_child, stdin_parent): (Option<OwnedFd>, Option<OwnedFd>) = if p.stdin.is_some() {
        let (r, w) =
            io::pipe().map_err(|e| parent_setup("parent.pipes", e, "stdin".to_string()))?;
        io::set_nonblock(w).map_err(|e| parent_setup("parent.pipes", e, "stdin".to_string()))?;
        // SAFETY: each raw fd is wrapped exactly once, right after creation.
        (
            Some(unsafe { OwnedFd::from_raw_fd(r) }),
            Some(unsafe { OwnedFd::from_raw_fd(w) }),
        )
    } else {
        (None, None)
    };

    // 6. Pre-serialize the child state.
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let cstring = |s: &str| -> Result<CString, ExecFailure> {
        CString::new(s)
            .map_err(|_| ExecFailure::BadParams(format!("the string {s:?} contains a NUL byte")))
    };
    let mut argv = Vec::with_capacity(1 + p.args.len());
    argv.push(cstring(&p.executable)?);
    for arg in &p.args {
        argv.push(cstring(arg)?);
    }
    let mut envp = Vec::with_capacity(p.envs.len());
    for (key, value) in &p.envs {
        envp.push(cstring(&format!("{key}={value}"))?);
    }
    let argv_ptrs: Vec<*const libc::c_char> = argv
        .iter()
        .map(|c| c.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let envp_ptrs: Vec<*const libc::c_char> = envp
        .iter()
        .map(|c| c.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let exec_candidates = if p.executable.contains('/') {
        vec![cstring(&p.executable)?]
    } else {
        let path = p.envs.get("PATH").ok_or_else(|| {
            ExecFailure::BadParams(
                "executable without '/' requires envs['PATH'] to find it inside the sandbox"
                    .to_string(),
            )
        })?;
        path.split(':')
            .filter(|dir| !dir.is_empty())
            .map(|dir| cstring(&format!("{dir}/{}", p.executable)))
            .collect::<Result<Vec<_>, _>>()?
    };
    let work_src = cstring(&work_dir.display().to_string())?;
    let rlimits = RlimitSpec {
        cpu: p.cpu_time_limit_ms.map(|ms| {
            let soft = ms.div_ceil(1000) as libc::rlim_t;
            (soft, soft + 1)
        }),
        fsize: [
            p.stdout_limit_bytes.filter(|_| p.stdout_file.is_some()),
            p.stderr_limit_bytes.filter(|_| p.stderr_file.is_some()),
        ]
        .into_iter()
        .flatten()
        .max(),
        nofile: p.open_file_limit,
        stack: p.stack_limit_bytes,
        as_bytes: p.address_space_limit_bytes,
    };
    let spec = ChildSpec {
        expected_ppid: std::process::id() as i32,
        debug,
        idmap: idmap::Idmap {
            uid_line: format!("0 {euid} 1\n").into_bytes(),
            gid_line: format!("0 {egid} 1\n").into_bytes(),
        },
        rootfs_path: cstring(&rootfs.display().to_string())?,
        work_src,
        argv,
        argv_ptrs,
        envp,
        envp_ptrs,
        exec_candidates,
        cwd: cstring(&p.cwd)?,
        stdin_file: p.stdin_file.as_deref().map(cstring).transpose()?,
        stdout_file: p.stdout_file.as_deref().map(cstring).transpose()?,
        stderr_file: p.stderr_file.as_deref().map(cstring).transpose()?,
        stdin_pipe_r: stdin_child.as_ref().map_or(-1, |fd| fd.as_raw_fd()),
        stdout_pipe_w: stdout_child.as_ref().map_or(-1, |fd| fd.as_raw_fd()),
        stderr_pipe_w: stderr_child.as_ref().map_or(-1, |fd| fd.as_raw_fd()),
        seccomp_programs,
        landlock_masks,
        rlimits,
        tmpfs_opts: tmpfs_mount_opts(p.memory_limit_bytes),
        sync_fd: sync_child.as_raw_fd(),
    };

    // 7. clone3: one call creates every namespace.
    let flags: u64 = (libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWCGROUP
        | libc::CLONE_PIDFD) as u64;
    let mut pidfd: u64 = 0;
    let mut args = CloneArgs {
        flags,
        pidfd: &mut pidfd as *mut u64 as u64,
        exit_signal: libc::SIGCHLD as u64,
        ..CloneArgs::default()
    };
    // SAFETY: `args` is a plain 64-byte struct; the child continues on the
    // same (COW) stack and only reads `&spec`.
    let r = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &mut args as *mut CloneArgs,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    let pid = if r == -1 {
        return Err(parent_setup(
            "parent.clone3",
            std::io::Error::last_os_error(),
            String::new(),
        ));
    } else if r == 0 {
        // The child: never returns.
        unsafe { child::entry(&spec) }
    } else {
        r as i32
    };
    // SAFETY: the CLONE_PIDFD out-param was filled by a successful clone3.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };
    log(
        debug,
        &format!("clone3 ok: pid={pid} pidfd={}", pidfd.as_raw_fd()),
    );

    drop(sync_child);
    drop(stdout_child);
    drop(stderr_child);
    drop(stdin_child);

    // 8. Park the child in the run cgroup *before* "go".
    if let Err(msg) = run_cg.attach(pid) {
        kill_child(pid, pidfd.as_raw_fd());
        return Err(ExecFailure::Host(msg));
    }
    log(
        debug,
        &format!("child {pid} attached to {}", run_cg.path().display()),
    );

    // 9. "go" + supervise.
    let t0 = Instant::now();
    if let Err(e) = io::write_all_fd(sync_parent.as_raw_fd(), b"g") {
        kill_child(pid, pidfd.as_raw_fd());
        return Err(parent_setup("parent.go", e, "sync socket".to_string()));
    }
    let wall_limit = p
        .wall_time_limit_ms
        .map(|ms| Duration::from_millis(ms.min(365 * 24 * 3600 * 1000)));
    let supervise_input = supervise::Input {
        pid,
        pidfd,
        sync: sync_parent,
        stdout: stdout_parent,
        stderr: stderr_parent,
        stdin: stdin_parent,
        stdin_bytes: p.stdin.clone().unwrap_or_default(),
        stdout_limit_bytes: p.stdout_limit_bytes,
        stderr_limit_bytes: p.stderr_limit_bytes,
        t0,
        wall_limit,
        cgroup: run_cg.clone(),
    };
    let (supervised, stdout_buf, stderr_buf) = match supervise::run(supervise_input) {
        Ok(value) => value,
        Err(supervise::Error::Interrupted) => return Err(ExecFailure::Interrupted),
        Err(supervise::Error::Io(msg)) => {
            return Err(ExecFailure::Setup {
                step: "parent.supervise",
                errno: 0,
                context: msg,
            });
        }
    };

    // 10. Reap and interpret the sync report (ExecSetupError).
    let wait_status = waitpid_blocking(pid);
    let (exit_code, signal) = decode_status(wait_status);
    let wall_time_used_ms = supervised.wall_time_used_ms;
    log(
        debug,
        &format!("child reaped: exit_code={exit_code:?} signal={signal:?}"),
    );

    if let Some((raw_step, errno)) = supervised.setup_error {
        return Err(decode_setup_error(raw_step, errno, &p.executable));
    }

    let metrics = run_cg.finish(supervised.cpu_baseline_usec);
    log(
        debug,
        &format!(
            "metrics: cpu={} ms memory={} bytes oom_kill={}",
            metrics.cpu_time_used_ms, metrics.memory_used_bytes, metrics.oom_kill
        ),
    );

    // 11. Verdict (ladder: OLE > MLE > TLE > AC/RE).
    let file_over = output_file_over(work_fd.as_raw_fd(), p, exit_code);
    let (status, error) = classify(
        exit_code,
        signal,
        wall_time_used_ms,
        &supervised,
        &metrics,
        &file_over,
        p,
        p.wall_time_limit_ms,
        None,
    );
    log(debug, &format!("verdict: {status} ({error:?})"));
    let mut outcome = Outcome {
        status,
        exit_code,
        signal,
        cpu_time_used_ms: metrics.cpu_time_used_ms,
        wall_time_used_ms,
        memory_used_bytes: metrics.memory_used_bytes,
        stdout: if p.stdout_file.is_some() {
            None
        } else {
            Some(stdout_buf)
        },
        stderr: if p.stderr_file.is_some() {
            None
        } else {
            Some(stderr_buf)
        },
        files: Vec::new(),
        error,
    };

    // 12. copy_out.
    let files = match io::read_copy_out(
        work_fd.as_raw_fd(),
        &p.cwd,
        &p.copy_out,
        p.copy_out_limit_bytes,
    ) {
        Ok(files) => files,
        Err(failure) => {
            return Err(ExecFailure::CopyOut {
                key: failure.key,
                reason: failure.reason,
                result: Box::new(outcome),
            });
        }
    };
    outcome.files = files;

    Ok(outcome)
}

/// Prepared per-participant resources for [`interact`] before `clone3`.
struct PreparedInteractChild {
    run_cg: Arc<cgroup::RunCgroup>,
    _work_cleanup: DirCleanup,
    work_fd: File,
    sync_parent: OwnedFd,
    sync_child: OwnedFd,
    stderr_parent: Option<OwnedFd>,
    stderr_child: Option<OwnedFd>,
    spec: ChildSpec,
}

#[allow(clippy::too_many_arguments)]
fn prepare_interact_child(
    rootfs: &Path,
    p: &ExecParams,
    stdin_pipe_r: RawFd,
    stdout_pipe_w: RawFd,
    debug: bool,
    seccomp_programs: &'static [BpfProgram],
    landlock_masks: Option<landlock::Masks>,
) -> Result<PreparedInteractChild, ExecFailure> {
    let run_knobs = cgroup::RunKnobs {
        memory_limit_bytes: p.memory_limit_bytes,
        proc_limit: p.proc_limit,
    };
    let run_cg = Arc::new(cgroup::RunCgroup::create(&run_knobs).map_err(ExecFailure::Host)?);

    let base = preflight::cached_workdir_base().map_err(ExecFailure::Host)?;
    let work_dir = base
        .join(std::process::id().to_string())
        .join(WORK_SEQ.fetch_add(1, Ordering::Relaxed).to_string());
    fs::create_dir_all(&work_dir)
        .map_err(|e| ExecFailure::Host(format!("cannot create {}: {e}", work_dir.display())))?;
    let work_cleanup = DirCleanup(work_dir.clone());
    io::write_copy_in(&work_dir, &p.cwd, &p.copy_in).map_err(ExecFailure::Rootfs)?;
    let work_fd = io::open_work_dir(&work_dir)
        .map_err(|e| ExecFailure::Host(format!("cannot open {}: {e}", work_dir.display())))?;

    let (sync_parent, sync_child) = {
        let (a, b) = io::socketpair_seqpacket()
            .map_err(|e| parent_setup("parent.socketpair", e, "sync socket".to_string()))?;
        io::set_nonblock(a)
            .map_err(|e| parent_setup("parent.socketpair", e, "sync socket".to_string()))?;
        // SAFETY: each raw fd is wrapped exactly once, right after creation.
        unsafe { (OwnedFd::from_raw_fd(a), OwnedFd::from_raw_fd(b)) }
    };
    let (stderr_parent, stderr_child): (Option<OwnedFd>, Option<OwnedFd>) =
        if p.stderr_file.is_none() {
            let (r, w) =
                io::pipe().map_err(|e| parent_setup("parent.pipes", e, "stderr".to_string()))?;
            io::set_nonblock(r)
                .map_err(|e| parent_setup("parent.pipes", e, "stderr".to_string()))?;
            // SAFETY: each raw fd is wrapped exactly once, right after creation.
            (
                Some(unsafe { OwnedFd::from_raw_fd(r) }),
                Some(unsafe { OwnedFd::from_raw_fd(w) }),
            )
        } else {
            (None, None)
        };

    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let cstring = |s: &str| -> Result<CString, ExecFailure> {
        CString::new(s)
            .map_err(|_| ExecFailure::BadParams(format!("the string {s:?} contains a NUL byte")))
    };
    let mut argv = Vec::with_capacity(1 + p.args.len());
    argv.push(cstring(&p.executable)?);
    for arg in &p.args {
        argv.push(cstring(arg)?);
    }
    let mut envp = Vec::with_capacity(p.envs.len());
    for (key, value) in &p.envs {
        envp.push(cstring(&format!("{key}={value}"))?);
    }
    let argv_ptrs: Vec<*const libc::c_char> = argv
        .iter()
        .map(|c| c.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let envp_ptrs: Vec<*const libc::c_char> = envp
        .iter()
        .map(|c| c.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let exec_candidates = if p.executable.contains('/') {
        vec![cstring(&p.executable)?]
    } else {
        let path = p.envs.get("PATH").ok_or_else(|| {
            ExecFailure::BadParams(
                "executable without '/' requires envs['PATH'] to find it inside the sandbox"
                    .to_string(),
            )
        })?;
        path.split(':')
            .filter(|dir| !dir.is_empty())
            .map(|dir| cstring(&format!("{dir}/{}", p.executable)))
            .collect::<Result<Vec<_>, _>>()?
    };
    let work_src = cstring(&work_dir.display().to_string())?;
    let rlimits = RlimitSpec {
        cpu: p.cpu_time_limit_ms.map(|ms| {
            let soft = ms.div_ceil(1000) as libc::rlim_t;
            (soft, soft + 1)
        }),
        fsize: p.stderr_limit_bytes.filter(|_| p.stderr_file.is_some()),
        nofile: p.open_file_limit,
        stack: p.stack_limit_bytes,
        as_bytes: p.address_space_limit_bytes,
    };
    let spec = ChildSpec {
        expected_ppid: std::process::id() as i32,
        debug,
        idmap: idmap::Idmap {
            uid_line: format!("0 {euid} 1\n").into_bytes(),
            gid_line: format!("0 {egid} 1\n").into_bytes(),
        },
        rootfs_path: cstring(&rootfs.display().to_string())?,
        work_src,
        argv,
        argv_ptrs,
        envp,
        envp_ptrs,
        exec_candidates,
        cwd: cstring(&p.cwd)?,
        stdin_file: None,
        stdout_file: None,
        stderr_file: p.stderr_file.as_deref().map(cstring).transpose()?,
        stdin_pipe_r,
        stdout_pipe_w,
        stderr_pipe_w: stderr_child.as_ref().map_or(-1, |fd| fd.as_raw_fd()),
        seccomp_programs,
        landlock_masks,
        rlimits,
        tmpfs_opts: tmpfs_mount_opts(p.memory_limit_bytes),
        sync_fd: sync_child.as_raw_fd(),
    };

    Ok(PreparedInteractChild {
        run_cg,
        _work_cleanup: work_cleanup,
        work_fd,
        sync_parent,
        sync_child,
        stderr_parent,
        stderr_child,
        spec,
    })
}

fn spawn_clone3(spec: &ChildSpec) -> Result<(i32, OwnedFd), ExecFailure> {
    let flags: u64 = (libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWCGROUP
        | libc::CLONE_PIDFD) as u64;
    let mut pidfd: u64 = 0;
    let mut args = CloneArgs {
        flags,
        pidfd: &mut pidfd as *mut u64 as u64,
        exit_signal: libc::SIGCHLD as u64,
        ..CloneArgs::default()
    };
    // SAFETY: `args` is a plain 64-byte struct; the child continues on the
    // same (COW) stack and only reads `spec`.
    let r = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &mut args as *mut CloneArgs,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    let pid = if r == -1 {
        return Err(parent_setup(
            "parent.clone3",
            std::io::Error::last_os_error(),
            String::new(),
        ));
    } else if r == 0 {
        // SAFETY: child entry never returns.
        unsafe { child::entry(spec) }
    } else {
        r as i32
    };
    // SAFETY: the CLONE_PIDFD out-param was filled by a successful clone3.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };
    Ok((pid, pidfd))
}

/// Executes a dual-sandbox interactive run (`solution` <-> `interactor`) end to
/// end on Linux using direct kernel pipes. The GIL must be released.
pub fn interact(
    sol_rootfs: &Path,
    sol_params: &ExecParams,
    inter_rootfs: &Path,
    inter_params: &ExecParams,
    opts: &InteractOptions,
) -> Result<InteractOutcome, ExecFailure> {
    let debug = debug_enabled();
    let hardening_off =
        std::env::var_os("RIVER_HARDENING").is_some_and(|v| v == std::ffi::OsStr::new("off"));
    log(
        debug,
        &format!(
            "interact starting: solution={:?} interactor={:?}",
            sol_params.executable, inter_params.executable
        ),
    );

    let seccomp_programs: &'static [BpfProgram] = if hardening_off {
        &[]
    } else {
        seccomp::cached_programs().map_err(ExecFailure::Host)?
    };
    let landlock_masks = if hardening_off {
        None
    } else {
        landlock::cached_masks()
    };

    // 1. Direct kernel pipes: s2i (solution stdout -> interactor stdin) and
    //    i2s (interactor stdout -> solution stdin). Both are O_CLOEXEC;
    //    child.rs dup2s its own ends to 0/1 and marks all >= 3 CLOEXEC.
    let (s2i_r, s2i_w) = {
        let (r, w) = io::pipe()
            .map_err(|e| parent_setup("parent.pipes", e, "solution->interactor".to_string()))?;
        // SAFETY: each raw fd is wrapped exactly once, right after creation.
        unsafe { (OwnedFd::from_raw_fd(r), OwnedFd::from_raw_fd(w)) }
    };
    let (i2s_r, i2s_w) = {
        let (r, w) = io::pipe()
            .map_err(|e| parent_setup("parent.pipes", e, "interactor->solution".to_string()))?;
        // SAFETY: each raw fd is wrapped exactly once, right after creation.
        unsafe { (OwnedFd::from_raw_fd(r), OwnedFd::from_raw_fd(w)) }
    };

    // 2. Prepare both sandboxes independently.
    let sol = prepare_interact_child(
        sol_rootfs,
        sol_params,
        i2s_r.as_raw_fd(),
        s2i_w.as_raw_fd(),
        debug,
        seccomp_programs,
        landlock_masks,
    )
    .map_err(|e| common::tag_setup_failure(InteractRole::Solution, e))?;

    let inter = prepare_interact_child(
        inter_rootfs,
        inter_params,
        s2i_r.as_raw_fd(),
        i2s_w.as_raw_fd(),
        debug,
        seccomp_programs,
        landlock_masks,
    )
    .map_err(|e| common::tag_setup_failure(InteractRole::Interactor, e))?;

    // 3. Clone both children.
    let (sol_pid, sol_pidfd) = spawn_clone3(&sol.spec)
        .map_err(|e| common::tag_setup_failure(InteractRole::Solution, e))?;
    let (int_pid, int_pidfd) = match spawn_clone3(&inter.spec) {
        Ok(pair) => pair,
        Err(e) => {
            kill_child(sol_pid, sol_pidfd.as_raw_fd());
            return Err(common::tag_setup_failure(InteractRole::Interactor, e));
        }
    };

    // 4. Immediately close every child-side fd in the parent so pipe EOFs
    //    propagate as soon as either participant exits.
    drop(s2i_r);
    drop(s2i_w);
    drop(i2s_r);
    drop(i2s_w);
    drop(sol.sync_child);
    drop(sol.stderr_child);
    drop(inter.sync_child);
    drop(inter.stderr_child);

    // 5. Park both children in their respective run cgroups before "go".
    if let Err(msg) = sol.run_cg.attach(sol_pid) {
        kill_child(sol_pid, sol_pidfd.as_raw_fd());
        kill_child(int_pid, int_pidfd.as_raw_fd());
        return Err(common::tag_setup_failure(
            InteractRole::Solution,
            ExecFailure::Host(msg),
        ));
    }
    if let Err(msg) = inter.run_cg.attach(int_pid) {
        kill_child(sol_pid, sol_pidfd.as_raw_fd());
        kill_child(int_pid, int_pidfd.as_raw_fd());
        return Err(common::tag_setup_failure(
            InteractRole::Interactor,
            ExecFailure::Host(msg),
        ));
    }

    // 6. Simultaneous "go" + single-thread epoll supervision.
    let t0 = Instant::now();
    if let Err(e) = io::write_all_fd(sol.sync_parent.as_raw_fd(), b"g") {
        kill_child(sol_pid, sol_pidfd.as_raw_fd());
        kill_child(int_pid, int_pidfd.as_raw_fd());
        return Err(common::tag_setup_failure(
            InteractRole::Solution,
            parent_setup("parent.go", e, "sync socket".to_string()),
        ));
    }
    if let Err(e) = io::write_all_fd(inter.sync_parent.as_raw_fd(), b"g") {
        kill_child(sol_pid, sol_pidfd.as_raw_fd());
        kill_child(int_pid, int_pidfd.as_raw_fd());
        return Err(common::tag_setup_failure(
            InteractRole::Interactor,
            parent_setup("parent.go", e, "sync socket".to_string()),
        ));
    }

    let sol_wall_ms =
        common::effective_wall_limit_ms(sol_params.wall_time_limit_ms, opts.wall_time_limit_ms);
    let int_wall_ms =
        common::effective_wall_limit_ms(inter_params.wall_time_limit_ms, opts.wall_time_limit_ms);
    let cap_duration = |ms: u64| Duration::from_millis(ms.min(365 * 24 * 3600 * 1000));
    let overall_wall_deadline = opts.wall_time_limit_ms.map(|ms| t0 + cap_duration(ms));

    let pair = match supervise::run_pair(
        supervise::PairParticipant {
            pid: sol_pid,
            pidfd: sol_pidfd,
            sync: sol.sync_parent,
            stderr: sol.stderr_parent,
            stderr_limit_bytes: sol_params.stderr_limit_bytes,
            wall_limit: sol_params.wall_time_limit_ms.map(cap_duration),
            cgroup: sol.run_cg.clone(),
        },
        supervise::PairParticipant {
            pid: int_pid,
            pidfd: int_pidfd,
            sync: inter.sync_parent,
            stderr: inter.stderr_parent,
            stderr_limit_bytes: inter_params.stderr_limit_bytes,
            wall_limit: inter_params.wall_time_limit_ms.map(cap_duration),
            cgroup: inter.run_cg.clone(),
        },
        t0,
        overall_wall_deadline,
        opts.grace_period_ms,
    ) {
        Ok(value) => value,
        Err(supervise::Error::Interrupted) => return Err(ExecFailure::Interrupted),
        Err(supervise::Error::Io(msg)) => {
            return Err(ExecFailure::Setup {
                step: "parent.supervise",
                errno: 0,
                context: msg,
            });
        }
    };

    // 7. Reap both children and check pre-exec setup errors.
    let sol_wait = waitpid_blocking(sol_pid);
    let int_wait = waitpid_blocking(int_pid);
    let total_wall_ms = t0.elapsed().as_millis() as u64;
    let (sol_exit, sol_sig) = decode_status(sol_wait);
    let (int_exit, int_sig) = decode_status(int_wait);

    if let Some((raw_step, errno)) = pair.solution.supervised.setup_error {
        let _ = sol.run_cg.finish(0);
        let _ = inter.run_cg.finish(0);
        return Err(common::tag_setup_failure(
            InteractRole::Solution,
            decode_setup_error(raw_step, errno, &sol_params.executable),
        ));
    }
    if let Some((raw_step, errno)) = pair.interactor.supervised.setup_error {
        let _ = sol.run_cg.finish(0);
        let _ = inter.run_cg.finish(0);
        return Err(common::tag_setup_failure(
            InteractRole::Interactor,
            decode_setup_error(raw_step, errno, &inter_params.executable),
        ));
    }

    // 8. Finish both cgroups and classify independent verdicts.
    let sol_metrics = sol
        .run_cg
        .finish(pair.solution.supervised.cpu_baseline_usec);
    let int_metrics = inter
        .run_cg
        .finish(pair.interactor.supervised.cpu_baseline_usec);

    let sol_terminated_by_peer = pair.peer_killed_solution && sol_exit != Some(0);
    let sol_peer_grace = if sol_terminated_by_peer {
        opts.grace_period_ms
    } else {
        None
    };

    let sol_file_over = output_file_over(sol.work_fd.as_raw_fd(), sol_params, sol_exit);
    let (sol_status, sol_error) = classify(
        sol_exit,
        sol_sig,
        pair.solution.supervised.wall_time_used_ms,
        &pair.solution.supervised,
        &sol_metrics,
        &sol_file_over,
        sol_params,
        sol_wall_ms,
        sol_peer_grace,
    );
    let int_file_over = output_file_over(inter.work_fd.as_raw_fd(), inter_params, int_exit);
    let (int_status, int_error) = classify(
        int_exit,
        int_sig,
        pair.interactor.supervised.wall_time_used_ms,
        &pair.interactor.supervised,
        &int_metrics,
        &int_file_over,
        inter_params,
        int_wall_ms,
        None,
    );

    let mut sol_outcome = Outcome {
        status: sol_status,
        exit_code: sol_exit,
        signal: sol_sig,
        cpu_time_used_ms: sol_metrics.cpu_time_used_ms,
        wall_time_used_ms: pair.solution.supervised.wall_time_used_ms,
        memory_used_bytes: sol_metrics.memory_used_bytes,
        stdout: None,
        stderr: if sol_params.stderr_file.is_some() {
            None
        } else {
            Some(pair.solution.stderr_buf)
        },
        files: Vec::new(),
        error: sol_error,
    };
    let mut int_outcome = Outcome {
        status: int_status,
        exit_code: int_exit,
        signal: int_sig,
        cpu_time_used_ms: int_metrics.cpu_time_used_ms,
        wall_time_used_ms: pair.interactor.supervised.wall_time_used_ms,
        memory_used_bytes: int_metrics.memory_used_bytes,
        stdout: None,
        stderr: if inter_params.stderr_file.is_some() {
            None
        } else {
            Some(pair.interactor.stderr_buf)
        },
        files: Vec::new(),
        error: int_error,
    };

    // 9. copy_out for both participants; if one fails, still attach the
    //    complete InteractOutcome so the caller keeps both ExecResults.
    let sol_copy = io::read_copy_out(
        sol.work_fd.as_raw_fd(),
        &sol_params.cwd,
        &sol_params.copy_out,
        sol_params.copy_out_limit_bytes,
    );
    let int_copy = io::read_copy_out(
        inter.work_fd.as_raw_fd(),
        &inter_params.cwd,
        &inter_params.copy_out,
        inter_params.copy_out_limit_bytes,
    );

    let mut first_copy_err: Option<(InteractRole, io::CopyOutFailure)> = None;
    match sol_copy {
        Ok(files) => sol_outcome.files = files,
        Err(failure) => first_copy_err = Some((InteractRole::Solution, failure)),
    }
    match int_copy {
        Ok(files) => int_outcome.files = files,
        Err(failure) => {
            if first_copy_err.is_none() {
                first_copy_err = Some((InteractRole::Interactor, failure));
            }
        }
    }

    let interact_outcome = InteractOutcome {
        solution: sol_outcome,
        interactor: int_outcome,
        wall_time_used_ms: total_wall_ms,
        first_exited: pair.first_exited,
        solution_finished_at_ms: pair.solution.finished_at_ms,
        interactor_finished_at_ms: pair.interactor.finished_at_ms,
        solution_terminated_by_peer: sol_terminated_by_peer,
    };

    if let Some((role, failure)) = first_copy_err {
        return Err(ExecFailure::InteractCopyOut {
            role,
            key: failure.key,
            reason: failure.reason,
            interact: Box::new(interact_outcome),
        });
    }

    Ok(interact_outcome)
}

fn tmpfs_mount_opts(memory_limit_bytes: Option<u64>) -> CString {
    match memory_limit_bytes {
        Some(bytes) => CString::new(format!("mode=1777,size={bytes}"))
            .expect("numeric tmpfs mount options contain no NUL"),
        None => CString::new("mode=1777").expect("static tmpfs mount options contain no NUL"),
    }
}

fn decode_setup_error(raw_step: u32, errno: i32, executable: &str) -> ExecFailure {
    let (step, context) = match Step::from_raw(raw_step) {
        Some(step @ Step::Chdir) => (step.name(), "cwd does not exist".to_string()),
        Some(step @ Step::Execve) => (
            step.name(),
            format!("executable {executable:?} could not be started"),
        ),
        Some(step) => (step.name(), String::new()),
        None => ("child", format!("unknown step {raw_step}")),
    };
    ExecFailure::Setup {
        step,
        errno,
        context,
    }
}

fn kill_child(pid: i32, pidfd: RawFd) {
    // SAFETY: pidfd_send_signal(2) with a null siginfo.
    let _ = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd,
            libc::SIGKILL as libc::c_int,
            std::ptr::null::<libc::c_void>(),
            0u32,
        )
    };
    supervise::reap(pid);
}

fn output_file_over(work_fd: RawFd, p: &ExecParams, exit_code: Option<i32>) -> Vec<&'static str> {
    let mut over = Vec::new();
    for (name, file, limit) in [
        ("stdout", p.stdout_file.as_deref(), p.stdout_limit_bytes),
        ("stderr", p.stderr_file.as_deref(), p.stderr_limit_bytes),
    ] {
        let (Some(file), Some(limit)) = (file, limit) else {
            continue;
        };
        let Ok(path) = io::normalized_sandbox_path(file, &p.cwd) else {
            continue;
        };
        if !path.starts_with("/work") {
            continue;
        }
        if io::open_beneath(work_fd, &path).is_ok_and(|f| {
            f.metadata().is_ok_and(|meta| {
                meta.is_file()
                    && (meta.len() > limit || (meta.len() == limit && exit_code != Some(0)))
            })
        }) {
            over.push(name);
        }
    }
    over
}

#[allow(clippy::too_many_arguments)]
fn classify(
    exit_code: Option<i32>,
    signal: Option<i32>,
    wall_time_used_ms: u64,
    supervised: &supervise::Supervised,
    metrics: &cgroup::RunMetrics,
    file_over: &[&'static str],
    p: &ExecParams,
    effective_wall_limit_ms: Option<u64>,
    terminated_by_peer_grace_ms: Option<u64>,
) -> (String, Option<String>) {
    let mut culprits: Vec<&str> = Vec::new();
    if supervised.stdout_over {
        culprits.push("stdout");
    }
    if supervised.stderr_over {
        culprits.push("stderr");
    }
    culprits.extend(file_over.iter().copied());
    if culprits.is_empty() && signal == Some(libc::SIGXFSZ) {
        culprits.push("a *_file write hit RLIMIT_FSIZE");
    }
    if !culprits.is_empty() {
        return (
            "OLE".to_string(),
            Some(format!("output limit exceeded ({})", culprits.join(", "))),
        );
    }

    if metrics.oom_kill {
        return (
            "MLE".to_string(),
            Some(match p.memory_limit_bytes {
                Some(limit) => {
                    format!("the sandbox was OOM-killed (memory_limit_bytes={limit})")
                }
                None => "the sandbox was OOM-killed".to_string(),
            }),
        );
    }
    if let Some(limit) = p.memory_limit_bytes
        && metrics.memory_used_bytes >= limit
        && exit_code != Some(0)
    {
        return (
            "MLE".to_string(),
            Some(format!(
                "memory used {} bytes, at or above memory_limit_bytes={limit}",
                metrics.memory_used_bytes
            )),
        );
    }

    if supervised.wall_timeout {
        return (
            "TLE".to_string(),
            Some(format!(
                "wall time used {wall_time_used_ms} ms, at the wall_time_limit_ms={} deadline (killed)",
                effective_wall_limit_ms
                    .or(p.wall_time_limit_ms)
                    .unwrap_or_default()
            )),
        );
    }
    if signal == Some(libc::SIGXCPU) {
        return (
            "TLE".to_string(),
            Some("cpu time limit reached (SIGXCPU)".to_string()),
        );
    }
    if let Some(limit) = p.cpu_time_limit_ms
        && metrics.cpu_time_used_ms > limit
    {
        return (
            "TLE".to_string(),
            Some(format!(
                "cpu time used {} ms exceeds cpu_time_limit_ms={limit}",
                metrics.cpu_time_used_ms
            )),
        );
    }

    if let Some(grace_ms) = terminated_by_peer_grace_ms
        && exit_code != Some(0)
    {
        return (
            "RE".to_string(),
            Some(format!(
                "killed after interactor exited (grace_period_ms={grace_ms})"
            )),
        );
    }

    match (exit_code, signal) {
        (Some(0), _) => ("AC".to_string(), None),
        (Some(code), _) => ("RE".to_string(), Some(format!("exited with code {code}"))),
        (None, Some(sig)) => (
            "RE".to_string(),
            Some(format!(
                "killed by signal {sig} ({})",
                common::signal_name(sig)
            )),
        ),
        (None, None) => (
            "RE".to_string(),
            Some("the child did not report an exit status".to_string()),
        ),
    }
}

fn parent_setup(step: &'static str, e: std::io::Error, context: String) -> ExecFailure {
    ExecFailure::Setup {
        step,
        errno: e.raw_os_error().unwrap_or(0),
        context: if context.is_empty() {
            e.to_string()
        } else {
            format!("{context}: {e}")
        },
    }
}

fn waitpid_blocking(pid: i32) -> libc::c_int {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `status` is a valid out-pointer.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            return status;
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return -1;
        }
    }
}

fn decode_status(status: libc::c_int) -> (Option<i32>, Option<i32>) {
    if libc::WIFEXITED(status) {
        (Some(libc::WEXITSTATUS(status)), None)
    } else if libc::WIFSIGNALED(status) {
        (None, Some(libc::WTERMSIG(status)))
    } else {
        (None, None)
    }
}
