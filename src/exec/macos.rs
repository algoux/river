//! macOS development/testing execution backend using process groups,
//! `setrlimit`, `wait4`, and `libproc` resource monitoring.
//!
//! Provides resource limits (wall time, CPU time, memory footprint, output
//! caps, soft proc count, rlimits) and clean process-tree teardown via
//! `kill(-pgid, SIGKILL)`, without OS-level security isolation.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use pyo3::Python;

use crate::preflight;

use super::common::{
    self, DirCleanup, ExecFailure, ExecParams, InteractOptions, InteractOutcome, InteractRole,
    Outcome, VerdictInput, debug_enabled, log,
};

static WORK_SEQ: AtomicU64 = AtomicU64::new(0);

const PROC_PGRP_ONLY: u32 = 2;

unsafe extern "C" {
    fn proc_listpids(
        r#type: u32,
        typeinfo: u32,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

/// Executes one run end to end on macOS. The GIL must be released.
pub fn run(_rootfs: &Path, p: &ExecParams) -> Result<Outcome, ExecFailure> {
    let debug = debug_enabled();
    log(
        debug,
        &format!(
            "macos exec starting: executable={:?} cwd={:?}",
            p.executable, p.cwd
        ),
    );

    // 1. Per-run host work_dir and tmp_dir.
    let base = preflight::cached_workdir_base().map_err(ExecFailure::Host)?;
    let run_root = base
        .join(std::process::id().to_string())
        .join(WORK_SEQ.fetch_add(1, Ordering::Relaxed).to_string());
    let work_dir = run_root.join("work");
    let tmp_dir = run_root.join("tmp");
    fs::create_dir_all(&work_dir)
        .map_err(|e| ExecFailure::Host(format!("cannot create {}: {e}", work_dir.display())))?;
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| ExecFailure::Host(format!("cannot create {}: {e}", tmp_dir.display())))?;
    let _cleanup = DirCleanup(run_root);

    // 2. Write copy_in entries into work_dir.
    common::write_copy_in(&work_dir, &p.cwd, &p.copy_in).map_err(ExecFailure::Rootfs)?;

    // 3. Validate cwd (mapped to host path).
    let norm_cwd = common::normalized_sandbox_path(&p.cwd, "/").map_err(ExecFailure::BadParams)?;
    let host_cwd = common::map_sandbox_path(&work_dir, &tmp_dir, &norm_cwd);
    if !host_cwd.is_dir() {
        return Err(ExecFailure::Setup {
            step: "child.chdir",
            errno: libc::ENOENT,
            context: "cwd does not exist".to_string(),
        });
    }

    // 4. Resolve executable against /work, /tmp, or envs["PATH"].
    let resolved_exe = resolve_executable(&p.executable, &p.envs, &work_dir, &tmp_dir)?;
    log(
        debug,
        &format!("resolved executable: {}", resolved_exe.display()),
    );

    // 5. Configure Command + stdio.
    let mut cmd = Command::new(&resolved_exe);
    cmd.args(&p.args);
    cmd.current_dir(&host_cwd);
    cmd.env_clear();
    cmd.envs(&p.envs);

    if let Some(ref file) = p.stdin_file {
        let path = resolve_stdio_path(file, &norm_cwd, &work_dir, &tmp_dir)?;
        let f = File::open(&path).map_err(|e| setup_io("child.stdio", e))?;
        cmd.stdin(Stdio::from(f));
    } else if p.stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    if let Some(ref file) = p.stdout_file {
        let path = resolve_stdio_path(file, &norm_cwd, &work_dir, &tmp_dir)?;
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .map_err(|e| setup_io("child.stdio", e))?;
        cmd.stdout(Stdio::from(f));
    } else {
        cmd.stdout(Stdio::piped());
    }

    if let Some(ref file) = p.stderr_file {
        let path = resolve_stdio_path(file, &norm_cwd, &work_dir, &tmp_dir)?;
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .map_err(|e| setup_io("child.stdio", e))?;
        cmd.stderr(Stdio::from(f));
    } else {
        cmd.stderr(Stdio::piped());
    }

    // 6. Pre-exec: new process group + rlimits.
    let cpu_rlimit = p.cpu_time_limit_ms.map(|ms| {
        let soft = ms.div_ceil(1000) as libc::rlim_t;
        (soft, soft + 1)
    });
    let fsize_rlimit: Option<libc::rlim_t> = [
        p.stdout_limit_bytes.filter(|_| p.stdout_file.is_some()),
        p.stderr_limit_bytes.filter(|_| p.stderr_file.is_some()),
    ]
    .into_iter()
    .flatten()
    .max();
    let nofile_rlimit = p.open_file_limit;
    let stack_rlimit = p.stack_limit_bytes;
    let as_rlimit = p.address_space_limit_bytes;

    // SAFETY: Only async-signal-safe syscalls (setpgid, setrlimit) are called.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some((soft, hard)) = cpu_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: soft,
                    rlim_max: hard,
                };
                if libc::setrlimit(libc::RLIMIT_CPU, &rl) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if let Some(v) = fsize_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: v,
                    rlim_max: v,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &rl) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if let Some(v) = nofile_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: v,
                    rlim_max: v,
                };
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
            if let Some(v) = stack_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: v,
                    rlim_max: v,
                };
                let _ = libc::setrlimit(libc::RLIMIT_STACK, &rl);
            }
            if let Some(v) = as_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: v,
                    rlim_max: v,
                };
                let _ = libc::setrlimit(libc::RLIMIT_AS, &rl);
            }
            Ok(())
        });
    }

    let t0 = Instant::now();
    let mut child = cmd.spawn().map_err(|e| ExecFailure::Setup {
        step: "child.execve",
        errno: e.raw_os_error().unwrap_or(0),
        context: format!("executable {:?} could not be started", p.executable),
    })?;
    let pid = child.id() as libc::pid_t;

    // 7. Start pipe I/O threads.
    let stdin_thread = child
        .stdin
        .take()
        .map(|w| common::spawn_pipe_writer(w, p.stdin.clone().unwrap_or_default()));

    let stdout_over_flag = Arc::new(AtomicBool::new(false));
    let stderr_over_flag = Arc::new(AtomicBool::new(false));

    let stdout_thread = child.stdout.take().map(|r| {
        let flag = stdout_over_flag.clone();
        common::spawn_pipe_reader(r, p.stdout_limit_bytes, move || {
            flag.store(true, Ordering::SeqCst);
            kill_pgrp(pid);
        })
    });
    let stderr_thread = child.stderr.take().map(|r| {
        let flag = stderr_over_flag.clone();
        common::spawn_pipe_reader(r, p.stderr_limit_bytes, move || {
            flag.store(true, Ordering::SeqCst);
            kill_pgrp(pid);
        })
    });

    // 8. Monitor loop: wait4(WNOHANG) + wall deadline + memory/proc polling + Ctrl-C.
    let wall_deadline = p
        .wall_time_limit_ms
        .map(|ms| t0 + Duration::from_millis(ms.min(365 * 24 * 3600 * 1000)));
    let mut wall_timeout = false;
    let mut oom_kill = false;
    let mut interrupted = false;
    let mut peak_mem_bytes: u64 = 0;
    let mut wait_status: libc::c_int = 0;
    let mut rusage: libc::rusage = unsafe { std::mem::zeroed() };
    let mut last_signal_check = Instant::now();

    loop {
        // SAFETY: `wait_status` and `rusage` are valid stack out-pointers.
        let r = unsafe { libc::wait4(pid, &mut wait_status, libc::WNOHANG, &mut rusage) };
        if r == pid {
            break;
        }
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                break;
            }
            continue;
        }

        // Wall-clock deadline check.
        if let Some(deadline) = wall_deadline
            && !wall_timeout
            && Instant::now() >= deadline
        {
            wall_timeout = true;
            kill_pgrp(pid);
        }

        // Poll process group memory footprint and process count.
        let (pgrp_count, pgrp_mem) = sample_pgrp(pid);
        if pgrp_mem > peak_mem_bytes {
            peak_mem_bytes = pgrp_mem;
        }
        if let Some(mem_limit) = p.memory_limit_bytes
            && !oom_kill
            && pgrp_mem > mem_limit
        {
            oom_kill = true;
            kill_pgrp(pid);
        }
        if let Some(proc_limit) = p.proc_limit
            && (pgrp_count as u64) > proc_limit
        {
            kill_pgrp(pid);
        }

        // Ctrl-C checkpoint every 50 ms.
        if last_signal_check.elapsed() >= Duration::from_millis(50) {
            last_signal_check = Instant::now();
            if Python::attach(|py| py.check_signals()).is_err() {
                interrupted = true;
                kill_pgrp(pid);
                reap_blocking(pid, &mut wait_status, &mut rusage);
                break;
            }
        }

        std::thread::sleep(Duration::from_millis(10));
    }

    // Ensure any surviving descendants in the process group are cleaned up.
    kill_pgrp(pid);

    if let Some(t) = stdin_thread {
        let _ = t.join();
    }
    let (stdout_buf, stdout_over) = match stdout_thread {
        Some(t) => t.join().unwrap_or_default(),
        None => (Vec::new(), false),
    };
    let (stderr_buf, stderr_over) = match stderr_thread {
        Some(t) => t.join().unwrap_or_default(),
        None => (Vec::new(), false),
    };
    let stdout_over = stdout_over || stdout_over_flag.load(Ordering::SeqCst);
    let stderr_over = stderr_over || stderr_over_flag.load(Ordering::SeqCst);

    if interrupted {
        return Err(ExecFailure::Interrupted);
    }

    let wall_time_used_ms = t0.elapsed().as_millis() as u64;
    let (exit_code, signal) = decode_status(wait_status);

    // On macOS, ru_maxrss is in bytes.
    let ru_mem = rusage.ru_maxrss.max(0) as u64;
    let memory_used_bytes = peak_mem_bytes.max(ru_mem);
    let cpu_us = (rusage.ru_utime.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(rusage.ru_utime.tv_usec.max(0) as u64)
        .saturating_add(
            (rusage.ru_stime.tv_sec.max(0) as u64)
                .saturating_mul(1_000_000)
                .saturating_add(rusage.ru_stime.tv_usec.max(0) as u64),
        );
    let cpu_time_used_ms = if cpu_us == 0 {
        0
    } else {
        cpu_us.div_ceil(1000)
    };

    log(
        debug,
        &format!(
            "macos run done: exit_code={exit_code:?} signal={signal:?} cpu={cpu_time_used_ms}ms wall={wall_time_used_ms}ms mem={memory_used_bytes}B"
        ),
    );

    let file_over = common::output_file_over_portable(&work_dir, p, exit_code);
    let (status, error) = common::classify_verdict(
        &VerdictInput {
            exit_code,
            signal,
            wall_time_used_ms,
            cpu_time_used_ms,
            memory_used_bytes,
            wall_timeout,
            wall_limit_ms: p.wall_time_limit_ms,
            cpu_timeout: false,
            oom_kill,
            stdout_over,
            stderr_over,
            file_over: &file_over,
            terminated_by_peer_grace_ms: None,
        },
        p,
    );

    let mut outcome = Outcome {
        status,
        exit_code,
        signal,
        cpu_time_used_ms,
        wall_time_used_ms,
        memory_used_bytes,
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

    let files = match common::read_copy_out_portable(
        &work_dir,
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

fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid out-array of two ints.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Fresh pipe fds wrapped once immediately.
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for &fd in &fds {
        // SAFETY: Setting FD_CLOEXEC on a freshly created pipe fd.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((r, w))
}

struct PreparedMacParticipant {
    _cleanup: DirCleanup,
    work_dir: PathBuf,
    cmd: Command,
}

fn prepare_mac_participant(
    p: &ExecParams,
    stdin_fd: OwnedFd,
    stdout_fd: OwnedFd,
) -> Result<PreparedMacParticipant, ExecFailure> {
    let base = preflight::cached_workdir_base().map_err(ExecFailure::Host)?;
    let run_root = base
        .join(std::process::id().to_string())
        .join(WORK_SEQ.fetch_add(1, Ordering::Relaxed).to_string());
    let work_dir = run_root.join("work");
    let tmp_dir = run_root.join("tmp");
    fs::create_dir_all(&work_dir)
        .map_err(|e| ExecFailure::Host(format!("cannot create {}: {e}", work_dir.display())))?;
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| ExecFailure::Host(format!("cannot create {}: {e}", tmp_dir.display())))?;
    let cleanup = DirCleanup(run_root);

    common::write_copy_in(&work_dir, &p.cwd, &p.copy_in).map_err(ExecFailure::Rootfs)?;

    let norm_cwd = common::normalized_sandbox_path(&p.cwd, "/").map_err(ExecFailure::BadParams)?;
    let host_cwd = common::map_sandbox_path(&work_dir, &tmp_dir, &norm_cwd);
    if !host_cwd.is_dir() {
        return Err(ExecFailure::Setup {
            step: "child.chdir",
            errno: libc::ENOENT,
            context: "cwd does not exist".to_string(),
        });
    }

    let resolved_exe = resolve_executable(&p.executable, &p.envs, &work_dir, &tmp_dir)?;

    let mut cmd = Command::new(&resolved_exe);
    cmd.args(&p.args);
    cmd.current_dir(&host_cwd);
    cmd.env_clear();
    cmd.envs(&p.envs);
    cmd.stdin(Stdio::from(stdin_fd));
    cmd.stdout(Stdio::from(stdout_fd));

    if let Some(ref file) = p.stderr_file {
        let path = resolve_stdio_path(file, &norm_cwd, &work_dir, &tmp_dir)?;
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .map_err(|e| setup_io("child.stdio", e))?;
        cmd.stderr(Stdio::from(f));
    } else {
        cmd.stderr(Stdio::piped());
    }

    let cpu_rlimit = p.cpu_time_limit_ms.map(|ms| {
        let soft = ms.div_ceil(1000) as libc::rlim_t;
        (soft, soft + 1)
    });
    let fsize_rlimit: Option<libc::rlim_t> =
        p.stderr_limit_bytes.filter(|_| p.stderr_file.is_some());
    let nofile_rlimit = p.open_file_limit;
    let stack_rlimit = p.stack_limit_bytes;
    let as_rlimit = p.address_space_limit_bytes;

    // SAFETY: Only async-signal-safe syscalls (setpgid, setrlimit) are called.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some((soft, hard)) = cpu_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: soft,
                    rlim_max: hard,
                };
                if libc::setrlimit(libc::RLIMIT_CPU, &rl) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if let Some(v) = fsize_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: v,
                    rlim_max: v,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &rl) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if let Some(v) = nofile_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: v,
                    rlim_max: v,
                };
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
            if let Some(v) = stack_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: v,
                    rlim_max: v,
                };
                let _ = libc::setrlimit(libc::RLIMIT_STACK, &rl);
            }
            if let Some(v) = as_rlimit {
                let rl = libc::rlimit {
                    rlim_cur: v,
                    rlim_max: v,
                };
                let _ = libc::setrlimit(libc::RLIMIT_AS, &rl);
            }
            Ok(())
        });
    }

    Ok(PreparedMacParticipant {
        _cleanup: cleanup,
        work_dir,
        cmd,
    })
}

fn rusage_cpu_ms(rusage: &libc::rusage) -> u64 {
    let cpu_us = (rusage.ru_utime.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(rusage.ru_utime.tv_usec.max(0) as u64)
        .saturating_add(
            (rusage.ru_stime.tv_sec.max(0) as u64)
                .saturating_mul(1_000_000)
                .saturating_add(rusage.ru_stime.tv_usec.max(0) as u64),
        );
    if cpu_us == 0 {
        0
    } else {
        cpu_us.div_ceil(1000)
    }
}

/// Executes a dual-sandbox interactive run (`solution` <-> `interactor`) end to
/// end on macOS using direct POSIX pipes and independent process groups.
/// The GIL must be released.
pub fn interact(
    _sol_rootfs: &Path,
    sol_params: &ExecParams,
    _inter_rootfs: &Path,
    inter_params: &ExecParams,
    opts: &InteractOptions,
) -> Result<InteractOutcome, ExecFailure> {
    let debug = debug_enabled();
    log(
        debug,
        &format!(
            "macos interact starting: solution={:?} interactor={:?}",
            sol_params.executable, inter_params.executable
        ),
    );

    let (s2i_r, s2i_w) = create_cloexec_pipe().map_err(|e| setup_io("parent.pipes", e))?;
    let (i2s_r, i2s_w) = create_cloexec_pipe().map_err(|e| setup_io("parent.pipes", e))?;

    let mut sol = prepare_mac_participant(sol_params, i2s_r, s2i_w)
        .map_err(|e| common::tag_setup_failure(InteractRole::Solution, e))?;
    let mut inter = prepare_mac_participant(inter_params, s2i_r, i2s_w)
        .map_err(|e| common::tag_setup_failure(InteractRole::Interactor, e))?;

    let t0 = Instant::now();
    let mut sol_child = sol.cmd.spawn().map_err(|e| {
        common::tag_setup_failure(
            InteractRole::Solution,
            ExecFailure::Setup {
                step: "child.execve",
                errno: e.raw_os_error().unwrap_or(0),
                context: format!(
                    "executable {:?} could not be started",
                    sol_params.executable
                ),
            },
        )
    })?;
    let sol_pid = sol_child.id() as libc::pid_t;

    let mut int_child = match inter.cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            kill_pgrp(sol_pid);
            let mut st: libc::c_int = 0;
            let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
            reap_blocking(sol_pid, &mut st, &mut ru);
            return Err(common::tag_setup_failure(
                InteractRole::Interactor,
                ExecFailure::Setup {
                    step: "child.execve",
                    errno: e.raw_os_error().unwrap_or(0),
                    context: format!(
                        "executable {:?} could not be started",
                        inter_params.executable
                    ),
                },
            ));
        }
    };
    let int_pid = int_child.id() as libc::pid_t;

    // Close all parent copies of the direct pipe ends immediately.
    drop(sol.cmd);
    drop(inter.cmd);

    let sol_stderr_over_flag = Arc::new(AtomicBool::new(false));
    let int_stderr_over_flag = Arc::new(AtomicBool::new(false));
    let sol_stderr_thread = sol_child.stderr.take().map(|r| {
        let flag = sol_stderr_over_flag.clone();
        common::spawn_pipe_reader(r, sol_params.stderr_limit_bytes, move || {
            flag.store(true, Ordering::SeqCst);
            kill_pgrp(sol_pid);
        })
    });
    let int_stderr_thread = int_child.stderr.take().map(|r| {
        let flag = int_stderr_over_flag.clone();
        common::spawn_pipe_reader(r, inter_params.stderr_limit_bytes, move || {
            flag.store(true, Ordering::SeqCst);
            kill_pgrp(int_pid);
        })
    });

    let sol_wall_ms =
        common::effective_wall_limit_ms(sol_params.wall_time_limit_ms, opts.wall_time_limit_ms);
    let int_wall_ms =
        common::effective_wall_limit_ms(inter_params.wall_time_limit_ms, opts.wall_time_limit_ms);
    let cap_deadline = |ms: u64| t0 + Duration::from_millis(ms.min(365 * 24 * 3600 * 1000));
    let sol_wall_deadline = sol_wall_ms.map(cap_deadline);
    let int_wall_deadline = int_wall_ms.map(cap_deadline);

    let mut sol_exited = false;
    let mut int_exited = false;
    let mut sol_finished_at_ms: u64 = 0;
    let mut int_finished_at_ms: u64 = 0;
    let mut first_exited: Option<InteractRole> = None;

    let mut sol_wall_timeout = false;
    let mut int_wall_timeout = false;
    let mut sol_oom_kill = false;
    let mut int_oom_kill = false;
    let mut sol_peak_mem: u64 = 0;
    let mut int_peak_mem: u64 = 0;
    let mut sol_wait_status: libc::c_int = 0;
    let mut int_wait_status: libc::c_int = 0;
    let mut sol_rusage: libc::rusage = unsafe { std::mem::zeroed() };
    let mut int_rusage: libc::rusage = unsafe { std::mem::zeroed() };
    let mut grace_deadline: Option<Instant> = None;
    let mut peer_killed_sol = false;
    let mut interrupted = false;
    let mut last_signal_check = Instant::now();

    loop {
        if !sol_exited {
            // SAFETY: Valid stack out-pointers.
            let r = unsafe {
                libc::wait4(
                    sol_pid,
                    &mut sol_wait_status,
                    libc::WNOHANG,
                    &mut sol_rusage,
                )
            };
            if r == sol_pid
                || (r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted)
            {
                sol_exited = true;
                sol_finished_at_ms = t0.elapsed().as_millis() as u64;
                if first_exited.is_none() {
                    first_exited = Some(InteractRole::Solution);
                }
                kill_pgrp(sol_pid);
            }
        }
        if !int_exited {
            // SAFETY: Valid stack out-pointers.
            let r = unsafe {
                libc::wait4(
                    int_pid,
                    &mut int_wait_status,
                    libc::WNOHANG,
                    &mut int_rusage,
                )
            };
            if r == int_pid
                || (r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted)
            {
                int_exited = true;
                int_finished_at_ms = t0.elapsed().as_millis() as u64;
                if first_exited.is_none() {
                    first_exited = Some(InteractRole::Interactor);
                }
                kill_pgrp(int_pid);
            }
        }

        if sol_exited && int_exited {
            break;
        }

        if int_exited
            && !sol_exited
            && grace_deadline.is_none()
            && !peer_killed_sol
            && !sol_wall_timeout
            && let Some(grace_ms) = opts.grace_period_ms
        {
            if grace_ms == 0 {
                peer_killed_sol = true;
                kill_pgrp(sol_pid);
            } else {
                grace_deadline = Some(Instant::now() + Duration::from_millis(grace_ms));
            }
        }

        let now = Instant::now();
        if let Some(deadline) = sol_wall_deadline
            && !sol_exited
            && !sol_wall_timeout
            && now >= deadline
        {
            sol_wall_timeout = true;
            kill_pgrp(sol_pid);
        }
        if let Some(deadline) = int_wall_deadline
            && !int_exited
            && !int_wall_timeout
            && now >= deadline
        {
            int_wall_timeout = true;
            kill_pgrp(int_pid);
        }
        if let Some(deadline) = grace_deadline
            && !sol_exited
            && !peer_killed_sol
            && !sol_wall_timeout
            && now >= deadline
        {
            peer_killed_sol = true;
            kill_pgrp(sol_pid);
        }

        if !sol_exited {
            let (cnt, mem) = sample_pgrp(sol_pid);
            sol_peak_mem = sol_peak_mem.max(mem);
            if let Some(mem_limit) = sol_params.memory_limit_bytes
                && !sol_oom_kill
                && mem > mem_limit
            {
                sol_oom_kill = true;
                kill_pgrp(sol_pid);
            }
            if let Some(proc_limit) = sol_params.proc_limit
                && (cnt as u64) > proc_limit
            {
                kill_pgrp(sol_pid);
            }
        }
        if !int_exited {
            let (cnt, mem) = sample_pgrp(int_pid);
            int_peak_mem = int_peak_mem.max(mem);
            if let Some(mem_limit) = inter_params.memory_limit_bytes
                && !int_oom_kill
                && mem > mem_limit
            {
                int_oom_kill = true;
                kill_pgrp(int_pid);
            }
            if let Some(proc_limit) = inter_params.proc_limit
                && (cnt as u64) > proc_limit
            {
                kill_pgrp(int_pid);
            }
        }

        if last_signal_check.elapsed() >= Duration::from_millis(50) {
            last_signal_check = Instant::now();
            if Python::attach(|py| py.check_signals()).is_err() {
                interrupted = true;
                kill_pgrp(sol_pid);
                kill_pgrp(int_pid);
                if !sol_exited {
                    reap_blocking(sol_pid, &mut sol_wait_status, &mut sol_rusage);
                }
                if !int_exited {
                    reap_blocking(int_pid, &mut int_wait_status, &mut int_rusage);
                }
                break;
            }
        }

        std::thread::sleep(Duration::from_millis(10));
    }

    kill_pgrp(sol_pid);
    kill_pgrp(int_pid);

    let (sol_stderr_buf, sol_stderr_over) = match sol_stderr_thread {
        Some(t) => t.join().unwrap_or_default(),
        None => (Vec::new(), false),
    };
    let (int_stderr_buf, int_stderr_over) = match int_stderr_thread {
        Some(t) => t.join().unwrap_or_default(),
        None => (Vec::new(), false),
    };
    let sol_stderr_over = sol_stderr_over || sol_stderr_over_flag.load(Ordering::SeqCst);
    let int_stderr_over = int_stderr_over || int_stderr_over_flag.load(Ordering::SeqCst);

    if interrupted {
        return Err(ExecFailure::Interrupted);
    }

    let total_wall_ms = t0.elapsed().as_millis() as u64;
    let (sol_exit, sol_sig) = decode_status(sol_wait_status);
    let (int_exit, int_sig) = decode_status(int_wait_status);
    let sol_mem_bytes = sol_peak_mem.max(sol_rusage.ru_maxrss.max(0) as u64);
    let int_mem_bytes = int_peak_mem.max(int_rusage.ru_maxrss.max(0) as u64);
    let sol_cpu_ms = rusage_cpu_ms(&sol_rusage);
    let int_cpu_ms = rusage_cpu_ms(&int_rusage);

    let sol_terminated_by_peer = peer_killed_sol && sol_exit != Some(0);
    let sol_peer_grace = if sol_terminated_by_peer {
        opts.grace_period_ms
    } else {
        None
    };

    let sol_file_over = common::output_file_over_portable(&sol.work_dir, sol_params, sol_exit);
    let (sol_status, sol_error) = common::classify_verdict(
        &VerdictInput {
            exit_code: sol_exit,
            signal: sol_sig,
            wall_time_used_ms: sol_finished_at_ms,
            cpu_time_used_ms: sol_cpu_ms,
            memory_used_bytes: sol_mem_bytes,
            wall_timeout: sol_wall_timeout,
            wall_limit_ms: sol_wall_ms,
            cpu_timeout: false,
            oom_kill: sol_oom_kill,
            stdout_over: false,
            stderr_over: sol_stderr_over,
            file_over: &sol_file_over,
            terminated_by_peer_grace_ms: sol_peer_grace,
        },
        sol_params,
    );

    let int_file_over = common::output_file_over_portable(&inter.work_dir, inter_params, int_exit);
    let (int_status, int_error) = common::classify_verdict(
        &VerdictInput {
            exit_code: int_exit,
            signal: int_sig,
            wall_time_used_ms: int_finished_at_ms,
            cpu_time_used_ms: int_cpu_ms,
            memory_used_bytes: int_mem_bytes,
            wall_timeout: int_wall_timeout,
            wall_limit_ms: int_wall_ms,
            cpu_timeout: false,
            oom_kill: int_oom_kill,
            stdout_over: false,
            stderr_over: int_stderr_over,
            file_over: &int_file_over,
            terminated_by_peer_grace_ms: None,
        },
        inter_params,
    );

    let mut sol_outcome = Outcome {
        status: sol_status,
        exit_code: sol_exit,
        signal: sol_sig,
        cpu_time_used_ms: sol_cpu_ms,
        wall_time_used_ms: sol_finished_at_ms,
        memory_used_bytes: sol_mem_bytes,
        stdout: None,
        stderr: if sol_params.stderr_file.is_some() {
            None
        } else {
            Some(sol_stderr_buf)
        },
        files: Vec::new(),
        error: sol_error,
    };
    let mut int_outcome = Outcome {
        status: int_status,
        exit_code: int_exit,
        signal: int_sig,
        cpu_time_used_ms: int_cpu_ms,
        wall_time_used_ms: int_finished_at_ms,
        memory_used_bytes: int_mem_bytes,
        stdout: None,
        stderr: if inter_params.stderr_file.is_some() {
            None
        } else {
            Some(int_stderr_buf)
        },
        files: Vec::new(),
        error: int_error,
    };

    let sol_copy = common::read_copy_out_portable(
        &sol.work_dir,
        &sol_params.cwd,
        &sol_params.copy_out,
        sol_params.copy_out_limit_bytes,
    );
    let int_copy = common::read_copy_out_portable(
        &inter.work_dir,
        &inter_params.cwd,
        &inter_params.copy_out,
        inter_params.copy_out_limit_bytes,
    );

    let mut first_copy_err: Option<(InteractRole, common::CopyOutFailure)> = None;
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
        first_exited,
        solution_finished_at_ms: sol_finished_at_ms,
        interactor_finished_at_ms: int_finished_at_ms,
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

fn kill_pgrp(pgid: libc::pid_t) {
    // SAFETY: Negating pgid sends SIGKILL to every process in the group.
    unsafe {
        let _ = libc::kill(-pgid, libc::SIGKILL);
    }
}

fn reap_blocking(pid: libc::pid_t, status: &mut libc::c_int, rusage: &mut libc::rusage) {
    loop {
        // SAFETY: Valid stack out-pointers.
        let r = unsafe { libc::wait4(pid, status, 0, rusage) };
        if r == pid {
            return;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return;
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

/// Samples all live PIDs in process group `pgid`, returning `(count, total_phys_footprint_bytes)`.
fn sample_pgrp(pgid: libc::pid_t) -> (usize, u64) {
    let mut pids = [0 as libc::pid_t; 256];
    // SAFETY: `pids` is a valid mutable buffer with matching byte length.
    let bytes = unsafe {
        proc_listpids(
            PROC_PGRP_ONLY,
            pgid as u32,
            pids.as_mut_ptr() as *mut libc::c_void,
            std::mem::size_of_val(&pids) as libc::c_int,
        )
    };
    if bytes <= 0 {
        return (0, 0);
    }
    let count = (bytes as usize) / std::mem::size_of::<libc::pid_t>();
    let mut total_mem: u64 = 0;
    for &p in &pids[..count.min(pids.len())] {
        if p <= 0 {
            continue;
        }
        let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        // SAFETY: `info` matches RUSAGE_INFO_V4.
        let rc = unsafe {
            libc::proc_pid_rusage(
                p,
                libc::RUSAGE_INFO_V4,
                &mut info as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
            )
        };
        if rc == 0 {
            total_mem = total_mem.saturating_add(info.ri_phys_footprint);
        }
    }
    (count, total_mem)
}

fn resolve_stdio_path(
    file: &str,
    norm_cwd: &str,
    work_dir: &Path,
    tmp_dir: &Path,
) -> Result<PathBuf, ExecFailure> {
    let norm = common::normalized_sandbox_path(file, norm_cwd).map_err(|e| ExecFailure::Setup {
        step: "child.stdio",
        errno: 0,
        context: e,
    })?;
    Ok(common::map_sandbox_path(work_dir, tmp_dir, &norm))
}

fn resolve_executable(
    executable: &str,
    envs: &HashMap<String, String>,
    work_dir: &Path,
    tmp_dir: &Path,
) -> Result<PathBuf, ExecFailure> {
    if executable.starts_with("/work/") || executable.starts_with("/tmp/") {
        let mapped = common::map_sandbox_path(work_dir, tmp_dir, executable);
        if mapped.is_file() {
            return Ok(mapped);
        }
    } else if executable.contains('/') {
        let p = PathBuf::from(executable);
        if p.is_file() {
            return Ok(p);
        }
    } else if let Some(path_val) = envs.get("PATH") {
        for dir in path_val.split(':').filter(|d| !d.is_empty()) {
            let candidate = Path::new(dir).join(executable);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(ExecFailure::Setup {
        step: "child.execve",
        errno: libc::ENOENT,
        context: format!("executable {executable:?} could not be started"),
    })
}

fn setup_io(step: &'static str, e: io::Error) -> ExecFailure {
    ExecFailure::Setup {
        step,
        errno: e.raw_os_error().unwrap_or(0),
        context: e.to_string(),
    }
}
