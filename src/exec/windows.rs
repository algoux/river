//! Windows development/testing execution backend using Win32 Job Objects.
//!
//! Provides resource limits (wall time, CPU time, job memory, active process
//! count, output caps) and clean process-tree teardown via a Win32 Job Object +
//! IOCP, without OS-level security isolation.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use pyo3::Python;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_TERMINATE_AT_END_OF_JOB, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_END_OF_JOB_TIME_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicAccountingInformation, JobObjectEndOfJobTimeInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    GetExitCodeProcess, INFINITE, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOW, WaitForSingleObject,
};

use crate::preflight;

use super::common::{
    self, DirCleanup, ExecFailure, ExecParams, Outcome, VerdictInput, debug_enabled, log,
};

// Job Object notification message IDs (from winnt.h).
const JOB_OBJECT_MSG_END_OF_JOB_TIME: u32 = 1;
const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
const JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT: u32 = 9;
const JOB_OBJECT_MSG_JOB_MEMORY_LIMIT: u32 = 10;

/// Thread-safe wrapper around a Win32 Job Object handle so pipe reader threads
/// can terminate the job immediately on OLE.
struct JobHandle(HANDLE);

// SAFETY: Win32 HANDLEs for Job Objects are thread-safe to terminate/query.
unsafe impl Send for JobHandle {}
unsafe impl Sync for JobHandle {}

impl JobHandle {
    fn create() -> io::Result<Self> {
        // SAFETY: Anonymous job object.
        let h = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if h.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(h))
        }
    }

    fn terminate(&self, exit_code: u32) {
        // SAFETY: `self.0` is a valid job handle for the lifetime of `self`.
        unsafe {
            let _ = TerminateJobObject(self.0, exit_code);
        }
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is owned exclusively by this `JobHandle`.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct IocpHandle(HANDLE);

impl IocpHandle {
    fn create() -> io::Result<Self> {
        // SAFETY: Creating a standalone I/O completion port.
        let h = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
        if h.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(h))
        }
    }
}

impl Drop for IocpHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is owned exclusively by this `IocpHandle`.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Executes one run end to end on Windows. The GIL must be released.
pub fn run(_rootfs: &Path, p: &ExecParams) -> Result<Outcome, ExecFailure> {
    let debug = debug_enabled();
    log(
        debug,
        &format!(
            "windows exec starting: executable={:?} cwd={:?}",
            p.executable, p.cwd
        ),
    );

    // 1. Per-run host work_dir and tmp_dir.
    let base = preflight::cached_workdir_base().map_err(ExecFailure::Host)?;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let run_root = base
        .join(std::process::id().to_string())
        .join(SEQ.fetch_add(1, Ordering::Relaxed).to_string());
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
            errno: ERROR_PATH_NOT_FOUND as i32,
            context: "cwd does not exist".to_string(),
        });
    }

    // 4. Resolve executable against /work, /tmp, or envs["PATH"].
    let resolved_exe = resolve_executable(&p.executable, &p.envs, &work_dir, &tmp_dir)?;
    log(
        debug,
        &format!("resolved executable: {}", resolved_exe.display()),
    );

    // 5. Prepare stdio handles (files or pipes).
    let (stdin_child, stdin_parent): (OwnedHandle, Option<File>) =
        if let Some(ref file) = p.stdin_file {
            let path = resolve_stdio_path(file, &norm_cwd, &work_dir, &tmp_dir)?;
            let f = open_inheritable_read(&path).map_err(|e| setup_io("child.stdio", e))?;
            (f.into(), None)
        } else if p.stdin.is_some() {
            let (r, w) = create_pipe(true, false).map_err(|e| setup_io("parent.pipes", e))?;
            (r, Some(File::from(w)))
        } else {
            let nul =
                open_inheritable_read(Path::new("NUL")).map_err(|e| setup_io("child.stdio", e))?;
            (nul.into(), None)
        };

    let (stdout_child, stdout_parent, stdout_host_file): (
        OwnedHandle,
        Option<File>,
        Option<PathBuf>,
    ) = if let Some(ref file) = p.stdout_file {
        let path = resolve_stdio_path(file, &norm_cwd, &work_dir, &tmp_dir)?;
        let f = open_inheritable_write(&path).map_err(|e| setup_io("child.stdio", e))?;
        (f.into(), None, Some(path))
    } else {
        let (r, w) = create_pipe(false, true).map_err(|e| setup_io("parent.pipes", e))?;
        (w, Some(File::from(r)), None)
    };

    let (stderr_child, stderr_parent, stderr_host_file): (
        OwnedHandle,
        Option<File>,
        Option<PathBuf>,
    ) = if let Some(ref file) = p.stderr_file {
        let path = resolve_stdio_path(file, &norm_cwd, &work_dir, &tmp_dir)?;
        let f = open_inheritable_write(&path).map_err(|e| setup_io("child.stdio", e))?;
        (f.into(), None, Some(path))
    } else {
        let (r, w) = create_pipe(false, true).map_err(|e| setup_io("parent.pipes", e))?;
        (w, Some(File::from(r)), None)
    };

    // 6. Create and configure Job Object + IOCP.
    let job = Arc::new(JobHandle::create().map_err(|e| setup_io("parent.job", e))?);
    let iocp = IocpHandle::create().map_err(|e| setup_io("parent.iocp", e))?;
    configure_job(&job, &iocp, p).map_err(|e| setup_io("parent.job", e))?;

    // 7. Spawn suspended process, attach to Job, then resume.
    let cmdline = build_command_line(&resolved_exe, &p.args);
    let env_block = build_env_block(&p.envs);
    let cwd_wide = to_wide_nul(host_cwd.as_os_str());
    let mut cmdline_wide = to_wide_nul(OsStr::new(&cmdline));

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = stdin_child.as_raw_handle() as HANDLE;
    si.hStdOutput = stdout_child.as_raw_handle() as HANDLE;
    si.hStdError = stderr_child.as_raw_handle() as HANDLE;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let creation_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;

    // SAFETY: All pointers and buffers outlive the CreateProcessW call.
    let ok = unsafe {
        CreateProcessW(
            ptr::null(),
            cmdline_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1, // bInheritHandles = TRUE
            creation_flags,
            env_block.as_ptr() as *const _,
            cwd_wide.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        return Err(ExecFailure::Setup {
            step: "child.execve",
            errno: err.raw_os_error().unwrap_or(0),
            context: format!("executable {:?} could not be started", p.executable),
        });
    }

    // SAFETY: `pi.hProcess` and `pi.hThread` are valid handles from CreateProcessW.
    let proc_handle = unsafe { OwnedHandle::from_raw_handle(pi.hProcess as _) };
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(pi.hThread as _) };

    // Close our copies of the child stdio handles so pipe EOF behaves properly.
    drop(stdin_child);
    drop(stdout_child);
    drop(stderr_child);

    // Attach to Job before resuming the main thread (race-free).
    // SAFETY: `job.0` and `proc_handle` are valid handles.
    let assigned =
        unsafe { AssignProcessToJobObject(job.0, proc_handle.as_raw_handle() as HANDLE) };
    if assigned == 0 {
        let err = io::Error::last_os_error();
        job.terminate(1);
        return Err(setup_io("parent.job_assign", err));
    }

    let t0 = Instant::now();
    // SAFETY: `thread_handle` is the suspended main thread.
    if unsafe { ResumeThread(thread_handle.as_raw_handle() as HANDLE) } == u32::MAX {
        let err = io::Error::last_os_error();
        job.terminate(1);
        return Err(setup_io("parent.resume", err));
    }
    drop(thread_handle);

    // 8. Start pipe I/O threads.
    let stdin_thread =
        stdin_parent.map(|w| common::spawn_pipe_writer(w, p.stdin.clone().unwrap_or_default()));
    let stdout_over_flag = Arc::new(AtomicBool::new(false));
    let stderr_over_flag = Arc::new(AtomicBool::new(false));

    let stdout_thread = stdout_parent.map(|r| {
        let job_c = job.clone();
        let flag = stdout_over_flag.clone();
        common::spawn_pipe_reader(r, p.stdout_limit_bytes, move || {
            flag.store(true, Ordering::SeqCst);
            job_c.terminate(1);
        })
    });
    let stderr_thread = stderr_parent.map(|r| {
        let job_c = job.clone();
        let flag = stderr_over_flag.clone();
        common::spawn_pipe_reader(r, p.stderr_limit_bytes, move || {
            flag.store(true, Ordering::SeqCst);
            job_c.terminate(1);
        })
    });

    // 9. Supervise via IOCP loop.
    let wall_deadline = p
        .wall_time_limit_ms
        .map(|ms| t0 + Duration::from_millis(ms.min(365 * 24 * 3600 * 1000)));
    let mut wall_timeout = false;
    let mut cpu_timeout = false;
    let mut oom_kill = false;
    let mut file_killed = false;
    let mut interrupted = false;

    loop {
        let timeout_ms: u32 = match wall_deadline {
            Some(deadline) if !wall_timeout => {
                let now = Instant::now();
                if now >= deadline {
                    wall_timeout = true;
                    job.terminate(1);
                    50
                } else {
                    ((deadline - now).as_millis() as u64).clamp(1, 50) as u32
                }
            }
            _ => 50,
        };

        let mut msg_id: u32 = 0;
        let mut comp_key: usize = 0;
        let mut overlapped: *mut windows_sys::Win32::System::IO::OVERLAPPED = ptr::null_mut();

        // SAFETY: `iocp.0` is a valid completion port; out pointers are stack locals.
        let got = unsafe {
            GetQueuedCompletionStatus(
                iocp.0,
                &mut msg_id,
                &mut comp_key,
                &mut overlapped,
                timeout_ms,
            )
        };

        if got != 0 {
            match msg_id {
                JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => {
                    break;
                }
                JOB_OBJECT_MSG_END_OF_JOB_TIME => {
                    cpu_timeout = true;
                    job.terminate(1);
                }
                JOB_OBJECT_MSG_JOB_MEMORY_LIMIT | JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT => {
                    oom_kill = true;
                    job.terminate(1);
                }
                _ => {}
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(WAIT_TIMEOUT as i32) {
                job.terminate(1);
                break;
            }
        }

        // Check CPU time limit via Job accounting (exact user+kernel tree total,
        // <= 50ms precision in addition to the kernel PerJobUserTimeLimit backstop).
        if let Some(cpu_limit_ms) = p.cpu_time_limit_ms
            && !cpu_timeout
        {
            let (used_ms, _) = query_job_metrics(&job);
            if used_ms > cpu_limit_ms {
                cpu_timeout = true;
                job.terminate(1);
            }
        }

        // Check file-based output limits periodically (Windows has no RLIMIT_FSIZE).
        if !file_killed {
            let out_over = stdout_host_file
                .as_ref()
                .zip(p.stdout_limit_bytes)
                .is_some_and(|(path, lim)| fs::metadata(path).is_ok_and(|m| m.len() > lim));
            let err_over = stderr_host_file
                .as_ref()
                .zip(p.stderr_limit_bytes)
                .is_some_and(|(path, lim)| fs::metadata(path).is_ok_and(|m| m.len() > lim));
            if out_over || err_over {
                file_killed = true;
                job.terminate(1);
            }
        }

        // Ctrl-C checkpoint.
        if Python::attach(|py| py.check_signals()).is_err() {
            interrupted = true;
            job.terminate(1);
            break;
        }
    }

    // Ensure the primary process has exited before querying exit code & metrics.
    // SAFETY: `proc_handle` is a valid process handle.
    unsafe {
        let _ = WaitForSingleObject(proc_handle.as_raw_handle() as HANDLE, INFINITE);
    }

    // Join I/O threads so all pipes are drained and closed.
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

    // 10. Read exit code & Job Object accounting metrics.
    let mut raw_exit: u32 = 0;
    // SAFETY: `proc_handle` is valid and the process has terminated.
    let exit_code =
        if unsafe { GetExitCodeProcess(proc_handle.as_raw_handle() as HANDLE, &mut raw_exit) } != 0
        {
            Some(raw_exit as i32)
        } else {
            None
        };

    let (cpu_time_used_ms, memory_used_bytes) = query_job_metrics(&job);
    drop(proc_handle);
    drop(iocp);
    drop(job);

    log(
        debug,
        &format!(
            "windows run done: exit_code={exit_code:?} cpu={cpu_time_used_ms}ms wall={wall_time_used_ms}ms mem={memory_used_bytes}B"
        ),
    );

    // 11. Verdict classification.
    let file_over = common::output_file_over_portable(&work_dir, p, exit_code);
    let (status, error) = common::classify_verdict(
        &VerdictInput {
            exit_code,
            signal: None,
            wall_time_used_ms,
            cpu_time_used_ms,
            memory_used_bytes,
            wall_timeout,
            cpu_timeout,
            oom_kill,
            stdout_over,
            stderr_over,
            file_over: &file_over,
        },
        p,
    );

    let mut outcome = Outcome {
        status,
        exit_code,
        signal: None,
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

    // 12. copy_out.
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

fn configure_job(job: &JobHandle, iocp: &IocpHandle, p: &ExecParams) -> io::Result<()> {
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let mut flags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

    if let Some(mem) = p.memory_limit_bytes {
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.JobMemoryLimit = mem as usize;
    }
    if let Some(procs) = p.proc_limit {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = procs.clamp(1, u32::MAX as u64) as u32;
    }
    if let Some(cpu_ms) = p.cpu_time_limit_ms {
        flags |= JOB_OBJECT_LIMIT_JOB_TIME;
        info.BasicLimitInformation.PerJobUserTimeLimit = (cpu_ms as i64).saturating_mul(10_000);
    }
    info.BasicLimitInformation.LimitFlags = flags;

    // SAFETY: `info` is properly initialized and sized for JobObjectExtendedLimitInformation.
    let ok = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    if p.cpu_time_limit_ms.is_some() {
        let eoj = JOBOBJECT_END_OF_JOB_TIME_INFORMATION {
            EndOfJobTimeAction: JOB_OBJECT_TERMINATE_AT_END_OF_JOB,
        };
        // SAFETY: `eoj` matches JobObjectEndOfJobTimeInformation.
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectEndOfJobTimeInformation,
                &eoj as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_END_OF_JOB_TIME_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: job.0 as *mut _,
        CompletionPort: iocp.0,
    };
    // SAFETY: `assoc` matches JobObjectAssociateCompletionPortInformation.
    let ok = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectAssociateCompletionPortInformation,
            &assoc as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn query_job_metrics(job: &JobHandle) -> (u64, u64) {
    let mut acct: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `acct` is properly sized for JobObjectBasicAccountingInformation.
    let cpu_ms = if unsafe {
        QueryInformationJobObject(
            job.0,
            JobObjectBasicAccountingInformation,
            &mut acct as *mut _ as *mut _,
            std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    } != 0
    {
        let total_100ns =
            (acct.TotalUserTime.max(0) as u64).saturating_add(acct.TotalKernelTime.max(0) as u64);
        if total_100ns == 0 {
            0
        } else {
            total_100ns.div_ceil(10_000)
        }
    } else {
        0
    };

    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `ext` is properly sized for JobObjectExtendedLimitInformation.
    let mem_bytes = if unsafe {
        QueryInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &mut ext as *mut _ as *mut _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    } != 0
    {
        ext.PeakJobMemoryUsed as u64
    } else {
        0
    };

    (cpu_ms, mem_bytes)
}

fn create_pipe(inherit_read: bool, inherit_write: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read_h: HANDLE = ptr::null_mut();
    let mut write_h: HANDLE = ptr::null_mut();
    // SAFETY: `read_h` and `write_h` are valid out pointers.
    if unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Fresh pipe handles wrapped once.
    let r = unsafe { OwnedHandle::from_raw_handle(read_h as _) };
    let w = unsafe { OwnedHandle::from_raw_handle(write_h as _) };
    if !inherit_read {
        // SAFETY: Clear inherit flag on parent end.
        if unsafe { SetHandleInformation(r.as_raw_handle() as HANDLE, HANDLE_FLAG_INHERIT, 0) } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if !inherit_write {
        // SAFETY: Clear inherit flag on parent end.
        if unsafe { SetHandleInformation(w.as_raw_handle() as HANDLE, HANDLE_FLAG_INHERIT, 0) } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((r, w))
}

fn open_inheritable_read(path: &Path) -> io::Result<File> {
    let f = File::open(path)?;
    // SAFETY: Mark file handle inheritable for CreateProcessW.
    if unsafe {
        SetHandleInformation(
            f.as_raw_handle() as HANDLE,
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

fn open_inheritable_write(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    // SAFETY: Mark file handle inheritable for CreateProcessW.
    if unsafe {
        SetHandleInformation(
            f.as_raw_handle() as HANDLE,
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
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
    let pathext_val = envs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATHEXT"))
        .map(|(_, v)| v.as_str())
        .unwrap_or(".EXE;.CMD;.BAT;.COM");
    let exts: Vec<&str> = pathext_val.split(';').filter(|s| !s.is_empty()).collect();

    let try_candidate = |base: PathBuf| -> Option<PathBuf> {
        if base.is_file() {
            return Some(base);
        }
        if base.extension().is_none() {
            for ext in &exts {
                let mut with_ext = base.as_os_str().to_os_string();
                with_ext.push(ext);
                let p = PathBuf::from(with_ext);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    };

    if executable.starts_with("/work/") || executable.starts_with("/tmp/") {
        let mapped = common::map_sandbox_path(work_dir, tmp_dir, executable);
        if let Some(found) = try_candidate(mapped) {
            return Ok(found);
        }
    } else if executable.contains('/') || executable.contains('\\') {
        if let Some(found) = try_candidate(PathBuf::from(executable)) {
            return Ok(found);
        }
    } else if let Some((_, path_val)) = envs.iter().find(|(k, _)| k.eq_ignore_ascii_case("PATH")) {
        for dir in path_val.split(';').filter(|d| !d.is_empty()) {
            let candidate = Path::new(dir).join(executable);
            if let Some(found) = try_candidate(candidate) {
                return Ok(found);
            }
        }
    }

    Err(ExecFailure::Setup {
        step: "child.execve",
        errno: ERROR_FILE_NOT_FOUND as i32,
        context: format!("executable {executable:?} could not be started"),
    })
}

/// Quotes argv according to standard Win32 `CommandLineToArgvW` rules.
fn build_command_line(exe: &Path, args: &[String]) -> String {
    let mut out = String::new();
    push_win_arg(&mut out, &exe.to_string_lossy());
    for arg in args {
        out.push(' ');
        push_win_arg(&mut out, arg);
    }
    out
}

fn push_win_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty() || arg.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"');
    if !needs_quotes {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

/// Builds a double-NUL-terminated UTF-16 environment block for CreateProcessW.
/// Auto-inherits `SystemRoot` if absent so Windows DLLs and Python can start.
fn build_env_block(envs: &HashMap<String, String>) -> Vec<u16> {
    let mut entries: Vec<(String, String)> =
        envs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    if !entries
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("SystemRoot"))
        && let Ok(sysroot) = std::env::var("SystemRoot")
    {
        entries.push(("SystemRoot".to_string(), sysroot));
    }
    // Windows requires case-insensitive sorted environment blocks.
    entries.sort_by_key(|a| a.0.to_ascii_uppercase());

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        block.extend(OsStr::new(&k).encode_wide());
        block.push(b'=' as u16);
        block.extend(OsStr::new(&v).encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn to_wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn setup_io(step: &'static str, e: io::Error) -> ExecFailure {
    ExecFailure::Setup {
        step,
        errno: e.raw_os_error().unwrap_or(0),
        context: e.to_string(),
    }
}
