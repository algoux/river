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
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, STARTUPINFOW, UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::preflight;

use super::common::{
    self, DirCleanup, ExecFailure, ExecParams, InteractOptions, InteractOutcome, InteractRole,
    Outcome, VerdictInput, debug_enabled, log,
};

static WORK_SEQ: AtomicU64 = AtomicU64::new(0);

// IOCP completion keys for `interact()`.
const KEY_SOLUTION: usize = 1;
const KEY_INTERACTOR: usize = 2;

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
            let (r, w) = create_pipe(true, false, 0).map_err(|e| setup_io("parent.pipes", e))?;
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
        let (r, w) = create_pipe(false, true, 0).map_err(|e| setup_io("parent.pipes", e))?;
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
        let (r, w) = create_pipe(false, true, 0).map_err(|e| setup_io("parent.pipes", e))?;
        (w, Some(File::from(r)), None)
    };

    // 6. Create and configure Job Object + IOCP.
    let job = Arc::new(JobHandle::create().map_err(|e| setup_io("parent.job", e))?);
    let iocp = IocpHandle::create().map_err(|e| setup_io("parent.iocp", e))?;
    configure_job(&job, &iocp, job.0 as usize, p).map_err(|e| setup_io("parent.job", e))?;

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
            wall_limit_ms: p.wall_time_limit_ms,
            cpu_timeout,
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

/// Prepared per-participant host directories, resolved command, and stderr
/// handles for [`interact`].
struct PreparedWinParticipant {
    _cleanup: DirCleanup,
    work_dir: PathBuf,
    host_cwd: PathBuf,
    resolved_exe: PathBuf,
    stderr_child: OwnedHandle,
    stderr_parent: Option<File>,
    stderr_host_file: Option<PathBuf>,
}

fn prepare_win_participant(p: &ExecParams) -> Result<PreparedWinParticipant, ExecFailure> {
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
            errno: ERROR_PATH_NOT_FOUND as i32,
            context: "cwd does not exist".to_string(),
        });
    }

    let resolved_exe = resolve_executable(&p.executable, &p.envs, &work_dir, &tmp_dir)?;

    let (stderr_child, stderr_parent, stderr_host_file): (
        OwnedHandle,
        Option<File>,
        Option<PathBuf>,
    ) = if let Some(ref file) = p.stderr_file {
        let path = resolve_stdio_path(file, &norm_cwd, &work_dir, &tmp_dir)?;
        let f = open_inheritable_write(&path).map_err(|e| setup_io("child.stdio", e))?;
        (f.into(), None, Some(path))
    } else {
        let (r, w) = create_pipe(false, true, 0).map_err(|e| setup_io("parent.pipes", e))?;
        (w, Some(File::from(r)), None)
    };

    Ok(PreparedWinParticipant {
        _cleanup: cleanup,
        work_dir,
        host_cwd,
        resolved_exe,
        stderr_child,
        stderr_parent,
        stderr_host_file,
    })
}

/// RAII wrapper for a Win32 `PROC_THREAD_ATTRIBUTE_LIST` buffer.
struct ProcAttrList {
    _buf: Vec<u64>,
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcAttrList {
    fn with_handle_list(handles: &mut [HANDLE]) -> io::Result<Self> {
        let mut size: usize = 0;
        // First call queries the required byte size (returns FALSE with ERROR_INSUFFICIENT_BUFFER).
        // SAFETY: `size` is a valid out-pointer.
        unsafe {
            let _ = InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size);
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; size.div_ceil(std::mem::size_of::<u64>())];
        let attr_ptr = buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        // SAFETY: `buf` is at least `size` bytes and 8-byte aligned.
        if unsafe { InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let list = Self {
            _buf: buf,
            ptr: attr_ptr,
        };
        // SAFETY: `handles` stays valid for the duration of `CreateProcessW`
        // (caller keeps `handles` alive until after `CreateProcessW`).
        if unsafe {
            UpdateProcThreadAttribute(
                list.ptr,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_mut_ptr() as *const _,
                std::mem::size_of_val(handles),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(list)
    }
}

impl Drop for ProcAttrList {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was initialized by `InitializeProcThreadAttributeList`.
        unsafe {
            DeleteProcThreadAttributeList(self.ptr);
        }
    }
}

fn spawn_suspended_with_handles(
    resolved_exe: &Path,
    host_cwd: &Path,
    p: &ExecParams,
    stdin_h: HANDLE,
    stdout_h: HANDLE,
    stderr_h: HANDLE,
) -> Result<(OwnedHandle, OwnedHandle), ExecFailure> {
    let cmdline = build_command_line(resolved_exe, &p.args);
    let env_block = build_env_block(&p.envs);
    let cwd_wide = to_wide_nul(host_cwd.as_os_str());
    let mut cmdline_wide = to_wide_nul(OsStr::new(&cmdline));

    let mut handles = [stdin_h, stdout_h, stderr_h];
    let attr_list = ProcAttrList::with_handle_list(&mut handles)
        .map_err(|e| setup_io("parent.proc_attr", e))?;

    let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si_ex.StartupInfo.hStdInput = stdin_h;
    si_ex.StartupInfo.hStdOutput = stdout_h;
    si_ex.StartupInfo.hStdError = stderr_h;
    si_ex.lpAttributeList = attr_list.ptr;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let creation_flags = CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT
        | EXTENDED_STARTUPINFO_PRESENT;

    // SAFETY: All pointers, strings, `handles`, and `attr_list` outlive `CreateProcessW`.
    let ok = unsafe {
        CreateProcessW(
            ptr::null(),
            cmdline_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1, // bInheritHandles = TRUE (restricted to `handles` via attribute list)
            creation_flags,
            env_block.as_ptr() as *const _,
            cwd_wide.as_ptr(),
            &si_ex.StartupInfo,
            &mut pi,
        )
    };
    drop(attr_list);
    if ok == 0 {
        let err = io::Error::last_os_error();
        return Err(ExecFailure::Setup {
            step: "child.execve",
            errno: err.raw_os_error().unwrap_or(0),
            context: format!("executable {:?} could not be started", p.executable),
        });
    }
    // SAFETY: `pi.hProcess` and `pi.hThread` are valid handles from CreateProcessW.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess as _),
            OwnedHandle::from_raw_handle(pi.hThread as _),
        )
    })
}

/// Executes a dual-sandbox interactive run (`solution` <-> `interactor`) end to
/// end on Windows using direct anonymous pipes and a single IOCP over two Job
/// Objects. The GIL must be released.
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
            "windows interact starting: solution={:?} interactor={:?}",
            sol_params.executable, inter_params.executable
        ),
    );

    // 1. Prepare both work dirs, copy_in, executables, and stderr handles.
    let sol = prepare_win_participant(sol_params)
        .map_err(|e| common::tag_setup_failure(InteractRole::Solution, e))?;
    let inter = prepare_win_participant(inter_params)
        .map_err(|e| common::tag_setup_failure(InteractRole::Interactor, e))?;

    // 2. Direct pipes (64 KiB buffer, matching Linux default). Both ends are
    //    inheritable; `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` ensures each child
    //    inherits strictly its own ends.
    let (s2i_r, s2i_w) =
        create_pipe(true, true, 65_536).map_err(|e| setup_io("parent.pipes", e))?;
    let (i2s_r, i2s_w) =
        create_pipe(true, true, 65_536).map_err(|e| setup_io("parent.pipes", e))?;

    // 3. Create one shared IOCP and two independent Job Objects.
    let iocp = IocpHandle::create().map_err(|e| setup_io("parent.iocp", e))?;
    let sol_job = Arc::new(JobHandle::create().map_err(|e| setup_io("parent.job", e))?);
    let int_job = Arc::new(JobHandle::create().map_err(|e| setup_io("parent.job", e))?);
    configure_job(&sol_job, &iocp, KEY_SOLUTION, sol_params).map_err(|e| {
        common::tag_setup_failure(InteractRole::Solution, setup_io("parent.job", e))
    })?;
    configure_job(&int_job, &iocp, KEY_INTERACTOR, inter_params).map_err(|e| {
        common::tag_setup_failure(InteractRole::Interactor, setup_io("parent.job", e))
    })?;

    // 4. Spawn both processes suspended with explicit handle allowlists.
    let (sol_proc, sol_thread) = spawn_suspended_with_handles(
        &sol.resolved_exe,
        &sol.host_cwd,
        sol_params,
        i2s_r.as_raw_handle() as HANDLE,
        s2i_w.as_raw_handle() as HANDLE,
        sol.stderr_child.as_raw_handle() as HANDLE,
    )
    .map_err(|e| common::tag_setup_failure(InteractRole::Solution, e))?;

    let (int_proc, int_thread) = match spawn_suspended_with_handles(
        &inter.resolved_exe,
        &inter.host_cwd,
        inter_params,
        s2i_r.as_raw_handle() as HANDLE,
        i2s_w.as_raw_handle() as HANDLE,
        inter.stderr_child.as_raw_handle() as HANDLE,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            // SAFETY: Terminate the suspended solution process cleanly.
            unsafe {
                let _ = AssignProcessToJobObject(sol_job.0, sol_proc.as_raw_handle() as HANDLE);
            }
            sol_job.terminate(1);
            return Err(common::tag_setup_failure(InteractRole::Interactor, e));
        }
    };

    // 5. Immediately close all child-side pipe handles in the parent.
    drop(s2i_r);
    drop(s2i_w);
    drop(i2s_r);
    drop(i2s_w);
    drop(sol.stderr_child);
    drop(inter.stderr_child);

    // 6. Attach both processes to their Jobs before resuming.
    // SAFETY: Valid Job and process handles.
    if unsafe { AssignProcessToJobObject(sol_job.0, sol_proc.as_raw_handle() as HANDLE) } == 0 {
        let err = io::Error::last_os_error();
        sol_job.terminate(1);
        int_job.terminate(1);
        return Err(common::tag_setup_failure(
            InteractRole::Solution,
            setup_io("parent.job_assign", err),
        ));
    }
    if unsafe { AssignProcessToJobObject(int_job.0, int_proc.as_raw_handle() as HANDLE) } == 0 {
        let err = io::Error::last_os_error();
        sol_job.terminate(1);
        int_job.terminate(1);
        return Err(common::tag_setup_failure(
            InteractRole::Interactor,
            setup_io("parent.job_assign", err),
        ));
    }

    let t0 = Instant::now();
    // SAFETY: Both main threads were created suspended.
    if unsafe { ResumeThread(sol_thread.as_raw_handle() as HANDLE) } == u32::MAX {
        let err = io::Error::last_os_error();
        sol_job.terminate(1);
        int_job.terminate(1);
        return Err(common::tag_setup_failure(
            InteractRole::Solution,
            setup_io("parent.resume", err),
        ));
    }
    if unsafe { ResumeThread(int_thread.as_raw_handle() as HANDLE) } == u32::MAX {
        let err = io::Error::last_os_error();
        sol_job.terminate(1);
        int_job.terminate(1);
        return Err(common::tag_setup_failure(
            InteractRole::Interactor,
            setup_io("parent.resume", err),
        ));
    }
    drop(sol_thread);
    drop(int_thread);

    // 7. Start stderr reader threads.
    let sol_stderr_over_flag = Arc::new(AtomicBool::new(false));
    let int_stderr_over_flag = Arc::new(AtomicBool::new(false));
    let sol_stderr_thread = sol.stderr_parent.map(|r| {
        let job_c = sol_job.clone();
        let flag = sol_stderr_over_flag.clone();
        common::spawn_pipe_reader(r, sol_params.stderr_limit_bytes, move || {
            flag.store(true, Ordering::SeqCst);
            job_c.terminate(1);
        })
    });
    let int_stderr_thread = inter.stderr_parent.map(|r| {
        let job_c = int_job.clone();
        let flag = int_stderr_over_flag.clone();
        common::spawn_pipe_reader(r, inter_params.stderr_limit_bytes, move || {
            flag.store(true, Ordering::SeqCst);
            job_c.terminate(1);
        })
    });

    // 8. Supervise both Jobs via the single IOCP loop.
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
    let mut sol_cpu_timeout = false;
    let mut int_cpu_timeout = false;
    let mut sol_oom_kill = false;
    let mut int_oom_kill = false;
    let mut sol_file_killed = false;
    let mut int_file_killed = false;
    let mut grace_deadline: Option<Instant> = None;
    let mut peer_killed_sol = false;
    let mut interrupted = false;

    loop {
        if sol_exited && int_exited {
            break;
        }

        let now = Instant::now();
        let mut timeout_ms: u64 = 50;

        if let Some(deadline) = sol_wall_deadline
            && !sol_wall_timeout
            && !sol_exited
        {
            if now >= deadline {
                sol_wall_timeout = true;
                sol_job.terminate(1);
            } else {
                timeout_ms = timeout_ms.min((deadline - now).as_millis() as u64);
            }
        }
        if let Some(deadline) = int_wall_deadline
            && !int_wall_timeout
            && !int_exited
        {
            if now >= deadline {
                int_wall_timeout = true;
                int_job.terminate(1);
            } else {
                timeout_ms = timeout_ms.min((deadline - now).as_millis() as u64);
            }
        }
        if let Some(deadline) = grace_deadline
            && !peer_killed_sol
            && !sol_wall_timeout
            && !sol_exited
        {
            if now >= deadline {
                peer_killed_sol = true;
                sol_job.terminate(1);
            } else {
                timeout_ms = timeout_ms.min((deadline - now).as_millis() as u64);
            }
        }

        let mut msg_id: u32 = 0;
        let mut comp_key: usize = 0;
        let mut overlapped: *mut windows_sys::Win32::System::IO::OVERLAPPED = ptr::null_mut();

        // SAFETY: `iocp.0` is valid; out pointers are stack locals.
        let got = unsafe {
            GetQueuedCompletionStatus(
                iocp.0,
                &mut msg_id,
                &mut comp_key,
                &mut overlapped,
                timeout_ms.clamp(1, 50) as u32,
            )
        };

        if got != 0 {
            match (comp_key, msg_id) {
                (KEY_SOLUTION, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) => {
                    if !sol_exited {
                        sol_exited = true;
                        sol_finished_at_ms = t0.elapsed().as_millis() as u64;
                        if first_exited.is_none() {
                            first_exited = Some(InteractRole::Solution);
                        }
                    }
                }
                (KEY_INTERACTOR, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) => {
                    if !int_exited {
                        int_exited = true;
                        int_finished_at_ms = t0.elapsed().as_millis() as u64;
                        if first_exited.is_none() {
                            first_exited = Some(InteractRole::Interactor);
                        }
                    }
                }
                (KEY_SOLUTION, JOB_OBJECT_MSG_END_OF_JOB_TIME) => {
                    sol_cpu_timeout = true;
                    sol_job.terminate(1);
                }
                (KEY_INTERACTOR, JOB_OBJECT_MSG_END_OF_JOB_TIME) => {
                    int_cpu_timeout = true;
                    int_job.terminate(1);
                }
                (
                    KEY_SOLUTION,
                    JOB_OBJECT_MSG_JOB_MEMORY_LIMIT | JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT,
                ) => {
                    sol_oom_kill = true;
                    sol_job.terminate(1);
                }
                (
                    KEY_INTERACTOR,
                    JOB_OBJECT_MSG_JOB_MEMORY_LIMIT | JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT,
                ) => {
                    int_oom_kill = true;
                    int_job.terminate(1);
                }
                _ => {}
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(WAIT_TIMEOUT as i32) {
                sol_job.terminate(1);
                int_job.terminate(1);
                break;
            }
        }

        // Start (or fire immediately) the solution grace period once the
        // interactor has exited while the solution is still running.
        if int_exited
            && !sol_exited
            && grace_deadline.is_none()
            && !peer_killed_sol
            && !sol_wall_timeout
            && let Some(grace_ms) = opts.grace_period_ms
        {
            if grace_ms == 0 {
                peer_killed_sol = true;
                sol_job.terminate(1);
            } else {
                grace_deadline = Some(Instant::now() + Duration::from_millis(grace_ms));
            }
        }

        // Poll Job CPU accounting for exact user+kernel totals.
        if !sol_exited
            && !sol_cpu_timeout
            && let Some(cpu_limit_ms) = sol_params.cpu_time_limit_ms
        {
            let (used_ms, _) = query_job_metrics(&sol_job);
            if used_ms > cpu_limit_ms {
                sol_cpu_timeout = true;
                sol_job.terminate(1);
            }
        }
        if !int_exited
            && !int_cpu_timeout
            && let Some(cpu_limit_ms) = inter_params.cpu_time_limit_ms
        {
            let (used_ms, _) = query_job_metrics(&int_job);
            if used_ms > cpu_limit_ms {
                int_cpu_timeout = true;
                int_job.terminate(1);
            }
        }

        // Poll stderr_file size caps.
        if !sol_exited
            && !sol_file_killed
            && sol
                .stderr_host_file
                .as_ref()
                .zip(sol_params.stderr_limit_bytes)
                .is_some_and(|(path, lim)| fs::metadata(path).is_ok_and(|m| m.len() > lim))
        {
            sol_file_killed = true;
            sol_job.terminate(1);
        }
        if !int_exited
            && !int_file_killed
            && inter
                .stderr_host_file
                .as_ref()
                .zip(inter_params.stderr_limit_bytes)
                .is_some_and(|(path, lim)| fs::metadata(path).is_ok_and(|m| m.len() > lim))
        {
            int_file_killed = true;
            int_job.terminate(1);
        }

        if Python::attach(|py| py.check_signals()).is_err() {
            interrupted = true;
            sol_job.terminate(1);
            int_job.terminate(1);
            break;
        }
    }

    // Wait for both primary processes to finish exiting.
    // SAFETY: Both process handles are valid.
    unsafe {
        let _ = WaitForSingleObject(sol_proc.as_raw_handle() as HANDLE, INFINITE);
        let _ = WaitForSingleObject(int_proc.as_raw_handle() as HANDLE, INFINITE);
    }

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
    if !sol_exited {
        sol_finished_at_ms = total_wall_ms;
    }
    if !int_exited {
        int_finished_at_ms = total_wall_ms;
    }

    let get_exit = |h: &OwnedHandle| -> Option<i32> {
        let mut raw_exit: u32 = 0;
        // SAFETY: Valid terminated process handle.
        if unsafe { GetExitCodeProcess(h.as_raw_handle() as HANDLE, &mut raw_exit) } != 0 {
            Some(raw_exit as i32)
        } else {
            None
        }
    };
    let sol_exit = get_exit(&sol_proc);
    let int_exit = get_exit(&int_proc);
    let (sol_cpu_ms, sol_mem_bytes) = query_job_metrics(&sol_job);
    let (int_cpu_ms, int_mem_bytes) = query_job_metrics(&int_job);

    drop(sol_proc);
    drop(int_proc);
    drop(iocp);
    drop(sol_job);
    drop(int_job);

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
            signal: None,
            wall_time_used_ms: sol_finished_at_ms,
            cpu_time_used_ms: sol_cpu_ms,
            memory_used_bytes: sol_mem_bytes,
            wall_timeout: sol_wall_timeout,
            wall_limit_ms: sol_wall_ms,
            cpu_timeout: sol_cpu_timeout,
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
            signal: None,
            wall_time_used_ms: int_finished_at_ms,
            cpu_time_used_ms: int_cpu_ms,
            memory_used_bytes: int_mem_bytes,
            wall_timeout: int_wall_timeout,
            wall_limit_ms: int_wall_ms,
            cpu_timeout: int_cpu_timeout,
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
        signal: None,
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
        signal: None,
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

fn configure_job(
    job: &JobHandle,
    iocp: &IocpHandle,
    completion_key: usize,
    p: &ExecParams,
) -> io::Result<()> {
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
        CompletionKey: completion_key as *mut _,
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

fn create_pipe(
    inherit_read: bool,
    inherit_write: bool,
    buf_size: u32,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read_h: HANDLE = ptr::null_mut();
    let mut write_h: HANDLE = ptr::null_mut();
    // SAFETY: `read_h` and `write_h` are valid out pointers.
    if unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, buf_size) } == 0 {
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
