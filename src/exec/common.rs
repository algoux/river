//! Platform-independent execution types, virtual path algebra, copy_in/copy_out
//! helpers, pipe-capping helpers, and verdict classification.

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(not(target_os = "linux"))]
use std::fs::{self, File};
#[cfg(not(target_os = "linux"))]
use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::io::{self, Write};
#[cfg(not(target_os = "linux"))]
use std::path::Path;
use std::path::PathBuf;

/// A copy_in entry, normalized in `api.rs`.
pub enum CopyInValue {
    /// `bytes`/`str` content, UTF-8 encoded for `str`.
    Bytes(Vec<u8>),
    /// Host file whose content (and execute bits on Unix) are copied into the
    /// sandbox (never linked; other metadata is not copied).
    HostFile(PathBuf),
}

/// Everything `api.rs` extracts from the Python call, with `envs` already
/// resolved (explicit mapping or `meta.json`).
pub struct ExecParams {
    pub executable: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub envs: HashMap<String, String>,
    pub stdin: Option<Vec<u8>>,
    pub stdin_file: Option<String>,
    pub stdout_file: Option<String>,
    pub stderr_file: Option<String>,
    pub stdout_limit_bytes: Option<u64>,
    pub stderr_limit_bytes: Option<u64>,
    pub cpu_time_limit_ms: Option<u64>,
    pub wall_time_limit_ms: Option<u64>,
    pub memory_limit_bytes: Option<u64>,
    pub proc_limit: Option<u64>,
    #[allow(dead_code)]
    pub open_file_limit: Option<u64>,
    #[allow(dead_code)]
    pub stack_limit_bytes: Option<u64>,
    #[allow(dead_code)]
    pub address_space_limit_bytes: Option<u64>,
    pub copy_in: Vec<(String, CopyInValue)>,
    pub copy_out: Vec<(String, Option<String>)>,
    pub copy_out_limit_bytes: Option<u64>,
}

/// Failure surfaced by `exec()`, converted to a Python exception in
/// `api.rs` (which is also the only place holding the GIL).
pub enum ExecFailure {
    /// Caller misuse (→ `ValueError`).
    #[allow(dead_code)]
    BadParams(String),
    /// envs/copy_in/copy_out violations (→ `RootfsError`).
    Rootfs(String),
    /// Host-side environment trouble (→ `RiverError`).
    Host(String),
    /// The sandbox could not be established: step + errno
    /// (→ `ExecSetupError`).
    Setup {
        step: &'static str,
        errno: i32,
        context: String,
    },
    /// A copy_out entry could not be retrieved (→ `CopyOutError`). The run
    /// itself is complete: `result` is the `ExecResult` the call would have
    /// returned (with empty `files`) and rides on the exception.
    CopyOut {
        key: String,
        reason: String,
        result: Box<Outcome>,
    },
    /// A copy_out entry could not be retrieved during `interact()`
    /// (→ `CopyOutError`, with `.result` set to the failing participant's
    /// `ExecResult` and `.interact_result` set to the full `InteractResult`).
    InteractCopyOut {
        role: InteractRole,
        key: String,
        reason: String,
        interact: Box<InteractOutcome>,
    },
    /// A pending Python signal (usually Ctrl-C) interrupted the run.
    Interrupted,
}

/// Which participant in a dual-sandbox interactive run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InteractRole {
    Solution,
    Interactor,
}

impl InteractRole {
    pub fn as_str(self) -> &'static str {
        match self {
            InteractRole::Solution => "solution",
            InteractRole::Interactor => "interactor",
        }
    }
}

/// Top-level options for `interact()`.
pub struct InteractOptions {
    pub wall_time_limit_ms: Option<u64>,
    pub grace_period_ms: Option<u64>,
}

/// Plain result of one `interact()` call, still GIL-free; `api.rs` wraps it.
pub struct InteractOutcome {
    pub solution: Outcome,
    pub interactor: Outcome,
    pub wall_time_used_ms: u64,
    pub first_exited: Option<InteractRole>,
    pub solution_finished_at_ms: u64,
    pub interactor_finished_at_ms: u64,
    pub solution_terminated_by_peer: bool,
}

/// Effective wall-clock limit combining a participant's own limit and the
/// overall interaction limit.
pub fn effective_wall_limit_ms(own_ms: Option<u64>, overall_ms: Option<u64>) -> Option<u64> {
    match (own_ms, overall_ms) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Prefix a setup error with the offending participant role so callers can tell
/// whether `solution` or `interactor` failed to start.
pub fn tag_setup_failure(role: InteractRole, err: ExecFailure) -> ExecFailure {
    let prefix = role.as_str();
    match err {
        ExecFailure::Setup {
            step,
            errno,
            context,
        } => ExecFailure::Setup {
            step,
            errno,
            context: if context.is_empty() {
                prefix.to_string()
            } else {
                format!("{prefix}: {context}")
            },
        },
        ExecFailure::Rootfs(msg) => ExecFailure::Rootfs(format!("{prefix}: {msg}")),
        ExecFailure::BadParams(msg) => ExecFailure::BadParams(format!("{prefix}: {msg}")),
        ExecFailure::Host(msg) => ExecFailure::Host(format!("{prefix}: {msg}")),
        other => other,
    }
}

/// Plain result of one run, still GIL-free; `api.rs` wraps it.
pub struct Outcome {
    pub status: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub cpu_time_used_ms: u64,
    pub wall_time_used_ms: u64,
    pub memory_used_bytes: u64,
    pub stdout: Option<Vec<u8>>,
    pub stderr: Option<Vec<u8>>,
    pub files: Vec<(String, Vec<u8>)>,
    pub error: Option<String>,
}

/// One copy_out entry that could not be retrieved.
#[cfg(not(target_os = "linux"))]
pub struct CopyOutFailure {
    /// The offending `copy_out` key, exactly as the caller spelled it.
    pub key: String,
    /// Why; the `CopyOutError` message is `copy_out {key:?}: {reason}`.
    pub reason: String,
}

#[cfg(not(target_os = "linux"))]
impl CopyOutFailure {
    pub fn new(key: &str, reason: String) -> Self {
        CopyOutFailure {
            key: key.to_string(),
            reason,
        }
    }
}

/// RAII cleanup for per-run temporary directories.
pub struct DirCleanup(pub PathBuf);

impl Drop for DirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Pure POSIX path normalization for sandbox paths: absolute keys are used
/// as-is, relative ones resolve against `cwd`. Works identically on Linux,
/// macOS, and Windows.
pub fn normalized_sandbox_path(key: &str, cwd: &str) -> Result<String, String> {
    if key.is_empty() {
        return Err("sandbox path must not be empty".to_string());
    }
    if key.contains('\0') {
        return Err(format!("sandbox path {key:?} contains a NUL byte"));
    }
    let joined = if key.starts_with('/') {
        key.to_string()
    } else {
        if !cwd.starts_with('/') {
            return Err(format!("cwd {cwd:?} is not an absolute sandbox path"));
        }
        format!("{cwd}/{key}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(format!("sandbox path {key:?} escapes the sandbox root"));
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// copy_in/copy_out key, normalized and enforced strictly below `/work`.
pub fn sandbox_path(key: &str, cwd: &str) -> Result<String, String> {
    let out = normalized_sandbox_path(key, cwd)?;
    if out == "/work" {
        return Err(format!(
            "sandbox path {key:?} must name something below /work, not /work itself"
        ));
    }
    if !out.starts_with("/work/") {
        return Err(format!(
            "sandbox path {key:?} resolves to {out}, which is not below /work"
        ));
    }
    Ok(out)
}

/// Host-side location of a normalized sandbox path under this run's work
/// directory: `/work/x/y` maps onto `<work_dir>/x/y`.
#[cfg(not(target_os = "linux"))]
pub fn host_path(work_dir: &Path, sandbox: &str) -> PathBuf {
    let rel = sandbox
        .strip_prefix("/work/")
        .expect("sandbox_path already pinned the path below /work");
    let mut out = work_dir.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    out
}

/// Maps a normalized sandbox path to a host path for non-Linux development
/// backends: `/work` -> `work_dir`, `/tmp` -> `tmp_dir`, other paths are
/// mapped under `rootfs` (or kept as-is if `rootfs` has no such entry on Unix).
#[cfg(not(target_os = "linux"))]
pub fn map_sandbox_path(work_dir: &Path, tmp_dir: &Path, sandbox: &str) -> PathBuf {
    if sandbox == "/work" {
        return work_dir.to_path_buf();
    }
    if let Some(rel) = sandbox.strip_prefix("/work/") {
        let mut out = work_dir.to_path_buf();
        for seg in rel.split('/') {
            if !seg.is_empty() {
                out.push(seg);
            }
        }
        return out;
    }
    if sandbox == "/tmp" {
        return tmp_dir.to_path_buf();
    }
    if let Some(rel) = sandbox.strip_prefix("/tmp/") {
        let mut out = tmp_dir.to_path_buf();
        for seg in rel.split('/') {
            if !seg.is_empty() {
                out.push(seg);
            }
        }
        return out;
    }
    PathBuf::from(sandbox)
}

/// Appends up to `limit` bytes to `buf`.
#[cfg(not(target_os = "linux"))]
pub fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], limit: Option<u64>) {
    match limit {
        None => buf.extend_from_slice(chunk),
        Some(limit) => {
            let used = buf.len() as u64;
            let room = limit.saturating_sub(used) as usize;
            buf.extend_from_slice(&chunk[..room.min(chunk.len())]);
        }
    }
}

/// Updates only the destination's execute bits (`0o111`) to match `source_mode`.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn set_exec_bits(file: &File, source_mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = file.metadata()?.permissions();
    let mode = (permissions.mode() & !0o111) | (source_mode & 0o111);
    permissions.set_mode(mode);
    file.set_permissions(permissions)
}

/// Writes every `copy_in` entry into the host work directory.
#[cfg(not(target_os = "linux"))]
pub fn write_copy_in(
    work_dir: &Path,
    cwd: &str,
    items: &[(String, CopyInValue)],
) -> Result<(), String> {
    for (key, value) in items {
        let host = host_path(work_dir, &sandbox_path(key, cwd)?);
        if let Some(parent) = host.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("copy_in {key:?}: cannot create {}: {e}", parent.display()))?;
        }
        match value {
            CopyInValue::Bytes(data) => {
                let mut file = File::create(&host).map_err(|e| {
                    format!("copy_in {key:?}: cannot write {}: {e}", host.display())
                })?;
                file.write_all(data).map_err(|e| {
                    format!("copy_in {key:?}: cannot write {}: {e}", host.display())
                })?;
            }
            CopyInValue::HostFile(src) => {
                let mut source = File::open(src)
                    .map_err(|e| format!("copy_in {key:?}: cannot open {}: {e}", src.display()))?;
                let source_meta = source.metadata().map_err(|e| {
                    format!("copy_in {key:?}: cannot inspect {}: {e}", src.display())
                })?;
                let mut dest = File::create(&host).map_err(|e| {
                    format!("copy_in {key:?}: cannot write {}: {e}", host.display())
                })?;
                io::copy(&mut source, &mut dest)
                    .map_err(|e| format!("copy_in {key:?}: cannot copy {}: {e}", src.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    set_exec_bits(&dest, source_meta.permissions().mode()).map_err(|e| {
                        format!("copy_in {key:?}: cannot write {}: {e}", host.display())
                    })?;
                }
                #[cfg(not(unix))]
                {
                    let _ = source_meta;
                }
            }
        }
    }
    Ok(())
}

/// Non-Linux `copy_out` retrieval: validates each entry below `work_dir`
/// (rejecting symlinks, non-regular files, and files above `limit`), then
/// writes host destinations only once all entries succeed.
#[cfg(not(target_os = "linux"))]
pub fn read_copy_out_portable(
    work_dir: &Path,
    cwd: &str,
    items: &[(String, Option<String>)],
    limit: Option<u64>,
) -> Result<Vec<(String, Vec<u8>)>, CopyOutFailure> {
    struct PendingHostWrite {
        key: String,
        dest: String,
        file: File,
        #[cfg(unix)]
        source_mode: u32,
    }

    let mut files = Vec::new();
    let mut host_writes = Vec::new();

    for (key, dest) in items {
        let sandbox = sandbox_path(key, cwd).map_err(|e| CopyOutFailure::new(key, e))?;
        let rel = sandbox
            .strip_prefix("/work/")
            .expect("sandbox_path already pinned below /work");

        // Walk components to reject any symlink on the path before opening.
        let mut cursor = work_dir.to_path_buf();
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        for (idx, part) in parts.iter().enumerate() {
            cursor.push(part);
            let meta = fs::symlink_metadata(&cursor).map_err(|e| {
                let reason = match e.kind() {
                    io::ErrorKind::NotFound => "is missing".to_string(),
                    _ => format!("cannot be opened: {e}"),
                };
                CopyOutFailure::new(key, reason)
            })?;
            if meta.file_type().is_symlink() {
                return Err(CopyOutFailure::new(
                    key,
                    "is not a regular file: a symlink is on the path, and copy_out never follows symlinks"
                        .to_string(),
                ));
            }
            if idx + 1 < parts.len() && !meta.is_dir() {
                return Err(CopyOutFailure::new(
                    key,
                    "is not a regular file (a path component is not a directory)".to_string(),
                ));
            }
            if idx + 1 == parts.len() && !meta.is_file() {
                return Err(CopyOutFailure::new(
                    key,
                    "is not a regular file".to_string(),
                ));
            }
        }

        let mut file = File::open(&cursor)
            .map_err(|e| CopyOutFailure::new(key, format!("cannot be opened: {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| CopyOutFailure::new(key, format!("cannot be inspected: {e}")))?;
        if !meta.is_file() {
            return Err(CopyOutFailure::new(
                key,
                "is not a regular file".to_string(),
            ));
        }
        if let Some(limit) = limit
            && meta.len() > limit
        {
            return Err(CopyOutFailure::new(
                key,
                format!(
                    "is {} bytes, above copy_out_limit_bytes={limit}",
                    meta.len()
                ),
            ));
        }
        match dest {
            None => {
                let mut data = Vec::with_capacity(meta.len() as usize);
                file.read_to_end(&mut data)
                    .map_err(|e| CopyOutFailure::new(key, format!("cannot be read: {e}")))?;
                if let Some(limit) = limit
                    && data.len() as u64 > limit
                {
                    return Err(CopyOutFailure::new(
                        key,
                        format!(
                            "is {} bytes, above copy_out_limit_bytes={limit}",
                            data.len()
                        ),
                    ));
                }
                files.push((key.clone(), data));
            }
            Some(dest) => {
                #[cfg(unix)]
                let source_mode = {
                    use std::os::unix::fs::PermissionsExt;
                    meta.permissions().mode()
                };
                host_writes.push(PendingHostWrite {
                    key: key.clone(),
                    dest: dest.clone(),
                    file,
                    #[cfg(unix)]
                    source_mode,
                });
            }
        }
    }

    for mut pending in host_writes {
        let copy_res = (|| -> io::Result<()> {
            let mut out = File::create(Path::new(&pending.dest))?;
            io::copy(&mut pending.file, &mut out)?;
            #[cfg(unix)]
            set_exec_bits(&out, pending.source_mode)?;
            Ok(())
        })();
        copy_res.map_err(|e| {
            CopyOutFailure::new(
                &pending.key,
                format!("cannot be written to {}: {e}", pending.dest),
            )
        })?;
    }

    Ok(files)
}

/// Checks if a `*_file` output under `/work` exceeded its configured limit.
#[cfg(not(target_os = "linux"))]
pub fn output_file_over_portable(
    work_dir: &Path,
    p: &ExecParams,
    exit_code: Option<i32>,
) -> Vec<&'static str> {
    let mut over = Vec::new();
    for (name, file, limit) in [
        ("stdout", p.stdout_file.as_deref(), p.stdout_limit_bytes),
        ("stderr", p.stderr_file.as_deref(), p.stderr_limit_bytes),
    ] {
        let (Some(file), Some(limit)) = (file, limit) else {
            continue;
        };
        let Ok(path) = normalized_sandbox_path(file, &p.cwd) else {
            continue;
        };
        if !path.starts_with("/work/") {
            continue;
        }
        let host = host_path(work_dir, &path);
        if fs::symlink_metadata(&host).is_ok_and(|meta| {
            meta.is_file() && (meta.len() > limit || (meta.len() == limit && exit_code != Some(0)))
        }) {
            over.push(name);
        }
    }
    over
}

/// Inputs to the shared verdict ladder (`OLE > MLE > TLE > AC/RE`).
#[cfg(not(target_os = "linux"))]
pub struct VerdictInput<'a> {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub wall_time_used_ms: u64,
    pub cpu_time_used_ms: u64,
    pub memory_used_bytes: u64,
    pub wall_timeout: bool,
    pub wall_limit_ms: Option<u64>,
    pub cpu_timeout: bool,
    pub oom_kill: bool,
    pub stdout_over: bool,
    pub stderr_over: bool,
    pub file_over: &'a [&'static str],
    pub terminated_by_peer_grace_ms: Option<u64>,
}

/// Verdict classification shared by Windows and macOS backends
/// (`OLE > MLE > TLE > AC/RE`).
#[cfg(not(target_os = "linux"))]
pub fn classify_verdict(v: &VerdictInput<'_>, p: &ExecParams) -> (String, Option<String>) {
    let mut culprits: Vec<&str> = Vec::new();
    if v.stdout_over {
        culprits.push("stdout");
    }
    if v.stderr_over {
        culprits.push("stderr");
    }
    culprits.extend(v.file_over.iter().copied());
    #[cfg(unix)]
    if culprits.is_empty() && v.signal == Some(libc::SIGXFSZ) {
        culprits.push("a *_file write hit RLIMIT_FSIZE");
    }
    if !culprits.is_empty() {
        return (
            "OLE".to_string(),
            Some(format!("output limit exceeded ({})", culprits.join(", "))),
        );
    }

    if v.oom_kill {
        return (
            "MLE".to_string(),
            Some(match p.memory_limit_bytes {
                Some(limit) => {
                    format!("memory limit exceeded (memory_limit_bytes={limit})")
                }
                None => "memory limit exceeded".to_string(),
            }),
        );
    }
    if let Some(limit) = p.memory_limit_bytes
        && v.memory_used_bytes >= limit
        && v.exit_code != Some(0)
    {
        return (
            "MLE".to_string(),
            Some(format!(
                "memory used {} bytes, at or above memory_limit_bytes={limit}",
                v.memory_used_bytes
            )),
        );
    }

    if v.wall_timeout {
        return (
            "TLE".to_string(),
            Some(format!(
                "wall time used {} ms, at the wall_time_limit_ms={} deadline (killed)",
                v.wall_time_used_ms,
                v.wall_limit_ms.or(p.wall_time_limit_ms).unwrap_or_default()
            )),
        );
    }
    if v.cpu_timeout {
        return (
            "TLE".to_string(),
            Some("cpu time limit reached".to_string()),
        );
    }
    #[cfg(unix)]
    if v.signal == Some(libc::SIGXCPU) {
        return (
            "TLE".to_string(),
            Some("cpu time limit reached (SIGXCPU)".to_string()),
        );
    }
    if let Some(limit) = p.cpu_time_limit_ms
        && v.cpu_time_used_ms > limit
    {
        return (
            "TLE".to_string(),
            Some(format!(
                "cpu time used {} ms exceeds cpu_time_limit_ms={limit}",
                v.cpu_time_used_ms
            )),
        );
    }

    if let Some(grace_ms) = v.terminated_by_peer_grace_ms
        && v.exit_code != Some(0)
    {
        return (
            "RE".to_string(),
            Some(format!(
                "killed after interactor exited (grace_period_ms={grace_ms})"
            )),
        );
    }

    match (v.exit_code, v.signal) {
        (Some(0), _) => ("AC".to_string(), None),
        (Some(code), _) => ("RE".to_string(), Some(format!("exited with code {code}"))),
        (None, Some(sig)) => (
            "RE".to_string(),
            Some(format!("killed by signal {sig} ({})", signal_name(sig))),
        ),
        (None, None) => (
            "RE".to_string(),
            Some("the child did not report an exit status".to_string()),
        ),
    }
}

pub fn signal_name(sig: i32) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        24 => "SIGXCPU",
        25 => "SIGXFSZ",
        31 => "SIGSYS",
        _ => "unknown signal",
    }
}

pub fn debug_enabled() -> bool {
    std::env::var_os("RIVER_LOG").is_some_and(|v| v.eq_ignore_ascii_case("debug"))
}

pub fn log(debug: bool, msg: &str) {
    if debug {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "[river] {msg}");
    }
}

/// Spawns a background thread draining `reader` into a capped buffer while
/// counting total bytes. When `total > limit`, flips `over` and invokes
/// `on_over` once.
#[cfg(not(target_os = "linux"))]
pub fn spawn_pipe_reader<R, F>(
    mut reader: R,
    limit: Option<u64>,
    on_over: F,
) -> std::thread::JoinHandle<(Vec<u8>, bool)>
where
    R: Read + Send + 'static,
    F: FnOnce() + Send + 'static,
{
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut total: u64 = 0;
        let mut over = false;
        let mut on_over = Some(on_over);
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    total += n as u64;
                    append_capped(&mut buf, &chunk[..n], limit);
                    if !over && limit.is_some_and(|l| total > l) {
                        over = true;
                        if let Some(cb) = on_over.take() {
                            cb();
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        (buf, over)
    })
}

/// Spawns a background thread writing `data` into `writer`, then closing it so
/// the child sees EOF.
#[cfg(not(target_os = "linux"))]
pub fn spawn_pipe_writer<W>(mut writer: W, data: Vec<u8>) -> std::thread::JoinHandle<()>
where
    W: Write + Send + 'static,
{
    std::thread::spawn(move || {
        let _ = writer.write_all(&data);
        drop(writer);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalized_sandbox_path() {
        assert_eq!(
            normalized_sandbox_path("a.txt", "/work").unwrap(),
            "/work/a.txt"
        );
        assert_eq!(
            normalized_sandbox_path("./sub/../a.txt", "/work").unwrap(),
            "/work/a.txt"
        );
        assert_eq!(
            normalized_sandbox_path("/work/sub/b.txt", "/tmp").unwrap(),
            "/work/sub/b.txt"
        );
        assert!(normalized_sandbox_path("../etc/passwd", "/work").is_ok());
        assert!(sandbox_path("../etc/passwd", "/work").is_err());
        assert!(sandbox_path("/work", "/work").is_err());
        assert!(sandbox_path("", "/work").is_err());
    }
}
