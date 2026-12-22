//! Parent-side event loop: a single-threaded epoll over
//! the pidfd, the sync socket, the output pipes and the stdin write end.
//!
//! The epoll timeout is the shorter of the Ctrl-C checkpoint (100 ms) and
//! the remaining wall budget; a tripped wall clock or output cap kills the
//! run through the run cgroup (`cgroup.kill`) and the loop
//! keeps draining the pipes until the teardown closes them.

use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pyo3::Python;
use rustix::event::epoll;
use rustix::io::Errno;

use crate::cgroup::RunCgroup;

use super::SyncMsg;
use super::common::InteractRole;

// Epoll tokens; `EventData::new_u64` carries them back on every event.
const TOKEN_PIDFD: u64 = 1;
const TOKEN_SYNC: u64 = 2;
const TOKEN_STDOUT: u64 = 3;
const TOKEN_STDERR: u64 = 4;
const TOKEN_STDIN: u64 = 5;

// Dual-process (`interact`) epoll tokens.
const TOKEN_SOL_PIDFD: u64 = 10;
const TOKEN_SOL_SYNC: u64 = 11;
const TOKEN_SOL_STDERR: u64 = 12;
const TOKEN_INT_PIDFD: u64 = 20;
const TOKEN_INT_SYNC: u64 = 21;
const TOKEN_INT_STDERR: u64 = 22;

/// Everything supervise owns for one run; dropping it closes every fd still
/// held (closing the stdin write end is what signals EOF to the sandbox).
pub struct Input {
    pub pid: i32,
    pub pidfd: OwnedFd,
    pub sync: OwnedFd,
    /// Parent read end of the stdout pipe; `None` when `stdout_file` is used.
    pub stdout: Option<OwnedFd>,
    /// Parent read end of the stderr pipe; `None` when `stderr_file` is used.
    pub stderr: Option<OwnedFd>,
    /// Parent write end of the stdin pipe; `None` without `stdin`.
    pub stdin: Option<OwnedFd>,
    pub stdin_bytes: Vec<u8>,
    pub stdout_limit_bytes: Option<u64>,
    pub stderr_limit_bytes: Option<u64>,
    /// Timestamp right before sending `"go"`; used as the initial wall-clock
    /// reference before `execve` completes.
    pub t0: Instant,
    /// Wall-clock time limit (`None` = no limit). Initially armed from `t0`
    /// and re-armed from `execve` completion (`TOKEN_SYNC` EOF) so sandbox
    /// setup time does not eat into the user program's budget.
    pub wall_limit: Option<Duration>,
    /// Kills go through the run cgroup (`cgroup.kill`).
    pub cgroup: Arc<RunCgroup>,
}

/// Outcome of a supervised run.
pub struct Supervised {
    /// `(step, errno)` when the child failed before execve; the parent turns
    /// it into `ExecSetupError`.
    pub setup_error: Option<(u32, i32)>,
    /// The wall deadline fired and river killed the run (→ `TLE`).
    pub wall_timeout: bool,
    /// Bytes received strictly past `stdout_limit_bytes` / the stderr
    /// counterpart (→ `OLE`); a stream sitting exactly at its cap is fine.
    pub stdout_over: bool,
    pub stderr_over: bool,
    /// Wall-clock duration in milliseconds from `execve` completion (`TOKEN_SYNC`
    /// EOF) to child exit (`TOKEN_PIDFD`), falling back to `t0` if `execve`
    /// never completed.
    pub wall_time_used_ms: u64,
    /// `cpu.stat` `usage_usec` captured at `execve` completion (0 if the child
    /// already exited in the same epoll batch).
    pub cpu_baseline_usec: u64,
}

/// Supervise failure: on every variant the child was already killed and
/// reaped, so no sandbox survives the call.
pub enum Error {
    /// A Python signal arrived (typically Ctrl-C).
    Interrupted,
    /// The event loop itself broke.
    Io(String),
}

/// Minimum interval between `py.check_signals()` GIL acquisitions when the
/// epoll loop is busy draining high-throughput pipes.
const SIGNAL_CHECK_INTERVAL: Duration = Duration::from_millis(50);

/// Runs the loop until the sandbox child and every pipe have gone quiet.
/// Returns the collected `(stdout, stderr)`.
pub fn run(mut input: Input) -> Result<(Supervised, Vec<u8>, Vec<u8>), Error> {
    let epfd = epoll::create(epoll::CreateFlags::CLOEXEC).map_err(io_fail("epoll_create"))?;
    let add = |fd: &OwnedFd, token: u64| {
        epoll::add(
            &epfd,
            fd.as_fd(),
            epoll::EventData::new_u64(token),
            epoll::EventFlags::IN,
        )
    };
    add(&input.pidfd, TOKEN_PIDFD).map_err(io_fail("epoll add pidfd"))?;
    add(&input.sync, TOKEN_SYNC).map_err(io_fail("epoll add sync"))?;
    if let Some(fd) = &input.stdout {
        add(fd, TOKEN_STDOUT).map_err(io_fail("epoll add stdout"))?;
    }
    if let Some(fd) = &input.stderr {
        add(fd, TOKEN_STDERR).map_err(io_fail("epoll add stderr"))?;
    }
    if let Some(fd) = &input.stdin {
        epoll::add(
            &epfd,
            fd.as_fd(),
            epoll::EventData::new_u64(TOKEN_STDIN),
            epoll::EventFlags::OUT,
        )
        .map_err(io_fail("epoll add stdin"))?;
    }

    let mut stdout_buf: Vec<u8> = Vec::new();
    let mut stderr_buf: Vec<u8> = Vec::new();
    // True byte counts (the buffers are capped); the OLE
    // verdict needs what was actually produced, not what was kept.
    let mut stdout_total: u64 = 0;
    let mut stderr_total: u64 = 0;
    let mut wall_deadline = input.wall_limit.map(|d| input.t0 + d);
    let mut exec_started_at: Option<Instant> = None;
    let mut pid_exited_at: Option<Instant> = None;
    let mut cpu_baseline_usec: u64 = 0;
    let mut setup_error = None;
    let mut pid_exited = false;
    let mut sync_done = false;
    let mut stdout_eof = input.stdout.is_none();
    let mut stderr_eof = input.stderr.is_none();
    let mut wall_fired = false;
    let mut output_killed = false;
    let mut stdout_over = false;
    let mut stderr_over = false;
    // One borrow over `input.stdin_bytes` for the whole loop; the field is
    // never mutated afterwards.
    let mut stdin_rest: &[u8] = if input.stdin.is_some() {
        &input.stdin_bytes
    } else {
        &[]
    };
    let mut events = epoll::EventVec::with_capacity(8);
    let mut last_signal_check = Instant::now();

    let result = loop {
        // The timeout is the shorter of the Ctrl-C checkpoint and the
        // remaining wall budget. `pid_exited` guards
        // the boundary race: a child that died just before the deadline
        // finished on its own — no kill, no TLE.
        let timeout: libc::c_int = match wall_deadline {
            Some(deadline) if !wall_fired && !pid_exited => {
                let now = Instant::now();
                if now >= deadline {
                    wall_fired = true;
                    input.cgroup.kill();
                    100
                } else {
                    ((deadline - now).as_millis() as i64).clamp(0, 100) as libc::c_int
                }
            }
            _ => 100,
        };
        match epoll::wait(&epfd, &mut events, timeout) {
            Ok(()) => {}
            Err(Errno::INTR) => {}
            Err(e) => break Err(Error::Io(format!("epoll_wait: {e}"))),
        }

        // Event dispatch. `break` cannot carry a value out of a `for`, so a
        // failure is parked and breaks the outer loop right after.
        let pid_in_batch = events.iter().any(|e| e.data.u64() == TOKEN_PIDFD);
        let mut failure: Option<Error> = None;
        for event in &events {
            if failure.is_some() {
                break;
            }
            match event.data.u64() {
                TOKEN_PIDFD => {
                    pid_exited = true;
                    pid_exited_at = Some(Instant::now());
                    // The child (pid 1 of the new pid namespace) is gone; the
                    // kernel killed the rest of the namespace with it.
                    let _ = epoll::delete(&epfd, input.pidfd.as_fd());
                }
                TOKEN_SYNC => {
                    let mut msg = SyncMsg { step: 0, errno: 0 };
                    let n = read_sync(input.sync.as_raw_fd(), &mut msg);
                    if n == std::mem::size_of::<SyncMsg>() as usize {
                        setup_error = Some((msg.step, msg.errno));
                    } else {
                        // EOF — the CLOEXEC socket closed at execve. Align the
                        // wall clock and snapshot setup CPU usage (only if the
                        // child has not already exited in this same batch).
                        let now = Instant::now();
                        exec_started_at = Some(now);
                        if !pid_exited && !pid_in_batch {
                            cpu_baseline_usec = input.cgroup.read_cpu_usage_usec();
                        }
                        if let Some(limit) = input.wall_limit {
                            wall_deadline = Some(now + limit);
                        }
                    }
                    sync_done = true;
                    let _ = epoll::delete(&epfd, input.sync.as_fd());
                }
                TOKEN_STDOUT => {
                    let fd = input.stdout.as_ref().unwrap();
                    match drain(
                        fd.as_raw_fd(),
                        &mut stdout_buf,
                        input.stdout_limit_bytes,
                        &mut stdout_total,
                    ) {
                        Ok(true) => {
                            stdout_eof = true;
                            let _ = epoll::delete(&epfd, fd.as_fd());
                        }
                        Ok(false) => {}
                        Err(e) => failure = Some(Error::Io(format!("stdout read: {e}"))),
                    }
                }
                TOKEN_STDERR => {
                    let fd = input.stderr.as_ref().unwrap();
                    match drain(
                        fd.as_raw_fd(),
                        &mut stderr_buf,
                        input.stderr_limit_bytes,
                        &mut stderr_total,
                    ) {
                        Ok(true) => {
                            stderr_eof = true;
                            let _ = epoll::delete(&epfd, fd.as_fd());
                        }
                        Ok(false) => {}
                        Err(e) => failure = Some(Error::Io(format!("stderr read: {e}"))),
                    }
                }
                TOKEN_STDIN => {
                    let done = match input.stdin.as_ref() {
                        None => true,
                        Some(fd) => match rustix::io::write(fd.as_fd(), stdin_rest) {
                            Ok(n) => {
                                stdin_rest = &stdin_rest[n..];
                                stdin_rest.is_empty()
                            }
                            Err(Errno::PIPE) => true,
                            Err(Errno::AGAIN) => false,
                            Err(Errno::INTR) => false,
                            Err(e) => {
                                failure = Some(Error::Io(format!("stdin write: {e}")));
                                true
                            }
                        },
                    };
                    if done {
                        // Closing the write end is the EOF the sandboxed
                        // program may be waiting for.
                        if let Some(fd) = input.stdin.take() {
                            let _ = epoll::delete(&epfd, fd.as_fd());
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(e) = failure {
            break Err(e);
        }

        // OLE: strictly past a cap — a stream sitting exactly
        // at its limit produced no excess. The first offender kills the run
        // once; draining continues so the pipes never block the writers.
        if !output_killed {
            stdout_over |= input.stdout_limit_bytes.is_some_and(|l| stdout_total > l);
            stderr_over |= input.stderr_limit_bytes.is_some_and(|l| stderr_total > l);
            if stdout_over || stderr_over {
                output_killed = true;
                input.cgroup.kill();
            }
        }

        if pid_exited && sync_done && stdout_eof && stderr_eof && input.stdin.is_none() {
            break Ok(());
        }

        // Ctrl-C checkpoint: check on idle wakeups or at most every 50 ms so
        // high-throughput pipe reads do not contend on the GIL every 64 KiB.
        if events.is_empty() || last_signal_check.elapsed() >= SIGNAL_CHECK_INTERVAL {
            last_signal_check = Instant::now();
            if Python::attach(|py| py.check_signals()).is_err() {
                break Err(Error::Interrupted);
            }
        }
    };

    if result.is_err() {
        // No orphan sandbox: `cgroup.kill` takes the whole tree at once,
        // then reap pid 1 so the caller never blocks on a
        // zombie.
        input.cgroup.kill();
        reap(input.pid);
    }

    result.map(|_| {
        (
            Supervised {
                setup_error,
                wall_timeout: wall_fired,
                stdout_over,
                stderr_over,
                wall_time_used_ms: compute_wall_time_ms(input.t0, exec_started_at, pid_exited_at),
                cpu_baseline_usec,
            },
            stdout_buf,
            stderr_buf,
        )
    })
}

fn compute_wall_time_ms(
    t0: Instant,
    exec_started_at: Option<Instant>,
    pid_exited_at: Option<Instant>,
) -> u64 {
    let end = pid_exited_at.unwrap_or_else(Instant::now);
    let start = exec_started_at.unwrap_or(t0);
    end.saturating_duration_since(start).as_millis() as u64
}

fn clamp_deadline(own: Option<Instant>, overall: Option<Instant>) -> Option<Instant> {
    match (own, overall) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// One participant in a dual-sandbox `interact()` supervision loop.
pub struct PairParticipant {
    pub pid: i32,
    pub pidfd: OwnedFd,
    pub sync: OwnedFd,
    /// Parent read end of stderr pipe; `None` when `stderr_file` is used.
    pub stderr: Option<OwnedFd>,
    pub stderr_limit_bytes: Option<u64>,
    /// This participant's own wall-clock duration (`None` = no per-process limit).
    /// Re-armed at its `execve` completion and clamped by `overall_wall_deadline`.
    pub wall_limit: Option<Duration>,
    pub cgroup: Arc<RunCgroup>,
}

/// Per-participant outcome returned by [`run_pair`].
pub struct ParticipantSupervised {
    pub supervised: Supervised,
    pub stderr_buf: Vec<u8>,
    pub finished_at_ms: u64,
}

/// Combined outcome of [`run_pair`].
pub struct PairSupervised {
    pub solution: ParticipantSupervised,
    pub interactor: ParticipantSupervised,
    pub first_exited: Option<InteractRole>,
    pub peer_killed_solution: bool,
}

struct ParticipantState {
    stderr_buf: Vec<u8>,
    stderr_total: u64,
    setup_error: Option<(u32, i32)>,
    pid_exited: bool,
    finished_at_ms: u64,
    exec_started_at: Option<Instant>,
    pid_exited_at: Option<Instant>,
    cpu_baseline_usec: u64,
    wall_deadline: Option<Instant>,
    sync_done: bool,
    stderr_eof: bool,
    wall_fired: bool,
    output_killed: bool,
    stderr_over: bool,
}

impl ParticipantState {
    fn new(has_stderr: bool, wall_deadline: Option<Instant>) -> Self {
        Self {
            stderr_buf: Vec::new(),
            stderr_total: 0,
            setup_error: None,
            pid_exited: false,
            finished_at_ms: 0,
            exec_started_at: None,
            pid_exited_at: None,
            cpu_baseline_usec: 0,
            wall_deadline,
            sync_done: false,
            stderr_eof: !has_stderr,
            wall_fired: false,
            output_killed: false,
            stderr_over: false,
        }
    }

    fn done(&self) -> bool {
        self.pid_exited && self.sync_done && self.stderr_eof
    }

    fn into_outcome(self, t0: Instant) -> ParticipantSupervised {
        ParticipantSupervised {
            supervised: Supervised {
                setup_error: self.setup_error,
                wall_timeout: self.wall_fired,
                stdout_over: false,
                stderr_over: self.stderr_over,
                wall_time_used_ms: compute_wall_time_ms(
                    t0,
                    self.exec_started_at,
                    self.pid_exited_at,
                ),
                cpu_baseline_usec: self.cpu_baseline_usec,
            },
            stderr_buf: self.stderr_buf,
            finished_at_ms: self.finished_at_ms,
        }
    }
}

/// Runs a single-threaded epoll loop supervising both `solution` and
/// `interactor` concurrently.
pub fn run_pair(
    sol: PairParticipant,
    inter: PairParticipant,
    t0: Instant,
    overall_wall_deadline: Option<Instant>,
    grace_period_ms: Option<u64>,
) -> Result<PairSupervised, Error> {
    let epfd = epoll::create(epoll::CreateFlags::CLOEXEC).map_err(io_fail("epoll_create"))?;
    let add = |fd: &OwnedFd, token: u64| {
        epoll::add(
            &epfd,
            fd.as_fd(),
            epoll::EventData::new_u64(token),
            epoll::EventFlags::IN,
        )
    };
    add(&sol.pidfd, TOKEN_SOL_PIDFD).map_err(io_fail("epoll add solution pidfd"))?;
    add(&sol.sync, TOKEN_SOL_SYNC).map_err(io_fail("epoll add solution sync"))?;
    if let Some(fd) = &sol.stderr {
        add(fd, TOKEN_SOL_STDERR).map_err(io_fail("epoll add solution stderr"))?;
    }
    add(&inter.pidfd, TOKEN_INT_PIDFD).map_err(io_fail("epoll add interactor pidfd"))?;
    add(&inter.sync, TOKEN_INT_SYNC).map_err(io_fail("epoll add interactor sync"))?;
    if let Some(fd) = &inter.stderr {
        add(fd, TOKEN_INT_STDERR).map_err(io_fail("epoll add interactor stderr"))?;
    }

    let mut sol_state = ParticipantState::new(
        sol.stderr.is_some(),
        clamp_deadline(sol.wall_limit.map(|d| t0 + d), overall_wall_deadline),
    );
    let mut int_state = ParticipantState::new(
        inter.stderr.is_some(),
        clamp_deadline(inter.wall_limit.map(|d| t0 + d), overall_wall_deadline),
    );
    let mut first_exited: Option<InteractRole> = None;
    let mut grace_deadline: Option<Instant> = None;
    let mut peer_killed_solution = false;
    let mut setup_aborted = false;
    let mut events = epoll::EventVec::with_capacity(12);
    let mut last_signal_check = Instant::now();

    let result = loop {
        let now = Instant::now();
        let mut timeout: i64 = 100;

        // Check individual/overall wall deadlines first so a genuine TLE is
        // never misclassified as a peer kill.
        if let Some(deadline) = sol_state.wall_deadline
            && !sol_state.wall_fired
            && !sol_state.pid_exited
        {
            if now >= deadline {
                sol_state.wall_fired = true;
                sol.cgroup.kill();
            } else {
                timeout = timeout.min((deadline - now).as_millis() as i64);
            }
        }
        if let Some(deadline) = int_state.wall_deadline
            && !int_state.wall_fired
            && !int_state.pid_exited
        {
            if now >= deadline {
                int_state.wall_fired = true;
                inter.cgroup.kill();
            } else {
                timeout = timeout.min((deadline - now).as_millis() as i64);
            }
        }
        if let Some(deadline) = grace_deadline
            && !peer_killed_solution
            && !sol_state.wall_fired
            && !sol_state.pid_exited
        {
            if now >= deadline {
                peer_killed_solution = true;
                sol.cgroup.kill();
            } else {
                timeout = timeout.min((deadline - now).as_millis() as i64);
            }
        }

        match epoll::wait(&epfd, &mut events, timeout.clamp(0, 100) as libc::c_int) {
            Ok(()) => {}
            Err(Errno::INTR) => {}
            Err(e) => break Err(Error::Io(format!("epoll_wait: {e}"))),
        }

        let sol_pid_in_batch = events.iter().any(|e| e.data.u64() == TOKEN_SOL_PIDFD);
        let int_pid_in_batch = events.iter().any(|e| e.data.u64() == TOKEN_INT_PIDFD);
        let mut failure: Option<Error> = None;
        for event in &events {
            if failure.is_some() {
                break;
            }
            match event.data.u64() {
                TOKEN_SOL_PIDFD => {
                    let now = Instant::now();
                    sol_state.pid_exited = true;
                    sol_state.pid_exited_at = Some(now);
                    sol_state.finished_at_ms = now.saturating_duration_since(t0).as_millis() as u64;
                    if first_exited.is_none() {
                        first_exited = Some(InteractRole::Solution);
                    }
                    let _ = epoll::delete(&epfd, sol.pidfd.as_fd());
                }
                TOKEN_INT_PIDFD => {
                    let now = Instant::now();
                    int_state.pid_exited = true;
                    int_state.pid_exited_at = Some(now);
                    int_state.finished_at_ms = now.saturating_duration_since(t0).as_millis() as u64;
                    if first_exited.is_none() {
                        first_exited = Some(InteractRole::Interactor);
                    }
                    let _ = epoll::delete(&epfd, inter.pidfd.as_fd());
                }
                TOKEN_SOL_SYNC => {
                    let mut msg = SyncMsg { step: 0, errno: 0 };
                    let n = read_sync(sol.sync.as_raw_fd(), &mut msg);
                    if n == std::mem::size_of::<SyncMsg>() {
                        sol_state.setup_error = Some((msg.step, msg.errno));
                    } else {
                        let now = Instant::now();
                        sol_state.exec_started_at = Some(now);
                        if !sol_state.pid_exited && !sol_pid_in_batch {
                            sol_state.cpu_baseline_usec = sol.cgroup.read_cpu_usage_usec();
                        }
                        sol_state.wall_deadline = clamp_deadline(
                            sol.wall_limit.map(|limit| now + limit),
                            overall_wall_deadline,
                        );
                    }
                    sol_state.sync_done = true;
                    let _ = epoll::delete(&epfd, sol.sync.as_fd());
                }
                TOKEN_INT_SYNC => {
                    let mut msg = SyncMsg { step: 0, errno: 0 };
                    let n = read_sync(inter.sync.as_raw_fd(), &mut msg);
                    if n == std::mem::size_of::<SyncMsg>() {
                        int_state.setup_error = Some((msg.step, msg.errno));
                    } else {
                        let now = Instant::now();
                        int_state.exec_started_at = Some(now);
                        if !int_state.pid_exited && !int_pid_in_batch {
                            int_state.cpu_baseline_usec = inter.cgroup.read_cpu_usage_usec();
                        }
                        int_state.wall_deadline = clamp_deadline(
                            inter.wall_limit.map(|limit| now + limit),
                            overall_wall_deadline,
                        );
                    }
                    int_state.sync_done = true;
                    let _ = epoll::delete(&epfd, inter.sync.as_fd());
                }
                TOKEN_SOL_STDERR => {
                    let fd = sol.stderr.as_ref().unwrap();
                    match drain(
                        fd.as_raw_fd(),
                        &mut sol_state.stderr_buf,
                        sol.stderr_limit_bytes,
                        &mut sol_state.stderr_total,
                    ) {
                        Ok(true) => {
                            sol_state.stderr_eof = true;
                            let _ = epoll::delete(&epfd, fd.as_fd());
                        }
                        Ok(false) => {}
                        Err(e) => {
                            failure = Some(Error::Io(format!("solution stderr read: {e}")));
                        }
                    }
                }
                TOKEN_INT_STDERR => {
                    let fd = inter.stderr.as_ref().unwrap();
                    match drain(
                        fd.as_raw_fd(),
                        &mut int_state.stderr_buf,
                        inter.stderr_limit_bytes,
                        &mut int_state.stderr_total,
                    ) {
                        Ok(true) => {
                            int_state.stderr_eof = true;
                            let _ = epoll::delete(&epfd, fd.as_fd());
                        }
                        Ok(false) => {}
                        Err(e) => {
                            failure = Some(Error::Io(format!("interactor stderr read: {e}")));
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(e) = failure {
            break Err(e);
        }

        // If either child failed before execve, abort the peer immediately so
        // it cannot hang waiting on the interactive pipes.
        if !setup_aborted && (sol_state.setup_error.is_some() || int_state.setup_error.is_some()) {
            setup_aborted = true;
            sol.cgroup.kill();
            inter.cgroup.kill();
        }

        // Start (or immediately trigger) the solution grace period once the
        // interactor has exited while the solution is still alive.
        if int_state.pid_exited
            && !sol_state.pid_exited
            && grace_deadline.is_none()
            && !peer_killed_solution
            && !sol_state.wall_fired
            && let Some(grace_ms) = grace_period_ms
        {
            if grace_ms == 0 {
                peer_killed_solution = true;
                sol.cgroup.kill();
            } else {
                grace_deadline = Some(Instant::now() + Duration::from_millis(grace_ms));
            }
        }

        // Per-participant stderr OLE check.
        if !sol_state.output_killed
            && sol
                .stderr_limit_bytes
                .is_some_and(|l| sol_state.stderr_total > l)
        {
            sol_state.stderr_over = true;
            sol_state.output_killed = true;
            sol.cgroup.kill();
        }
        if !int_state.output_killed
            && inter
                .stderr_limit_bytes
                .is_some_and(|l| int_state.stderr_total > l)
        {
            int_state.stderr_over = true;
            int_state.output_killed = true;
            inter.cgroup.kill();
        }

        if sol_state.done() && int_state.done() {
            break Ok(());
        }

        if events.is_empty() || last_signal_check.elapsed() >= SIGNAL_CHECK_INTERVAL {
            last_signal_check = Instant::now();
            if Python::attach(|py| py.check_signals()).is_err() {
                break Err(Error::Interrupted);
            }
        }
    };

    if result.is_err() {
        sol.cgroup.kill();
        inter.cgroup.kill();
        reap(sol.pid);
        reap(inter.pid);
    }

    result.map(|_| PairSupervised {
        solution: sol_state.into_outcome(t0),
        interactor: int_state.into_outcome(t0),
        first_exited,
        peer_killed_solution,
    })
}

/// Reads until `EAGAIN` or EOF; `Ok(true)` = EOF reached. Bytes past the cap
/// are kept out of `buf` but still counted in `total` — the OLE verdict
/// needs the real byte count, not the capped buffer.
fn drain(fd: RawFd, buf: &mut Vec<u8>, limit: Option<u64>, total: &mut u64) -> io::Result<bool> {
    let mut chunk = [0u8; 64 * 1024];
    loop {
        // SAFETY: read(2) into a private stack buffer.
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut libc::c_void, chunk.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.kind() {
                io::ErrorKind::WouldBlock => Ok(false),
                io::ErrorKind::Interrupted => continue,
                _ => Err(e),
            };
        }
        if n == 0 {
            return Ok(true);
        }
        *total += n as u64;
        append_capped(buf, &chunk[..n as usize], limit);
    }
}

fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], limit: Option<u64>) {
    match limit {
        None => buf.extend_from_slice(chunk),
        Some(limit) => {
            let used = buf.len() as u64;
            let room = limit.saturating_sub(used) as usize;
            buf.extend_from_slice(&chunk[..room.min(chunk.len())]);
        }
    }
}

/// One read(2) into the 8-byte `SyncMsg`; returns the byte count.
fn read_sync(fd: RawFd, msg: &mut SyncMsg) -> usize {
    // SAFETY: read(2) into a private 8-byte struct.
    let n = unsafe {
        libc::read(
            fd,
            msg as *mut SyncMsg as *mut libc::c_void,
            std::mem::size_of::<SyncMsg>(),
        )
    };
    if n < 0 {
        0 // EOF and errors are indistinguishable here; both end the wait
    } else {
        n as usize
    }
}

/// waitpid(2) with the EINTR loop; the child is dying, so this is quick.
pub fn reap(pid: i32) {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `status` is a valid out-pointer.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            return;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return;
        }
    }
}

fn io_fail(what: &'static str) -> impl Fn(Errno) -> Error {
    move |e| Error::Io(format!("{what}: {e}"))
}
