//! Execution engine dispatcher.
//!
//! - On Linux: full rootless sandbox (`linux.rs` + namespaces/cgroups/seccomp/Landlock).
//! - On Windows: development/testing backend using Win32 Job Objects (`windows.rs`).
//! - On macOS: development/testing backend using process groups, `setrlimit`, and `libproc` (`macos.rs`).

pub mod common;

#[cfg(target_os = "linux")]
pub mod caps;
#[cfg(target_os = "linux")]
pub mod child;
#[cfg(target_os = "linux")]
pub mod idmap;
#[cfg(target_os = "linux")]
pub mod io;
#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub mod mount;
#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod supervise;

#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
mod macos;

pub use common::{
    CopyInValue, ExecFailure, ExecParams, InteractOptions, InteractOutcome, InteractRole, Outcome,
    sandbox_path,
};

#[cfg(target_os = "linux")]
pub use linux::{ChildSpec, Step, SyncMsg};

use std::path::Path;

/// Executes one run end to end. The GIL must be released.
pub fn run(rootfs: &Path, p: &ExecParams) -> Result<Outcome, ExecFailure> {
    #[cfg(target_os = "linux")]
    {
        linux::run(rootfs, p)
    }
    #[cfg(windows)]
    {
        windows::run(rootfs, p)
    }
    #[cfg(target_os = "macos")]
    {
        macos::run(rootfs, p)
    }
}

/// Executes a dual-sandbox interactive run (`solution` <-> `interactor`) end to
/// end. The GIL must be released.
pub fn interact(
    sol_rootfs: &Path,
    sol_params: &ExecParams,
    inter_rootfs: &Path,
    inter_params: &ExecParams,
    opts: &InteractOptions,
) -> Result<InteractOutcome, ExecFailure> {
    #[cfg(target_os = "linux")]
    {
        linux::interact(sol_rootfs, sol_params, inter_rootfs, inter_params, opts)
    }
    #[cfg(windows)]
    {
        windows::interact(sol_rootfs, sol_params, inter_rootfs, inter_params, opts)
    }
    #[cfg(target_os = "macos")]
    {
        macos::interact(sol_rootfs, sol_params, inter_rootfs, inter_params, opts)
    }
}
