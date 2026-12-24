//! Native half of river (`river._river`). The public API is assembled in
//! `python/river/__init__.py`; import `river` instead of this module.

mod api;
#[cfg(target_os = "linux")]
mod cgroup;
mod exec;
mod preflight;

use pyo3::prelude::*;

/// Native half of river; import `river` instead.
#[pymodule]
mod _river {
    #[pymodule_export]
    use super::api::{
        _seccomp_never_table, _seccomp_table, CgroupNotDelegatedError, CopyOutError, ExecResult,
        ExecSetupError, InteractResult, KernelTooOldError, River, RiverError, RootfsError,
        UserNamespaceDeniedError, interact,
    };

    #[pymodule_export]
    use super::preflight::run_doctor_checks;
}
