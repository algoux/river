"""river: rootless Linux sandbox for untrusted programs.

See the README for a complete API example.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import KW_ONLY, dataclass
from importlib.metadata import PackageNotFoundError, version
from os import PathLike

from river._river import (
    CgroupNotDelegatedError,
    CopyOutError,
    ExecResult,
    ExecSetupError,
    InteractResult,
    KernelTooOldError,
    River,
    RiverError,
    RootfsError,
    UserNamespaceDeniedError,
    interact,
    run_doctor_checks,
)

try:
    # The distribution name (river-sandbox) differs from the import name
    # (river): the metadata lives under the distribution name.
    __version__ = version("river-sandbox")
except PackageNotFoundError:  # running from a source tree without an install
    __version__ = "0.0.0"


@dataclass(frozen=True)
class ProcessSpec:
    """One participant in a dual-sandbox `interact()` call.

    Its `stdin` and `stdout` are wired directly to the peer sandbox's pipes, so
    those fields are omitted; `stderr`, `copy_in`/`copy_out`, and all resource
    limits work identically to `River.exec()`.
    """

    river: River
    executable: str | PathLike[str]
    args: Sequence[str] = ()
    _: KW_ONLY
    cwd: str = "/work"
    envs: Mapping[str, str] | None = None
    cpu_time_limit_ms: int | None = None
    wall_time_limit_ms: int | None = None
    memory_limit_bytes: int | None = None
    stderr_limit_bytes: int | None = None
    copy_in: Mapping[str, bytes | str | PathLike[str]] | None = None
    copy_out: Mapping[str, None | str | PathLike[str]] | None = None
    copy_out_limit_bytes: int | None = None
    stderr_file: str | None = None
    proc_limit: int | None = None
    open_file_limit: int | None = None
    stack_limit_bytes: int | None = None
    address_space_limit_bytes: int | None = None


@dataclass(frozen=True)
class Check:
    """One preflight check.

    `remediation` is the fix for a failed check and `None` for a passed one.
    """

    name: str
    ok: bool
    detail: str
    remediation: str | None


@dataclass(frozen=True)
class DoctorReport:
    """Result of `doctor()`: the list of `Check`s; `str(report)` is a table."""

    checks: list[Check]

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)

    def __str__(self) -> str:
        width = max(len(check.name) for check in self.checks)
        lines = [f"river {__version__}: doctor report"]
        for check in self.checks:
            state = "ok" if check.ok else "FAIL"
            lines.append(f"  [{state:<4}] {check.name:<{width}}  {check.detail}")
            if check.remediation is not None:
                lines.append(f"  {'':<6} {'':<{width}}  fix: {check.remediation}")
        if not self.ok:
            lines.append("river raises the exception of the first failed check.")
        return "\n".join(lines)


def doctor(raise_on_fail: bool = True) -> DoctorReport:
    """Run every preflight check.

    With `raise_on_fail` (the default) the first failed check raises the same
    exception `River()` would raise; otherwise every check is reported.
    """
    checks = [Check(*row) for row in run_doctor_checks(raise_on_fail)]
    return DoctorReport(checks=checks)


__all__ = [
    "__version__",
    "Check",
    "DoctorReport",
    "doctor",
    "River",
    "ExecResult",
    "ProcessSpec",
    "InteractResult",
    "interact",
    "RiverError",
    "KernelTooOldError",
    "UserNamespaceDeniedError",
    "CgroupNotDelegatedError",
    "RootfsError",
    "ExecSetupError",
    "CopyOutError",
]
