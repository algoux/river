"""Shared fixtures and helpers for the river test suite."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    import river

IS_LINUX = sys.platform == "linux"
IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"


def host_meta_path() -> str:
    """PATH string that puts the running Python interpreter's directory first."""
    py_dir = str(Path(sys.executable).parent)
    existing = os.environ.get("PATH", "")
    return f"{py_dir}{os.pathsep}{existing}" if existing else py_dir


def cgroup_base() -> Path:
    """This process's cgroup, accounting for doctor()'s parking step (Linux only)."""
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            base = Path("/sys/fs/cgroup") / line[3:].lstrip("/")
            # doctor()/River() park the process in <base>/river.
            return base.parent if base.name == "river" else base
    raise RuntimeError("no unified cgroup v2 hierarchy in /proc/self/cgroup")


def delegated() -> bool:
    """Cheap mirror of the cgroup preflight: controllers visible and writable.

    Always True on Windows and macOS (development/testing mode needs no cgroup).
    """
    if not IS_LINUX:
        return True
    try:
        base = cgroup_base()
        controllers = (base / "cgroup.controllers").read_text().split()
        return {"cpu", "memory", "pids"} <= set(controllers) and os.access(base, os.W_OK | os.X_OK)
    except (OSError, RuntimeError):
        return False


@pytest.fixture(scope="session")
def rootfs(tmp_path_factory) -> str:
    value = os.environ.get("RIVER_TEST_ROOTFS")
    if value:
        return value
    if IS_LINUX:
        pytest.skip("RIVER_TEST_ROOTFS is not set")
    # On Windows and macOS, a minimal directory with meta.json pointing PATH
    # at the host Python interpreter is all River() needs.
    root = tmp_path_factory.mktemp("river-rootfs")
    (root / "meta.json").write_text(
        json.dumps({"envs": {"PATH": host_meta_path(), "HOME": "/work"}})
    )
    return str(root)


@pytest.fixture(scope="session")
def river_(rootfs) -> river.River:
    import river

    return river.River(rootfs)
