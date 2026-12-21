"""End-to-end dual-sandbox interactive tests (`river.interact`)."""

from __future__ import annotations

import concurrent.futures
import time

import pytest

from conftest import IS_LINUX, IS_WINDOWS, delegated
from river import (
    CopyOutError,
    ExecSetupError,
    InteractResult,
    ProcessSpec,
    River,
    interact,
)

pytestmark = [
    pytest.mark.functional,
    pytest.mark.skipif(
        not delegated(),
        reason="not in a delegated cgroup; run under systemd-run --user --scope -p Delegate=yes",
    ),
]


def py_spec(river_: River, code: str, **kwargs) -> ProcessSpec:
    return ProcessSpec(river_, "python", ["-u", "-c", code], **kwargs)


def test_guess_number_ac(river_):
    """Classic multi-round OJ interactive problem (binary search 1..1000)."""
    sol_code = """
import sys
lo, hi = 1, 1000
while lo <= hi:
    mid = (lo + hi) // 2
    print(mid, flush=True)
    resp = sys.stdin.readline().strip()
    if resp == "=":
        sys.stderr.write(f"found {mid}\\n")
        break
    elif resp == "<":
        lo = mid + 1
    elif resp == ">":
        hi = mid - 1
    else:
        sys.exit(2)
"""
    inter_code = """
import sys
secret = int(open("input.txt").read().strip())
guesses = []
for _ in range(15):
    line = sys.stdin.readline()
    if not line:
        sys.stderr.write("unexpected eof\\n")
        sys.exit(1)
    g = int(line.strip())
    guesses.append(g)
    if g == secret:
        print("=", flush=True)
        open("output.txt", "w").write(",".join(map(str, guesses)))
        sys.stderr.write(f"ok {len(guesses)} guesses\\n")
        sys.exit(0)
    print("<" if g < secret else ">", flush=True)
sys.stderr.write("too many guesses\\n")
sys.exit(1)
"""
    res = interact(
        solution=py_spec(
            river_,
            sol_code,
            cpu_time_limit_ms=2000,
            wall_time_limit_ms=5000,
        ),
        interactor=py_spec(
            river_,
            inter_code,
            cpu_time_limit_ms=2000,
            wall_time_limit_ms=5000,
            copy_in={"input.txt": "731\n"},
            copy_out={"output.txt": None},
        ),
    )

    assert isinstance(res, InteractResult)
    assert res.solution.status == "AC"
    assert res.solution.exit_code == 0
    assert res.solution.stdout is None
    assert res.solution.stderr is not None and b"found 731" in res.solution.stderr

    assert res.interactor.status == "AC"
    assert res.interactor.exit_code == 0
    assert res.interactor.stdout is None
    assert res.interactor.stderr is not None and b"ok " in res.interactor.stderr
    assert res.interactor.files["output.txt"].endswith(b"731")

    assert res.first_exited in ("solution", "interactor")
    assert res.solution_terminated_by_peer is False
    assert res.wall_time_used_ms >= 0
    assert "InteractResult(" in repr(res)


def test_separate_rivers_and_isolated_workdir(rootfs):
    """Two River instances can interact while keeping their /work isolated."""
    r_sol = River(rootfs)
    r_int = River(rootfs)

    sol_code = """
import os, sys
# Must NOT see the interactor's secret file.
assert not os.path.exists("secret.txt")
print("ping", flush=True)
assert sys.stdin.readline().strip() == "pong"
"""
    inter_code = """
import sys
secret = open("secret.txt").read().strip()
assert secret == "top-secret"
assert sys.stdin.readline().strip() == "ping"
print("pong", flush=True)
"""
    res = interact(
        solution=py_spec(r_sol, sol_code, wall_time_limit_ms=5000),
        interactor=py_spec(
            r_int,
            inter_code,
            wall_time_limit_ms=5000,
            copy_in={"secret.txt": "top-secret"},
        ),
    )
    assert res.solution.status == "AC"
    assert res.interactor.status == "AC"


def test_interactor_early_wa_grace_period_kills_stuck_solution(river_):
    """When interactor exits early with WA, a stuck solution is killed after
    grace_period_ms and marked terminated_by_peer (not TLE)."""
    sol_code = """
import time
print("bad", flush=True)
# Simulate a program that ignores EOF/EPIPE and stays alive.
time.sleep(10)
"""
    inter_code = """
import sys
_ = sys.stdin.readline()
sys.stderr.write("wrong answer: invalid query\\n")
sys.exit(1)
"""
    t0 = time.monotonic()
    res = interact(
        solution=py_spec(river_, sol_code, wall_time_limit_ms=8000),
        interactor=py_spec(river_, inter_code, wall_time_limit_ms=8000),
        grace_period_ms=150,
    )
    elapsed = time.monotonic() - t0

    assert elapsed < 4.0
    assert res.first_exited == "interactor"
    assert res.interactor.status == "RE"
    assert res.interactor.exit_code == 1
    assert res.interactor.stderr is not None and b"wrong answer" in res.interactor.stderr

    assert res.solution_terminated_by_peer is True
    assert res.solution.status == "RE"
    assert res.solution.error is not None and "grace_period_ms=150" in res.solution.error
    assert res.solution_finished_at_ms >= res.interactor_finished_at_ms


def test_interactor_early_exit_grace_zero(river_):
    """grace_period_ms=0 kills a lingering solution immediately."""
    sol_code = "import time; print('hi', flush=True); time.sleep(10)"
    inter_code = "import sys; sys.stdin.readline(); sys.exit(1)"

    t0 = time.monotonic()
    res = interact(
        solution=py_spec(river_, sol_code, wall_time_limit_ms=8000),
        interactor=py_spec(river_, inter_code, wall_time_limit_ms=8000),
        grace_period_ms=0,
    )
    assert time.monotonic() - t0 < 4.0
    assert res.first_exited == "interactor"
    assert res.solution_terminated_by_peer is True
    assert res.solution.status == "RE"


def test_solution_early_re_lets_interactor_finish(river_):
    """When solution crashes early, interactor receives EOF and is allowed to
    finish writing its verdict and output file."""
    sol_code = "import sys; sys.exit(7)"
    inter_code = """
import sys, time
data = sys.stdin.read()
assert data == ""
time.sleep(0.15)
open("tout.txt", "w").write("saw-eof")
sys.stderr.write("unexpected eof from solution\\n")
sys.exit(0)
"""
    res = interact(
        solution=py_spec(river_, sol_code, wall_time_limit_ms=5000),
        interactor=py_spec(
            river_,
            inter_code,
            wall_time_limit_ms=5000,
            copy_out={"tout.txt": None},
        ),
        grace_period_ms=50,
    )
    assert res.first_exited == "solution"
    assert res.solution.status == "RE"
    assert res.solution.exit_code == 7
    assert res.solution_terminated_by_peer is False

    assert res.interactor.status == "AC"
    assert res.interactor.files["tout.txt"] == b"saw-eof"
    assert res.interactor.stderr is not None and b"unexpected eof" in res.interactor.stderr
    assert res.interactor_finished_at_ms >= res.solution_finished_at_ms


def test_solution_stderr_ole_lets_interactor_finish(river_):
    """Solution exceeding stderr_limit_bytes is killed with OLE while interactor
    observes EOF and finishes cleanly."""
    sol_code = "import sys; sys.stderr.write('x' * (256 * 1024)); sys.stderr.flush()"
    inter_code = "import sys; _ = sys.stdin.read(); sys.stderr.write('done\\n')"

    res = interact(
        solution=py_spec(river_, sol_code, stderr_limit_bytes=4096, wall_time_limit_ms=5000),
        interactor=py_spec(river_, inter_code, wall_time_limit_ms=5000),
    )
    assert res.solution.status == "OLE"
    assert res.interactor.status == "AC"
    assert res.interactor.stderr is not None and b"done" in res.interactor.stderr


def test_deadlock_hits_overall_wall_time_limit(river_):
    """When both processes wait on stdin (deadlock), overall wall_time_limit_ms
    terminates both with TLE."""
    wait_code = "import sys; sys.stdin.readline()"
    t0 = time.monotonic()
    res = interact(
        solution=py_spec(river_, wait_code),
        interactor=py_spec(river_, wait_code),
        wall_time_limit_ms=300,
        grace_period_ms=500,
    )
    elapsed = time.monotonic() - t0

    assert elapsed < 4.0
    assert res.solution.status == "TLE"
    assert res.interactor.status == "TLE"
    assert res.solution.error is not None and "300" in res.solution.error
    assert res.interactor.error is not None and "300" in res.interactor.error


def test_solution_own_wall_time_limit(river_):
    """Solution hitting its own shorter wall limit gets TLE; interactor gets
    EOF and exits normally without hitting its own longer limit."""
    sol_code = "import time; time.sleep(10)"
    inter_code = "import sys; _ = sys.stdin.read(); sys.stderr.write('eof\\n')"

    res = interact(
        solution=py_spec(river_, sol_code, wall_time_limit_ms=250),
        interactor=py_spec(river_, inter_code, wall_time_limit_ms=5000),
    )
    assert res.first_exited == "solution"
    assert res.solution.status == "TLE"
    assert res.interactor.status == "AC"
    assert res.interactor.stderr is not None and b"eof" in res.interactor.stderr


@pytest.mark.parametrize("bad_role", ["solution", "interactor"])
def test_setup_error_cleans_up_peer(river_, bad_role):
    """If either participant fails to start, interact() raises ExecSetupError
    tagged with the failing role and does not hang on the peer."""
    good = py_spec(river_, "import time; time.sleep(10)", wall_time_limit_ms=8000)
    bad = ProcessSpec(river_, "/work/definitely-does-not-exist-binary")
    sol, inter = (bad, good) if bad_role == "solution" else (good, bad)

    t0 = time.monotonic()
    with pytest.raises(ExecSetupError) as exc_info:
        interact(sol, inter)
    assert time.monotonic() - t0 < 4.0
    assert bad_role in str(exc_info.value)


def test_copy_out_error_preserves_interact_result(river_):
    """A missing copy_out raises CopyOutError carrying both .result (failing
    side) and .interact_result (both sides, including succeeded files)."""
    sol_code = """
import sys
open("sol.txt", "w").write("hello")
print("go", flush=True)
assert sys.stdin.readline().strip() == "ok"
"""
    inter_code = """
import sys
assert sys.stdin.readline().strip() == "go"
print("ok", flush=True)
"""
    with pytest.raises(CopyOutError) as exc_info:
        interact(
            solution=py_spec(river_, sol_code, copy_out={"sol.txt": None}),
            interactor=py_spec(river_, inter_code, copy_out={"missing.txt": None}),
        )

    err = exc_info.value
    assert "interactor" in str(err)
    assert err.result.status == "AC"
    assert err.result.files == {}
    assert err.interact_result is not None
    assert err.interact_result.solution.status == "AC"
    assert err.interact_result.solution.files == {"sol.txt": b"hello"}
    assert err.interact_result.interactor.status == "AC"


def test_concurrent_interact_calls(river_):
    """Multiple interact() calls run safely in parallel across threads."""
    sol_code = """
import sys
for i in range(1, 21):
    print(i, flush=True)
    assert int(sys.stdin.readline().strip()) == i * 2
"""
    inter_code = """
import sys
for _ in range(20):
    x = int(sys.stdin.readline().strip())
    print(x * 2, flush=True)
"""

    def one(_: int) -> InteractResult:
        return interact(
            solution=py_spec(river_, sol_code, wall_time_limit_ms=5000),
            interactor=py_spec(river_, inter_code, wall_time_limit_ms=5000),
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(one, range(4)))

    for res in results:
        assert res.solution.status == "AC"
        assert res.interactor.status == "AC"


@pytest.mark.skipif(not IS_LINUX and not IS_WINDOWS, reason="memory limit check")
def test_independent_memory_limit(river_):
    """Solution exceeding its memory limit gets MLE without causing interactor
    to get MLE."""
    sol_code = """
import sys
buf = bytearray(80 * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = 1
print("done", flush=True)
"""
    inter_code = "import sys; _ = sys.stdin.read(); sys.stderr.write('inter-ok\\n')"

    res = interact(
        solution=py_spec(
            river_,
            sol_code,
            memory_limit_bytes=32 * 1024 * 1024,
            wall_time_limit_ms=5000,
        ),
        interactor=py_spec(
            river_,
            inter_code,
            memory_limit_bytes=128 * 1024 * 1024,
            wall_time_limit_ms=5000,
        ),
    )
    assert res.solution.status == "MLE"
    assert res.interactor.status == "AC"
    assert res.interactor.stderr is not None and b"inter-ok" in res.interactor.stderr
