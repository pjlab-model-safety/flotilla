"""`CLEAR_PROCESSES` run by the shipped BusyBox over a fake process table: what it ends, what it spares and when
it gives up. The table names real processes only for the ones this test starts; everything else in it is a
static entry, so nothing outside the table is ever signalled."""

from __future__ import annotations

import asyncio
import re
import shutil
import sys
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import pytest_asyncio

from flotilla.platform.opensandbox.main import SPARED_PROCESSES
from flotilla.platform.toolkit import BUSYBOX, SPARE_NONE
from flotilla.platform.toolkit.processes import CLEAR_PROCESSES, KILL_ROUNDS, clear_argv, signal_name

SHIPPED = Path(__file__).resolve().parents[2] / "src/flotilla/share/bin/busybox"
DEVNULL = asyncio.subprocess.DEVNULL
#: Ignores TERM once it prints `ready`.
STUBBORN = (
    "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(300)"
)


@dataclass
class Scene:
    """A process table with the platform's own processes: the exec daemon as a static entry, and the placeholder
    entrypoint as a real `sleep` whose command line ends in `/bin/sleep 900`, as the platform runs it. Processes
    started through `start` are named in it and killed at teardown if still alive."""

    proc: Path
    placeholder: asyncio.subprocess.Process
    started: list[asyncio.subprocess.Process] = field(default_factory=list)

    def entry(self, pid: int, argv: Sequence[str]) -> None:
        """A process nobody runs: its command line and a `stat` whose parent is PID 1."""
        (self.proc / str(pid)).mkdir()
        joined = b"\0".join(arg.encode() for arg in argv)
        (self.proc / str(pid) / "cmdline").write_bytes(joined + b"\0" if argv else b"")
        (self.proc / str(pid) / "stat").write_text(f"{pid} (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 1 0 0 0 0 0\n")

    async def start(
        self, *argv: str, session: bool = False, stdout: int | None = DEVNULL
    ) -> asyncio.subprocess.Process:
        process = await asyncio.create_subprocess_exec(
            *argv, stdout=stdout, stderr=DEVNULL, stdin=DEVNULL, start_new_session=session
        )
        self.started.append(process)
        (self.proc / str(process.pid)).symlink_to(f"/proc/{process.pid}")
        return process

    async def clear(
        self, own: str, *, rounds: int = 50, round_s: str = "0.2", kill_rounds: int = KILL_ROUNDS
    ) -> tuple[int, str]:
        """Run the script as a backend does (`clear_argv`, argv[0] mapped to the shipped BusyBox): its exit code
        and last output line."""
        argv = (
            str(SHIPPED),
            "sh",
            "-c",
            CLEAR_PROCESSES,
            str(SHIPPED),
            str(rounds),
            "TERM",
            own,
            round_s,
            str(kill_rounds),
        )
        process = await asyncio.create_subprocess_exec(
            *argv, env={"PROC": str(self.proc)}, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        out, _ = await asyncio.wait_for(process.communicate(), 60)
        lines = out.decode().splitlines()
        code = process.returncode
        assert code is not None
        return code, (lines[-1] if lines else "")

    async def dispose(self) -> None:
        for process in self.started:
            if process.returncode is None:
                process.kill()
                await process.wait()


@pytest_asyncio.fixture
async def scene(tmp_path: Path) -> AsyncIterator[Scene]:
    proc = tmp_path / "proc"
    proc.mkdir()
    (tmp_path / "bin").mkdir()
    shutil.copy(SHIPPED, tmp_path / "bin" / "sleep")
    placeholder = await asyncio.create_subprocess_exec(
        str(tmp_path / "bin" / "sleep"), "900", stdout=DEVNULL, stderr=DEVNULL, stdin=DEVNULL
    )
    scene = Scene(proc, placeholder)
    scene.entry(4190001, ("/opt/opensandbox/execd",))
    (proc / str(placeholder.pid)).symlink_to(f"/proc/{placeholder.pid}")
    try:
        yield scene
    finally:
        await scene.dispose()
        if placeholder.returncode is None:
            placeholder.kill()
        await placeholder.wait()


async def _dead(process: asyncio.subprocess.Process) -> int:
    return await asyncio.wait_for(process.wait(), 10)


@pytest.mark.asyncio
async def test_ends_what_the_service_started_whatever_its_session_and_spares_the_platform(scene: Scene) -> None:
    placeholder = scene.placeholder
    plain = await scene.start(str(SHIPPED), "sleep", "300")
    daemon = await scene.start(str(SHIPPED), "sleep", "300", session=True)  # left its process group, as a daemon does
    assert await scene.clear(SPARED_PROCESSES) == (0, "ended 2")
    assert await _dead(plain) == -15 and await _dead(daemon) == -15  # the signal asked for, then gone
    assert placeholder.returncode is None  # the entrypoint the sandbox lives on


@pytest.mark.asyncio
async def test_nothing_to_end_is_a_confirmed_stop(scene: Scene) -> None:
    scene.entry(4190002, ())  # a zombie: no command line, not a process to end
    assert await scene.clear(SPARED_PROCESSES) == (0, "ended 0")


@pytest.mark.asyncio
async def test_what_ignores_the_signal_is_killed_once_the_grace_has_passed(scene: Scene) -> None:
    stubborn = await scene.start(sys.executable, "-c", STUBBORN, stdout=asyncio.subprocess.PIPE)
    assert stubborn.stdout is not None
    assert await asyncio.wait_for(stubborn.stdout.readline(), 30) == b"ready\n"
    assert await scene.clear(SPARED_PROCESSES, rounds=3) == (0, "ended 1")
    assert await _dead(stubborn) == -9


@pytest.mark.asyncio
async def test_what_outlives_the_kill_fails_the_stop(scene: Scene) -> None:
    scene.entry(4190002, ("nginx: master process /usr/sbin/nginx",))
    assert await scene.clear(SPARED_PROCESSES, rounds=1, round_s="0.01", kill_rounds=3) == (
        1,
        "outlived the kill: 4190002",
    )


def test_the_spared_pattern_is_the_platforms_own_processes() -> None:
    own = re.compile(SPARED_PROCESSES)
    for cmdline in (
        "/opt/opensandbox/execd",
        "/opt/opensandbox/bin/sh /opt/opensandbox/bootstrap.sh /bin/sleep 900",
        "/usr/bin/coreutils --coreutils-prog-shebang=sleep /bin/sleep 900",
        "/bin/sleep 900",
        "sleep infinity",
    ):
        assert own.search(cmdline), cmdline
    for cmdline in ("/usr/sbin/nginx", "php-fpm: master process (/etc/php-fpm.conf)", ""):
        assert not own.search(cmdline), cmdline
    assert not re.search(SPARE_NONE, "anything")


def test_clear_argv_runs_the_script_through_the_instances_busybox() -> None:
    argv = clear_argv(busybox="/tmp/.flotilla/bin/busybox", signal="sigint", grace_s=1.0, own=SPARE_NONE)
    assert argv == (
        BUSYBOX,
        "sh",
        "-c",
        CLEAR_PROCESSES,
        "/tmp/.flotilla/bin/busybox",
        "5",
        "INT",
        SPARE_NONE,
        "0.2",
        "50",
    )
    assert clear_argv(busybox=BUSYBOX, signal="15", grace_s=0.0, own=SPARE_NONE)[5:7] == ("1", "15")
    assert signal_name(" SIGKILL ") == "KILL" and signal_name("9") == "9"
