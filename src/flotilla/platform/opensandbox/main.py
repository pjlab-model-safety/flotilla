"""The main process on the OpenSandbox backend: a background execd command started after the instance runs.

An OpenSandbox sandbox's own entrypoint must be the platform's (execd starts inside it), so the instance is created
with a placeholder that keeps it running and the service's main process is started through execd once files are in
place. Its record lives here, by instance; `state` reports what execd knows of it.
"""

from __future__ import annotations

import asyncio

from flotilla.platform.base import (
    ErrorCategory,
    ExecOutcomeUnknown,
    FlotillaError,
    InstanceHandle,
    MainProcess,
    MainState,
    Platform,
    ProcessSpec,
    SharedVolume,
)
from flotilla.platform.opensandbox.base import _State, _Unit
from flotilla.platform.toolkit import STOP_MARGIN_S, SandboxRoot, clear_argv

#: The sandbox's own process while the service's main process is not running: the image's `sleep`, the one tool the
#: platform injects into images that ship no coreutils (it does not inject `tail`). A plain number rather than
#: `infinity`: BusyBox before 1.30 (Alpine 3.9 and older) rejects the word and the sandbox exits 1 before any
#: command can run.
PLACEHOLDER_ENTRYPOINT = ("sleep", "2147483647")

#: The platform's own processes in an instance, by command line: PID 1 and the exec daemon live under
#: `/opt/opensandbox`, and the placeholder entrypoint the sandbox is created with is run by the platform as
#: `/bin/sleep <ttl>` (through the image's coreutils shebang helper where `/bin/sleep` is one). bootstrap.sh waits
#: for that process: once it ends, so does the sandbox.
SPARED_PROCESSES = r"^/opt/opensandbox/|(^|/)sleep( (infinity|[0-9]+))?$"


class MainProcesses(_State):
    async def start(self, handle: InstanceHandle) -> None:
        unit = await self._unit_of(handle.iid)
        await asyncio.gather(*(self._grant(handle, unit, volume) for volume in unit.mounts if volume.writers))
        main = unit.main
        if main is None:
            return
        platform: Platform = self  # type: ignore[assignment]  # the parts are one object (OpenSandboxPlatform)
        root = SandboxRoot(platform, handle, "/", label=f"instance {handle.iid}", busybox=True)
        if main.cwd != "/":
            # Docker makes a missing working directory before the entrypoint starts; execd refuses one.
            await root.execute(("mkdir", "-p", "-m", "755", "--", main.cwd), timeout_s=60.0)
        proc = ProcessSpec(argv=main.argv, uid=main.uid, gid=main.gid, cwd=main.cwd, env=main.env, timeout_s=None)
        await self._tool(handle.iid)
        execd = await self._execd_of(handle.iid)
        self._main_pids[handle.iid] = await execd.start_process(proc)

    async def _grant(self, handle: InstanceHandle, unit: _Unit, volume: SharedVolume) -> None:
        """Make a volume writable by every identity that writes it, before this instance's main process starts.

        One writer on an instance whose create declared it as the mount directory's owner needs nothing (content
        seeded into the volume was written as that writer). One writer otherwise owns the mount directory. Several
        writers, or a privileged runtime (whose root is not the storage owner), get the directory owned by the first
        and everything in it opened to every identity. Each is done once per volume, by the first instance to start
        that needs it, as root through the instance's own BusyBox.
        """
        shared = len(volume.writers) > 1 or unit.privileged
        if not shared and unit.declared:
            return
        how = "open" if shared else "own"
        grant = (volume.root, volume.key, how)
        async with self._grant_locks.setdefault(grant, asyncio.Lock()):
            users = self._granted.get(grant)
            if users is not None:
                users.add(handle.iid)
                return
            platform: Platform = self  # type: ignore[assignment]  # the parts are one object (OpenSandboxPlatform)
            root = SandboxRoot(platform, handle, "/", label=f"instance {handle.iid}", busybox=True)
            key = volume.mount_path.lstrip("/")
            uid, gid = min(volume.writers)
            await root.chown(key, uid, gid)
            if shared:
                await root.open_permissions(key)
            self._granted[grant] = {handle.iid}

    async def state(self, handle: InstanceHandle) -> MainState:
        if (await self._unit_of(handle.iid)).main is None:
            return MainState("running")
        pid = self._main_pids.get(handle.iid)
        if pid is None:
            return MainState("created")
        status = await (await self._execd_of(handle.iid, wait=False)).process_status(pid)
        if not status.found:
            return MainState("gone", reason=f"execd has no record of main process {pid} (it may have restarted)")
        if status.running:
            return MainState("running")
        return MainState("exited", status.exit_code, status.error)

    async def logs(self, handle: InstanceHandle, *, nbytes: int) -> bytes:
        pid = self._main_pids.get(handle.iid)
        if pid is None:
            return b""
        return await (await self._execd_of(handle.iid, wait=False)).process_logs(pid, nbytes=nbytes)

    async def stop(self, handle: InstanceHandle) -> None:
        """Ends everything in the instance but the platform's own processes (`SPARED_PROCESSES`), `stop_signal`
        first and `KILL` once `stop_grace_s` has passed, as a container's stop ends them all: nothing the service,
        its scripts or an Actor started outlives it, whatever session it moved to. A stop that cannot be confirmed
        raises `ExecOutcomeUnknown`."""
        unit = await self._unit_of(handle.iid)
        main = unit.main or MainProcess(
            (), 0, 0, "/", {}
        )  # an instance without a command stops with Compose's defaults
        platform: Platform = self  # type: ignore[assignment]  # the parts are one object (OpenSandboxPlatform)
        root = SandboxRoot(platform, handle, "/", label=f"instance {handle.iid}", busybox=True)
        pid = self._main_pids.get(handle.iid)
        try:
            result = await root.execute(
                clear_argv(
                    busybox=unit.busybox, signal=main.stop_signal, grace_s=main.stop_grace_s, own=SPARED_PROCESSES
                ),
                timeout_s=main.stop_grace_s + STOP_MARGIN_S,
                check=False,
            )
        except FlotillaError as exc:
            if exc.category is ErrorCategory.NOT_FOUND:  # a deleted instance is stopped
                raise
            raise ExecOutcomeUnknown(f"stop could not be confirmed: {exc}", command_id=pid) from exc
        if result.exit_code != 0 or result.timed_out:
            detail = (result.stdout + result.stderr).decode(errors="replace").strip()[-300:] or "no answer"
            raise ExecOutcomeUnknown(f"stop could not be confirmed: {detail}", command_id=pid)
