"""Constants and the state shared by the OpenSandbox backend's four boundary classes.

`OpenSandboxPlatform` is the backend's `Lifecycle`, `Execution`, `Files` and `Network` over one object. Each
boundary class declares only its own calls; the attributes the constructor sets and the helpers that cross a
boundary live here.
"""

from __future__ import annotations

import asyncio
import posixpath
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Literal

import httpx

from flotilla._io import owned_io
from flotilla.models.platform import NO_SECURITY, MainProcess
from flotilla.platform.base import (
    Capabilities,
    ErrorCategory,
    ExternalPolicy,
    FilesystemState,
    FlotillaError,
    InstanceState,
    SecurityOptions,
    SharedVolume,
    TaskDevice,
)
from flotilla.platform.opensandbox.execd import GROUP_FILE, PASSWD_FILE, Execd, named_identity
from flotilla.platform.pacing import Gated
from flotilla.platform.toolkit import BUSYBOX, busybox_binary

if TYPE_CHECKING:
    from flotilla.platform.opensandbox.execd import ExecdSettings
    from flotilla.platform.opensandbox.filesystem import FilesystemSettings
    from flotilla.platform.opensandbox.http import Http
    from flotilla.platform.opensandbox.lifecycle import SandboxApi
    from flotilla.platform.opensandbox.network import NetworkSettings
    from flotilla.platform.opensandbox.storage import StorageSettings

CREDENTIAL_HEADER = "OPEN-SANDBOX-API-KEY"  # credentials only go in request headers
EXECD_PORT = 44772  # exec channel port
EXECD_TOKEN_ENV = "EXECD_ACCESS_TOKEN"  # env var execd reads its access token from
EXECD_TOKEN_HEADER = "X-EXECD-ACCESS-TOKEN"
API_VERSION = "v1"
#: Default per-request timeout (command streams have a total deadline, see `http.stream_post`). The 30s read
#: timeout is well above execd's ping interval (3s).
DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
DEFAULT_MAX_CONNECTIONS = 100  # per pool; each in-flight foreground exec holds one connection
#: Device extension keys, written per instance (`"true"`) for services that declare the device node.
DEVICE_EXTENSIONS: Mapping[TaskDevice, str] = {"fuse": "fuse", "kvm": "kvm", "tun": "tun"}
#: Create request fields managed by flotilla, forbidden in `create_fields`. Includes `env`: it holds only the execd
#: access token; workload env is passed per execution.
MANAGED_CREATE_FIELDS = frozenset(
    {
        "image",
        "entrypoint",
        "metadata",
        "timeout",
        "resourceLimits",
        "resourceRequests",
        "volumes",
        "networkPolicy",
        "extensions",
        "env",
        "readOnlyRootFilesystem",
        "tmpfsMounts",
    }
)
#: Where an image whose USER is not root keeps flotilla's BusyBox when its root is writable: that user cannot write
#: `/`, and `/tmp` is the one place every image user can write. A read-only root takes it on the framework's own
#: tmpfs at `/.flotilla`, which is world-writable.
USER_BUSYBOX_DIR = "/tmp/.flotilla/bin"
USER_BUSYBOX = f"{USER_BUSYBOX_DIR}/busybox"


def _label_key(labels: Mapping[str, str]) -> frozenset[tuple[str, str]]:
    return frozenset(labels.items())


def _filesystem_matches(effective: FilesystemState | None, requested: FilesystemState) -> bool:
    """An explicit shm size must be echoed exactly; without one, any platform default is acceptable."""
    if effective is None:
        return False
    if requested.shm_size_bytes is None:
        effective = replace(effective, shm_size_bytes=None)
    return effective == requested


@dataclass(frozen=True)
class _Unit:
    """Backend record of an instance created by this process."""

    external: ExternalPolicy  # current egress (create, then `set_egress`), recompiled with the peers
    token: str  # execd access token
    filesystem: FilesystemState
    security: SecurityOptions = NO_SECURITY
    main: MainProcess | None = None  # the service's main process, started by `start`
    tools: bool = True  # BusyBox is written in before the first command (not for an image with its own entrypoint)
    mounts: tuple[SharedVolume, ...] = ()
    privileged: bool = False
    declared: bool = False  # create declared the owner of the mount directories the platform makes
    image_user: str | None = None  # the image USER when it is not root: the identity everything flotilla runs here has
    identity: tuple[int, int] | None = (0, 0)  # that identity; None until a named USER is read from the image's passwd
    busybox: str = BUSYBOX  # where flotilla's BusyBox is written in this instance


class _State(ABC):
    """What the backend's `Lifecycle`, `Execution`, `Files` and `Network` parts share on their one object.

    The attributes are set by `OpenSandboxPlatform.__init__`; the abstract `get` is implemented by the lifecycle part.
    """

    caps: Capabilities
    _api: SandboxApi
    _filesystem: FilesystemSettings
    _execd_http: Callable[[str], Http]
    _workload_http: Callable[[str], Http]
    _create_gate: Gated
    _delete_gate: Gated
    _command_gate: Gated
    _settings: NetworkSettings
    _storage: StorageSettings
    _inputs: dict[str, StorageSettings]
    _execd: ExecdSettings
    _create_fields: dict[str, Any]
    _extensions: dict[str, Any]
    _privileged_extensions: dict[str, Any]
    _group_extension: str | None
    _volume_ownership: tuple[Literal["ordinary", "privileged"], ...]
    _blank_env: dict[str, str]
    _create_timeout_s: float | None
    _close: Callable[[], Awaitable[None]] | None
    _units: dict[str, _Unit]
    _pending: dict[frozenset[tuple[str, str]], _Unit]
    _addresses: dict[str, str]
    _peers: dict[str, tuple[str, ...]]  # iid -> peer targets `connect` allowed in its policy
    _ready: set[str]
    _main_pids: dict[str, str]  # iid -> execd command id of the started main process
    _tooled: set[str]  # instances BusyBox has been written into
    _tool_locks: dict[str, asyncio.Lock]
    #: Volumes made writable for their writers, by (storage, key, how), with the instances mounting each.
    _granted: dict[tuple[str, str, str], set[str]]
    _grant_locks: dict[tuple[str, str, str], asyncio.Lock]

    @abstractmethod
    async def get(self, iid: str) -> InstanceState:
        """Declared here because the network part refreshes an instance through it; the lifecycle part implements it."""
        ...

    async def _unit_of(self, iid: str) -> _Unit:
        """External policy and token recorded before create. Without an iid record (reconciled), match `get` labels."""
        unit = self._units.get(iid)
        if unit is None:
            state = await self._api.get(iid)
            unit = self._pending.pop(_label_key(state.labels), None)
            if unit is None:
                raise FlotillaError(
                    f"instance {iid} was not created by this process; its external policy and execd token are unknown",
                    category=ErrorCategory.INVALID,
                    retryable=False,
                )
            self._units[iid] = unit
        return unit

    def _remember(self, state: InstanceState) -> None:
        if state.internal_address is not None:
            self._addresses[state.iid] = state.internal_address
        unit = self._pending.pop(_label_key(state.labels), None)
        if unit is not None:
            self._units[state.iid] = unit

    async def _tool(self, iid: str) -> None:
        """Write BusyBox into the instance before its first command: every command runs through it
        (`Execd` wraps argv in `busybox env -i`), and the image need not ship one. Two file requests, once, as
        the instance's image user, into the directory that user can write."""
        if iid in self._tooled or not (await self._unit_of(iid)).tools:
            return
        async with self._tool_locks.setdefault(iid, asyncio.Lock()):
            if iid in self._tooled:
                return
            execd = await self._execd_of(iid)
            uid, gid = await self._identity_of(iid)
            data = await owned_io(busybox_binary)
            await execd.make_dir(posixpath.dirname(execd.busybox), mode=0o755, uid=uid, gid=gid)
            await execd.write_file(execd.busybox, data, mode=0o755, uid=uid, gid=gid)
            self._tooled.add(iid)

    async def _identity_of(self, iid: str) -> tuple[int, int]:
        """The identity flotilla's own work runs as in this instance: (0, 0) for a root image, the image USER
        otherwise. A numeric USER is known from the create; a name is read once execd answers, from the image's
        own `/etc/passwd` (and `/etc/group` for `user:group`) through the default-identity download. The result
        is kept with the instance's record."""
        unit = await self._unit_of(iid)
        if unit.identity is not None:
            return unit.identity
        assert unit.image_user is not None  # only a named image USER leaves the identity open at create
        user, _, group = unit.image_user.partition(":")
        execd = self._execd_on(self._execd_http, iid, unit)
        passwd = (await execd.read_file(PASSWD_FILE)).decode("utf-8", errors="replace")
        groups = ""
        if group and not group.isdigit():
            groups = (await execd.read_file(GROUP_FILE)).decode("utf-8", errors="replace")
        identity = named_identity(user, group, passwd, groups)
        self._units[iid] = replace(unit, identity=identity)
        return identity

    def _forget(self, iid: str) -> None:
        self._tooled.discard(iid)
        self._tool_locks.pop(iid, None)
        for grant, users in list(self._granted.items()):
            users.discard(iid)
            if not users:
                del self._granted[grant]
                self._grant_locks.pop(grant, None)
        self._units.pop(iid, None)
        self._addresses.pop(iid, None)
        self._peers.pop(iid, None)
        self._ready.discard(iid)

    async def _execd_of(self, iid: str, *, workload: bool = False, wait: bool = True) -> Execd:
        """The instance's execd, over the workload pool for user commands and the maintenance pool otherwise.

        With `wait`, the first request to an instance through either pool is held back until execd answers
        (`_await_execd`), once per instance; the wait itself goes over the maintenance pool. With `wait` the
        instance's image-user identity is resolved too (`_identity_of`). Stop confirmation (`status`, `output`,
        `stop_process`) pass `wait=False`: they must answer even when execd does not.
        """
        unit = await self._unit_of(iid)
        if wait:
            if iid not in self._ready:
                await self._await_execd(self._execd_on(self._execd_http, iid, unit))
                self._ready.add(iid)
            await self._identity_of(iid)
            unit = await self._unit_of(iid)
        factory = self._workload_http if workload else self._execd_http
        return self._execd_on(factory, iid, unit)

    def _execd_on(self, factory: Callable[[str], Http], iid: str, unit: _Unit) -> Execd:
        http = factory(iid).with_headers({EXECD_TOKEN_HEADER: unit.token})
        return Execd(http, self._execd, identity=unit.identity, busybox=unit.busybox, gate=self._command_gate)

    async def _await_execd(self, execd: Execd, *, timeout_s: float = 30.0, interval_s: float = 1.0) -> None:
        """Wait, bounded, for execd to answer `/ready`; past `timeout_s` let the request through all the same.

        The platform reports `Running` before the sandbox takes requests: the proxy answers 409 `sandbox route
        not active` until its route is up, and a kata guest starts execd some time after that. Commands are
        never retried, so the first request to an instance waits here instead of failing. An exhausted budget
        degrades to proceeding: the request's own error says more than a readiness timeout. A sandbox the
        platform no longer lists (`not_found`) is not waited for at all.
        """
        clock = execd._http.clock  # package-internal; the injectable clock is virtual in tests
        deadline = clock.monotonic() + timeout_s
        while True:
            try:
                await execd.ready()
                return
            except FlotillaError as exc:
                if exc.category is ErrorCategory.NOT_FOUND or clock.monotonic() >= deadline:
                    return
                await clock.sleep(interval_s)
