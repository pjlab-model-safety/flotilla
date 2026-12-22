"""Aggregate open progress: in-flight opens, oldest wait and ready count follow the real open lifecycle."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from flotilla import Flotilla, FlotillaError, OpenStats
from flotilla.config import PlatformConfig
from flotilla.platform.base import ErrorCategory
from flotilla.runtime.client import Fleet
from flotilla.testing.platform import FakePlatform, SharedTree
from flotilla.testing.runtime import deployment as deployment
from flotilla.testing.runtime import task


def gate_create(platform: FakePlatform, monkeypatch: pytest.MonkeyPatch) -> tuple[threading.Event, threading.Event]:
    """Hold every create inside the platform call until the test opens the gate."""
    entered, release = threading.Event(), threading.Event()
    original = platform.create

    async def create(spec):  # type: ignore[no-untyped-def]
        entered.set()
        while not release.is_set():
            await asyncio.sleep(0.005)
        return await original(spec)

    monkeypatch.setattr(platform, "create", create)
    return entered, release


async def eventually(predicate, timeout: float = 5.0) -> None:  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.005)
    assert predicate()


@pytest.mark.asyncio
async def test_stats_start_at_zero_and_follow_inflight_until_ready(
    deployment: tuple[PlatformConfig, FakePlatform, SharedTree],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, platform, _ = deployment
    async with Fleet(config=cfg) as fleet:
        assert fleet.open_stats() == OpenStats()
        entered, release = gate_create(platform, monkeypatch)
        first = asyncio.create_task(fleet.open(task()))
        assert await asyncio.to_thread(entered.wait, 2)
        await asyncio.sleep(0.03)
        waiting = fleet.open_stats()
        assert (waiting.inflight, waiting.ready_total) == (1, 0)
        assert 0.02 <= waiting.oldest_s < 2.0
        second = asyncio.create_task(fleet.open(task()))
        await asyncio.sleep(0.03)
        both = fleet.open_stats()
        assert (both.inflight, both.ready_total) == (2, 0)
        assert both.oldest_s >= waiting.oldest_s
        release.set()
        envs = await asyncio.gather(first, second)
        assert fleet.open_stats() == OpenStats(0, 0.0, 2)
        for env in envs:
            await env.release()
        # Releasing an environment ends its whole episode lifetime; it was counted ready once.
        assert fleet.open_stats() == OpenStats(0, 0.0, 2)
    assert fleet.open_stats().inflight == 0


@pytest.mark.asyncio
async def test_cancellation_settles_the_open_and_does_not_count_it_ready(
    deployment: tuple[PlatformConfig, FakePlatform, SharedTree],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, platform, _ = deployment
    async with Fleet(config=cfg) as fleet:
        entered, release = gate_create(platform, monkeypatch)
        opening = asyncio.create_task(fleet.open(task()))
        assert await asyncio.to_thread(entered.wait, 2)
        await asyncio.sleep(0.02)
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
        release.set()
        await eventually(lambda: fleet.open_stats() == OpenStats())
        assert fleet.open_stats() == OpenStats(0, 0.0, 0)
        await fleet.drain(2)
    assert not platform.iids()


@pytest.mark.asyncio
async def test_a_failed_open_releases_its_inflight_count_and_is_not_ready(
    deployment: tuple[PlatformConfig, FakePlatform, SharedTree],
) -> None:
    cfg, platform, _ = deployment
    async with Fleet(config=cfg) as fleet:
        platform.inject_fault("create", FlotillaError("refused", category=ErrorCategory.INVALID, retryable=False))
        with pytest.raises(FlotillaError, match="refused"):
            await fleet.open(task())
        assert fleet.open_stats() == OpenStats(0, 0.0, 0)


@pytest.mark.asyncio
async def test_close_settles_an_open_still_waiting_on_the_platform(
    deployment: tuple[PlatformConfig, FakePlatform, SharedTree],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, platform, _ = deployment
    fleet = Fleet(config=cfg)
    entered, release = gate_create(platform, monkeypatch)
    opening = asyncio.create_task(fleet.open(task()))
    assert await asyncio.to_thread(entered.wait, 2)
    assert fleet.open_stats().inflight == 1
    closing = asyncio.create_task(fleet.close(5))
    try:
        with pytest.raises(asyncio.CancelledError):
            await opening
        assert fleet.open_stats() == OpenStats(0, 0.0, 0)
    finally:
        # The reaper still owns the shielded create until the platform replies.
        release.set()
    assert (await closing).clean
    assert not platform.iids()


@pytest.mark.asyncio
async def test_the_client_exposes_open_stats_before_and_after_its_runtime_starts(
    deployment: tuple[PlatformConfig, FakePlatform, SharedTree],
) -> None:
    cfg, _, _ = deployment
    client = Flotilla(cfg)
    assert client.open_stats() == OpenStats()
    assert client.open_stats() == OpenStats(inflight=0, oldest_s=0.0, ready_total=0)
    report = await client.close()
    assert report.clean and client.open_stats() == OpenStats()
