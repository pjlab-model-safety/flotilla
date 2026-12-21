"""Admission: what a deployment's capabilities must honor for a plan to open (section 13)."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from flotilla.compose.normalize import KEEPALIVE, normalize
from flotilla.core import network
from flotilla.core.admission import admission_errors
from flotilla.platform.base import Capabilities
from flotilla.platform.opensandbox.privileged import combination_errors
from flotilla.testing.planning import plan_project


def _project(services: dict[str, Any], **top: Any) -> Any:
    return normalize({"services": {"main": {"image": "m", "command": list(KEEPALIVE)}, **services}, **top})


def _errors(project: Any, caps: Capabilities) -> list[str]:
    return list(admission_errors(plan_project(project), caps))


def test_accepts_plain_multi_service(caps: Capabilities) -> None:
    assert not _errors(_project({"db": {"image": "pg"}}), caps)


@pytest.mark.parametrize("field", ["tty", "stdin_open"])
def test_terminal_settings_are_noted_but_do_not_block_planning(field: str, caps: Capabilities) -> None:
    project = _project({"app": {"image": "a", field: True}})
    [note] = project.findings
    assert (note.path, note.kind, note.reason) == (
        f"services.app.{field}",
        "note",
        "ignored: no terminal is attached in a sandbox",
    )
    assert not _errors(project, caps)


def test_multi_service_needs_link(caps: Capabilities) -> None:
    errors = _errors(_project({"db": {"image": "pg"}}), replace(caps, link=False))
    assert errors == ["deployment cannot connect this task's services"]
    # Single-service tasks are unaffected; network_mode: none services are not network members.
    assert not _errors(_project({"init": {"image": "i", "network_mode": "none"}}), replace(caps, link=False))


def test_network_none_units_and_internal_networks_need_nothing_extra(caps: Capabilities) -> None:
    project = _project({"init": {"image": "i", "network_mode": "none"}})
    assert not _errors(project, caps)
    internal = _project({"db": {"image": "pg"}}, networks={"default": {"internal": True}})
    assert not _errors(internal, caps)
    assert plan_project(internal).external_units == frozenset()


def _non_root_errors(project: Any, caps: Capabilities, **more: Any) -> list[str]:
    return list(admission_errors(plan_project(project, user="1000:1000"), replace(caps, **more)))


def test_a_non_root_image_needs_backend_support(caps: Capabilities) -> None:
    assert _non_root_errors(_project({}), caps) == [
        "main: deployment requires a root image, but image USER is '1000:1000'"
    ]


def test_a_non_root_image_needing_no_name_needs_no_hosts_write(caps: Capabilities) -> None:
    """A lone instance resolves nothing: no network shared with a peer, no `extra_hosts`."""
    capable = {"non_root_image_user": True, "non_root_hosts": False}
    assert not _non_root_errors(_project({}), caps, **capable)
    assert not _non_root_errors(_project({"init": {"image": "i", "network_mode": "none"}}), caps, **capable)


def test_a_non_root_image_needing_a_name_is_refused_where_hosts_cannot_be_written(caps: Capabilities) -> None:
    """What a service declares it resolves: a service it `depends_on` on a network they share, and its
    `extra_hosts`. Sharing a network alone is no evidence: the database never looks up the application."""
    capable = {"non_root_image_user": True, "non_root_hosts": False}
    peers = _project({"db": {"image": "pg"}})
    assert not _non_root_errors(peers, caps, **capable)
    plan = plan_project(peers, user="1000:1000")
    no_hosts = replace(caps, non_root_image_user=True, non_root_hosts=False)
    assert network.topology(plan, no_hosts).no_hosts == frozenset({"main", "db"})
    assert not network.topology(plan, caps).no_hosts
    linked = _project({"db": {"image": "pg"}, "app": {"image": "a", "depends_on": ["db"]}})
    assert not _non_root_errors(linked, caps, non_root_image_user=True)
    assert _non_root_errors(linked, caps, **capable) == [
        "app: deployment cannot write /etc/hosts of a non-root image (USER '1000:1000'), which app needs for db"
    ]
    extra = _project({"main": {"image": "m", "command": list(KEEPALIVE), "extra_hosts": {"license": "10.9.9.9"}}})
    assert not _non_root_errors(extra, caps, non_root_image_user=True)
    assert _non_root_errors(extra, caps, **capable) == [
        "main: deployment cannot write /etc/hosts of a non-root image (USER '1000:1000'), which main needs for license"
    ]


def test_too_many_members(caps: Capabilities) -> None:
    services = {f"s{i}": {"image": "x"} for i in range(10)}
    assert _errors(_project(services), caps)  # 10 + main = 11 > 10


def test_udp_needs_link_udp(caps: Capabilities) -> None:
    svc = {"dns": {"image": "d", "ports": [{"target": 53, "protocol": "udp"}]}}
    assert _errors(_project(svc), caps)
    assert not _errors(_project(svc), replace(caps, link_udp=True))


def test_privileged_needs_runtime(caps: Capabilities) -> None:
    svc = {"k": {"image": "k", "privileged": True}}
    assert _errors(_project(svc), caps)
    assert not _errors(_project(svc), replace(caps, privileged=True))
    # A combination limit is the backend's: planning accepts it, the declared limit refuses it at admission.
    readonly = _project({"k": {"image": "k", "privileged": True, "read_only": True}})
    supported = replace(caps, privileged=True, readonly_rootfs=True, native_tmpfs=True)
    assert not _errors(readonly, supported)
    assert any(
        "readonly_rootfs" in e for e in _errors(readonly, replace(supported, combination_errors=combination_errors))
    )


def test_volumes_need_shared_storage(caps: Capabilities) -> None:
    mount = {"type": "volume", "source": "data", "target": "/db"}
    # Two services sharing the volume keep it trial-owned storage; one alone would get an uploaded
    # empty directory and need nothing.
    project = _project(
        {"a": {"image": "a", "volumes": [mount]}, "b": {"image": "b", "volumes": [mount]}}, volumes={"data": {}}
    )
    assert not _errors(project, caps)
    assert _errors(project, replace(caps, shared_volume=False))


@pytest.mark.parametrize(
    ("field", "value", "planned"),
    [
        ("hostname", "worker", "worker"),
        ("memswap_limit", "128m", 128 * 1024**2),
        ("memswap_limit", -1, -1),
        ("dns", ["10.0.0.2"], ("10.0.0.2",)),
        ("dns_search", "corp.example", ("corp.example",)),
        ("sysctls", {"net.core.somaxconn": 1024}, {"net.core.somaxconn": "1024"}),
    ],
)
def test_independent_process_and_swap_requests(field: str, value: object, planned: object, caps: Capabilities) -> None:
    project = _project({"app": {"image": "a", "command": ["serve"], field: value}})
    plan = plan_project(project)
    assert getattr(plan.units["app"], field) == planned
    capability = "dns" if field.startswith("dns") else field
    assert any(capability in error for error in admission_errors(plan, caps))
    enabled: dict[str, Any] = {capability: True}
    assert not list(admission_errors(plan, replace(caps, **enabled)))


def test_addresses_ipam_and_volume_drivers_are_platform_dependent(caps: Capabilities) -> None:
    mount = {"type": "volume", "source": "data", "target": "/db"}
    project = _project(
        {
            "a": {"image": "a", "networks": {"n": {"ipv4_address": "10.5.0.5"}}, "volumes": [mount]},
            "b": {"image": "b", "networks": ["n"], "volumes": [mount]},
        },
        networks={"n": {"ipam": {"config": [{"subnet": "10.5.0.0/16"}]}}},
        volumes={"data": {"driver": "local", "driver_opts": {"type": "tmpfs", "device": "tmpfs"}}},
    )
    assert not project.rejected, project.findings
    plan = plan_project(project)
    assert plan.networks["n"].addresses == {"a": ("10.5.0.5",)}
    assert plan.networks["n"].ipam == {"config": [{"subnet": "10.5.0.0/16"}]}
    assert {v.key: v.driver_opts for v in plan.volumes if v.driver} == {"data": {"type": "tmpfs", "device": "tmpfs"}}
    errors = list(admission_errors(plan, caps))
    assert [e for e in errors if "fixed address" in e or "ipam" in e or "driver" in e] == errors and len(errors) == 3
    assert not list(admission_errors(plan, replace(caps, static_ip=True, ipam=True, volume_driver=True)))
