"""Compile a plan's service topology and each unit's egress for a phase."""

from __future__ import annotations

from flotilla.models.plan import TrialPlan
from flotilla.platform.base import Capabilities, ExternalPolicy, LinkNetwork, Topology

NONE = ExternalPolicy(mode="none")


def topology(plan: TrialPlan, caps: Capabilities | None = None) -> Topology:
    """The plan's Compose networks and `extra_hosts`, as `connect` takes them; empty networks are left out.

    Given the deployment's capabilities, a non-root image is marked `no_hosts` where the deployment cannot
    write its hosts file: admission let it through only because it declares nothing to resolve.
    """
    return Topology(
        networks={
            name: LinkNetwork(members=net.members, names=net.names)
            for name, net in plan.networks.items()
            if net.members
        },
        extra_hosts={name: unit.extra_hosts for name, unit in plan.units.items() if unit.extra_hosts},
        no_hosts=frozenset(name for name, unit in plan.units.items() if unit.non_root_image_user is not None)
        if caps is not None and not caps.non_root_hosts
        else frozenset(),
    )


def declared_names(plan: TrialPlan, topology: Topology, member: str) -> frozenset[str]:
    """The names `member` says it looks up itself: those naming a service it declares with `depends_on`, on a
    network the two share, and its `extra_hosts`.

    Nothing else is evidence that it resolves a peer: a database shares a network with the application that
    reads it and never looks the application up, and the agent's service is looked up by none.
    """
    targets = frozenset(plan.depends_on.get(member, {}))
    names = set(topology.extra_hosts.get(member, {}))
    for net in topology.networks.values():
        if member in net.members:
            names.update(host for host, services in net.names.items() if services & targets)
    return frozenset(names)


def egress(plan: TrialPlan, unit: str, phase: ExternalPolicy) -> ExternalPolicy:
    """A unit's egress under the phase policy `phase`: `phase` for units in `external_units`, `none` for the rest
    (internal-only networks, `network_mode: none`).

    `external_units` comes from the plan; re-check against networks here so translation cannot let out a
    unit that is only on internal networks.
    """
    if unit not in plan.external_units:
        return NONE
    if not any(unit in net.members and not net.internal for net in plan.networks.values()):
        raise ValueError(f"{unit} is in external_units but not on any non-internal network")
    return phase
