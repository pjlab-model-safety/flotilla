"""The opt-in contract and e2e scripts' fixtures open on a deployment that offers no open egress."""

from __future__ import annotations

from dataclasses import replace

from flotilla.core.admission import admission_errors
from flotilla.platform.base import Capabilities
from tests.contract.foreground import fixture as foreground
from tests.e2e.runtime_lifecycle import fixture as lifecycle
from tests.e2e.web_app_db import web_app_db

IMAGE = "ubuntu:22.04"


def test_fixtures_open_without_open_egress(caps: Capabilities) -> None:
    """A `link = "sandbox"` deployment cannot express `any`: each fixture asks for no egress of its own."""
    closed = replace(caps, external_forms=frozenset({"none", "allowlist"}))
    assert not list(admission_errors(foreground(IMAGE), closed))
    assert not list(admission_errors(foreground(IMAGE, services=1), closed))
    assert not list(admission_errors(web_app_db(IMAGE), closed))
    for single in (False, True):
        for waiting in (False, True):
            assert not list(admission_errors(lifecycle(IMAGE, single=single, waiting=waiting), closed))
