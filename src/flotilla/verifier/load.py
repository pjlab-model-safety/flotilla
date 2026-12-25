"""Load one phase entry point from a trusted task script."""

from __future__ import annotations

import inspect
import types
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from flotilla.verifier.ctx import Context


class ScriptError(ValueError):
    """The task script is not a phase entry point of the requested name."""


def load_script(path: Path, name: Literal["setup", "collect", "verify"]) -> Callable[[Context], Awaitable[Any]]:
    # From its source, not through a loader: a loader caches bytecode beside the script, and every
    # file of a task is part of its hash. `dont_inherit` keeps this module's own futures out of it.
    module = types.ModuleType(f"_flotilla_{name}")
    module.__file__ = str(path)
    try:
        exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    except SystemExit as exc:
        # The task's own script under a reserved name, a build script say, exits at import: in the
        # executor's thread a SystemExit passes `except Exception` and ends the thread unnoticed.
        raise ScriptError(f"{path}: exited at import time ({exc!r})") from exc
    entry = getattr(module, name, None)
    if not inspect.iscoroutinefunction(entry):
        raise ScriptError(f"{path}: expected async def {name}(ctx)")
    params = list(inspect.signature(entry).parameters.values())
    if len(params) != 1 or params[0].kind not in (
        inspect.Parameter.POSITIONAL_ONLY,
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
    ):
        raise ScriptError(f"{path}: {name} must take exactly one positional parameter")
    return entry
