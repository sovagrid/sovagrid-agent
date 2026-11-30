# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Reserve fixed helper children from the command subreaper's cleanup scans."""
import subprocess
import threading
from collections.abc import Callable
from typing import ParamSpec, TypeVar, cast

_lock = threading.RLock()
_reserved: set[int] = set()
_Arguments = ParamSpec("_Arguments")
_Stream = TypeVar("_Stream", str, bytes)


def _reserve(factory: Callable[_Arguments, subprocess.Popen[_Stream]]) -> Callable[_Arguments, subprocess.Popen[_Stream]]:
    # Preserve the Popen call signature while adding atomic PID registration.
    def registered(*args: _Arguments.args, **kwargs: _Arguments.kwargs) -> subprocess.Popen[_Stream]:
        # The scanner takes the same lock when obtaining exclusions; no child can
        # appear as a newly adopted command descendant before its registration.
        with _lock:
            # Resolve the current constructor at call time, preserving callers'
            # injection of a process factory after this module was imported.
            current_factory = cast(Callable[_Arguments, subprocess.Popen[_Stream]], subprocess.Popen)
            proc = current_factory(*args, **kwargs)
            _reserved.add(proc.pid)
            return proc
    return registered


spawn = _reserve(subprocess.Popen)


def reserved() -> set[int]:
    with _lock:
        return set(_reserved)


def release(proc: subprocess.Popen[str] | subprocess.Popen[bytes]) -> None:
    # Caller must wait/reap its own Popen before releasing ownership.
    with _lock:
        _reserved.discard(proc.pid)
