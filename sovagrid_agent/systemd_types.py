# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""The narrow subprocess interface shared by the systemd brokers."""

from collections.abc import Mapping, Sequence
import subprocess
from typing import Protocol


class SystemctlRunner(Protocol):
    def __call__(self, args: Sequence[str], *, stdout: int, stderr: int,
                 timeout: float, env: Mapping[str, str],
                 text: bool = False) -> subprocess.CompletedProcess[str | bytes]: ...
