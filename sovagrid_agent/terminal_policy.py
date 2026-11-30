# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Local opt-in for the outbound PTY relay."""

from collections.abc import Mapping


def validate_terminal_permission_mode(config: Mapping[str, object]) -> None:
    if config.get("terminal_permission_mode", "legacy") not in ("legacy", "explicit"):
        raise ValueError("terminal_permission_mode must be legacy or explicit")


def terminal_poll_allowed(config: Mapping[str, object]) -> bool:
    """Keep the command dependency for configurations written before PTY separation."""
    if config.get("allow_interactive_terminal") is not True:
        return False
    mode = config.get("terminal_permission_mode", "legacy")
    return mode == "explicit" or (mode == "legacy" and config.get("allow_remote_commands") is True)
