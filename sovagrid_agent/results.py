# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Transport types shared by the independently validated Agent brokers."""

from typing import TypedDict


class JobResult(TypedDict):
    state: str
    exit_code: int | None
    output: str


class ServiceResponse(TypedDict):
    action: str
    unit: str
    result: str
    load_state: str | None
    active_state: str | None
    sub_state: str | None


class ContainerActionResponse(TypedDict):
    action: str
    id: str
    result: str
    state: str | None
