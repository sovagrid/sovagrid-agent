# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""HTTP and configuration contracts for the existing Hub transport."""

import ssl
from types import TracebackType
from typing import Protocol, TypedDict
import urllib.request


class AgentConfig(TypedDict, total=False):
    hub_url: str
    server_id: str
    token_file: str
    ca_file: str | None
    interval_seconds: float
    allow_remote_commands: bool
    allow_interactive_terminal: bool
    allow_file_manager: bool
    allow_systemd_journal: bool
    terminal_permission_mode: str
    terminal_socket: str
    service_socket: str
    journal_units: list[str]
    file_roots: dict[str, str]


class CommandJob(TypedDict):
    id: str
    command: str
    timeout_seconds: int
    output_limit_bytes: int


class HubResponse(Protocol):
    def read(self, amount: int = -1, /) -> bytes: ...
    def __enter__(self) -> "HubResponse": ...
    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 traceback: TracebackType | None) -> None: ...


class HubOpener(Protocol):
    def __call__(self, request: urllib.request.Request, *,
                 timeout: float, context: ssl.SSLContext) -> HubResponse: ...
