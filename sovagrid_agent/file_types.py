# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Records carried by the file relay and its bounded in-memory uploads."""

from typing import ContextManager, Protocol, TypedDict


class FileRequest(TypedDict, total=False):
    action: str
    root: str
    path: str
    etag: str | None
    content: str
    offset: int
    size: int
    sha256: str
    upload_id: str


class FileEntry(TypedDict):
    name: str
    kind: str
    size: int | None


class FileResponse(TypedDict, total=False):
    roots: list[str]
    entries: list[FileEntry]
    truncated: bool
    content: str
    etag: str
    size: int
    sha256: str
    offset: int
    upload_id: str
    cancelled: bool
    received: int


class UploadSession(TypedDict):
    root: str
    path: str
    size: int
    sha256: str
    etag: str | None
    data: bytearray
    touched: float


class FileOperation(TypedDict):
    id: str
    request: FileRequest


class FilePollResponse(TypedDict, total=False):
    operation: FileOperation | None


class FileOperationResult(TypedDict, total=False):
    state: str
    value: FileResponse
    code: str


class FileHubClient(Protocol):
    server_id: str

    def request(self, method: str, path: str,
                payload: FileOperationResult | None = None) -> FilePollResponse: ...


class FileQuiescence(Protocol):
    def operation(self, kind: str) -> ContextManager[bool]: ...
