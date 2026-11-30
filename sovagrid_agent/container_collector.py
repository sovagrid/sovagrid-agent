# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Opt-in, root-only collector for bounded Docker/Podman read-only inventory.

The collector requests only fixed GET endpoints on local Unix sockets. Its raw
Engine responses are never logged or saved. The container brokers reuse the
transport in this module.
"""

from __future__ import annotations

import grp
import http.client
import json
import os
import re
import socket
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from collections.abc import Iterator, Mapping
from typing import Protocol

from .containers import (CONTAINER_ID, ContainerInfo, ContainerSnapshot, EngineSnapshot,
                         LOCAL_SNAPSHOT, MAX_CONTAINERS,
                         MAX_SNAPSHOT_BYTES, SNAPSHOT, validate_snapshot)


SOCKETS = {"docker": Path("/run/docker.sock"), "podman": Path("/run/podman/podman.sock")}
DOCKER_API_MINORS = (40, 44)
PODMAN_API_PREFIX = "/v1.40"


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self.path = path
        self._socket_timeout = timeout

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self._socket_timeout)
        self.sock.connect(str(self.path))


@contextmanager
def _request(path: Path, method: str, endpoint: str, *, timeout: float,
             headers: Mapping[str, str], body: bytes | None = None) -> Iterator[http.client.HTTPResponse]:
    client = UnixHTTPConnection(path, timeout)
    try:
        client.request(method, endpoint, headers=headers, body=body)
        yield client.getresponse()
    finally:
        client.close()


def _read_json(response: http.client.HTTPResponse, limit: int) -> object:
    if response.status != 200:
        raise OSError("Engine API request failed")
    raw = response.read(limit + 1)
    if len(raw) > limit:
        raise OSError("Engine API response exceeds limit")
    try:
        return json.loads(raw)
    except RecursionError as exc:
        raise ValueError("Engine API JSON is too deeply nested") from exc


def _minor_version(value: object) -> int:
    match = re.fullmatch(r"1\.([1-9][0-9]{0,2})", value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("Invalid Docker API version")
    return int(match[1])


def _docker_prefix(path: Path, timeout: float) -> str:
    # Use the original schema whenever the daemon supports it. Docker 29.0–29.2
    # can require 1.44. Only use schemas SovaGrid knows, even on newer daemons.
    with _request(path, "GET", "/version", timeout=min(1, timeout),
                  headers={"Accept": "application/json"}) as response:
        version = _read_json(response, 8192)
    if not isinstance(version, dict):
        raise ValueError("Invalid Docker API version response")
    minimum = _minor_version(version.get("MinAPIVersion"))
    maximum = _minor_version(version.get("ApiVersion"))
    for minor in DOCKER_API_MINORS:
        if minimum <= minor <= maximum:
            return f"/v1.{minor}"
    raise ValueError("Docker API version is unsupported")


class ContainerAPI:
    """Use one API version for an operation on an already verified local socket."""

    def __init__(self, path: Path, engine: str) -> None:
        self._path = path
        self._prefix = PODMAN_API_PREFIX if engine == "podman" else None

    @contextmanager
    def request(self, method: str, endpoint: str, *, timeout: float,
                headers: Mapping[str, str], body: bytes | None = None) -> Iterator[http.client.HTTPResponse]:
        deadline = time.monotonic() + timeout
        if self._prefix is None:
            self._prefix = _docker_prefix(self._path, timeout)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Engine API request timed out")
        with _request(self._path, method, self._prefix + endpoint, timeout=remaining,
                      headers=headers, body=body) as response:
            yield response

    def get_json(self, endpoint: str, *, limit: int, timeout: float) -> object:
        with self.request("GET", endpoint, timeout=timeout,
                          headers={"Accept": "application/json"}) as response:
            return _read_json(response, limit)


class JSONGetter(Protocol):
    def __call__(self, api: ContainerAPI, /, endpoint: str, *, limit: int,
                 timeout: float) -> object: ...


def _valid_name(value: object, limit: int) -> str | None:
    return value if isinstance(value, str) and 1 <= len(value) <= limit and value.isprintable() else None


def _nonnegative_int(value: object, maximum: int) -> int | None:
    return value if type(value) is int and 0 <= value <= maximum else None


def _inspect_fields(api: ContainerAPI, ident: str, deadline: float) -> tuple[int | None, str | None]:
    if time.monotonic() >= deadline:
        return None, None
    try:
        value = api.get_json(f"/containers/{ident}/json", limit=65536,
                             timeout=min(1.5, max(0.1, deadline - time.monotonic())))
    except (OSError, ValueError, http.client.HTTPException):
        return None, None
    if not isinstance(value, dict):
        return None, None
    restarts = _nonnegative_int(value.get("RestartCount"), 2**31 - 1)
    state = value.get("State")
    health = state.get("Health") if isinstance(state, dict) else None
    health = health.get("Status") if isinstance(health, dict) else None
    return restarts, health if health in ("starting", "healthy", "unhealthy") else None


def _stats_fields(api: ContainerAPI, ident: str, deadline: float) -> tuple[float | None, int | None]:
    if time.monotonic() >= deadline:
        return None, None
    try:
        value = api.get_json(f"/containers/{ident}/stats?stream=false&one-shot=true", limit=65536,
                             timeout=min(1.5, max(0.1, deadline - time.monotonic())))
    except (OSError, ValueError, http.client.HTTPException):
        return None, None
    if not isinstance(value, dict):
        return None, None
    memory = value.get("memory_stats") or {}
    used = _nonnegative_int(memory.get("usage"), 2**63 - 1) if isinstance(memory, dict) else None
    cached = memory.get("stats", {}) if isinstance(memory, dict) else {}
    if isinstance(cached, dict) and used is not None:
        cache = _nonnegative_int(cached.get("inactive_file", cached.get("total_inactive_file")), used)
        if cache is not None:
            used -= cache
    cpu, previous = value.get("cpu_stats") or {}, value.get("precpu_stats") or {}
    percent = None
    if isinstance(cpu, dict) and isinstance(previous, dict):
        current_usage = cpu.get("cpu_usage") or {}
        previous_usage = previous.get("cpu_usage") or {}
        if isinstance(current_usage, dict) and isinstance(previous_usage, dict):
            now_cpu = _nonnegative_int(current_usage.get("total_usage"), 2**63 - 1)
            old_cpu = _nonnegative_int(previous_usage.get("total_usage"), 2**63 - 1)
            now_system = _nonnegative_int(cpu.get("system_cpu_usage"), 2**63 - 1)
            old_system = _nonnegative_int(previous.get("system_cpu_usage"), 2**63 - 1)
            online = cpu.get("online_cpus")
            if online is None:
                per_cpu = current_usage.get("percpu_usage")
                online = len(per_cpu) if isinstance(per_cpu, list) else None
            if (now_cpu is not None and old_cpu is not None and
                    now_system is not None and old_system is not None and
                    type(online) is int and 1 <= online <= 1024 and
                    now_cpu >= old_cpu and now_system > old_system):
                estimate = round(100 * (now_cpu - old_cpu) * online / (now_system - old_system), 2)
                if 0 <= estimate <= 10000:
                    percent = estimate
    return percent, used


def _engine(name: str, path: Path, *, owner_uid: int = 0) -> EngineSnapshot:
    def unavailable(reason: str) -> EngineSnapshot:
        return {"engine": name, "source_status": "unavailable", "reason": reason,
                "truncated": False, "containers": []}
    try:
        info = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return unavailable("no_socket")
    except PermissionError:
        return unavailable("no_access")
    except OSError:
        return unavailable("error")
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner_uid:
        return unavailable("no_access")
    api = ContainerAPI(path, name)
    try:
        raw = api.get_json(f"/containers/json?all=1&limit={MAX_CONTAINERS + 1}", limit=262144, timeout=2)
    except PermissionError:
        return unavailable("no_access")
    except (OSError, ValueError, http.client.HTTPException):
        return unavailable("error")
    if not isinstance(raw, list):
        return unavailable("error")
    deadline = time.monotonic() + 10
    items: list[ContainerInfo] = []
    seen = set()
    complete = len(raw) <= MAX_CONTAINERS
    for entry in raw[:MAX_CONTAINERS]:
        if not isinstance(entry, dict):
            complete = False
            continue
        ident = entry.get("Id")
        names = entry.get("Names")
        name_value = names[0].lstrip("/") if isinstance(names, list) and names and isinstance(names[0], str) else None
        container_name = _valid_name(name_value, 96)
        image = _valid_name(entry.get("Image"), 160)
        state = entry.get("State")
        if (not isinstance(ident, str) or not CONTAINER_ID.fullmatch(ident) or ident in seen or
                container_name is None or image is None):
            complete = False
            continue
        seen.add(ident)
        if state not in ("created", "running", "paused", "restarting", "removing", "exited", "dead"):
            state = "unknown"
        restarts, health = _inspect_fields(api, ident, deadline)
        cpu, memory = _stats_fields(api, ident, deadline) if state == "running" else (None, None)
        items.append({"id": ident, "name": container_name, "image": image, "state": state,
                      "health": health, "restarts": restarts,
                      "cpu_percent": cpu, "memory_bytes": memory})
    # Missing-container alerts require a complete name set. A malformed or
    # duplicate Engine row is omitted from the public snapshot, so it must
    # also invalidate any claim that a container name is absent.
    return {"engine": name, "source_status": "ok", "reason": None,
            "truncated": not complete, "containers": items}


def collect() -> ContainerSnapshot:
    engines = [_engine(name, path) for name, path in SOCKETS.items()]
    value: ContainerSnapshot = {"version": 1, "collected_at": int(time.time()), "engines": engines}
    # A long but valid image/name must not crowd out host metrics in the
    # Agent's 12 KiB detail envelope. Keep the shape and mark a clipped list.
    while len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()) >= MAX_SNAPSHOT_BYTES:
        largest = max(engines, key=lambda item: len(item["containers"]))
        if not largest["containers"]:
            raise ValueError("container snapshot cannot fit")
        largest["containers"].pop()
        largest["truncated"] = True
    return validate_snapshot(value)


def save(value: object, path: Path = SNAPSHOT, *, group_gid: int | None = None) -> None:
    if os.geteuid() != 0:
        raise PermissionError("container collector requires root")
    if group_gid is None:
        group_gid = grp.getgrnam("sovagrid").gr_gid
    directory = path.parent.stat(follow_symlinks=False)
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or
            directory.st_gid != group_gid or stat.S_IMODE(directory.st_mode) != 0o750):
        raise PermissionError("unsafe container snapshot directory")
    content = (json.dumps(validate_snapshot(value), ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    if len(content) > MAX_SNAPSHOT_BYTES:
        raise ValueError("container snapshot too large")
    fd, temporary = tempfile.mkstemp(prefix=".snapshot-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != 0 or info.st_gid != group_gid:
                raise PermissionError("collector identity cannot create the private snapshot")
            os.fchmod(stream.fileno(), 0o640)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main(argv: list[str] | None = None) -> None:
    """Run only one of two fixed, isolated collector profiles."""
    if argv is None:
        argv = sys.argv[1:]
    if argv == []:
        save(collect())
        return
    if argv == ["--local"]:
        local_gid = grp.getgrnam("sovagrid-local").gr_gid
        if os.geteuid() != 0 or os.getegid() != local_gid:
            raise PermissionError("local collector requires root:sovagrid-local")
        save(collect(), path=LOCAL_SNAPSHOT, group_gid=local_gid)
        return
    raise SystemExit("usage: python3 -m sovagrid_agent.container_collector [--local]")


if __name__ == "__main__":
    main()
