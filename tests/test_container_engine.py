# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Container Engine compatibility over disposable local Unix sockets."""

import json
import os
import socketserver
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from sovagrid_agent.container_collector import _engine
from sovagrid_agent.containers import MAX_CONTAINERS

LIST = f"/containers/json?all=1&limit={MAX_CONTAINERS + 1}"
IDENT = "a" * 64


@contextmanager
def engine_socket(responses):
    seen = []

    class EngineHandler(BaseHTTPRequestHandler):
        def handle_request(self):
            key = (self.command, self.path)
            seen.append(key)
            status, value = responses.get(key, (400, {"message": "Version or request unavailable"}))
            body = value if isinstance(value, bytes) else json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = handle_request

        def log_message(self, *_args):
            pass

    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        path = Path(directory) / "engine.sock"
        with socketserver.UnixStreamServer(str(path), EngineHandler) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                yield path, seen
            finally:
                server.shutdown()
                thread.join()


class ContainerEngineTests(unittest.TestCase):
    def test_docker_inventory_uses_a_supported_version(self):
        for minimum, maximum, prefix in (("1.24", "1.40", "/v1.40"), ("1.44", "1.52", "/v1.44")):
            with self.subTest(minimum=minimum, maximum=maximum):
                version = ("GET", "/version")
                listed = ("GET", prefix + LIST)
                inspect = ("GET", f"{prefix}/containers/{IDENT}/json")
                stats = ("GET", f"{prefix}/containers/{IDENT}/stats?stream=false&one-shot=true")
                responses = {
                    version: (200, {"MinAPIVersion": minimum, "ApiVersion": maximum}),
                    listed: (200, [{"Id": IDENT, "Names": ["/workload"], "Image": "api:1", "State": "running"}]),
                    inspect: (200, {"RestartCount": 2, "State": {"Health": {"Status": "healthy"}}}),
                    stats: (200, {"memory_stats": {"usage": 256}}),
                }
                with engine_socket(responses) as (path, seen):
                    snapshot = _engine("docker", path, owner_uid=os.getuid())
                self.assertEqual(snapshot["source_status"], "ok")
                self.assertEqual(len(snapshot["containers"]), 1)
                item = snapshot["containers"][0]
                self.assertEqual((item["restarts"], item["health"], item["memory_bytes"]), (2, "healthy", 256))
                self.assertEqual(seen, [version, listed, inspect, stats])

    def test_podman_keeps_its_docker_compatibility_prefix(self):
        listed = ("GET", "/v1.40" + LIST)
        with engine_socket({listed: (200, [])}) as (path, seen):
            self.assertEqual(_engine("podman", path, owner_uid=os.getuid())["source_status"], "ok")
        self.assertEqual(seen, [listed])

    def test_invalid_or_unsupported_docker_version_is_unavailable(self):
        version = ("GET", "/version")
        for value in (
            {"ApiVersion": "1.51"},
            {"MinAPIVersion": "1.52", "ApiVersion": "1.44"},
            {"MinAPIVersion": "1.45", "ApiVersion": "1.52"},
            {"MinAPIVersion": "1.035", "ApiVersion": "1.52"},
            b" " * 8193,
        ):
            with self.subTest(value=type(value).__name__), engine_socket({version: (200, value)}) as (path, seen):
                snapshot = _engine("docker", path, owner_uid=os.getuid())
                self.assertEqual((snapshot["source_status"], snapshot["reason"]), ("unavailable", "error"))
                self.assertEqual(seen, [version])
