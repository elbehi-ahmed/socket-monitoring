"""Shared helpers for the integration tests (a real server on ephemeral ports)."""

from __future__ import annotations

import logging
import socket
import time
import unittest
from typing import Callable, Optional

from server import MonitoringServer, ServerConfig

logging.getLogger("monitoring").setLevel(logging.CRITICAL)


def loopback_alias_available(ip: str = "127.0.0.2") -> bool:
    """127.0.0.x aliases exist on Linux and Windows, not on macOS."""
    try:
        with socket.socket() as s:
            s.bind((ip, 0))
        return True
    except OSError:
        return False


needs_alias = unittest.skipUnless(loopback_alias_available(), "127.0.0.x loopback aliases unavailable (macOS)")


class RawClient:
    """Minimal TCP client driving the server line by line."""

    def __init__(self, address, source_ip: Optional[str] = None, timeout: float = 3.0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        if source_ip:
            self.sock.bind((source_ip, 0))
        self.sock.connect(address)
        self.reader = self.sock.makefile("rb")

    def send(self, line: str) -> None:
        self.sock.sendall((line + "\n").encode())

    def recv(self) -> str:
        raw = self.reader.readline()
        return raw.decode().strip() if raw else ""

    def request(self, line: str) -> str:
        self.send(line)
        return self.recv()

    def is_closed_by_peer(self) -> bool:
        try:
            return self.reader.readline() == b""
        except (ConnectionResetError, ConnectionAbortedError):
            return True

    def close(self) -> None:
        # makefile() keeps a reference: close it too so the socket is released.
        for closable in (self.reader, self.sock):
            try:
                closable.close()
            except OSError:
                pass


class UdpClient:
    """Minimal UDP client: one datagram out, one datagram back."""

    def __init__(self, address, source_ip: Optional[str] = None, timeout: float = 3.0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        if source_ip:
            self.sock.bind((source_ip, 0))
        self.sock.connect(address)

    def request(self, line: str) -> str:
        self.sock.send((line + "\n").encode())
        return self.sock.recv(65535).decode().strip()

    def close(self) -> None:
        self.sock.close()


def wait_until(predicate: Callable[[], bool], timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def now() -> int:
    return int(time.time())


class ServerTestCase(unittest.TestCase):
    """Starts a fresh server (TCP + UDP) for every test."""

    #: Per-class configuration overrides.
    config_overrides: dict = {}

    def setUp(self) -> None:
        options = dict(
            host="127.0.0.1", port=0, udp=True, udp_port=0, interval=60, max_connections_per_ip=0, rate_limit=100
        )
        options.update(self.config_overrides)
        self.server = MonitoringServer(ServerConfig(**options)).start()
        self.address = self.server.address
        self.udp_address = self.server.udp_address
        self.clients = []

    def tearDown(self) -> None:
        for client in self.clients:
            client.close()
        self.server.stop()

    def connect(self, source_ip: Optional[str] = None) -> RawClient:
        client = RawClient(self.address, source_ip)
        self.clients.append(client)
        return client

    def udp(self, source_ip: Optional[str] = None) -> UdpClient:
        client = UdpClient(self.udp_address, source_ip)
        self.clients.append(client)
        return client

    def register(self, agent_id: str, hostname: str = "PC-LAB", source_ip=None) -> RawClient:
        client = self.connect(source_ip)
        self.assertEqual(client.request(f"HELLO {agent_id} {hostname}"), "OK")
        return client

    def agent_ids(self):
        return sorted(a.agent_id for a in self.server.agents())
