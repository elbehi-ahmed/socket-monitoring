#!/usr/bin/env python3
"""Network monitoring collector — the central server.

A single, self-contained file using only the Python standard library.

* Accepts many agents at once over **TCP** (one thread per connection) and,
  optionally, over **UDP** (one datagram = one message).
* Keeps the list of active agents: an agent is active once it has sent a
  ``REPORT`` within the last ``3 × T`` seconds.
* Every ``T`` seconds prints the number of active agents, the average CPU and
  the average RAM (and optionally appends them to a CSV file).
* Optional live web dashboard (``--web-port``) with a JSON API.
* Never stops because of a faulty or malicious client: rate limiting, one
  connection per IP, strikes and temporary bans, anti-spoofing.

Usage::

    python server.py                          # TCP on 0.0.0.0:5555, T = 10 s
    python server.py --udp --web-port 8080    # + UDP on 5555 + dashboard
    python server.py --help                   # every option
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import os
import re
import signal
import socket
import sys
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Deque, Dict, List, Optional, Tuple, Union

__version__ = "2.0.0"

log = logging.getLogger("monitoring.server")


# =============================================================================
# Protocol
# =============================================================================
#
# Client -> server:  HELLO <agent_id> <hostname>
#                    REPORT <agent_id> <timestamp> <cpu_pct> <ram_mb>
#                    BYE <agent_id>
# Server -> client:  OK | ERROR <reason>
#
# One message per line (UTF-8, terminated by "\n") over TCP, one message per
# datagram over UDP.

ENCODING = "utf-8"
#: Maximum size of a message in bytes. Protects the server against a client
#: that would stream data without ever sending a newline.
MAX_LINE_LENGTH = 1024
OK = "OK"
ERROR = "ERROR"

#: agent_id / hostname: 1 to 64 visible characters, no whitespace.
_TOKEN_RE = re.compile(r"^[^\s\x00-\x1f\x7f]{1,64}$")


class ProtocolError(ValueError):
    """The message does not follow the protocol."""


@dataclass(frozen=True)
class Hello:
    agent_id: str
    hostname: str


@dataclass(frozen=True)
class Report:
    agent_id: str
    timestamp: int
    cpu_pct: float
    ram_mb: float


@dataclass(frozen=True)
class Bye:
    agent_id: str


Message = Union[Hello, Report, Bye]

_USAGE = {
    "HELLO": "HELLO <agent_id> <hostname>",
    "REPORT": "REPORT <agent_id> <timestamp> <cpu_pct> <ram_mb>",
    "BYE": "BYE <agent_id>",
}


def _token(value: str, name: str) -> str:
    if not _TOKEN_RE.match(value):
        raise ProtocolError(f"invalid {name} (1-64 characters, no whitespace)")
    return value


def _number(value: str, name: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise ProtocolError(f"{name} must be a number") from None
    if not math.isfinite(number):
        raise ProtocolError(f"{name} must be a finite number")
    return number


def parse_message(line: str) -> Message:
    """Parse one protocol line.

    :raises ProtocolError: with an explicit reason if the line is invalid.
    """
    parts = line.strip().split()
    if not parts:
        raise ProtocolError("empty message")

    command, args = parts[0].upper(), parts[1:]
    if command not in _USAGE:
        raise ProtocolError(f"unknown command '{parts[0][:32]}'")
    if len(args) != len(_USAGE[command].split()) - 1:
        raise ProtocolError(f"invalid format, expected: {_USAGE[command]}")

    if command == "HELLO":
        return Hello(_token(args[0], "agent_id"), _token(args[1], "hostname"))
    if command == "BYE":
        return Bye(_token(args[0], "agent_id"))

    agent_id = _token(args[0], "agent_id")
    try:
        timestamp = int(args[1])
    except ValueError:
        raise ProtocolError("timestamp must be an integer (Unix epoch)") from None
    cpu = _number(args[2], "cpu_pct")
    ram = _number(args[3], "ram_mb")
    if not 0.0 <= cpu <= 100.0:
        raise ProtocolError("cpu_pct must be between 0 and 100")
    if ram < 0.0:
        raise ProtocolError("ram_mb must be >= 0")
    return Report(agent_id, timestamp, cpu, ram)


def format_message(message: Message) -> str:
    """Serialize a client message (without the trailing newline)."""
    if isinstance(message, Hello):
        return f"HELLO {message.agent_id} {message.hostname}"
    if isinstance(message, Report):
        return f"REPORT {message.agent_id} {message.timestamp} {message.cpu_pct:.2f} {message.ram_mb:.2f}"
    if isinstance(message, Bye):
        return f"BYE {message.agent_id}"
    raise TypeError(f"unknown message type: {type(message).__name__}")


def error(reason: str) -> str:
    return f"{ERROR} {reason}"


def is_ok(response: str) -> bool:
    return response.strip() == OK


# =============================================================================
# Security: rate limiting, connections per IP, strikes and bans
# =============================================================================

Clock = Callable[[], float]


class RateLimiter:
    """Allows at most ``limit`` events per sliding window of ``window`` seconds."""

    def __init__(self, limit: int, window: float, clock: Clock = time.monotonic):
        if limit <= 0 or window <= 0:
            raise ValueError("limit and window must be > 0")
        self.limit = limit
        self.window = window
        self._clock = clock
        self._events: Deque[float] = deque()

    def allow(self, now: Optional[float] = None) -> bool:
        now = self._clock() if now is None else now
        while self._events and now - self._events[0] >= self.window:
            self._events.popleft()
        if len(self._events) >= self.limit:
            return False
        self._events.append(now)
        return True


class SecurityManager:
    """Per-IP state shared by every client thread (thread-safe)."""

    def __init__(
        self,
        max_connections_per_ip: int = 1,
        max_violations: int = 3,
        ban_duration: float = 60.0,
        clock: Clock = time.monotonic,
    ):
        self.max_connections_per_ip = max_connections_per_ip  # 0 = unlimited
        self.max_violations = max_violations
        self.ban_duration = ban_duration
        self._clock = clock
        self._lock = threading.Lock()
        self._connections: Dict[str, int] = defaultdict(int)
        self._violations: Dict[str, int] = defaultdict(int)
        self._banned_until: Dict[str, float] = {}

    def _ban_remaining_locked(self, ip: str, now: float) -> float:
        until = self._banned_until.get(ip)
        if until is None:
            return 0.0
        if now >= until:  # ban expired: start again from a clean slate
            del self._banned_until[ip]
            self._violations.pop(ip, None)
            return 0.0
        return until - now

    def ban_remaining(self, ip: str, now: Optional[float] = None) -> float:
        now = self._clock() if now is None else now
        with self._lock:
            return self._ban_remaining_locked(ip, now)

    def active_bans(self, now: Optional[float] = None) -> List[Tuple[str, float]]:
        now = self._clock() if now is None else now
        with self._lock:
            ips = list(self._banned_until)
            bans = [(ip, self._ban_remaining_locked(ip, now)) for ip in ips]
        return sorted((ip, left) for ip, left in bans if left > 0)

    def add_violation(self, ip: str, now: Optional[float] = None) -> bool:
        """Record a strike. Returns ``True`` if the IP has just been banned."""
        now = self._clock() if now is None else now
        with self._lock:
            self._violations[ip] += 1
            if self._violations[ip] >= self.max_violations and ip not in self._banned_until:
                self._banned_until[ip] = now + self.ban_duration
                return True
            return False

    def violations(self, ip: str) -> int:
        with self._lock:
            return self._violations.get(ip, 0)

    def try_connect(self, ip: str, now: Optional[float] = None) -> Tuple[bool, str]:
        """Reserve a connection slot for ``ip``; pair every success with :meth:`disconnect`."""
        now = self._clock() if now is None else now
        with self._lock:
            remaining = self._ban_remaining_locked(ip, now)
            if remaining > 0:
                return False, f"IP banned ({remaining:.0f}s left)"
            limit = self.max_connections_per_ip
            if limit and self._connections[ip] >= limit:
                return False, f"limit of {limit} connection(s) per IP reached"
            self._connections[ip] += 1
            return True, ""

    def disconnect(self, ip: str) -> None:
        with self._lock:
            self._connections[ip] -= 1
            if self._connections[ip] <= 0:
                del self._connections[ip]

    def connection_count(self, ip: str) -> int:
        with self._lock:
            return self._connections.get(ip, 0)


# =============================================================================
# Server
# =============================================================================


@dataclass
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 5555
    #: Statistics period T (s). An agent is inactive after 3 × T.
    interval: float = 10.0
    #: Maximum gap between a REPORT timestamp and the server clock.
    timestamp_tolerance: float = 12.0
    #: Messages allowed per connection (TCP) or per address (UDP) per window.
    rate_limit: int = 5
    rate_window: float = 10.0
    #: Strikes before an IP is banned, and ban duration (s).
    max_violations: int = 3
    ban_duration: float = 60.0
    #: Simultaneous connections / UDP sessions per IP (0 = unlimited).
    max_connections_per_ip: int = 1
    #: CPU alert threshold (%) and minimum delay between two alerts per agent.
    cpu_alert_threshold: float = 95.0
    alert_cooldown: float = 300.0
    #: CSV file to append statistics to (disabled when ``None``).
    csv_path: Optional[str] = None
    #: Also listen on UDP. ``udp_port=None`` means "same number as the TCP port".
    udp: bool = False
    udp_port: Optional[int] = None
    #: Web dashboard (disabled when ``web_port`` is ``None``; 0 = ephemeral port).
    web_port: Optional[int] = None
    web_host: str = "127.0.0.1"
    #: Number of samples kept for the dashboard charts (one every ≤ 2 s).
    history_size: int = 180

    @property
    def inactivity_timeout(self) -> float:
        return 3 * self.interval


@dataclass
class AgentInfo:
    agent_id: str
    hostname: str
    address: str
    transport: str
    connected_at: float
    last_seen: float
    cpu_pct: float = 0.0
    ram_mb: float = 0.0
    reports: int = 0


@dataclass(frozen=True)
class Statistics:
    """Snapshot of the global statistics.

    As required by the specification, an agent only becomes *active* (and only
    counts in the averages) once it has sent at least one REPORT: an agent that
    has just said HELLO must not drag the averages towards zero.
    """

    timestamp: float
    active_agents: int
    avg_cpu_pct: float
    avg_ram_mb: float
    agents: Tuple[AgentInfo, ...] = ()
    #: Agents registered (HELLO) that have not reported yet.
    pending_agents: int = 0


@dataclass(eq=False)
class _Session:
    """One TCP connection or one UDP peer address."""

    transport: str
    addr: Tuple[str, int]
    limiter: RateLimiter
    conn: Optional[socket.socket] = None  # TCP only
    agent_id: Optional[str] = None
    last_activity: float = field(default_factory=time.monotonic)
    closing: bool = False
    closed: bool = False

    @property
    def ip(self) -> str:
        return self.addr[0]

    @property
    def label(self) -> str:
        return f"{self.transport} {self.addr[0]}:{self.addr[1]}"


@dataclass
class _Registered:
    info: AgentInfo
    session: _Session = field(repr=False)


class MonitoringServer:
    """Metrics collector. Can be used as a context manager."""

    def __init__(self, config: Optional[ServerConfig] = None):
        self.config = config or ServerConfig()
        self.security = SecurityManager(
            max_connections_per_ip=self.config.max_connections_per_ip,
            max_violations=self.config.max_violations,
            ban_duration=self.config.ban_duration,
        )
        self._agents: Dict[str, _Registered] = {}
        self._agents_lock = threading.Lock()
        self._tcp_sessions: set = set()
        self._udp_sessions: Dict[Tuple[str, int], _Session] = {}
        self._sessions_lock = threading.Lock()
        self._last_alert: Dict[str, float] = {}
        self._events: Deque[dict] = deque(maxlen=200)
        self._history: Deque[dict] = deque(maxlen=self.config.history_size)
        self._counters = {"connections": 0, "reports": 0, "errors": 0, "bans": 0}
        self._counters_lock = threading.Lock()
        self._stop = threading.Event()
        self._started_at = time.time()
        self._tcp: Optional[socket.socket] = None
        self._udp: Optional[socket.socket] = None
        self._web: Optional[ThreadingHTTPServer] = None
        self._threads: List[threading.Thread] = []

    # ----------------------------------------------------------- life cycle

    @property
    def address(self) -> Tuple[str, int]:
        """Bound TCP address."""
        if self._tcp is None:
            raise RuntimeError("server not started")
        return self._tcp.getsockname()[:2]

    @property
    def udp_address(self) -> Optional[Tuple[str, int]]:
        return self._udp.getsockname()[:2] if self._udp is not None else None

    @property
    def web_address(self) -> Optional[Tuple[str, int]]:
        return self._web.server_address[:2] if self._web is not None else None

    def start(self) -> MonitoringServer:
        """Open the sockets and start the background threads (non-blocking)."""
        cfg = self.config
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name != "nt":  # on Windows SO_REUSEADDR allows port hijacking
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((cfg.host, cfg.port))
        tcp.listen(64)
        tcp.settimeout(0.5)
        self._tcp = tcp
        self._spawn(self._accept_loop, "tcp-accept")

        if cfg.udp:
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if hasattr(socket, "SIO_UDP_CONNRESET"):
                # Windows: do not let ICMP "port unreachable" break recvfrom().
                udp.ioctl(socket.SIO_UDP_CONNRESET, False)
            udp.bind((cfg.host, self.address[1] if cfg.udp_port is None else cfg.udp_port))
            udp.settimeout(0.5)
            self._udp = udp
            self._spawn(self._udp_loop, "udp")

        if cfg.web_port is not None:
            self._web = _make_dashboard_server(self, cfg.web_host, cfg.web_port)
            self._spawn(lambda: self._web.serve_forever(poll_interval=0.5), "web")

        self._spawn(self._stats_loop, "stats")
        self._log_banner()
        return self

    def _spawn(self, target, name: str) -> None:
        thread = threading.Thread(target=target, name=name, daemon=True)
        thread.start()
        self._threads.append(thread)

    def _log_banner(self) -> None:
        cfg = self.config
        host, port = self.address
        log.info("Monitoring server %s listening on TCP %s:%s", __version__, host, port)
        if self._udp is not None:
            log.info("UDP mode enabled on %s:%s", *self.udp_address)
        if self._web is not None:
            whost, wport = self.web_address
            log.info("Web dashboard: http://%s:%s/", "127.0.0.1" if whost == "0.0.0.0" else whost, wport)
        log.info(
            "T=%gs | inactivity=%gs | timestamp tolerance=±%gs | rate=%d msg/%gs | "
            "ban=%gs after %d strikes | connections/IP=%s",
            cfg.interval,
            cfg.inactivity_timeout,
            cfg.timestamp_tolerance,
            cfg.rate_limit,
            cfg.rate_window,
            cfg.ban_duration,
            cfg.max_violations,
            cfg.max_connections_per_ip or "unlimited",
        )
        if cfg.csv_path:
            log.info("CSV export enabled: %s", cfg.csv_path)

    def serve_forever(self) -> None:
        """Start the server and block until Ctrl+C or :meth:`stop`."""
        if self._tcp is None:
            self.start()
        log.info("Ready. Press Ctrl+C to stop.")
        try:
            # wait() with a timeout stays interruptible by Ctrl+C on Windows.
            while not self._stop.wait(0.5):
                pass
        except KeyboardInterrupt:
            log.info("Ctrl+C received.")
        finally:
            self.stop()

    def stop(self) -> None:
        if self._stop.is_set() and self._tcp is None:
            return
        log.info("Shutting down...")
        self._stop.set()
        for sock in (self._tcp, self._udp):
            if sock is not None:
                sock.close()
        self._tcp = self._udp = None
        if self._web is not None:
            self._web.shutdown()
            self._web.server_close()
            self._web = None
        with self._sessions_lock:
            sessions = list(self._tcp_sessions) + list(self._udp_sessions.values())
        for session in sessions:
            self._kick(session)
        for thread in self._threads:
            thread.join(timeout=3)
        self._threads.clear()
        log.info("Server stopped cleanly.")

    def __enter__(self) -> MonitoringServer:
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # ------------------------------------------------------------ inspection

    def agents(self) -> List[AgentInfo]:
        with self._agents_lock:
            return [AgentInfo(**vars(r.info)) for r in self._agents.values()]

    def statistics(self) -> Statistics:
        agents = self.agents()
        active = [a for a in agents if a.reports > 0]
        count = len(active)
        return Statistics(
            timestamp=time.time(),
            active_agents=count,
            avg_cpu_pct=sum(a.cpu_pct for a in active) / count if count else 0.0,
            avg_ram_mb=sum(a.ram_mb for a in active) / count if count else 0.0,
            agents=tuple(sorted(agents, key=lambda a: a.agent_id)),
            pending_agents=len(agents) - count,
        )

    def snapshot(self) -> dict:
        """Everything the web dashboard displays, as JSON-ready data."""
        stats = self.statistics()
        now = time.monotonic()
        cfg = self.config
        with self._counters_lock:
            totals = dict(self._counters)
        return {
            "version": __version__,
            "server_time": time.time(),
            "uptime_s": time.time() - self._started_at,
            "config": {
                "interval_s": cfg.interval,
                "inactivity_s": cfg.inactivity_timeout,
                "tcp_port": self.address[1] if self._tcp else cfg.port,
                "udp_port": self.udp_address[1] if self._udp else None,
                "rate_limit": cfg.rate_limit,
                "rate_window_s": cfg.rate_window,
                "max_violations": cfg.max_violations,
                "ban_duration_s": cfg.ban_duration,
                "cpu_alert_pct": cfg.cpu_alert_threshold,
            },
            "stats": {
                "active_agents": stats.active_agents,
                "pending_agents": stats.pending_agents,
                "avg_cpu_pct": round(stats.avg_cpu_pct, 2),
                "avg_ram_mb": round(stats.avg_ram_mb, 2),
            },
            "agents": [
                {
                    "agent_id": a.agent_id,
                    "hostname": a.hostname,
                    "transport": a.transport,
                    "address": a.address,
                    "cpu_pct": a.cpu_pct,
                    "ram_mb": a.ram_mb,
                    "reports": a.reports,
                    "last_seen_s": round(now - a.last_seen, 1),
                    "connected_s": round(now - a.connected_at, 1),
                }
                for a in stats.agents
            ],
            "bans": [{"ip": ip, "remaining_s": round(left, 1)} for ip, left in self.security.active_bans()],
            "history": list(self._history),
            "events": list(self._events)[-40:][::-1],
            "totals": totals,
        }

    def reap_inactive(self) -> List[str]:
        """Remove agents without REPORT for more than 3 × T, and idle UDP peers."""
        now = time.monotonic()
        limit = self.config.inactivity_timeout
        with self._agents_lock:
            stale = [r for r in self._agents.values() if now - r.info.last_seen > limit]
            for registered in stale:
                del self._agents[registered.info.agent_id]
        for registered in stale:
            self._event(
                logging.WARNING,
                "Agent %s inactive for more than %gs: removed and disconnected.",
                registered.info.agent_id,
                limit,
            )
            self._kick(registered.session)
        with self._sessions_lock:
            idle = [s for s in self._udp_sessions.values() if now - s.last_activity > limit]
        for session in idle:
            self._close_udp(session, f"no datagram for {limit:g}s")
        return [r.info.agent_id for r in stale]

    # --------------------------------------------------------------- threads

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._tcp
            if sock is None:
                break
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break  # socket closed during shutdown
            threading.Thread(
                target=self._handle_tcp_client,
                args=(conn, addr),
                name=f"tcp-{addr[0]}:{addr[1]}",
                daemon=True,
            ).start()

    def _stats_loop(self) -> None:
        """Samples history every ≤ 2 s and prints the statistics every T."""
        interval = self.config.interval
        tick = min(2.0, interval)
        next_print = time.monotonic() + interval
        while not self._stop.wait(tick):
            try:
                self.reap_inactive()
                stats = self.statistics()
                self._history.append(
                    {
                        "t": round(stats.timestamp, 1),
                        "active": stats.active_agents,
                        # No active agent -> no average (a gap in the chart, not a 0).
                        "cpu": round(stats.avg_cpu_pct, 2) if stats.active_agents else None,
                        "ram": round(stats.avg_ram_mb, 2) if stats.active_agents else None,
                    }
                )
                if time.monotonic() >= next_print - 1e-3:
                    next_print = max(next_print + interval, time.monotonic() + interval / 2)
                    self._log_statistics(stats)
                    if self.config.csv_path:
                        self._export_csv(stats)
            except Exception:  # the statistics thread must never die
                log.exception("Error in the statistics thread")

    # ------------------------------------------------------------------ TCP

    def _handle_tcp_client(self, conn: socket.socket, addr: Tuple[str, int]) -> None:
        ip = addr[0]
        accepted, reason = self.security.try_connect(ip)
        if not accepted:
            # A second simultaneous connection (not an already banned IP) is a strike.
            if "banned" not in reason and self.security.add_violation(ip):
                self._ban_event(ip)
            self._event(logging.WARNING, "Connection refused for TCP %s:%s: %s", ip, addr[1], reason)
            self._send_quietly(conn, error(reason))
            self._graceful_close(conn)
            return

        session = _Session("TCP", addr, self._new_limiter(), conn=conn)
        with self._sessions_lock:
            self._tcp_sessions.add(session)
        self._count("connections")
        self._event(logging.INFO, "New connection: %s", session.label)
        end_reason = "closed by the client"
        try:
            conn.settimeout(self.config.inactivity_timeout)
            end_reason = self._tcp_loop(session)
        except socket.timeout:
            end_reason = f"silent for {self.config.inactivity_timeout:g}s"
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            end_reason = "reset (client crashed or was killed)"
        except OSError as exc:
            end_reason = "closed by the server" if session.closing else f"network error: {exc}"
        except Exception:
            log.exception("Unexpected error with %s", session.label)
            end_reason = "internal error"
        finally:
            self._unregister(session)
            with self._sessions_lock:
                self._tcp_sessions.discard(session)
            self.security.disconnect(ip)
            self._graceful_close(conn)
            self._event(logging.INFO, "Connection %s %s.", session.label, end_reason)

    def _tcp_loop(self, session: _Session) -> str:
        buffer = b""
        conn = session.conn
        while not self._stop.is_set():
            data = conn.recv(4096)
            if not data:
                return "closed by the server" if session.closing else "closed by the client"
            buffer += data
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                response, close = self._handle_raw(session, raw)
                if response is None:
                    continue
                conn.sendall((response + "\n").encode(ENCODING))
                if close:
                    return "ended (BYE)" if is_ok(response) else "closed after error"
            if len(buffer) > MAX_LINE_LENGTH:
                conn.sendall((self._reject(session, "line too long") + "\n").encode(ENCODING))
                return "closed after error"
        return "closed (server shutdown)"

    # ------------------------------------------------------------------ UDP

    def _udp_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._udp
            if sock is None:
                break
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                # Socket closed during shutdown -> stop. Otherwise (stray ICMP
                # error, oversized datagram on Windows...) keep serving.
                if self._stop.is_set() or self._udp is None:
                    break
                continue
            try:
                self._on_datagram(data, addr[:2])
            except Exception:
                log.exception("Unexpected error with UDP %s:%s", *addr[:2])

    def _on_datagram(self, data: bytes, addr: Tuple[str, int]) -> None:
        with self._sessions_lock:
            session = self._udp_sessions.get(addr)
        if session is None:
            accepted, reason = self.security.try_connect(addr[0])
            if not accepted:
                if "banned" not in reason and self.security.add_violation(addr[0]):
                    self._ban_event(addr[0])
                self._event(logging.WARNING, "Datagram refused from UDP %s:%s: %s", addr[0], addr[1], reason)
                self._udp_send(addr, error(reason))
                return
            session = _Session("UDP", addr, self._new_limiter())
            with self._sessions_lock:
                self._udp_sessions[addr] = session
            self._count("connections")
            self._event(logging.INFO, "New UDP peer: %s", session.label)

        session.last_activity = time.monotonic()
        raw = data.rstrip(b"\r\n")
        if b"\n" in raw:
            response, close = self._reject(session, "one message per datagram"), True
        else:
            response, close = self._handle_raw(session, raw)
        if response is not None:
            self._udp_send(addr, response)
        if close:
            self._close_udp(session, "ended (BYE)" if response and is_ok(response) else "dropped after error")

    def _udp_send(self, addr: Tuple[str, int], line: str) -> None:
        sock = self._udp
        if sock is None:
            return
        try:
            sock.sendto((line + "\n").encode(ENCODING), addr)
        except OSError:
            pass

    def _close_udp(self, session: _Session, reason: str) -> None:
        with self._sessions_lock:
            if session.closed:
                return
            session.closed = True
            self._udp_sessions.pop(session.addr, None)
        self._unregister(session)
        self.security.disconnect(session.ip)
        self._event(logging.INFO, "Session %s %s.", session.label, reason)

    # -------------------------------------------------------- message logic

    def _new_limiter(self) -> RateLimiter:
        return RateLimiter(self.config.rate_limit, self.config.rate_window)

    def _handle_raw(self, session: _Session, raw: bytes) -> Tuple[Optional[str], bool]:
        """Handle one raw message. Returns ``(response, close_session)``.

        The response is ``None`` for an empty line (e.g. Enter in telnet): it is
        ignored but still counts towards the rate limit.
        """
        if not session.limiter.allow():
            return self._reject(session, "rate limit exceeded"), True
        if len(raw) > MAX_LINE_LENGTH:
            return self._reject(session, "line too long"), True
        try:
            line = raw.decode(ENCODING).strip()
            if not line:
                return None, False
            return self.handle_message(session, parse_message(line))
        except UnicodeDecodeError:
            return self._reject(session, "invalid encoding (UTF-8 expected)"), True
        except ProtocolError as exc:
            return self._reject(session, str(exc)), True

    def handle_message(self, session: _Session, message: Message) -> Tuple[str, bool]:
        if isinstance(message, Hello):
            return self._on_hello(session, message)
        if isinstance(message, Report):
            return self._on_report(session, message)
        if isinstance(message, Bye):
            return self._on_bye(session, message)
        raise TypeError(message)

    def _on_hello(self, session: _Session, msg: Hello) -> Tuple[str, bool]:
        if session.agent_id == msg.agent_id:
            # Retransmitted HELLO (its OK was lost, typical over UDP): idempotent.
            return OK, False
        if session.agent_id is not None:
            return self._reject(session, f"already registered as {session.agent_id}"), True
        now = time.monotonic()
        with self._agents_lock:
            taken = msg.agent_id in self._agents
            if not taken:
                info = AgentInfo(
                    msg.agent_id, msg.hostname, f"{session.addr[0]}:{session.addr[1]}", session.transport, now, now
                )
                self._agents[msg.agent_id] = _Registered(info, session)
                session.agent_id = msg.agent_id
        if taken:
            return self._reject(session, f"agent '{msg.agent_id}' already connected"), True
        self._event(logging.INFO, "HELLO %s @ %s from %s", msg.agent_id, msg.hostname, session.label)
        return OK, False

    def _on_report(self, session: _Session, msg: Report) -> Tuple[str, bool]:
        if session.agent_id is None:
            return self._reject(session, "agent not registered, send HELLO first"), True
        if msg.agent_id != session.agent_id:
            return self._reject(session, f"agent_id '{msg.agent_id}' does not belong to this session"), True
        tolerance = self.config.timestamp_tolerance
        if abs(time.time() - msg.timestamp) > tolerance:
            return self._reject(session, f"invalid timestamp (tolerance +/-{tolerance:g}s)"), True
        with self._agents_lock:
            registered = self._agents.get(msg.agent_id)
            if registered is not None and registered.session is session:
                info = registered.info
                info.cpu_pct, info.ram_mb = msg.cpu_pct, msg.ram_mb
                info.last_seen = time.monotonic()
                info.reports += 1
            else:
                registered = None
        if registered is None:  # removed meanwhile (inactivity)
            return self._reject(session, "agent expired, reconnect"), True
        self._count("reports")
        log.debug("REPORT %s cpu=%.2f%% ram=%.2fMB", msg.agent_id, msg.cpu_pct, msg.ram_mb)
        if msg.cpu_pct > self.config.cpu_alert_threshold:
            self._cpu_alert(msg.agent_id, msg.cpu_pct)
        return OK, False

    def _on_bye(self, session: _Session, msg: Bye) -> Tuple[str, bool]:
        if msg.agent_id != session.agent_id:
            return self._reject(session, f"agent_id '{msg.agent_id}' does not belong to this session"), True
        self._event(logging.INFO, "BYE %s: clean disconnection.", msg.agent_id)
        self._unregister(session)
        return OK, True

    # --------------------------------------------------------------- helpers

    def _reject(self, session: _Session, reason: str) -> str:
        """Build an ERROR response and record a strike for the IP."""
        banned = self.security.add_violation(session.ip)
        self._count("errors")
        self._event(
            logging.WARNING,
            "ERROR for %s (%s): %s [strike %d/%d]",
            session.label,
            session.agent_id or "unregistered",
            reason,
            self.security.violations(session.ip),
            self.config.max_violations,
        )
        if banned:
            self._ban_event(session.ip)
        return error(reason)

    def _ban_event(self, ip: str) -> None:
        self._count("bans")
        self._event(logging.WARNING, "[SECURITY] IP %s banned for %gs.", ip, self.config.ban_duration)

    def _event(self, level: int, msg: str, *args) -> None:
        """Log a message and keep it for the dashboard's event feed."""
        log.log(level, msg, *args)
        self._events.append(
            {"t": round(time.time(), 2), "level": logging.getLevelName(level).lower(), "message": msg % args}
        )

    def _count(self, key: str) -> None:
        with self._counters_lock:
            self._counters[key] += 1

    def _unregister(self, session: _Session) -> None:
        if session.agent_id is None:
            return
        with self._agents_lock:
            registered = self._agents.get(session.agent_id)
            if registered is not None and registered.session is session:
                del self._agents[session.agent_id]
                self._event(logging.INFO, "Agent removed: %s", session.agent_id)
        session.agent_id = None

    def _kick(self, session: _Session) -> None:
        """Close a session from another thread."""
        if session.transport == "UDP":
            self._close_udp(session, "closed by the server")
            return
        session.closing = True
        try:
            session.conn.shutdown(socket.SHUT_RDWR)  # wakes up the blocked recv()
        except OSError:
            pass

    @staticmethod
    def _graceful_close(conn: socket.socket) -> None:
        """Close without RST so the client still receives the last response
        (typically ERROR) even if it had more data in flight (flood)."""
        try:
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(0.5)
            drained = 0
            while drained < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                drained += len(chunk)
        except OSError:
            pass
        finally:
            conn.close()

    @staticmethod
    def _send_quietly(conn: socket.socket, line: str) -> None:
        try:
            conn.sendall((line + "\n").encode(ENCODING))
        except OSError:
            pass

    def _cpu_alert(self, agent_id: str, cpu_pct: float) -> None:
        now = time.monotonic()
        last = self._last_alert.get(agent_id)
        if last is not None and now - last < self.config.alert_cooldown:
            return
        self._last_alert[agent_id] = now
        self._event(
            logging.WARNING,
            "[ALERT] %s CPU at %.2f%% (> %g%%), notification sent (simulated).",
            agent_id,
            cpu_pct,
            self.config.cpu_alert_threshold,
        )

    def _log_statistics(self, stats: Statistics) -> None:
        now = time.monotonic()
        width = 72
        header = (
            f" GLOBAL STATISTICS   active agents: {stats.active_agents:<3}"
            f" avg CPU: {stats.avg_cpu_pct:6.2f}%  avg RAM: {stats.avg_ram_mb:9.2f} MB"
        )
        if stats.pending_agents:
            header += f"  (+{stats.pending_agents} pending)"
        lines = ["=" * width, header]
        if stats.agents:
            lines.append("-" * width)
            lines.append(
                f" {'AGENT':<12} {'HOST':<12} {'PROTO':<5} {'CPU %':>7} {'RAM MB':>10} {'REPORTS':>7} {'SEEN':>6}"
            )
            for a in stats.agents:
                values = f"{a.cpu_pct:7.2f} {a.ram_mb:10.2f}" if a.reports else f"{'-':>7} {'(pending)':>10}"
                lines.append(
                    f" {a.agent_id[:12]:<12} {a.hostname[:12]:<12} {a.transport:<5} {values} "
                    f"{a.reports:7d} {now - a.last_seen:5.0f}s"
                )
        lines.append("=" * width)
        for line in lines:
            log.info(line)

    def _export_csv(self, stats: Statistics) -> None:
        path = self.config.csv_path
        new_file = not os.path.exists(path) or os.path.getsize(path) == 0
        when = datetime.fromtimestamp(stats.timestamp).isoformat(timespec="seconds")
        with open(path, "a", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            if new_file:
                writer.writerow(
                    ["datetime", "scope", "agent_id", "hostname", "transport", "cpu_pct", "ram_mb", "active_agents"]
                )
            writer.writerow(
                [when, "global", "", "", "", f"{stats.avg_cpu_pct:.2f}", f"{stats.avg_ram_mb:.2f}", stats.active_agents]
            )
            for a in stats.agents:
                if a.reports:
                    writer.writerow(
                        [when, "agent", a.agent_id, a.hostname, a.transport, f"{a.cpu_pct:.2f}", f"{a.ram_mb:.2f}", ""]
                    )


# =============================================================================
# Web dashboard
# =============================================================================


def _make_dashboard_server(monitor: MonitoringServer, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"MonitoringDashboard/{__version__}"

        def do_GET(self) -> None:  # noqa: N802 (http.server API)
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._reply(200, DASHBOARD_HTML.encode(ENCODING), "text/html; charset=utf-8")
            elif path == "/api/stats":
                body = json.dumps(monitor.snapshot()).encode(ENCODING)
                self._reply(200, body, "application/json")
            elif path == "/healthz":
                self._reply(200, b"ok\n", "text/plain")
            else:
                self._reply(404, b"not found\n", "text/plain")

        def _reply(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:  # keep the console for monitoring logs
            pass

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd


DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Monitoring</title>
<style>
:root {
  color-scheme: light;
  --bg: #f6f7f9; --surface: #ffffff; --border: #e3e6ea;
  --text: #191919; --text-2: #5f6670; --grid: #eceef1;
  --series: #257de0; --series-soft: rgba(37,125,224,.12);
  --good: #0aac23; --warning: #fbb315; --critical: #dc3c3d; --good-text: #006c10;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --bg: #111214; --surface: #191919; --border: #2c2e33;
    --text: #efefef; --text-2: #9c9c9c; --grid: #26282c;
    --series: #338ced; --series-soft: rgba(51,140,237,.16);
    --good-text: #0aac23;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
header { display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: baseline;
  padding: 20px 24px 8px; max-width: 1280px; margin: 0 auto; }
h1 { font-size: 20px; margin: 0; }
.meta { color: var(--text-2); font-size: 13px; }
.live { margin-left: auto; display: inline-flex; align-items: center; gap: 6px; font-size: 13px; }
.dot { width: 8px; height: 8px; border-radius: 50%; background: var(--good); display: inline-block; }
.live.off .dot { background: var(--critical); }
main { max-width: 1280px; margin: 0 auto; padding: 8px 24px 32px; display: grid; gap: 16px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 16px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; min-width: 0; }
.tile .label { color: var(--text-2); font-size: 13px; }
.tile .value { font-size: 30px; font-weight: 600; font-variant-numeric: tabular-nums; margin-top: 2px; }
.tile .sub { color: var(--text-2); font-size: 12px; }
.charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
h2 { font-size: 14px; margin: 0 0 10px; font-weight: 600; }
h2 .hint { color: var(--text-2); font-weight: 400; }
.chart { position: relative; height: 180px; }
.chart svg { width: 100%; height: 100%; display: block; overflow: visible; }
.axis text { fill: var(--text-2); font-size: 11px; }
.grid line { stroke: var(--grid); }
.tip { position: absolute; pointer-events: none; background: var(--surface); border: 1px solid var(--border);
  border-radius: 6px; padding: 4px 8px; font-size: 12px; white-space: nowrap; box-shadow: 0 2px 8px rgba(0,0,0,.12);
  display: none; font-variant-numeric: tabular-nums; }
.two { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; }
@media (max-width: 900px) { .two { grid-template-columns: 1fr; } }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); white-space: nowrap; }
th { color: var(--text-2); font-weight: 500; font-size: 12px; }
td.num, th.num { text-align: right; }
.badge { font-size: 11px; padding: 1px 6px; border-radius: 4px; border: 1px solid var(--border); color: var(--text-2); }
.bar { display: inline-block; width: 80px; height: 6px; border-radius: 3px; background: var(--grid);
  vertical-align: middle; margin-right: 8px; overflow: hidden; }
.bar > span { display: block; height: 100%; background: var(--series); border-radius: 3px; }
.status { display: inline-flex; align-items: center; gap: 4px; font-size: 12px; }
.status::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
.s-good { color: var(--good-text); } .s-warn { color: var(--text); } .s-warn::before { background: var(--warning); }
.s-crit { color: var(--critical); }
.events { list-style: none; margin: 0; padding: 0; max-height: 320px; overflow: auto; font-size: 13px; }
.events li { display: grid; grid-template-columns: 64px 52px 1fr; gap: 8px; padding: 5px 0; border-bottom: 1px solid var(--border); }
.events time { color: var(--text-2); font-variant-numeric: tabular-nums; }
.lvl { font-size: 11px; color: var(--text-2); }
.lvl.warning { color: var(--text); }
.lvl.warning::before { background: var(--critical); }
.lvl.info::before { background: var(--good); }
.empty { color: var(--text-2); padding: 8px 0; }
details summary { cursor: pointer; color: var(--text-2); font-size: 13px; }
</style>
</head>
<body>
<header>
  <h1>Network Monitoring</h1>
  <span class="meta" id="meta">connecting…</span>
  <span class="live" id="live"><span class="dot"></span><span id="live-text">Live</span></span>
</header>
<main>
  <section class="tiles">
    <div class="card tile"><div class="label">Active agents</div><div class="value" id="k-active">–</div><div class="sub" id="k-pending">&nbsp;</div></div>
    <div class="card tile"><div class="label">Average CPU</div><div class="value" id="k-cpu">–</div><div class="sub">across active agents</div></div>
    <div class="card tile"><div class="label">Average RAM</div><div class="value" id="k-ram">–</div><div class="sub">used memory per agent</div></div>
    <div class="card tile"><div class="label">Reports received</div><div class="value" id="k-reports">–</div><div class="sub" id="k-errors">&nbsp;</div></div>
    <div class="card tile"><div class="label">Banned IPs</div><div class="value" id="k-bans">–</div><div class="sub" id="k-banlist">&nbsp;</div></div>
  </section>
  <section class="charts">
    <div class="card"><h2>Average CPU <span class="hint">%, active agents</span></h2><div class="chart" id="c-cpu"></div></div>
    <div class="card"><h2>Average RAM <span class="hint">MB, active agents</span></h2><div class="chart" id="c-ram"></div></div>
  </section>
  <section class="two">
    <div class="card">
      <h2>Agents</h2>
      <div class="scroll"><table>
        <thead><tr><th>Agent</th><th>Host</th><th>Proto</th><th>Address</th><th>CPU</th>
          <th class="num">RAM MB</th><th class="num">Reports</th><th class="num">Last seen</th></tr></thead>
        <tbody id="agents"></tbody>
      </table></div>
      <details><summary>History as a table</summary><div class="scroll"><table>
        <thead><tr><th>Time</th><th class="num">Active</th><th class="num">Avg CPU %</th><th class="num">Avg RAM MB</th></tr></thead>
        <tbody id="history"></tbody></table></div></details>
    </div>
    <div class="card"><h2>Events</h2><ul class="events" id="events"></ul></div>
  </section>
</main>
<script>
"use strict";
const $ = (id) => document.getElementById(id);
const fmt = (n, d = 1) => Number(n).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
const clock = (t) => new Date(t * 1000).toLocaleTimeString("en-GB");
const ago = (s) => s < 60 ? `${Math.round(s)}s ago` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s ago`;
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) k === "class" ? node.className = v : node.setAttribute(k, v);
  for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return node;
}
const SVG = "http://www.w3.org/2000/svg";
function svg(tag, attrs = {}) {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}
function niceMax(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}
function lineChart(container, points, key, opts) {
  container.replaceChildren();
  const w = container.clientWidth, h = container.clientHeight;
  const m = { l: 44, r: 8, t: 8, b: 22 };
  const root = svg("svg", { viewBox: `0 0 ${w} ${h}`, role: "img", "aria-label": opts.label });
  container.append(root);
  const valid = points.filter(p => p[key] !== null);
  if (points.length < 2 || valid.length === 0) {
    const t = svg("text", { x: w / 2, y: h / 2, "text-anchor": "middle", class: "axis" });
    t.textContent = "Collecting data…"; t.setAttribute("fill", "currentColor"); root.append(t); return;
  }
  const max = opts.max ?? niceMax(Math.max(...valid.map(p => p[key])) * 1.1);
  const t0 = points[0].t, t1 = points[points.length - 1].t;
  const x = (t) => m.l + (t - t0) / Math.max(1, t1 - t0) * (w - m.l - m.r);
  const y = (v) => m.t + (1 - v / max) * (h - m.t - m.b);
  const grid = svg("g", { class: "grid" }), axis = svg("g", { class: "axis" });
  for (let i = 0; i <= 4; i++) {
    const v = max * i / 4, yy = y(v);
    grid.append(svg("line", { x1: m.l, x2: w - m.r, y1: yy, y2: yy }));
    const lab = svg("text", { x: m.l - 6, y: yy + 4, "text-anchor": "end" });
    lab.textContent = fmt(v, max < 10 ? 1 : 0); axis.append(lab);
  }
  for (const [t, anchor] of [[t0, "start"], [t1, "end"]]) {
    const lab = svg("text", { x: x(t), y: h - 4, "text-anchor": anchor }); lab.textContent = clock(t); axis.append(lab);
  }
  root.append(grid, axis);
  // Split into runs of consecutive values: no active agent = a gap, never a fake 0.
  const runs = [[]];
  for (const p of points) {
    if (p[key] === null) { if (runs[runs.length - 1].length) runs.push([]); }
    else runs[runs.length - 1].push(p);
  }
  for (const run of runs.filter(r => r.length)) {
    const d = run.map((p, i) => `${i ? "L" : "M"}${x(p.t).toFixed(1)},${y(p[key]).toFixed(1)}`).join("");
    const a = x(run[0].t), b = x(run[run.length - 1].t);
    root.append(svg("path", { d: `${d}L${b},${y(0)}L${a},${y(0)}Z`, fill: "var(--series-soft)" }));
    root.append(svg("path", { d, fill: "none", stroke: "var(--series)", "stroke-width": 2, "stroke-linejoin": "round" }));
    if (run.length === 1) root.append(svg("circle", { cx: a, cy: y(run[0][key]), r: 3, fill: "var(--series)" }));
  }
  const cross = svg("line", { y1: m.t, y2: h - m.b, stroke: "var(--text-2)", "stroke-dasharray": "3 3", visibility: "hidden" });
  const dot = svg("circle", { r: 4.5, fill: "var(--series)", stroke: "var(--surface)", "stroke-width": 2, visibility: "hidden" });
  root.append(cross, dot);
  const tip = el("div", { class: "tip" }); container.append(tip);
  const hit = svg("rect", { x: m.l, y: m.t, width: w - m.l - m.r, height: h - m.t - m.b, fill: "transparent" });
  root.append(hit);
  hit.addEventListener("mousemove", (ev) => {
    const box = root.getBoundingClientRect(), px = ev.clientX - box.left;
    let best = valid[0];
    for (const p of valid) if (Math.abs(x(p.t) - px) < Math.abs(x(best.t) - px)) best = p;
    const cx = x(best.t), cy = y(best[key]);
    cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.setAttribute("visibility", "visible");
    dot.setAttribute("cx", cx); dot.setAttribute("cy", cy); dot.setAttribute("visibility", "visible");
    tip.textContent = `${clock(best.t)} · ${fmt(best[key], 2)} ${opts.unit} · ${best.active} agent(s)`;
    tip.style.display = "block";
    tip.style.left = Math.min(cx + 10, w - tip.offsetWidth) + "px"; tip.style.top = Math.max(0, cy - 34) + "px";
  });
  hit.addEventListener("mouseleave", () => {
    cross.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); tip.style.display = "none";
  });
}
let last = null;
function render(s) {
  last = s;
  const c = s.config;
  $("meta").textContent = `v${s.version} · TCP ${c.tcp_port}${c.udp_port ? ` · UDP ${c.udp_port}` : ""} · ` +
    `T = ${c.interval_s}s · up ${Math.floor(s.uptime_s / 60)}m ${Math.floor(s.uptime_s % 60)}s`;
  $("k-active").textContent = s.stats.active_agents;
  $("k-pending").textContent = s.stats.pending_agents ? `+${s.stats.pending_agents} waiting for a first REPORT` : " ";
  $("k-cpu").textContent = s.stats.active_agents ? `${fmt(s.stats.avg_cpu_pct)} %` : "–";
  $("k-ram").textContent = s.stats.active_agents ? `${fmt(s.stats.avg_ram_mb, 0)} MB` : "–";
  $("k-reports").textContent = s.totals.reports.toLocaleString("en-US");
  $("k-errors").textContent = `${s.totals.errors} errors · ${s.totals.connections} sessions`;
  $("k-bans").textContent = s.bans.length;
  $("k-banlist").textContent = s.bans.length ? s.bans.map(b => `${b.ip} (${Math.ceil(b.remaining_s)}s)`).join(", ") : "none";

  const rows = s.agents.map(a => {
    const cpu = a.reports ? el("td", {}, el("span", { class: "bar" }, Object.assign(el("span"), { style: `width:${a.cpu_pct}%` })),
      `${fmt(a.cpu_pct)} %`, a.cpu_pct > c.cpu_alert_pct ? el("span", { class: "status s-crit" }, " high") : "")
      : el("td", {}, el("span", { class: "status s-warn" }, "waiting"));
    return el("tr", {}, el("td", {}, a.agent_id), el("td", {}, a.hostname), el("td", {}, el("span", { class: "badge" }, a.transport)),
      el("td", {}, a.address), cpu, el("td", { class: "num" }, a.reports ? fmt(a.ram_mb, 0) : "–"),
      el("td", { class: "num" }, a.reports), el("td", { class: "num" }, ago(a.last_seen_s)));
  });
  $("agents").replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colspan: 8, class: "empty" }, "No agent connected."))]));

  $("history").replaceChildren(...s.history.slice(-20).reverse().map(p => el("tr", {}, el("td", {}, clock(p.t)),
    el("td", { class: "num" }, p.active), el("td", { class: "num" }, p.cpu === null ? "–" : fmt(p.cpu, 2)),
    el("td", { class: "num" }, p.ram === null ? "–" : fmt(p.ram, 0)))));

  $("events").replaceChildren(...(s.events.length ? s.events.map(e => el("li", {}, el("time", {}, clock(e.t)),
    el("span", { class: `status lvl ${e.level}` }, e.level === "warning" ? "warn" : e.level), el("span", {}, e.message)))
    : [el("li", { class: "empty" }, "No events yet.")]));

  lineChart($("c-cpu"), s.history, "cpu", { max: 100, unit: "%", label: "Average CPU over time" });
  lineChart($("c-ram"), s.history, "ram", { unit: "MB", label: "Average RAM over time" });
}
async function refresh() {
  try {
    const res = await fetch("/api/stats", { cache: "no-store" });
    if (!res.ok) throw new Error(res.status);
    render(await res.json());
    $("live").classList.remove("off"); $("live-text").textContent = "Live";
  } catch (e) {
    $("live").classList.add("off"); $("live-text").textContent = "Server unreachable";
  }
}
window.addEventListener("resize", () => last && render(last));
refresh(); setInterval(refresh, 2000);
</script>
</body>
</html>
"""


# =============================================================================
# Command line
# =============================================================================

_COLORS = {logging.DEBUG: "\033[2m", logging.WARNING: "\033[33m", logging.ERROR: "\033[31m"}
_RESET = "\033[0m"


class _Formatter(logging.Formatter):
    def __init__(self, tag: str, color: bool):
        super().__init__(f"[%(asctime)s] [{tag}] %(message)s", datefmt="%H:%M:%S")
        self.color = color

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        prefix = _COLORS.get(record.levelno, "") if self.color else ""
        return f"{prefix}{text}{_RESET}" if prefix else text


def setup_logging(tag: str, verbose: bool = False) -> None:
    """Console logging; colors only on a real terminal (and never with NO_COLOR)."""
    for stream in (sys.stdout, sys.stderr):
        try:  # a cp1252 console must never make a log line crash
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    color = bool(sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
    if color and os.name == "nt":
        os.system("")  # enables ANSI escape sequences in the Windows console
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(_Formatter(tag, color))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.DEBUG if verbose else logging.INFO)


def install_sigterm_handler() -> None:
    """SIGTERM (systemd, docker stop, kill) -> same clean shutdown as Ctrl+C."""

    def _raise(signum, frame):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, _raise)
    except (ValueError, OSError):
        pass


class _HelpFormatter(argparse.HelpFormatter):
    """Appends "(default: ...)" unless the default carries no information."""

    def _get_help_string(self, action):
        text = action.help or ""
        if action.default in (None, False, argparse.SUPPRESS) or not action.option_strings:
            return text
        return f"{text} (default: %(default)s)"


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return number


def build_parser() -> argparse.ArgumentParser:
    d = ServerConfig()
    p = argparse.ArgumentParser(
        prog="server.py",
        description="Central collector of the network monitoring system (multi-threaded TCP, optional UDP).",
        formatter_class=_HelpFormatter,
    )
    p.add_argument("--host", default=d.host, help="listening address")
    p.add_argument("-p", "--port", type=int, default=d.port, help="TCP port")
    p.add_argument(
        "-t",
        "--interval",
        type=_positive_float,
        default=d.interval,
        help="statistics period T in seconds; inactivity = 3×T",
    )
    p.add_argument("--udp", action="store_true", help="also accept agents over UDP")
    p.add_argument("--udp-port", type=int, default=None, help="UDP port (default: same as the TCP port)")
    p.add_argument("--web-port", type=int, default=None, help="serve the live web dashboard on this port")
    p.add_argument("--web-host", default=d.web_host, help="dashboard listening address")
    p.add_argument(
        "--tolerance",
        type=_positive_float,
        default=d.timestamp_tolerance,
        help="accepted REPORT timestamp drift in seconds",
    )
    p.add_argument("--rate-limit", type=int, default=d.rate_limit, help="max messages per session and window")
    p.add_argument("--rate-window", type=_positive_float, default=d.rate_window, help="rate limit window in seconds")
    p.add_argument("--max-violations", type=int, default=d.max_violations, help="strikes before an IP is banned")
    p.add_argument("--ban-duration", type=_positive_float, default=d.ban_duration, help="ban duration in seconds")
    p.add_argument(
        "--max-conn-per-ip",
        type=int,
        default=d.max_connections_per_ip,
        help="simultaneous sessions per IP (0 = unlimited)",
    )
    p.add_argument("--cpu-alert", type=float, default=d.cpu_alert_threshold, help="CPU alert threshold in %%")
    p.add_argument("--csv", metavar="FILE", default=None, help="append statistics to this CSV file")
    p.add_argument("-v", "--verbose", action="store_true", help="log every REPORT")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging("SERVER", args.verbose)
    install_sigterm_handler()
    config = ServerConfig(
        host=args.host,
        port=args.port,
        interval=args.interval,
        timestamp_tolerance=args.tolerance,
        rate_limit=args.rate_limit,
        rate_window=args.rate_window,
        max_violations=args.max_violations,
        ban_duration=args.ban_duration,
        max_connections_per_ip=args.max_conn_per_ip,
        cpu_alert_threshold=args.cpu_alert,
        csv_path=args.csv,
        udp=args.udp or args.udp_port is not None,
        udp_port=args.udp_port,
        web_port=args.web_port,
        web_host=args.web_host,
    )
    try:
        MonitoringServer(config).serve_forever()
    except OSError as exc:
        log.error("Cannot listen on %s:%s: %s", args.host, args.port, exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
