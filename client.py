#!/usr/bin/env python3
"""Network monitoring agent — the client.

A single, self-contained file using only the Python standard library.

Life cycle::

    connect -> HELLO -> (REPORT every T seconds)* -> BYE -> close

* Measures the real CPU / RAM usage: ``psutil`` if installed, otherwise native
  APIs without any dependency (``/proc`` on Linux, Win32 through ``ctypes`` on
  Windows), or simulated values with ``--simulate``.
* Talks TCP (default) or UDP (``--udp``).
* Ctrl+C or SIGTERM sends a clean ``BYE``.
* A lost connection triggers a reconnection with exponential back-off.
* An ``ERROR`` reply stops the agent without retrying: insisting would only
  collect strikes and get the IP banned.

Usage::

    python client.py                                   # interactive setup
    python client.py --id agent1 --hostname PC-LAB     # non-interactive
    python client.py --id agent2 --udp --simulate      # over UDP, fake metrics
    python client.py --help                            # every option
"""

from __future__ import annotations

import argparse
import logging
import os
import random
import re
import signal
import socket
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from typing import List, Optional, Tuple

__version__ = "2.0.0"

log = logging.getLogger("monitoring.agent")

EXIT_OK = 0
EXIT_REJECTED = 1
EXIT_UNREACHABLE = 2

# =============================================================================
# Protocol (client side)
# =============================================================================

ENCODING = "utf-8"
MAX_LINE_LENGTH = 1024
OK = "OK"


def format_hello(agent_id: str, hostname: str) -> str:
    return f"HELLO {agent_id} {hostname}"


def format_report(agent_id: str, timestamp: int, cpu_pct: float, ram_mb: float) -> str:
    return f"REPORT {agent_id} {timestamp} {cpu_pct:.2f} {ram_mb:.2f}"


def format_bye(agent_id: str) -> str:
    return f"BYE {agent_id}"


def sanitize_token(value: str, fallback: str = "unknown") -> str:
    """Turn free text (e.g. a machine name) into a valid protocol token."""
    cleaned = re.sub(r"[\s\x00-\x1f\x7f]+", "-", value.strip())[:64]
    return cleaned or fallback


# =============================================================================
# Metrics
# =============================================================================


class MetricsCollector:
    """Common interface: ``sample() -> (cpu_pct, ram_used_mb)``."""

    name = "abstract"

    def cpu_percent(self) -> float:
        raise NotImplementedError

    def ram_used_mb(self) -> float:
        raise NotImplementedError

    def sample(self) -> Tuple[float, float]:
        cpu = min(100.0, max(0.0, self.cpu_percent()))
        ram = max(0.0, self.ram_used_mb())
        return round(cpu, 2), round(ram, 2)


class _DeltaCpuCollector(MetricsCollector):
    """CPU % computed from cumulative (idle, total) counters."""

    def __init__(self) -> None:
        self._previous = self._read_times()

    def _read_times(self) -> Tuple[float, float]:
        raise NotImplementedError

    def cpu_percent(self) -> float:
        idle, total = self._read_times()
        prev_idle, prev_total = self._previous
        if total - prev_total <= 0:  # first call too close to the previous one
            time.sleep(0.2)
            idle, total = self._read_times()
        self._previous = (idle, total)
        delta_total = total - prev_total
        if delta_total <= 0:
            return 0.0
        return 100.0 * (1.0 - (idle - prev_idle) / delta_total)


class PsutilCollector(MetricsCollector):
    name = "psutil"

    def __init__(self) -> None:
        import psutil  # ImportError when not installed

        self._psutil = psutil
        psutil.cpu_percent(interval=None)  # prime the measurement

    def cpu_percent(self) -> float:
        return float(self._psutil.cpu_percent(interval=None))

    def ram_used_mb(self) -> float:
        vm = self._psutil.virtual_memory()
        return (vm.total - vm.available) / (1024 * 1024)


class LinuxCollector(_DeltaCpuCollector):
    name = "linux /proc"

    def _read_times(self) -> Tuple[float, float]:
        with open("/proc/stat", encoding="ascii") as fh:
            fields = [float(x) for x in fh.readline().split()[1:]]
        idle = fields[3] + (fields[4] if len(fields) > 4 else 0.0)  # idle + iowait
        return idle, sum(fields[:8])

    def ram_used_mb(self) -> float:
        info = {}
        with open("/proc/meminfo", encoding="ascii") as fh:
            for line in fh:
                key, value = line.split(":", 1)
                info[key] = float(value.split()[0])  # kB
        available = info.get("MemAvailable", info.get("MemFree", 0.0))
        return (info["MemTotal"] - available) / 1024


class WindowsCollector(_DeltaCpuCollector):
    name = "windows win32"

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", wintypes.DWORD),
                ("dwMemoryLoad", wintypes.DWORD),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        self._ctypes = ctypes
        self._kernel32 = ctypes.windll.kernel32
        self._filetime = wintypes.FILETIME
        self._memstatus = MEMORYSTATUSEX
        super().__init__()

    def _read_times(self) -> Tuple[float, float]:
        idle, kernel, user = self._filetime(), self._filetime(), self._filetime()
        byref = self._ctypes.byref
        if not self._kernel32.GetSystemTimes(byref(idle), byref(kernel), byref(user)):
            raise OSError("GetSystemTimes failed")

        def to_int(ft) -> int:
            return (ft.dwHighDateTime << 32) | ft.dwLowDateTime

        # Kernel time already includes idle time.
        return float(to_int(idle)), float(to_int(kernel) + to_int(user))

    def ram_used_mb(self) -> float:
        status = self._memstatus()
        status.dwLength = self._ctypes.sizeof(self._memstatus)
        if not self._kernel32.GlobalMemoryStatusEx(self._ctypes.byref(status)):
            raise OSError("GlobalMemoryStatusEx failed")
        return (status.ullTotalPhys - status.ullAvailPhys) / (1024 * 1024)


class SimulatedCollector(MetricsCollector):
    """Plausible values that drift smoothly (bounded random walk)."""

    name = "simulated"

    def __init__(self, seed: Optional[int] = None) -> None:
        self._rng = random.Random(seed)
        self._cpu = self._rng.uniform(10.0, 60.0)
        self._ram = self._rng.uniform(1024.0, 6144.0)

    def cpu_percent(self) -> float:
        self._cpu = min(99.0, max(1.0, self._cpu + self._rng.gauss(0.0, 6.0)))
        return self._cpu

    def ram_used_mb(self) -> float:
        self._ram = min(16384.0, max(256.0, self._ram + self._rng.gauss(0.0, 120.0)))
        return self._ram


def create_collector(simulate: bool = False, seed: Optional[int] = None) -> MetricsCollector:
    """Pick the best collector available on this machine."""
    if simulate:
        return SimulatedCollector(seed)
    candidates = [PsutilCollector]
    if sys.platform.startswith("linux") and os.path.exists("/proc/stat"):
        candidates.append(LinuxCollector)
    elif os.name == "nt":
        candidates.append(WindowsCollector)
    for factory in candidates:
        try:
            collector = factory()
            collector.sample()
            return collector
        except Exception:  # missing dependency or API not available
            continue
    return SimulatedCollector(seed)


# =============================================================================
# Transports
# =============================================================================


class ServerRejected(Exception):
    """The server answered ERROR: retrying is pointless."""


class TcpChannel:
    """One TCP connection; one request -> one response line."""

    transport = "TCP"

    def __init__(self, host: str, port: int, timeout: float, source_ip: Optional[str] = None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.reader = None
        try:
            if source_ip:
                self.sock.bind((source_ip, 0))
            self.sock.connect((host, port))
            self.reader = self.sock.makefile("rb")
        except OSError:
            self.sock.close()
            raise

    @property
    def local_address(self) -> Tuple[str, int]:
        return self.sock.getsockname()[:2]

    def request(self, line: str) -> str:
        self.sock.sendall((line + "\n").encode(ENCODING))
        raw = self.reader.readline(MAX_LINE_LENGTH)
        if not raw:
            raise EOFError("connection closed by the server")
        return raw.decode(ENCODING, errors="replace").strip()

    def close(self) -> None:
        if self.reader is not None:
            self.reader.close()  # otherwise the socket is not really released
        self.sock.close()


class UdpChannel:
    """A connected UDP socket; one datagram -> one response datagram.

    UDP gives no delivery guarantee: a request may time out because the
    datagram (or its answer) was lost. :meth:`request` raises
    ``socket.timeout`` in that case and lets the agent decide.
    """

    transport = "UDP"

    def __init__(self, host: str, port: int, timeout: float, source_ip: Optional[str] = None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        try:
            if source_ip:
                self.sock.bind((source_ip, 0))
            self.sock.connect((host, port))  # filters datagrams from other peers
        except OSError:
            self.sock.close()
            raise

    @property
    def local_address(self) -> Tuple[str, int]:
        return self.sock.getsockname()[:2]

    def request(self, line: str) -> str:
        self.sock.send((line + "\n").encode(ENCODING))
        data = self.sock.recv(65535)
        return data.decode(ENCODING, errors="replace").strip()

    def close(self) -> None:
        self.sock.close()


# =============================================================================
# Agent
# =============================================================================


@dataclass
class AgentConfig:
    agent_id: str
    hostname: str
    server_host: str = "127.0.0.1"
    server_port: int = 5555
    interval: float = 10.0
    #: "tcp" or "udp".
    transport: str = "tcp"
    #: Local source address (e.g. ``127.0.0.12`` to simulate another machine).
    source_ip: Optional[str] = None
    #: Reconnection attempts after a lost connection (0 = none).
    retries: int = 5
    #: Socket timeout (TCP) / reply timeout (UDP), in seconds.
    timeout: float = 10.0
    #: Number of REPORT to send before quitting (``None`` = forever).
    max_reports: Optional[int] = None


class MonitoringAgent:
    def __init__(self, config: AgentConfig, collector: Optional[MetricsCollector] = None):
        if config.transport not in ("tcp", "udp"):
            raise ValueError("transport must be 'tcp' or 'udp'")
        self.config = config
        self.collector = collector or create_collector()
        self._stop = threading.Event()
        self.reports_sent = 0
        self.reports_lost = 0

    def stop(self) -> None:
        self._stop.set()

    # ----------------------------------------------------------------- run

    def run(self) -> int:
        """Main loop. Returns a process exit code (0 = success)."""
        cfg = self.config
        log.info("Agent '%s' on '%s' | metrics: %s", cfg.agent_id, cfg.hostname, self.collector.name)
        log.info(
            "Server %s:%s over %s | interval T=%gs",
            cfg.server_host,
            cfg.server_port,
            cfg.transport.upper(),
            cfg.interval,
        )
        attempt = 0
        try:
            while not self._stop.is_set():
                sent_before = self.reports_sent
                try:
                    self._session()
                    return EXIT_OK
                except ServerRejected as exc:
                    log.error("Rejected by the server: %s", exc)
                    return EXIT_REJECTED
                except (OSError, EOFError) as exc:
                    if self.reports_sent > sent_before:
                        attempt = 0  # the session had worked: reset the counter
                    attempt += 1
                    if attempt > cfg.retries:
                        log.error("Server unreachable (%s). Giving up after %d attempt(s).", _describe(exc), attempt)
                        return EXIT_UNREACHABLE
                    delay = min(30.0, 2.0 ** (attempt - 1))
                    log.warning(
                        "Server unavailable (%s). Retry %d/%d in %gs...", _describe(exc), attempt, cfg.retries, delay
                    )
                    self._sleep(delay)
        except KeyboardInterrupt:
            log.info("Interrupted before connecting.")
        return EXIT_OK

    # ------------------------------------------------------------- session

    def _open_channel(self):
        cfg = self.config
        if cfg.transport == "udp":
            return UdpChannel(cfg.server_host, cfg.server_port, min(cfg.timeout, 2.0), cfg.source_ip)
        return TcpChannel(cfg.server_host, cfg.server_port, cfg.timeout, cfg.source_ip)

    def _session(self) -> None:
        cfg = self.config
        channel = self._open_channel()
        try:
            local = channel.local_address
            log.info("%s session opened from %s:%s", channel.transport, local[0], local[1])
            self._hello(channel)
            log.info("HELLO accepted.")
            try:
                lost_in_a_row = 0
                while not self._stop.is_set():
                    cpu, ram = self.collector.sample()
                    line = format_report(cfg.agent_id, int(time.time()), cpu, ram)
                    try:
                        self._expect_ok(channel.request(line))
                    except socket.timeout:
                        if channel.transport != "UDP":
                            raise
                        # UDP: the datagram or its answer was lost. Keep going.
                        self.reports_lost += 1
                        lost_in_a_row += 1
                        log.warning("REPORT cpu=%6.2f%% ram=%9.2f MB -> no reply (datagram lost?)", cpu, ram)
                        if lost_in_a_row >= 5:
                            raise OSError("no reply to the last 5 datagrams") from None
                    else:
                        lost_in_a_row = 0
                        self.reports_sent += 1
                        log.info("REPORT cpu=%6.2f%% ram=%9.2f MB -> OK", cpu, ram)
                    if cfg.max_reports is not None and self.reports_sent >= cfg.max_reports:
                        break
                    self._sleep(cfg.interval)
            except KeyboardInterrupt:
                log.info("Ctrl+C: disconnecting cleanly...")
            self._bye(channel)
        finally:
            channel.close()

    def _hello(self, channel) -> None:
        line = format_hello(self.config.agent_id, self.config.hostname)
        attempts = 3 if channel.transport == "UDP" else 1
        for attempt in range(1, attempts + 1):
            try:
                self._expect_ok(channel.request(line))
                return
            except socket.timeout:
                if attempt == attempts:
                    raise
                log.warning("HELLO: no reply, retrying (%d/%d)...", attempt, attempts - 1)

    def _bye(self, channel) -> None:
        try:
            self._expect_ok(channel.request(format_bye(self.config.agent_id)))
            log.info("BYE -> OK. Agent stopped cleanly.")
        except (OSError, EOFError, ServerRejected) as exc:
            log.warning("BYE not confirmed: %s", _describe(exc))

    @staticmethod
    def _expect_ok(response: str) -> None:
        if response != OK:
            raise ServerRejected(response)

    def _sleep(self, seconds: float) -> None:
        """Interruptible wait (Ctrl+C stays responsive, including on Windows)."""
        deadline = time.monotonic() + seconds
        while not self._stop.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            self._stop.wait(min(0.25, remaining))


def _describe(exc: BaseException) -> str:
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, ConnectionResetError):
        return "connection reset / port unreachable"
    if isinstance(exc, socket.timeout):
        return "timed out"
    return str(exc) or type(exc).__name__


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
    for stream in (sys.stdout, sys.stderr):
        try:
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
    """SIGTERM (systemd, docker stop, kill) -> same clean BYE as Ctrl+C."""

    def _raise(signum, frame):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, _raise)
    except (ValueError, OSError):
        pass


class _HelpFormatter(argparse.HelpFormatter):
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
    d = AgentConfig("", "")
    p = argparse.ArgumentParser(
        prog="client.py",
        description=(
            "Monitoring agent: sends CPU/RAM to the collector every T seconds. "
            "Without arguments in a terminal, the setup is asked interactively."
        ),
        formatter_class=_HelpFormatter,
    )
    p.add_argument("-i", "--id", dest="agent_id", help="agent identifier (default: agent-<short uuid>)")
    p.add_argument("-n", "--hostname", default=None, help="machine name (default: this host's name)")
    p.add_argument("-s", "--server", default=d.server_host, help="server address")
    p.add_argument("-p", "--port", type=int, default=d.server_port, help="server port")
    p.add_argument("-t", "--interval", type=_positive_float, default=d.interval, help="seconds between two REPORT")
    p.add_argument("--udp", action="store_true", help="use UDP instead of TCP")
    p.add_argument("--source-ip", default=None, help="local source address (e.g. 127.0.0.12 to act as another machine)")
    p.add_argument("--retries", type=int, default=d.retries, help="reconnection attempts after a connection loss")
    p.add_argument("--timeout", type=_positive_float, default=d.timeout, help="network timeout in seconds")
    p.add_argument("--count", type=int, default=None, help="quit cleanly after N reports")
    p.add_argument("--simulate", action="store_true", help="send simulated metrics")
    p.add_argument("--seed", type=int, default=None, help="seed for the simulated metrics")
    p.add_argument("--interactive", action="store_true", help="force the interactive setup")
    p.add_argument("-v", "--verbose", action="store_true", help="verbose logs")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _ask(prompt: str, default: str) -> str:
    answer = input(f"{prompt} [{default}]: ").strip()
    return answer or default


def _interactive(args: argparse.Namespace) -> None:
    print("=== Monitoring agent setup ===")
    args.agent_id = _ask("Agent identifier", args.agent_id or "agent1")
    args.hostname = _ask("Machine name", args.hostname or "PC-LAB")
    args.server = _ask("Server IP", args.server)
    args.port = int(_ask("Port", str(args.port)))
    args.interval = _positive_float(_ask("Interval T (s)", f"{args.interval:g}"))
    transport = _ask("Transport (tcp/udp)", "udp" if args.udp else "tcp").lower()
    if transport not in ("tcp", "udp"):
        raise ValueError("transport must be tcp or udp")
    args.udp = transport == "udp"
    print("\n--- Starting ---")


def main(argv: Optional[List[str]] = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    args = build_parser().parse_args(raw)
    if args.interactive or (not raw and sys.stdin.isatty()):
        try:
            _interactive(args)
        except (KeyboardInterrupt, EOFError):
            print()
            return EXIT_OK
        except (ValueError, argparse.ArgumentTypeError) as exc:
            print(f"Invalid value: {exc}", file=sys.stderr)
            return EXIT_REJECTED
    setup_logging("AGENT", args.verbose)
    install_sigterm_handler()

    config = AgentConfig(
        agent_id=sanitize_token(args.agent_id or f"agent-{uuid.uuid4().hex[:8]}"),
        hostname=sanitize_token(args.hostname or socket.gethostname(), "host"),
        server_host=args.server,
        server_port=args.port,
        interval=args.interval,
        transport="udp" if args.udp else "tcp",
        source_ip=args.source_ip,
        retries=args.retries,
        timeout=args.timeout,
        max_reports=args.count,
    )
    collector = create_collector(simulate=args.simulate, seed=args.seed)
    return MonitoringAgent(config, collector).run()


if __name__ == "__main__":
    sys.exit(main())
