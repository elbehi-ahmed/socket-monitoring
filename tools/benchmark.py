#!/usr/bin/env python3
"""TCP vs UDP comparison (the "UDP mode" extension of the specification).

Starts an in-process server (rate limiting relaxed) and measures, for each
transport, the request/response round-trip time of N sequential REPORT
messages, the throughput, and how many replies never came back.

    python tools/benchmark.py                 # 2000 reports per transport
    python tools/benchmark.py -n 10000
"""

from __future__ import annotations

import argparse
import logging
import socket
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from server import MonitoringServer, ServerConfig  # noqa: E402


def run_tcp(address, n: int):
    connect_start = time.perf_counter()  # includes the TCP three-way handshake
    sock = socket.create_connection(address, timeout=2)
    reader = sock.makefile("rb")
    sock.sendall(b"HELLO bench-tcp bench\n")
    reader.readline()
    setup = time.perf_counter() - connect_start
    rtts, lost = [], 0
    start = time.perf_counter()
    for _ in range(n):
        t0 = time.perf_counter()
        sock.sendall(f"REPORT bench-tcp {int(time.time())} 12.5 1024\n".encode())
        if reader.readline().strip() == b"OK":
            rtts.append(time.perf_counter() - t0)
        else:
            lost += 1
    elapsed = time.perf_counter() - start
    sock.sendall(b"BYE bench-tcp\n")
    reader.readline()
    reader.close()
    sock.close()
    return rtts, lost, elapsed, setup


def run_udp(address, n: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.5)
    connect_start = time.perf_counter()
    sock.connect(address)  # UDP: no handshake, only sets the default peer
    sock.send(b"HELLO bench-udp bench\n")
    sock.recv(2048)
    setup = time.perf_counter() - connect_start
    rtts, lost = [], 0
    start = time.perf_counter()
    for _ in range(n):
        t0 = time.perf_counter()
        sock.send(f"REPORT bench-udp {int(time.time())} 12.5 1024\n".encode())
        try:
            if sock.recv(2048).strip() == b"OK":
                rtts.append(time.perf_counter() - t0)
            else:
                lost += 1
        except socket.timeout:
            lost += 1
    elapsed = time.perf_counter() - start
    sock.send(b"BYE bench-udp\n")
    sock.close()
    return rtts, lost, elapsed, setup


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-n", type=int, default=2000, help="REPORT messages per transport")
    args = p.parse_args()

    logging.basicConfig(level=logging.CRITICAL)
    config = ServerConfig(
        host="127.0.0.1", port=0, udp=True, udp_port=0, interval=3600, rate_limit=10**9, rate_window=1
    )
    with MonitoringServer(config) as server:
        results = {
            "TCP": run_tcp(server.address, args.n),
            "UDP": run_udp(server.udp_address, args.n),
        }

    print(f"{args.n} sequential REPORT per transport, loopback, Python {sys.version.split()[0]}\n")
    print(f"{'':4} {'setup':>9} {'median RTT':>11} {'p95 RTT':>9} {'throughput':>12} {'lost':>6}")
    for name, (rtts, lost, elapsed, setup) in results.items():
        rtts_us = sorted(r * 1e6 for r in rtts)
        median = statistics.median(rtts_us)
        p95 = rtts_us[int(len(rtts_us) * 0.95) - 1]
        print(f"{name:4} {setup * 1e6:7.0f}µs {median:9.0f}µs {p95:7.0f}µs {args.n / elapsed:8.0f} msg/s {lost:6d}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
