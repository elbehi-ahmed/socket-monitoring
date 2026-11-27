#!/usr/bin/env python3
"""Attack simulation (an extension suggested by the specification).

Run it ONLY against your own test server.

Scenarios:

* ``flood``     : bursts of REPORT to trigger the rate limit, then reconnects
                  until the IP gets banned (``--udp`` to flood over UDP);
* ``malformed`` : a series of malformed messages;
* ``spoof``     : tries to send a REPORT on behalf of another agent;
* ``silent``    : says HELLO, then goes silent (3 × T inactivity detection).

Example::

    python tools/attack_sim.py flood --source-ip 127.0.0.66
"""

from __future__ import annotations

import argparse
import socket
import sys
import time

MALFORMED = [
    "HELLO",
    "REPORT {id} not-a-timestamp 10 10",
    "REPORT {id} {ts} 150 2048",
    "REPORT {id} {ts} 25 -1",
    "DROP TABLE agents",
]


def say(text: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] [ATTACK] {text}", flush=True)


class Line:
    """A TCP connection used line by line."""

    def __init__(self, host: str, port: int, source_ip: str | None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(3)
        if source_ip:
            self.sock.bind((source_ip, 0))
        self.sock.connect((host, port))
        self.reader = self.sock.makefile("rb")

    def send(self, line: str, wait: bool = True) -> str:
        self.sock.sendall((line + "\n").encode())
        return self.read() if wait else ""

    def read(self) -> str:
        raw = self.reader.readline()
        return raw.decode(errors="replace").strip() if raw else "<connection closed>"

    def close(self) -> None:
        self.reader.close()
        self.sock.close()


def flood_tcp(args) -> None:
    for round_ in range(1, args.rounds + 1):
        try:
            line = Line(args.host, args.port, args.source_ip)
        except OSError as exc:
            say(f"Connection #{round_} impossible: {exc}")
            return
        try:
            first = line.send(f"HELLO {args.agent_id}-{round_} attacker")
            if not first.startswith("OK"):
                say(f"Connection #{round_} refused: {first}")
                return
            say(f"Connection #{round_}: sending {args.count} REPORT in a burst...")
            ts = int(time.time())
            for _ in range(args.count):
                line.send(f"REPORT {args.agent_id}-{round_} {ts} 99.9 9999", wait=False)
            answers = []
            while True:
                answer = line.read()
                answers.append(answer)
                if not answer.startswith("OK"):
                    break
            say(f"  {len(answers) - 1} REPORT accepted, then: {answers[-1]}")
        except OSError as exc:
            say(f"  connection dropped: {exc}")
        finally:
            line.close()
        time.sleep(args.pause)


def flood_udp(args) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1)
    if args.source_ip:
        sock.bind((args.source_ip, 0))
    sock.connect((args.host, args.port))
    for round_ in range(1, args.rounds + 1):
        agent = f"{args.agent_id}-{round_}"
        say(f"UDP round #{round_}: HELLO + {args.count} REPORT datagrams...")
        ts = int(time.time())
        sock.send(f"HELLO {agent} attacker\n".encode())
        for _ in range(args.count):
            sock.send(f"REPORT {agent} {ts} 99.9 9999\n".encode())
        answers = []
        try:
            while True:
                answers.append(sock.recv(65535).decode(errors="replace").strip())
        except (socket.timeout, ConnectionResetError):
            pass
        ok = sum(a == "OK" for a in answers)
        errors = [a for a in answers if a != "OK"]
        say(f"  {ok} OK, {len(errors)} ERROR{': ' + errors[-1] if errors else ''}")
        if any("banned" in e for e in errors) and ok == 0:
            return
        time.sleep(args.pause)
    sock.close()


def malformed(args) -> None:
    for n, template in enumerate(MALFORMED, 1):
        probe_id = f"{args.agent_id}-{n}"
        message = template.format(ts=int(time.time()), id=probe_id)
        try:
            line = Line(args.host, args.port, args.source_ip)
            if template.startswith("REPORT"):
                hello = line.send(f"HELLO {probe_id} attacker")
                if not hello.startswith("OK"):
                    say(f"< {hello}")
                    line.close()
                    time.sleep(args.pause)
                    continue
            say(f"> {message}")
            say(f"< {line.send(message)}")
            line.close()
        except OSError as exc:
            say(f"  connection impossible: {exc}")
        time.sleep(args.pause)


def silent(args) -> None:
    """HELLO, then nothing: the server must drop us after 3 × T seconds."""
    line = Line(args.host, args.port, args.source_ip)
    say(f"> HELLO {args.agent_id} sensor")
    say(f"< {line.send(f'HELLO {args.agent_id} sensor')}")
    say("  ... no REPORT sent anymore")
    start = time.monotonic()
    line.sock.settimeout(None)
    try:
        line.read()
    except OSError:
        pass
    say(f"  connection closed by the server after {time.monotonic() - start:.0f}s of inactivity")
    line.close()


def spoof(args) -> None:
    line = Line(args.host, args.port, args.source_ip)
    say(f"< {line.send('HELLO intruder attacker')}")
    message = f"REPORT {args.victim} {int(time.time())} 0 0"
    say(f"> {message}")
    say(f"< {line.send(message)}")
    line.close()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("scenario", choices=["flood", "malformed", "spoof", "silent"])
    p.add_argument("-s", "--host", default="127.0.0.1")
    p.add_argument("-p", "--port", type=int, default=5555)
    p.add_argument("--udp", action="store_true", help="flood over UDP instead of TCP")
    p.add_argument("--source-ip", default=None, help="source address (e.g. 127.0.0.66)")
    p.add_argument("--count", type=int, default=20, help="REPORT per burst (flood)")
    p.add_argument("--rounds", type=int, default=5, help="max reconnections (flood)")
    p.add_argument("--pause", type=float, default=0.5, help="pause between attempts (s)")
    p.add_argument("--agent-id", default="bot")
    p.add_argument("--victim", default="agent1", help="impersonated agent (spoof)")
    args = p.parse_args()
    if args.scenario == "flood":
        (flood_udp if args.udp else flood_tcp)(args)
    else:
        {"malformed": malformed, "spoof": spoof, "silent": silent}[args.scenario](args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
