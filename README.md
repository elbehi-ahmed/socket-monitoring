<div align="center">

# Client–Server Network Monitoring

**Centralised CPU / RAM monitoring over TCP and UDP sockets, written in Python with the standard library only**

[![CI](https://github.com/elbehi-ahmed/Monitoring-R-seau-Client-Serveur-avec-Sockets/actions/workflows/ci.yml/badge.svg)](https://github.com/elbehi-ahmed/Monitoring-R-seau-Client-Serveur-avec-Sockets/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![Tests](https://img.shields.io/badge/tests-68%20passing-success)
[![MIT License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Networking mini-project, RT2

![Demo](docs/demo.gif)

🎬 [Full HD video (MP4)](docs/demo.mp4). It is a **real** recording: one server, three agents (TCP and UDP), the test scenarios and the attack scenarios.

</div>

---

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Protocol](#protocol)
- [UDP mode](#udp-mode)
- [Web dashboard](#web-dashboard)
- [Security and robustness](#security-and-robustness)
- [Command-line options](#command-line-options)
- [Tests](#tests)
- [Tools](#tools)
- [Project structure](#project-structure)
- [Design choices](#design-choices)
- [Documents](#documents)
- [Authors and license](#authors-and-license)

## Features

| | |
|---|---|
| **Multi-client server** | One thread per TCP connection. A faulty client can never stop the server. |
| **Global statistics** | Every *T* seconds: active agents, average CPU, average RAM and a per-agent table. |
| **Inactivity detection** | An agent with no `REPORT` for 3 × *T* is removed and its connection closed. |
| **UDP mode** | `--udp` accepts agents over UDP as well (one datagram = one message), alongside TCP. |
| **Web dashboard** | `--web-port 8080` serves a live page and a JSON API (`/api/stats`, `/healthz`). |
| **Real metrics, no dependency** | `psutil` if installed, otherwise `/proc` (Linux) or the Win32 API through `ctypes` (Windows). |
| **Abuse protection** | Rate limiting, one session per IP, strikes, temporary bans, anti-spoofing. |
| **Resilient agent** | Automatic reconnection with exponential back-off, clean `BYE` on Ctrl+C / SIGTERM. |
| **Extensions** | CSV export, UUID agent id by default, CPU alert, attack simulator, TCP vs UDP benchmark. |
| **Quality** | 68 automated tests (unittest), CI on Linux and Windows, `ruff` lint and format. |

## Quick start

Requirement: **Python 3.9+**. Nothing to install.

```bash
git clone https://github.com/elbehi-ahmed/Monitoring-R-seau-Client-Serveur-avec-Sockets.git
cd Monitoring-R-seau-Client-Serveur-avec-Sockets

# Terminal 1: the collector (TCP 5555, plus UDP 5555 and the dashboard on http://127.0.0.1:8080)
python server.py --udp --web-port 8080

# Terminal 2: an agent (interactive setup, as in the original version)
python client.py
```

Non-interactive mode:

```bash
python client.py --id agent1 --hostname PC-LAB --server 192.168.1.10 --interval 10
python client.py --id agent2 --udp --simulate          # over UDP, simulated metrics
```

**Several agents on one machine.** The server accepts one session per IP. To simulate several machines locally (Linux and Windows), give each agent its own loopback address:

```bash
python client.py --id agent1 --source-ip 127.0.0.11
python client.py --id agent2 --source-ip 127.0.0.12 --simulate
python client.py --id agent3 --source-ip 127.0.0.13 --simulate --udp
```

You can also lift the limit with `python server.py --max-conn-per-ip 0`.

Sample server output:

```text
[13:40:22] [SERVER] ========================================================================
[13:40:22] [SERVER]  GLOBAL STATISTICS   active agents: 3   avg CPU:  41.15%  avg RAM:   7252.42 MB
[13:40:22] [SERVER] ------------------------------------------------------------------------
[13:40:22] [SERVER]  AGENT        HOST         PROTO   CPU %     RAM MB REPORTS   SEEN
[13:40:22] [SERVER]  agent1       PC-LAB-1     TCP     34.60   12204.18       3     1s
[13:40:22] [SERVER]  agent2       PC-LAB-2     TCP     62.69    5636.03       3     1s
[13:40:22] [SERVER]  agent3       SRV-WEB      UDP     26.15    3917.06       3     1s
[13:40:22] [SERVER] ========================================================================
```

## Architecture

```mermaid
flowchart LR
    subgraph Agents
        A1["client.py<br/>agent1 (TCP)"]
        A2["client.py<br/>agent2 (TCP)"]
        A3["client.py<br/>agent3 (UDP)"]
    end
    subgraph Server["server.py: MonitoringServer"]
        ACC["accept() thread"]
        H1["client thread 1"]
        H2["client thread 2"]
        UDP["UDP thread<br/>one session per address"]
        REG[("Agent registry<br/>(lock)")]
        SEC[("SecurityManager<br/>IP · strikes · bans")]
        STA["Statistics thread<br/>every T s"]
        WEB["HTTP thread<br/>dashboard + /api/stats"]
    end
    A1 -- TCP --> ACC
    A2 -- TCP --> ACC
    A3 -- UDP --> UDP
    ACC --> H1 & H2
    H1 & H2 & UDP <--> REG
    H1 & H2 & UDP <--> SEC
    STA --> REG
    STA --> OUT["Console + CSV"]
    WEB --> REG
    WEB --> BR["Browser"]
```

- **`accept` thread**: accept loop (0.5 s timeout so Ctrl+C stays responsive on Windows) that starts one thread per client.
- **Client thread**: splits the TCP byte stream into lines, applies rate limiting, validates each message and answers `OK` / `ERROR`.
- **UDP thread**: one socket for every UDP agent. Each datagram is one message; sessions are keyed by the sender address `(ip, port)`.
- **Statistics thread**: every *T* seconds it removes inactive agents, computes the averages, prints the table and writes the CSV row.
- **HTTP thread** (optional): `ThreadingHTTPServer` that serves the dashboard and a JSON snapshot of the server state.
- Shared state (registry, security) is protected by `threading.Lock`.

## Protocol

Text protocol: one command per UTF-8 line terminated by `\n` (TCP) or one command per datagram (UDP), fields separated by spaces.

| Direction | Message | Constraints |
|---|---|---|
| Client → Server | `HELLO <agent_id> <hostname>` | ids of 1 to 64 characters, no whitespace |
| Client → Server | `REPORT <agent_id> <timestamp> <cpu_pct> <ram_mb>` | integer Unix timestamp (±12 s), `0 ≤ cpu ≤ 100`, `ram ≥ 0` |
| Client → Server | `BYE <agent_id>` | |
| Server → Client | `OK` or `ERROR <reason>` | the reason is explicit |

```mermaid
sequenceDiagram
    participant A as Agent
    participant S as Server
    A->>S: HELLO agent1 PC-LAB
    S-->>A: OK
    loop every T seconds
        A->>S: REPORT agent1 1700000000 25.5 2048
        S-->>A: OK
    end
    A->>S: BYE agent1
    S-->>A: OK
    Note over S: connection closed, agent removed
```

Error examples:

```text
HELLO                          → ERROR invalid format, expected: HELLO <agent_id> <hostname>
REPORT agent1 abc 10 10        → ERROR timestamp must be an integer (Unix epoch)
REPORT agent1 <ts> 150 2048    → ERROR cpu_pct must be between 0 and 100
REPORT agent2 <ts> 10 10       → ERROR agent_id 'agent2' does not belong to this session
```

An agent is **active** once it has sent at least one `REPORT` within the 3 × *T* window. An agent that has only sent `HELLO` is shown as *pending* and is not counted in the averages.

## UDP mode

`python server.py --udp` also listens on UDP (same port number as TCP by default, or `--udp-port`). TCP and UDP agents share the same registry, statistics, rate limits and bans. The agent switches transport with `python client.py --udp`.

What changes compared to TCP:

- **No connection.** A session is created by the first datagram from an `(ip, port)` and identified by that address. It ends on `BYE`, after an `ERROR`, or after 3 × *T* without any datagram.
- **No delivery guarantee.** The agent waits for each reply with a timeout. A `HELLO` is sent up to 3 times if no reply comes back (the server treats a repeated `HELLO` as idempotent). A lost `REPORT` is skipped, and the next one goes out on schedule.
- **No framing needed.** One datagram is one message, so there is no line buffer. A datagram that contains several lines is rejected.
- **Weaker identity.** A UDP source address can be forged, so the per-IP limit and bans are weaker than on TCP, where the three-way handshake proves the address.

**TCP vs UDP benchmark** (`python tools/benchmark.py -n 5000`): 5000 sequential `REPORT` messages per transport, each waiting for its `OK`, on the loopback interface (Windows 11, Python 3.14):

| | setup (connect + `HELLO`) | median RTT | p95 RTT | throughput | lost |
|---|---:|---:|---:|---:|---:|
| TCP | 15.0 ms | 52 µs | 101 µs | 16 418 msg/s | 0 |
| UDP | 0.3 ms | 47 µs | 78 µs | 18 904 msg/s | 0 |

Across three runs, TCP setup ranged from 5 to 27 ms while UDP stayed around 0.3 ms. Median RTTs were 35–63 µs (TCP) and 38–47 µs (UDP). In short, on a local link the cost per message is about the same. UDP wins on setup cost and keeps no connection state on the server; TCP gives ordered, reliable delivery and a verified peer address. No datagram was lost on loopback, but a real network will drop some, and the agent tolerates that.

## Web dashboard

`python server.py --web-port 8080` then open <http://127.0.0.1:8080>. The page refreshes every two seconds. It shows the global statistics, average CPU and RAM history charts, the agent table (with transport), active bans and the latest security events.

![Web dashboard](docs/dashboard.png)

| Endpoint | Content |
|---|---|
| `/` | dashboard (HTML/JS embedded in `server.py`, no external resource) |
| `/api/stats` | JSON snapshot: config, averages, agents, bans, history, events, counters |
| `/healthz` | `ok` (for a supervisor or a load balancer) |

The dashboard listens on `127.0.0.1` by default. Use `--web-host 0.0.0.0` only on a trusted network, because it has no authentication.

## Security and robustness

| Rule | Default | Option |
|---|---|---|
| Simultaneous sessions per IP | 1 | `--max-conn-per-ip` (0 = unlimited) |
| Rate limiting (per TCP connection / UDP address) | 5 messages / 10 s | `--rate-limit`, `--rate-window` |
| IP ban | 60 s after 3 strikes | `--max-violations`, `--ban-duration` |
| Timestamp tolerance | ±12 s | `--tolerance` |
| Inactivity | 3 × *T* | `-t / --interval` |
| Maximum line length | 1024 bytes | — |

- Every `ERROR` reply counts as a **strike** for the IP, and the session is closed.
- A session can only send `REPORT` / `BYE` for the `agent_id` it registered, so it cannot impersonate or disconnect another agent.
- `nan` / `inf` values, invalid UTF-8 and lines without an end are rejected.
- TCP connections are closed without a RST, so the client always receives the last `ERROR`.

## Command-line options

<details>
<summary><code>python server.py --help</code></summary>

| Option | Default | Description |
|---|---|---|
| `--host` | `0.0.0.0` | listening address |
| `-p, --port` | `5555` | TCP port |
| `-t, --interval` | `10` | statistics period *T* (s); inactivity = 3 × *T* |
| `--udp` | — | also accept agents over UDP |
| `--udp-port` | TCP port | UDP port (implies `--udp`) |
| `--web-port` / `--web-host` | — / `127.0.0.1` | serve the web dashboard |
| `--tolerance` | `12` | accepted timestamp drift (s) |
| `--rate-limit` / `--rate-window` | `5` / `10` | max messages per window |
| `--max-violations` / `--ban-duration` | `3` / `60` | strikes before a ban, ban duration (s) |
| `--max-conn-per-ip` | `1` | sessions per IP (0 = unlimited) |
| `--cpu-alert` | `95` | CPU alert threshold (%) |
| `--csv FILE` | — | append the statistics to a CSV file |
| `-v, --verbose` | — | log every REPORT |

</details>

<details>
<summary><code>python client.py --help</code></summary>

| Option | Default | Description |
|---|---|---|
| `-i, --id` | `agent-<uuid>` | agent identifier |
| `-n, --hostname` | machine name | name shown by the server |
| `-s, --server` / `-p, --port` | `127.0.0.1` / `5555` | collector address |
| `-t, --interval` | `10` | seconds between two REPORT |
| `--udp` | — | use UDP instead of TCP |
| `--source-ip` | — | local source address (e.g. `127.0.0.12`) |
| `--retries` | `5` | reconnection attempts after a connection loss |
| `--timeout` | `10` | network timeout (s) |
| `--count N` | — | quit cleanly after N reports |
| `--simulate` / `--seed` | — | simulated (reproducible) metrics |
| `--interactive` | — | force the interactive setup |

Without arguments and in a terminal, the agent asks the setup questions, as in the original version.

</details>

## Tests

```bash
python -m unittest discover -s tests -v     # no dependency
# or: pytest
```

The integration tests start a real server on an ephemeral port and drive it through sockets. They cover the mandatory tests of the specification and those of the [test report](docs/rapport_tests.docx):

| Specification / test report | Automated test |
|---|---|
| T01: single client | `test_T01_single_client_lifecycle` |
| T02: abrupt client shutdown | `test_T02_abrupt_disconnection_removes_the_agent` |
| T03: malformed message | `test_T03_malformed_message_gets_an_error_and_the_server_survives` + parsing cases in `test_protocol.py` |
| T04: several clients + averages | `test_T04_multiple_clients_and_correct_averages`, `test_concurrent_clients` (20 agents) |
| T05: inactivity 3 × T | `test_T05_silent_agent_is_removed_after_3T` (TCP), `test_silent_udp_agent_is_removed_after_3T` (UDP) |
| T06: one connection per IP | `test_T06_second_connection_from_the_same_ip_is_refused` |
| T07: rate limiting | `test_T07_sixth_message_in_the_window_is_rejected`, `test_burst_in_a_single_segment_is_counted_per_message` |
| UDP mode | `test_udp.py`: life cycle, TCP + UDP shared statistics, retransmitted HELLO, one message per datagram, rate limit, bans |
| Dashboard | `test_dashboard.py`: page, `/api/stats` content, `/healthz`, 404 |
| Other extensions | bans, spoofing, timestamps, UTF-8, long lines, CSV, agent reconnection… |

| File | Scope |
|---|---|
| `test_protocol.py` | message parsing and formatting, no I/O |
| `test_security.py` | `RateLimiter`, `SecurityManager` |
| `test_server.py` | TCP server end to end |
| `test_udp.py` | UDP server end to end |
| `test_agent.py` | `MonitoringAgent` (TCP and UDP), metric collectors |
| `test_dashboard.py` | HTTP dashboard and JSON API |

## Tools

**Attack simulation**: `tools/attack_sim.py` (the "attack simulation" extension of the specification). Run it **only against your own test server**:

```bash
python tools/attack_sim.py flood     --source-ip 127.0.0.77         # REPORT bursts → rate limit → ban
python tools/attack_sim.py flood     --source-ip 127.0.0.78 --udp   # same over UDP
python tools/attack_sim.py malformed --source-ip 127.0.0.66         # invalid messages → ERROR + strikes
python tools/attack_sim.py spoof     --source-ip 127.0.0.88         # REPORT on behalf of another agent
python tools/attack_sim.py silent    --source-ip 127.0.0.99         # HELLO then silence → removed after 3×T
```

**Benchmark**: `python tools/benchmark.py [-n N]` compares TCP and UDP (see [UDP mode](#udp-mode)).

**Demo video**: `tools/make_demo.py` really starts the server, the agents and the attack scenarios, timestamps every output line, takes a screenshot of the live dashboard with a headless browser (Edge or Chrome), then replays the session in real time as a multi-pane terminal:

```bash
pip install pillow imageio-ffmpeg
python tools/make_demo.py      # → docs/demo.mp4, demo.gif, screenshot.png, dashboard.png
```

## Project structure

```text
.
├── server.py               # collector: protocol, security, TCP/UDP server, statistics, dashboard, CLI
├── client.py               # agent: metrics, TCP/UDP channels, reconnection, BYE, CLI
├── tests/                  # 68 unittest tests (protocol, security, TCP, UDP, agent, dashboard)
├── tools/
│   ├── attack_sim.py       # attack simulator (TCP and UDP)
│   ├── benchmark.py        # TCP vs UDP comparison
│   └── make_demo.py        # records a real session and renders the video
├── docs/                   # specification, reports (French), demo video and screenshots
├── .github/workflows/ci.yml
└── pyproject.toml
```

Each program is a single self-contained file, so a machine to monitor only needs `client.py`.

## Design choices

- **Standard library only** (`socket`, `threading`, `http.server`, `dataclasses`, `argparse`, `csv`, `ctypes`), as the specification requires. `psutil` stays optional.
- **One thread per TCP client**: a simple model that follows the specification and fits a few dozen agents. UDP needs only one thread for all agents.
- **Pure protocol functions** (`parse_message`, `format_message`) with no socket or clock, so they can be unit tested.
- **Byte-buffer reading**: messages split across TCP segments, or packed into a single one, are reassembled correctly, and the rate limit counts messages, not `recv()` calls.
- **Monotonic clock** for inactivity and bans; the wall clock is used only to validate timestamps.
- **Clean shutdown**: a shared `Event`, `shutdown()` on sockets to wake up blocking `recv()` calls, and SIGTERM handled like Ctrl+C.

## Documents

The submitted reports are in French and are kept as they were handed in:

- [Mini-project specification](docs/Miniprojet.docx)
- [Report](docs/rapport.docx)
- [Test report](docs/rapport_tests.docx)
- [Changelog](CHANGELOG.md)

## Authors and license

Ahmed ElBehi · Marwan Meskine · Rayen Bchir, Group 1 RT2, academic year 2025/2026.

Released under the [MIT](LICENSE) license.
