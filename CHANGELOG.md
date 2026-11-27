# Changelog

## 2.0.0 — 2026-11-26

Full rewrite. The protocol (`HELLO` / `REPORT` / `BYE` → `OK` / `ERROR`) is unchanged; `python client.py` is still the agent and the server is now `python server.py` (formerly `serveur.py`). The code, messages and documentation are now in English.

### Fixes

- The default agent (`interval = 1`) exceeded the server rate limit (5 messages / 10 s) and got banned. Default interval: 10 s, configurable.
- Rate limiting counted `recv()` calls instead of messages: several messages sent in one TCP segment bypassed it.
- The ban happened on the 4th strike instead of the announced 3rd. The timestamp tolerance was 10 s instead of the documented ±12 s.
- Any connection could send `REPORT` or `BYE` for another `agent_id` (impersonation, forced disconnection).
- An agent that had only sent `HELLO` was counted in the averages (CPU 0 %, RAM 0 MB).
- `ram_mb = inf` and `nan` values were accepted.
- No line length limit: a client could exhaust the server memory by never sending `\n`.
- A UTF-8 character split across two TCP segments caused a decoding error.
- The agent registry was modified under the wrong lock on disconnection.
- A connection opened without `HELLO` held its IP slot forever.
- The `ERROR` reply could be lost (RST) when the client still had data in flight.
- The README described options (IP, port, interval) that the client never asked for.

### New

- `server.py` and `client.py` are each a single self-contained file (standard library only).
- **UDP mode** (`--udp`, `--udp-port`): TCP and UDP agents share the registry, statistics, rate limits and bans. The agent gets `--udp`.
- **Web dashboard** (`--web-port`, `--web-host`): live page, CPU / RAM history, agents, bans, security events, JSON API `/api/stats` and `/healthz`.
- Command-line options for every parameter. The interactive agent setup is kept.
- Real metrics without any dependency (`/proc` on Linux, Win32 API on Windows), `psutil` optional.
- CSV export, UUID agent id by default, CPU alert, source address (`--source-ip`).
- Automatic agent reconnection with exponential back-off; SIGTERM handled like Ctrl+C.
- Per-agent statistics table (with transport), coloured logs.
- `tools/attack_sim.py`: flood (TCP and UDP), malformed, spoof and silent scenarios.
- `tools/benchmark.py`: TCP vs UDP comparison (setup time, RTT, throughput, losses).
- `tools/make_demo.py`: demo video and dashboard screenshot generated from a real session.
- 68 automated tests, GitHub Actions CI (Linux + Windows, Python 3.9 to 3.13), `ruff`, `pyproject.toml`.
- Submitted documents moved to `docs/` (they stay in French).

## 1.0.0

Initial version of the mini-project.
