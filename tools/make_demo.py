#!/usr/bin/env python3
"""Builds the demo video (``docs/demo.mp4``, ``docs/demo.gif``).

1. **record**: really starts the server, three agents (TCP and UDP) and the
   ``attack_sim.py`` scenarios as subprocesses, timestamps every output line
   and grabs a screenshot of the live web dashboard with a headless browser;
2. **render**: replays that recording in real time as a multi-pane terminal,
   frame by frame (Pillow), encoded with ffmpeg.

Nothing on screen is faked: every line comes from a real process.

Development-only dependencies: ``pip install pillow imageio-ffmpeg``

    python tools/make_demo.py               # record, then render
    python tools/make_demo.py --render-only # re-render the last recording
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
RECORDING = DOCS / "demo_recording.json"
DASHBOARD_PNG = DOCS / "dashboard.png"
PORT = 5555
WEB_PORT = 8080
PY = sys.executable

BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]

# --------------------------------------------------------------------------
# 1. Recording
# --------------------------------------------------------------------------


class Recorder:
    def __init__(self, workdir: Path):
        self.workdir = workdir
        self.t0 = time.monotonic()
        self.events: List[dict] = []
        self.lock = threading.Lock()
        self.procs: Dict[str, subprocess.Popen] = {}
        self.readers: List[threading.Thread] = []

    def now(self) -> float:
        return round(time.monotonic() - self.t0, 3)

    def emit(self, kind: str, **data) -> None:
        with self.lock:
            self.events.append({"t": self.now(), "kind": kind, **data})

    def caption(self, text: str) -> None:
        self.emit("caption", text=text)

    def line(self, pane: str, text: str) -> None:
        self.emit("line", pane=pane, text=text)

    def run(self, pane: str, shown: str, argv: List[str], name: Optional[str] = None) -> None:
        """Show the command (typing effect), then start the process."""
        self.line(pane, f"$ {shown}")
        time.sleep(0.25 + 0.022 * len(shown))
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1", NO_COLOR="1")
        proc = subprocess.Popen(
            [PY, "-u", *argv],
            cwd=self.workdir,
            env=env,
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=1,
        )
        self.procs[name or pane] = proc
        self.emit("status", pane=pane, status="running")

        def pump() -> None:
            for raw in proc.stdout:
                self.line(pane, raw.rstrip("\n"))
            code = proc.wait()
            if getattr(proc, "_killed", False) or pane == "attack":
                return
            self.emit("status", pane=pane, status="exited" if code == 0 else "error")

        thread = threading.Thread(target=pump, daemon=True)
        thread.start()
        self.readers.append(thread)

    def kill(self, name: str, pane: str) -> None:
        proc = self.procs[name]
        proc._killed = True  # type: ignore[attr-defined]
        proc.kill()  # TerminateProcess / SIGKILL: no BYE possible
        self.line(pane, "[process killed abruptly, no BYE sent]")
        self.emit("status", pane=pane, status="killed")

    def stop_all(self) -> None:
        for proc in self.procs.values():
            if proc.poll() is None:
                proc._killed = True  # type: ignore[attr-defined]
                proc.kill()
        for thread in self.readers:
            thread.join(timeout=2)


def run_tests() -> dict:
    proc = subprocess.run(
        [PY, "-m", "unittest", "discover", "-s", "tests"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    out = proc.stdout + proc.stderr
    ran = re.search(r"Ran (\d+) tests? in ([\d.]+)s", out)
    return {
        "ok": proc.returncode == 0,
        "count": int(ran.group(1)) if ran else 0,
        "seconds": float(ran.group(2)) if ran else 0.0,
    }


def screenshot_dashboard(url: str, out: Path) -> bool:
    browser = next((b for b in BROWSERS if Path(b).exists()), None)
    if browser is None:
        print("  no Chromium-based browser found: dashboard screenshot skipped", flush=True)
        return False
    # Not TemporaryDirectory: the browser's helper processes may still hold
    # files in the profile for a moment after exiting (WinError 145 on cleanup).
    profile = tempfile.mkdtemp(prefix="monitoring-browser-")
    try:
        subprocess.run(
            [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--hide-scrollbars",
                "--force-dark-mode",
                f"--user-data-dir={profile}",
                "--window-size=1440,1000",
                "--virtual-time-budget=4000",
                f"--screenshot={out}",
                url,
            ],
            capture_output=True,
            timeout=60,
        )
    finally:
        shutil.rmtree(profile, ignore_errors=True)
    return out.exists()


def _port_is_free(port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) != 0


def record() -> dict:
    if not _port_is_free(PORT) or not _port_is_free(WEB_PORT):
        sys.exit(f"Port {PORT} or {WEB_PORT} is already in use: stop the running server first.")

    print("Running the test suite...", flush=True)
    tests = run_tests()
    print(f"  {tests}", flush=True)

    workdir = Path(tempfile.mkdtemp(prefix="monitoring-demo-"))
    rec = Recorder(workdir)
    srv, cli, atk = str(ROOT / "server.py"), str(ROOT / "client.py"), str(ROOT / "tools" / "attack_sim.py")
    if DASHBOARD_PNG.exists():
        DASHBOARD_PNG.unlink()

    def at(t: float) -> None:
        delay = t - (time.monotonic() - rec.t0)
        if delay > 0:
            time.sleep(delay)

    print("Recording the demo (~56 s)...", flush=True)
    try:
        rec.caption("Starting the collector: TCP + UDP on port 5555, dashboard on 8080, T = 5 s")
        rec.run(
            "server",
            f"python server.py -t 5 --udp --web-port {WEB_PORT} --csv stats.csv",
            [srv, "-t", "5", "--udp", "--web-port", str(WEB_PORT), "--csv", "stats.csv"],
        )

        at(2.5)
        rec.caption("Several agents connect at once, one IP per machine, over TCP and UDP")
        rec.run(
            "agent1",
            "python client.py -i agent1 -n PC-LAB-1 -t 3 --source-ip 127.0.0.11",
            [cli, "-i", "agent1", "-n", "PC-LAB-1", "-t", "3", "--source-ip", "127.0.0.11"],
        )
        at(4.5)
        rec.run(
            "agent2",
            "python client.py -i agent2 -n PC-LAB-2 -t 3 --source-ip 127.0.0.12 --simulate",
            [
                cli,
                "-i",
                "agent2",
                "-n",
                "PC-LAB-2",
                "-t",
                "3",
                "--source-ip",
                "127.0.0.12",
                "--simulate",
                "--seed",
                "2",
            ],
        )
        at(6.5)
        rec.run(
            "agent3",
            "python client.py -i sensor3 -n IOT-GW -t 3 --udp --source-ip 127.0.0.13 --simulate --count 11",
            [cli, "-i", "sensor3", "-n", "IOT-GW", "-t", "3", "--udp", "--source-ip", "127.0.0.13",
             "--simulate", "--seed", "7", "--count", "11"],
        )  # fmt: skip

        at(10.6)
        rec.caption("Every T seconds: active agents, average CPU and average RAM")

        at(15.5)
        rec.caption("Malformed messages: explicit ERROR + strike, IP banned on the 3rd strike")
        rec.run(
            "attack",
            "python tools/attack_sim.py malformed --source-ip 127.0.0.66",
            [atk, "malformed", "--source-ip", "127.0.0.66", "--pause", "0.7"],
            name="malformed",
        )

        at(22.5)
        rec.caption("Silent agent: HELLO then nothing, removed after 3 × T = 15 s")
        rec.run(
            "attack",
            "python tools/attack_sim.py silent --source-ip 127.0.0.99 --agent-id quiet-sensor",
            [atk, "silent", "--source-ip", "127.0.0.99", "--agent-id", "quiet-sensor"],
            name="silent",
        )

        at(26.0)
        rec.caption("Attack simulation: REPORT flood, then rate limiting, then ban")
        rec.run(
            "attack",
            "python tools/attack_sim.py flood --source-ip 127.0.0.77",
            [atk, "flood", "--source-ip", "127.0.0.77", "--pause", "0.6"],
            name="flood",
        )

        at(30.5)
        threading.Thread(
            target=screenshot_dashboard, args=(f"http://127.0.0.1:{WEB_PORT}/", DASHBOARD_PNG), daemon=True
        ).start()

        at(31.5)
        rec.caption("Identity spoofing: a REPORT on behalf of agent1 is refused")
        rec.run(
            "attack",
            "python tools/attack_sim.py spoof --source-ip 127.0.0.88",
            [atk, "spoof", "--source-ip", "127.0.0.88"],
            name="spoof",
        )

        at(35.0)
        rec.caption("Abrupt stop of an agent (process killed): the server removes it at once")
        rec.kill("agent2", "agent2")

        at(39.0)
        rec.caption("sensor3 stops after 11 reports: clean UDP disconnection with BYE")

        at(43.0)
        rec.caption("The server never stopped: only agent1 is still active")

        at(49.5)
        rec.caption("CSV export of the statistics (one global row + one row per agent)")
        code = "L=open('stats.csv').read().splitlines(); print(*L[:1]+L[-4:], sep='\\n')"
        rec.run("attack", f'python -c "{code}"', ["-c", code], name="csv")
        at(56.0)
    finally:
        rec.stop_all()
        shutil.rmtree(workdir, ignore_errors=True)

    data = {
        "duration": rec.now(),
        "tests": tests,
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "dashboard": DASHBOARD_PNG.name if DASHBOARD_PNG.exists() else None,
        "events": rec.events,
    }
    DOCS.mkdir(exist_ok=True)
    RECORDING.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Recording: {RECORDING} ({len(rec.events)} events)", flush=True)
    if data["dashboard"]:
        print(f"Dashboard: {DASHBOARD_PNG}", flush=True)
    return data


# --------------------------------------------------------------------------
# 2. Rendering
# --------------------------------------------------------------------------

W, H, FPS = 1920, 1080, 30
TITLE_DUR, DASH_DUR, END_DUR = 4.0, 6.0, 7.0

C = {
    "bg": (13, 17, 23),
    "pane": (22, 27, 34),
    "border": (48, 54, 61),
    "accent": (56, 139, 253),
    "text": (201, 209, 217),
    "dim": (110, 118, 129),
    "white": (240, 246, 252),
    "green": (63, 185, 80),
    "red": (248, 81, 73),
    "red2": (255, 123, 114),
    "yellow": (210, 153, 34),
    "orange": (255, 166, 87),
    "cyan": (57, 197, 207),
    "blue": (88, 166, 255),
    "purple": (188, 140, 255),
    "bar": (1, 4, 9),
}
TAG_COLORS = {"[SERVER]": "blue", "[AGENT]": "purple", "[ATTACK]": "orange"}
STATUS_COLORS = {"running": "green", "exited": "dim", "killed": "red", "error": "red", "idle": "border"}

PANES = {
    "server": ("Collector server", "TCP + UDP :5555 · dashboard :8080"),
    "agent1": ("agent1 · PC-LAB-1", "TCP · 127.0.0.11 · real metrics"),
    "agent2": ("agent2 · PC-LAB-2", "TCP · 127.0.0.12 · simulated"),
    "agent3": ("sensor3 · IOT-GW", "UDP · 127.0.0.13 · simulated"),
    "attack": ("Tests & attacks", "127.0.0.66 / .77 / .88 / .99"),
}


def _font(names: List[str], size: int):
    from PIL import ImageFont

    dirs = [
        Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts",
        Path("/usr/share/fonts/truetype/dejavu"),
        Path("/Library/Fonts"),
    ]
    for name in names:
        for d in dirs:
            if (d / name).exists():
                return ImageFont.truetype(str(d / name), size)
    return ImageFont.load_default(size)


@dataclass
class Pane:
    key: str
    box: Tuple[int, int, int, int]
    lines: List[Tuple[float, str]] = field(default_factory=list)
    statuses: List[Tuple[float, str]] = field(default_factory=list)

    def status_at(self, t: float) -> str:
        current = "idle"
        for when, status in self.statuses:
            if when <= t:
                current = status
        return current


class Renderer:
    def __init__(self, data: dict):
        self.data = data
        self.mono = _font(["CascadiaMono.ttf", "consola.ttf", "DejaVuSansMono.ttf", "Menlo.ttc"], 17)
        self.mono_b = _font(["CascadiaMono.ttf", "consolab.ttf", "DejaVuSansMono-Bold.ttf"], 17)
        self.ui = _font(["segoeui.ttf", "DejaVuSans.ttf", "Arial.ttf"], 22)
        self.ui_s = _font(["segoeui.ttf", "DejaVuSans.ttf", "Arial.ttf"], 17)
        self.ui_b = _font(["seguisb.ttf", "segoeuib.ttf", "DejaVuSans-Bold.ttf"], 22)
        self.ui_cap = _font(["seguisb.ttf", "segoeuib.ttf", "DejaVuSans-Bold.ttf"], 30)
        self.ui_title = _font(["segoeuib.ttf", "DejaVuSans-Bold.ttf"], 72)
        self.ui_sub = _font(["segoeuisl.ttf", "segoeui.ttf", "DejaVuSans.ttf"], 34)
        self.char_w = self.mono.getlength("M")
        self.line_h = 23

        top, bottom, gap, m = 78, H - 96, 14, 22
        split = 1130
        rx = split + gap
        ah = 186
        self.panes = {
            "server": Pane("server", (m, top, split, bottom)),
            "agent1": Pane("agent1", (rx, top, W - m, top + ah)),
            "agent2": Pane("agent2", (rx, top + ah + gap, W - m, top + 2 * ah + gap)),
            "agent3": Pane("agent3", (rx, top + 2 * (ah + gap), W - m, top + 3 * ah + 2 * gap)),
            "attack": Pane("attack", (rx, top + 3 * (ah + gap), W - m, bottom)),
        }
        self.captions: List[Tuple[float, str]] = []
        for ev in data["events"]:
            if ev["kind"] == "line":
                self.panes[ev["pane"]].lines.append((ev["t"], ev["text"]))
            elif ev["kind"] == "status":
                self.panes[ev["pane"]].statuses.append((ev["t"], ev["status"]))
            elif ev["kind"] == "caption":
                self.captions.append((ev["t"], ev["text"]))
        self.duration = data["duration"]
        self.dashboard = None
        if data.get("dashboard") and (DOCS / data["dashboard"]).exists():
            from PIL import Image

            self.dashboard = Image.open(DOCS / data["dashboard"]).convert("RGB")
        self.n_steps = len(self.captions) + (1 if self.dashboard else 0)

    # -- text -------------------------------------------------------------

    def _wrap(self, text: str, width_chars: int) -> List[str]:
        """Wrap on spaces; continuation lines are indented."""
        indent = " " * 11
        out, rest, limit = [], text, width_chars
        while len(rest) > limit:
            cut = rest.rfind(" ", limit // 2, limit + 1)
            if cut <= 0:
                cut = limit
            out.append(rest[:cut].rstrip())
            rest = indent + rest[cut:].lstrip()
        out.append(rest)
        return out

    @staticmethod
    def _message_color(msg: str, in_stats: bool) -> str:
        if in_stats or msg.startswith("=" * 8) or msg.startswith(" GLOBAL STATISTICS"):
            return "cyan"
        if "[SECURITY]" in msg or "banned" in msg:
            return "red2"
        if any(k in msg for k in ("ERROR", "refused", "Rejected", "process killed")):
            return "red"
        if "[ALERT]" in msg:
            return "orange"
        if any(k in msg for k in ("inactive", "silent for", "reset (", "no REPORT", "no reply", "unavailable")):
            return "yellow"
        if any(k in msg for k in ("-> OK", "accepted", "BYE", "HELLO", "< OK", "Ready", "listening", "dashboard")):
            return "green"
        return "text"

    def _draw_line(self, draw, x: int, y: int, text: str, color: str, cursor: bool = False) -> None:
        if cursor:
            cx = x + len(text) * self.char_w
            draw.rectangle((cx, y + 2, cx + self.char_w - 2, y + self.line_h - 4), fill=C["text"])
        if color == "cmd":
            draw.text((x, y), "$", font=self.mono_b, fill=C["green"])
            draw.text((x + 2 * self.char_w, y), text[2:], font=self.mono_b, fill=C["white"])
            return
        if color == "white":
            draw.text((x, y), text, font=self.mono_b, fill=C["white"])
            return
        m = re.match(r"^(\[\d\d:\d\d:\d\d\]) (\[[A-Z]+\])(.*)$", text)
        if not m:
            draw.text((x, y), text, font=self.mono, fill=C[color])
            return
        ts, tag, rest = m.groups()
        draw.text((x, y), ts, font=self.mono, fill=C["dim"])
        x2 = x + (len(ts) + 1) * self.char_w
        draw.text((x2, y), tag, font=self.mono_b, fill=C[TAG_COLORS.get(tag, "text")])
        x3 = x2 + len(tag) * self.char_w
        draw.text((x3, y), rest, font=self.mono, fill=C[color])

    # -- components -------------------------------------------------------

    def _pane_image(self, pane: Pane, t: float):
        """Pane image, cached as long as its content does not change."""
        from PIL import Image, ImageDraw

        visible = sum(1 for when, _ in pane.lines if when <= t)
        recent = visible > 0 and t - pane.lines[visible - 1][0] < 0.5
        typing = any(
            text.startswith("$ ") and (t - when - 0.12) / 0.022 + 2 < len(text)
            for when, text in pane.lines[max(0, visible - 3) : visible]
        )
        key = (visible, pane.status_at(t), recent, round(t * 45) if typing else 0)
        cache = getattr(pane, "_cache", None)
        if cache is None or cache[0] != key:
            x0, y0, x1, y1 = pane.box
            img = Image.new("RGB", (x1 - x0 + 1, y1 - y0 + 1), C["bg"])
            self._pane(ImageDraw.Draw(img), pane, t, (0, 0, x1 - x0, y1 - y0))
            pane._cache = (key, img)  # type: ignore[attr-defined]
        return pane._cache[1]  # type: ignore[attr-defined]

    def _pane(self, draw, pane: Pane, t: float, box) -> None:
        x0, y0, x1, y1 = box
        visible = [(when, text) for when, text in pane.lines if when <= t]
        recent = bool(visible) and t - visible[-1][0] < 0.5
        draw.rounded_rectangle(box, radius=12, fill=C["pane"], outline=C["accent"] if recent else C["border"], width=2)
        title, subtitle = PANES[pane.key]
        draw.ellipse((x0 + 16, y0 + 15, x0 + 28, y0 + 27), fill=C[STATUS_COLORS[pane.status_at(t)]])
        draw.text((x0 + 40, y0 + 8), title, font=self.ui_b, fill=C["white"])
        draw.text((x0 + 52 + self.ui_b.getlength(title), y0 + 12), subtitle, font=self.ui_s, fill=C["dim"])
        draw.line((x0 + 2, y0 + 42, x1 - 2, y0 + 42), fill=C["border"], width=1)

        pad = 14
        width_chars = int((x1 - x0 - 2 * pad) / self.char_w)
        max_rows = int((y1 - y0 - 42 - 12) / self.line_h)
        rows: List[Tuple[str, str, bool]] = []  # (text, color, cursor)
        in_stats = False
        for when, text in visible:
            if text.startswith("$ "):  # command: typing effect
                n = max(2, int((t - when - 0.12) / 0.022) + 2)
                parts = self._wrap(text[:n], width_chars)
                for j, part in enumerate(parts):
                    last = j == len(parts) - 1
                    rows.append(
                        (part if j == 0 else "  " + part.lstrip(), "cmd" if j == 0 else "white", last and n < len(text))
                    )
                continue
            msg = re.sub(r"^\[\d\d:\d\d:\d\d\] \[[A-Z]+\]", "", text)
            if msg.startswith(" " + "=" * 8):
                color = "cyan"
                in_stats = not in_stats
            else:
                color = self._message_color(msg, in_stats)
            for part in self._wrap(text, width_chars):
                rows.append((part, color, False))
        y = y0 + 52
        for text, color, cursor in rows[-max_rows:]:
            self._draw_line(draw, x0 + pad, y, text, color, cursor)
            y += self.line_h

    def _caption(self, draw, index: int, text: str, age: float) -> None:
        draw.rectangle((0, H - 80, W, H), fill=C["bar"])
        if not text:
            return
        fade = min(1.0, age / 0.35)

        def mix(name):
            return tuple(int(C["bar"][i] + (C[name][i] - C["bar"][i]) * fade) for i in range(3))

        pill = f"{index}/{self.n_steps}"
        pw = self.ui_b.getlength(pill) + 28
        draw.rounded_rectangle((24, H - 62, 24 + pw, H - 22), radius=20, fill=mix("accent"))
        draw.text((38, H - 58), pill, font=self.ui_b, fill=C["white"])
        draw.text((24 + pw + 20, H - 62), text, font=self.ui_cap, fill=mix("white"))

    def _top_bar(self, draw, t: float) -> None:
        draw.rectangle((0, 0, W, 62), fill=C["bar"])
        title = "Network Monitoring Client–Server"
        draw.text((24, 14), title, font=self.ui_b, fill=C["white"])
        draw.text(
            (24 + self.ui_b.getlength(title) + 14, 17),
            "TCP & UDP sockets · multi-threaded · Python standard library",
            font=self.ui_s,
            fill=C["dim"],
        )
        clock = f"{int(t) // 60:01d}:{int(t) % 60:02d}"
        right = f"real recording · Python {self.data['python']} · {self.data['platform']}   {clock}"
        draw.text((W - 24 - self.ui_s.getlength(right), 19), right, font=self.ui_s, fill=C["dim"])

    def frame_session(self, t: float):
        from PIL import Image, ImageDraw

        img = Image.new("RGB", (W, H), C["bg"])
        for pane in self.panes.values():
            img.paste(self._pane_image(pane, t), pane.box[:2])
        draw = ImageDraw.Draw(img)
        self._top_bar(draw, t)
        index, text, since = 0, "", t
        for i, (when, cap) in enumerate(self.captions):
            if when <= t:
                index, text, since = i + 1, cap, when
        self._caption(draw, index, text, t - since)
        draw.rectangle((0, H - 4, int(W * t / self.duration), H), fill=C["accent"])
        return img

    def frame_dashboard(self, t: float):
        from PIL import Image, ImageDraw

        img = Image.new("RGB", (W, H), C["bg"])
        draw = ImageDraw.Draw(img)
        self._top_bar(draw, self.duration + t)
        avail_w, avail_h = W - 2 * 60, H - 62 - 80 - 2 * 18
        scale = min(avail_w / self.dashboard.width, avail_h / self.dashboard.height)
        shot = self.dashboard.resize((int(self.dashboard.width * scale), int(self.dashboard.height * scale)))
        x, y = (W - shot.width) // 2, 62 + 18
        draw.rounded_rectangle((x - 2, y - 2, x + shot.width + 1, y + shot.height + 1), radius=8, outline=C["border"])
        img.paste(shot, (x, y))
        caption = f"Live web dashboard on http://127.0.0.1:{WEB_PORT}/ (captured during the session)"
        self._caption(draw, self.n_steps, caption, t)
        return img

    def _centered(self, draw, y: int, text: str, font, fill) -> None:
        draw.text(((W - font.getlength(text)) / 2, y), text, font=font, fill=fill)

    def frame_title(self, t: float):
        from PIL import Image, ImageDraw

        img = Image.new("RGB", (W, H), C["bg"])
        draw = ImageDraw.Draw(img)
        alpha = min(1.0, t / 0.6, (TITLE_DUR - t) / 0.5)

        def fade(name):
            return tuple(int(C["bg"][i] + (C[name][i] - C["bg"][i]) * alpha) for i in range(3))

        self._centered(draw, 330, "Network Monitoring Client–Server", self.ui_title, fade("white"))
        subtitle = "TCP & UDP sockets · one thread per client · text protocol · Python stdlib"
        self._centered(draw, 440, subtitle, self.ui_sub, fade("dim"))
        chips = [
            "HELLO / REPORT / BYE",
            "Global statistics",
            "3×T inactivity",
            "Rate limit & ban",
            "Web dashboard",
            "CSV",
        ]
        widths = [self.ui.getlength(c) + 40 for c in chips]
        x = (W - (sum(widths) + 16 * (len(chips) - 1))) / 2
        for chip, w in zip(chips, widths):
            draw.rounded_rectangle((x, 540, x + w, 588), radius=24, outline=fade("accent"), width=2)
            draw.text((x + 20, 549), chip, font=self.ui, fill=fade("blue"))
            x += w + 16
        footer = "Real recording: 1 server · 3 agents (TCP + UDP) · test and attack scenarios"
        self._centered(draw, 680, footer, self.ui, fade("text"))
        return img

    def frame_end(self, t: float):
        from PIL import Image, ImageDraw

        img = Image.new("RGB", (W, H), C["bg"])
        draw = ImageDraw.Draw(img)
        alpha = min(1.0, t / 0.6)

        def fade(name):
            return tuple(int(C["bg"][i] + (C[name][i] - C["bg"][i]) * alpha) for i in range(3))

        tests = self.data["tests"]
        headline = f"{tests['count']} tests {'passed' if tests['ok'] else 'FAILED'} in {tests['seconds']:.1f} s"
        self._centered(draw, 190, headline, self.ui_title, fade("green" if tests["ok"] else "red"))
        self._centered(draw, 292, "python -m unittest discover -s tests", self.ui_sub, fade("dim"))
        items = [
            "Single client (T01)",
            "Abrupt client stop (T02)",
            "Malformed message → ERROR (T03)",
            "Many clients + exact averages (T04)",
            "3 × T inactivity (T05)",
            "One connection per IP (T06)",
            "Rate limiting (T07)",
            "Ban after 3 strikes",
            "UDP mode (same rules)",
            "Web dashboard + JSON API",
            "Anti-spoofing, UTF-8, line limits",
            "Agent auto-reconnection",
        ]
        col_x = [W / 2 - 640, W / 2 + 60]
        for i, item in enumerate(items):
            x, y = col_x[i % 2], 420 + (i // 2) * 62
            draw.ellipse((x, y + 4, x + 30, y + 34), fill=fade("green"))
            draw.line((x + 8, y + 19, x + 13, y + 25, x + 23, y + 12), fill=fade("bg"), width=4)
            draw.text((x + 46, y), item, font=self.ui_sub, fill=fade("text"))
        commands = "python server.py   ·   python client.py   ·   python tools/benchmark.py"
        self._centered(draw, 840, commands, self.ui_sub, fade("blue"))
        return img


def render(data: dict, out_mp4: Path, out_gif: Optional[Path], poster: Optional[Path]) -> None:
    import imageio_ffmpeg

    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    r = Renderer(data)
    dash = DASH_DUR if r.dashboard is not None else 0.0
    total = TITLE_DUR + r.duration + dash + END_DUR
    n_frames = int(total * FPS)
    print(f"Rendering {n_frames} frames ({total:.1f} s)...", flush=True)
    # fmt: off
    enc = subprocess.Popen(
        [ffmpeg, "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}",
         "-r", str(FPS), "-i", "-", "-c:v", "libx264", "-preset", "faster", "-tune", "animation",
         "-crf", "20", "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out_mp4)],
        stdin=subprocess.PIPE,
    )
    # fmt: on
    last_key, last_bytes = None, b""
    poster_t = next((t for t, cap in r.captions if cap.startswith("Every T")), r.duration / 3) + 1.5
    for i in range(n_frames):
        t = i / FPS
        if t < TITLE_DUR:
            local, draw_frame = t, r.frame_title
            key = ("title", round(t, 2)) if t < 0.6 or t > TITLE_DUR - 0.5 else ("title",)
        elif t < TITLE_DUR + r.duration:
            local, draw_frame = t - TITLE_DUR, r.frame_session
            key = ("session", i)  # animated content (typing, fades, clock)
            if poster is not None and abs(local - poster_t) < 0.5 / FPS:
                r.frame_session(local).save(poster)
        elif t < TITLE_DUR + r.duration + dash:
            local, draw_frame = t - TITLE_DUR - r.duration, r.frame_dashboard
            key = ("dash", round(local, 2)) if local < 0.4 else ("dash", int(local))
        else:
            local, draw_frame = t - TITLE_DUR - r.duration - dash, r.frame_end
            key = ("end", round(local, 2)) if local < 0.6 else ("end",)
        if key != last_key:
            last_bytes, last_key = draw_frame(local).tobytes(), key
        enc.stdin.write(last_bytes)
        if i % (FPS * 10) == 0:
            print(f"  {t:5.1f}s / {total:.1f}s", flush=True)
    enc.stdin.close()
    if enc.wait() != 0:
        sys.exit("ffmpeg failed")
    print(f"Video: {out_mp4} ({out_mp4.stat().st_size / 1e6:.1f} MB)", flush=True)

    if out_gif is not None:
        vf = (
            "fps=10,scale=1280:-1:flags=lanczos,split[a][b];"
            "[a]palettegen=max_colors=128:stats_mode=diff[p];"
            "[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle"
        )
        subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-i", str(out_mp4), "-vf", vf, str(out_gif)], check=True)
        print(f"GIF:   {out_gif} ({out_gif.stat().st_size / 1e6:.1f} MB)", flush=True)
    if poster is not None and poster.exists():
        print(f"Still: {poster}", flush=True)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--render-only", action="store_true", help="reuse docs/demo_recording.json")
    p.add_argument("--no-gif", action="store_true")
    args = p.parse_args()
    data = json.loads(RECORDING.read_text(encoding="utf-8")) if args.render_only else record()
    render(data, DOCS / "demo.mp4", None if args.no_gif else DOCS / "demo.gif", DOCS / "screenshot.png")
    return 0


if __name__ == "__main__":
    sys.exit(main())
