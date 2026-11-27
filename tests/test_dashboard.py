"""Web dashboard and its JSON API."""

import json
import unittest
import urllib.error
import urllib.request

from support import ServerTestCase, now, wait_until


class Dashboard(ServerTestCase):
    config_overrides = {"web_port": 0, "interval": 0.2}

    def get(self, path: str):
        host, port = self.server.web_address
        with urllib.request.urlopen(f"http://{host}:{port}{path}", timeout=3) as res:
            return res.status, res.headers.get("Content-Type"), res.read()

    def test_page_is_served(self):
        status, content_type, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", content_type)
        self.assertIn(b"<title>Network Monitoring</title>", body)

    def test_api_reflects_the_server_state(self):
        client = self.register("agent1", "PC-LAB")
        client.request(f"REPORT agent1 {now()} 42 2048")
        self.udp().request("HELLO sensor1 PC-UDP")
        self.assertTrue(wait_until(lambda: len(self.server.snapshot()["history"]) >= 1))

        status, content_type, body = self.get("/api/stats")
        data = json.loads(body)
        self.assertEqual((status, content_type), (200, "application/json"))
        self.assertEqual(data["stats"]["active_agents"], 1)
        self.assertEqual(data["stats"]["pending_agents"], 1)
        self.assertEqual(data["stats"]["avg_cpu_pct"], 42.0)
        agents = {a["agent_id"]: a for a in data["agents"]}
        self.assertEqual(agents["agent1"]["transport"], "TCP")
        self.assertEqual(agents["sensor1"]["transport"], "UDP")
        self.assertEqual(data["totals"]["reports"], 1)
        self.assertTrue(any("HELLO agent1" in e["message"] for e in data["events"]))
        self.assertIsNotNone(data["config"]["udp_port"])

    def test_unknown_path_is_404(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.get("/nope")
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()

    def test_health_check(self):
        self.assertEqual(self.get("/healthz")[2], b"ok\n")


if __name__ == "__main__":
    unittest.main()
