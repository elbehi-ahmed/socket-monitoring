"""TCP integration tests — cover the mandatory tests of the specification
(T01–T07 of the test report) and the security rules."""

import csv
import os
import socket
import struct
import tempfile
import threading
import unittest

from support import ServerTestCase, needs_alias, now, wait_until


class MandatoryScenarios(ServerTestCase):
    def test_T01_single_client_lifecycle(self):
        client = self.register("agent1")
        self.assertEqual(self.agent_ids(), ["agent1"])
        self.assertEqual(client.request(f"REPORT agent1 {now()} 25.5 2048"), "OK")
        agent = self.server.agents()[0]
        self.assertEqual((agent.cpu_pct, agent.ram_mb, agent.reports, agent.transport), (25.5, 2048.0, 1, "TCP"))
        self.assertEqual(client.request("BYE agent1"), "OK")
        self.assertTrue(client.is_closed_by_peer())
        self.assertTrue(wait_until(lambda: self.agent_ids() == []))

    def test_T02_abrupt_disconnection_removes_the_agent(self):
        client = self.register("agent1")
        # SO_LINGER(on, 0): close() sends a RST, exactly like a killed process.
        linger = struct.pack("HH" if os.name == "nt" else "ii", 1, 0)
        client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        client.close()  # no BYE
        self.assertTrue(wait_until(lambda: self.agent_ids() == []))
        self.assertEqual(self.server.statistics().active_agents, 0)

    def test_T03_malformed_message_gets_an_error_and_the_server_survives(self):
        bad = self.connect()
        response = bad.request("HELLO")
        self.assertTrue(response.startswith("ERROR invalid format"), response)
        self.assertTrue(bad.is_closed_by_peer())
        self.register("agent1")  # the server is still operational
        self.assertEqual(self.agent_ids(), ["agent1"])

    def test_T04_multiple_clients_and_correct_averages(self):
        values = {"agent1": (20, 1000), "agent2": (40, 3000), "agent3": (60, 5000)}
        clients = {aid: self.register(aid, f"PC-{aid}") for aid in values}
        for aid, (cpu, ram) in values.items():
            self.assertEqual(clients[aid].request(f"REPORT {aid} {now()} {cpu} {ram}"), "OK")
        stats = self.server.statistics()
        self.assertEqual(stats.active_agents, 3)
        self.assertAlmostEqual(stats.avg_cpu_pct, 40.0)
        self.assertAlmostEqual(stats.avg_ram_mb, 3000.0)

    def test_concurrent_clients(self):
        errors = []

        def worker(i):
            try:
                client = self.register(f"agent{i}")
                for _ in range(3):
                    if client.request(f"REPORT agent{i} {now()} {i} {i * 100}") != "OK":
                        errors.append(i)
            except Exception as exc:  # pragma: no cover - diagnostics
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        stats = self.server.statistics()
        self.assertEqual(stats.active_agents, 20)
        self.assertAlmostEqual(stats.avg_cpu_pct, sum(range(20)) / 20)

    def test_agent_without_report_is_not_counted_in_the_averages(self):
        reporter = self.register("agent1")
        reporter.request(f"REPORT agent1 {now()} 40 4000")
        self.register("silent")  # HELLO only
        stats = self.server.statistics()
        self.assertEqual((stats.active_agents, stats.pending_agents), (1, 1))
        self.assertAlmostEqual(stats.avg_cpu_pct, 40.0)
        self.assertAlmostEqual(stats.avg_ram_mb, 4000.0)

    def test_averages_are_zero_without_agents(self):
        stats = self.server.statistics()
        self.assertEqual((stats.active_agents, stats.avg_cpu_pct, stats.avg_ram_mb), (0, 0.0, 0.0))


class ProtocolRules(ServerTestCase):
    def test_report_before_hello_is_rejected(self):
        client = self.connect()
        self.assertIn("send HELLO first", client.request(f"REPORT agent1 {now()} 1 1"))

    def test_duplicate_agent_id_is_rejected(self):
        self.register("agent1")
        other = self.connect()
        self.assertIn("already connected", other.request("HELLO agent1 PC-2"))
        self.assertEqual(self.agent_ids(), ["agent1"])

    def test_repeated_hello_with_the_same_id_is_idempotent(self):
        client = self.register("agent1")
        self.assertEqual(client.request("HELLO agent1 PC-LAB"), "OK")
        self.assertIn("already registered", client.request("HELLO other PC-LAB"))

    def test_cannot_report_for_another_agent(self):
        victim = self.register("agent1")
        victim.request(f"REPORT agent1 {now()} 10 100")
        intruder = self.register("intruder")
        self.assertIn("does not belong", intruder.request(f"REPORT agent1 {now()} 99 0"))
        self.assertEqual(self.server.agents()[0].cpu_pct, 10)

    def test_cannot_send_bye_for_another_agent(self):
        self.register("agent1")
        intruder = self.register("intruder")
        self.assertTrue(intruder.request("BYE agent1").startswith("ERROR"))
        self.assertIn("agent1", self.agent_ids())

    def test_stale_timestamp_is_rejected(self):
        client = self.register("agent1")
        self.assertIn("invalid timestamp", client.request(f"REPORT agent1 {now() - 60} 1 1"))

    def test_out_of_range_values_are_rejected(self):
        for line in (f"REPORT agent1 {now()} 101 1", f"REPORT agent1 {now()} 50 -1"):
            with self.subTest(line=line):
                client = self.register("agent1")
                self.assertTrue(client.request(line).startswith("ERROR"))
                wait_until(lambda: self.agent_ids() == [])

    def test_messages_split_across_tcp_segments(self):
        client = self.connect()
        for chunk in (b"HEL", b"LO agent1 ", b"PC\nREPORT agent1 ", f"{now()} 5 5\n".encode()):
            client.sock.sendall(chunk)
        self.assertEqual([client.recv(), client.recv()], ["OK", "OK"])

    def test_line_without_newline_is_bounded(self):
        client = self.connect()
        client.sock.sendall(b"A" * 5000)
        self.assertIn("line too long", client.recv())

    def test_invalid_utf8_is_rejected(self):
        client = self.connect()
        client.sock.sendall(b"HELLO \xff\xfe PC\n")
        self.assertIn("invalid encoding", client.recv())

    def test_empty_lines_are_ignored(self):
        client = self.connect()
        client.sock.sendall(b"\r\n\nHELLO agent1 PC\n")
        self.assertEqual(client.recv(), "OK")


class InactivityDetection(ServerTestCase):
    config_overrides = {"interval": 0.2}  # inactivity = 0.6 s

    def test_T05_silent_agent_is_removed_after_3T(self):
        client = self.register("agent1")
        self.assertEqual(self.agent_ids(), ["agent1"])
        self.assertTrue(wait_until(lambda: self.agent_ids() == [], timeout=3))
        self.assertTrue(client.is_closed_by_peer())

    def test_active_agent_is_kept(self):
        client = self.register("agent1")
        for _ in range(6):
            self.assertEqual(client.request(f"REPORT agent1 {now()} 1 1"), "OK")
            threading.Event().wait(0.15)
        self.assertEqual(self.agent_ids(), ["agent1"])


class RateLimiting(ServerTestCase):
    config_overrides = {"rate_limit": 5, "rate_window": 10}

    def test_T07_sixth_message_in_the_window_is_rejected(self):
        client = self.register("agent1")  # message 1
        for _ in range(4):  # messages 2..5
            self.assertEqual(client.request(f"REPORT agent1 {now()} 1 1"), "OK")
        self.assertIn("rate limit exceeded", client.request(f"REPORT agent1 {now()} 1 1"))
        self.assertTrue(client.is_closed_by_peer())

    def test_burst_in_a_single_segment_is_counted_per_message(self):
        client = self.connect()
        burst = "HELLO agent1 PC\n" + "".join(f"REPORT agent1 {now()} 1 1\n" for _ in range(10))
        client.sock.sendall(burst.encode())
        answers = [client.recv() for _ in range(6)]
        self.assertEqual(answers[:5], ["OK"] * 5)
        self.assertIn("rate limit exceeded", answers[5])


@needs_alias
class PerIpRules(ServerTestCase):
    config_overrides = {"max_connections_per_ip": 1, "max_violations": 3, "ban_duration": 60}

    def test_T06_second_connection_from_the_same_ip_is_refused(self):
        self.register("agent1", source_ip="127.0.0.11")
        second = self.connect(source_ip="127.0.0.11")
        self.assertIn("limit of 1 connection", second.recv())
        self.assertEqual(self.server.security.violations("127.0.0.11"), 1)
        self.register("agent2", source_ip="127.0.0.12")  # another "machine" is fine
        self.assertEqual(self.agent_ids(), ["agent1", "agent2"])

    def test_ip_is_banned_after_three_strikes(self):
        ip = "127.0.0.66"
        for _ in range(3):
            bad = self.connect(source_ip=ip)
            self.assertTrue(bad.request("PING").startswith("ERROR"))
            self.assertTrue(bad.is_closed_by_peer())
            wait_until(lambda: self.server.security.connection_count(ip) == 0)
        refused = self.connect(source_ip=ip)
        self.assertIn("IP banned", refused.recv())
        self.register("agent1", source_ip="127.0.0.11")  # other IPs are not affected


class CsvExport(ServerTestCase):
    def setUp(self):
        fd, self.csv_path = tempfile.mkstemp(suffix=".csv")
        os.close(fd)
        self.config_overrides = {"interval": 0.2, "csv_path": self.csv_path}
        super().setUp()

    def tearDown(self):
        super().tearDown()
        os.remove(self.csv_path)

    def test_statistics_are_exported(self):
        client = self.register("agent1")
        client.request(f"REPORT agent1 {now()} 30 1500")

        def has_agent_row():
            with open(self.csv_path, encoding="utf-8") as fh:
                return any(r.get("scope") == "agent" for r in csv.DictReader(fh))

        self.assertTrue(wait_until(has_agent_row))
        with open(self.csv_path, encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(rows[0]["scope"], "global")
        agent_row = next(r for r in rows if r["scope"] == "agent")
        self.assertEqual(
            (agent_row["agent_id"], agent_row["cpu_pct"], agent_row["transport"]), ("agent1", "30.00", "TCP")
        )


if __name__ == "__main__":
    unittest.main()
