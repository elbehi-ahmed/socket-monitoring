"""The agent (client.py) against a real server, and the metrics collectors."""

import socket
import threading
import unittest

from support import ServerTestCase, wait_until

from client import (
    EXIT_OK,
    EXIT_REJECTED,
    EXIT_UNREACHABLE,
    AgentConfig,
    MonitoringAgent,
    SimulatedCollector,
    create_collector,
)


def make_agent(address, agent_id="agent1", **overrides) -> MonitoringAgent:
    options = dict(server_host=address[0], server_port=address[1], interval=0.05, retries=0)
    options.update(overrides)
    return MonitoringAgent(AgentConfig(agent_id, "PC-LAB", **options), SimulatedCollector(seed=1))


class AgentOverTcp(ServerTestCase):
    def test_sends_reports_then_says_bye(self):
        agent = make_agent(self.address, max_reports=3)
        self.assertEqual(agent.run(), EXIT_OK)
        self.assertEqual(agent.reports_sent, 3)
        self.assertTrue(wait_until(lambda: self.agent_ids() == []))  # BYE processed

    def test_stop_triggers_a_clean_bye(self):
        agent = make_agent(self.address, interval=0.1)
        thread = threading.Thread(target=agent.run)
        thread.start()
        self.assertTrue(wait_until(lambda: agent.reports_sent >= 2))
        self.assertEqual(self.agent_ids(), ["agent1"])
        agent.stop()
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertTrue(wait_until(lambda: self.agent_ids() == []))

    def test_reconnects_after_a_connection_loss(self):
        agent = make_agent(self.address, interval=0.1, retries=3)
        thread = threading.Thread(target=agent.run)
        thread.start()
        try:
            self.assertTrue(wait_until(lambda: agent.reports_sent >= 1))
            first_address = self.server.agents()[0].address
            with self.server._sessions_lock:
                sessions = list(self.server._tcp_sessions)
            for session in sessions:  # the server drops the connection
                self.server._kick(session)

            def reconnected():
                return [a.address for a in self.server.agents() if a.reports] not in ([], [first_address])

            self.assertTrue(wait_until(reconnected, timeout=5))  # new source port, reports resumed
        finally:
            agent.stop()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())

    def test_server_error_stops_the_agent_without_retrying(self):
        self.register("agent1")  # identifier already taken
        agent = make_agent(self.address, retries=3)
        self.assertEqual(agent.run(), EXIT_REJECTED)


class AgentOverUdp(ServerTestCase):
    def test_sends_reports_over_udp(self):
        agent = make_agent(self.udp_address, transport="udp", max_reports=3)
        self.assertEqual(agent.run(), EXIT_OK)
        self.assertEqual((agent.reports_sent, agent.reports_lost), (3, 0))
        self.assertTrue(wait_until(lambda: self.agent_ids() == []))

    def test_udp_agent_is_listed_as_udp(self):
        agent = make_agent(self.udp_address, transport="udp", interval=0.1)
        thread = threading.Thread(target=agent.run)
        thread.start()
        try:
            self.assertTrue(wait_until(lambda: agent.reports_sent >= 1))
            self.assertEqual(self.server.agents()[0].transport, "UDP")
        finally:
            agent.stop()
            thread.join(timeout=3)


class AgentWithoutServer(unittest.TestCase):
    def test_unreachable_tcp_server(self):
        self.assertEqual(make_agent(("127.0.0.1", 1)).run(), EXIT_UNREACHABLE)

    def test_silent_udp_server(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as black_hole:
            black_hole.bind(("127.0.0.1", 0))  # receives but never answers
            agent = make_agent(black_hole.getsockname(), transport="udp", timeout=0.2)
            self.assertEqual(agent.run(), EXIT_UNREACHABLE)


class Collectors(unittest.TestCase):
    def test_simulated_values_stay_in_range(self):
        collector = SimulatedCollector(seed=42)
        for _ in range(500):
            cpu, ram = collector.sample()
            self.assertTrue(0 <= cpu <= 100)
            self.assertGreaterEqual(ram, 0)

    def test_simulation_is_reproducible_with_a_seed(self):
        a, b = SimulatedCollector(seed=7), SimulatedCollector(seed=7)
        self.assertEqual([a.sample() for _ in range(5)], [b.sample() for _ in range(5)])

    def test_native_collector_returns_valid_values(self):
        collector = create_collector()
        cpu, ram = collector.sample()
        self.assertTrue(0 <= cpu <= 100, collector.name)
        self.assertGreater(ram, 0, collector.name)


if __name__ == "__main__":
    unittest.main()
