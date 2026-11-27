"""UDP mode: same protocol, one message per datagram, same security rules."""

import unittest

from support import ServerTestCase, needs_alias, now, wait_until


class UdpBasics(ServerTestCase):
    def test_lifecycle_over_udp(self):
        client = self.udp()
        self.assertEqual(client.request("HELLO sensor1 PC-UDP"), "OK")
        self.assertEqual(client.request(f"REPORT sensor1 {now()} 12.5 512"), "OK")
        agent = self.server.agents()[0]
        self.assertEqual((agent.agent_id, agent.transport, agent.cpu_pct), ("sensor1", "UDP", 12.5))
        self.assertEqual(client.request("BYE sensor1"), "OK")
        self.assertTrue(wait_until(lambda: self.agent_ids() == []))

    def test_tcp_and_udp_agents_share_the_statistics(self):
        tcp = self.register("tcp-agent")
        tcp.request(f"REPORT tcp-agent {now()} 20 1000")
        udp = self.udp()
        udp.request("HELLO udp-agent PC")
        udp.request(f"REPORT udp-agent {now()} 60 3000")
        stats = self.server.statistics()
        self.assertEqual(stats.active_agents, 2)
        self.assertAlmostEqual(stats.avg_cpu_pct, 40.0)
        self.assertEqual(sorted(a.transport for a in stats.agents), ["TCP", "UDP"])

    def test_error_drops_the_udp_session(self):
        client = self.udp()
        client.request("HELLO sensor1 PC")
        self.assertTrue(client.request("PING").startswith("ERROR unknown command"))
        self.assertEqual(self.agent_ids(), [])
        # the next datagram starts a brand new, unregistered session
        self.assertIn("send HELLO first", client.request(f"REPORT sensor1 {now()} 1 1"))

    def test_agent_id_belongs_to_the_sender_address(self):
        owner = self.udp()
        owner.request("HELLO sensor1 PC")
        intruder = self.udp()
        intruder.request("HELLO intruder PC")
        self.assertIn("does not belong", intruder.request(f"REPORT sensor1 {now()} 99 0"))

    def test_retransmitted_hello_is_accepted(self):
        client = self.udp()
        self.assertEqual(client.request("HELLO sensor1 PC"), "OK")
        self.assertEqual(client.request("HELLO sensor1 PC"), "OK")  # its first OK "was lost"

    def test_one_message_per_datagram(self):
        client = self.udp()
        self.assertIn("one message per datagram", client.request("HELLO a PC\nBYE a"))


class UdpRateLimit(ServerTestCase):
    config_overrides = {"rate_limit": 5, "rate_window": 10}

    def test_sixth_datagram_in_the_window_is_rejected(self):
        client = self.udp()
        client.request("HELLO sensor1 PC")
        for _ in range(4):
            self.assertEqual(client.request(f"REPORT sensor1 {now()} 1 1"), "OK")
        self.assertIn("rate limit exceeded", client.request(f"REPORT sensor1 {now()} 1 1"))


class UdpInactivity(ServerTestCase):
    config_overrides = {"interval": 0.2}

    def test_silent_udp_agent_is_removed_after_3T(self):
        self.udp().request("HELLO sensor1 PC")
        self.assertEqual(self.agent_ids(), ["sensor1"])
        self.assertTrue(wait_until(lambda: self.agent_ids() == [], timeout=3))


@needs_alias
class UdpPerIpRules(ServerTestCase):
    config_overrides = {"max_connections_per_ip": 1, "max_violations": 3}

    def test_one_session_per_ip(self):
        self.assertEqual(self.udp(source_ip="127.0.0.21").request("HELLO a PC"), "OK")
        self.assertIn("limit of 1 connection", self.udp(source_ip="127.0.0.21").request("HELLO b PC"))

    def test_ip_is_banned_after_three_strikes(self):
        client = self.udp(source_ip="127.0.0.67")
        for _ in range(3):
            self.assertTrue(client.request("PING").startswith("ERROR"))
        self.assertIn("IP banned", client.request("HELLO a PC"))


if __name__ == "__main__":
    unittest.main()
