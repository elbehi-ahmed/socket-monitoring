import unittest

from server import RateLimiter, SecurityManager


class RateLimiterTests(unittest.TestCase):
    def test_allows_up_to_the_limit_within_the_window(self):
        limiter = RateLimiter(limit=5, window=10)
        self.assertEqual([limiter.allow(now=t) for t in range(6)], [True] * 5 + [False])

    def test_window_slides(self):
        limiter = RateLimiter(limit=2, window=10)
        self.assertTrue(limiter.allow(now=0))
        self.assertTrue(limiter.allow(now=1))
        self.assertFalse(limiter.allow(now=9.9))
        self.assertTrue(limiter.allow(now=10.0))  # the t=0 event left the window

    def test_rejects_invalid_parameters(self):
        with self.assertRaises(ValueError):
            RateLimiter(limit=0, window=1)


class SecurityManagerTests(unittest.TestCase):
    def setUp(self):
        self.sec = SecurityManager(max_connections_per_ip=1, max_violations=3, ban_duration=60)

    def test_one_connection_per_ip(self):
        self.assertEqual(self.sec.try_connect("1.1.1.1", now=0), (True, ""))
        accepted, reason = self.sec.try_connect("1.1.1.1", now=0)
        self.assertFalse(accepted)
        self.assertIn("limit", reason)
        self.assertTrue(self.sec.try_connect("2.2.2.2", now=0)[0])  # another IP is fine
        self.sec.disconnect("1.1.1.1")
        self.assertTrue(self.sec.try_connect("1.1.1.1", now=0)[0])

    def test_unlimited_connections_when_zero(self):
        sec = SecurityManager(max_connections_per_ip=0)
        for _ in range(10):
            self.assertTrue(sec.try_connect("1.1.1.1", now=0)[0])
        self.assertEqual(sec.connection_count("1.1.1.1"), 10)

    def test_ban_after_max_violations(self):
        self.assertFalse(self.sec.add_violation("ip", now=0))
        self.assertFalse(self.sec.add_violation("ip", now=0))
        self.assertTrue(self.sec.add_violation("ip", now=0))  # 3rd strike -> ban
        self.assertFalse(self.sec.add_violation("ip", now=0))  # already banned
        accepted, reason = self.sec.try_connect("ip", now=10)
        self.assertFalse(accepted)
        self.assertIn("banned", reason)
        self.assertAlmostEqual(self.sec.ban_remaining("ip", now=10), 50)
        self.assertEqual(self.sec.active_bans(now=10), [("ip", 50)])

    def test_ban_expires_and_resets_strikes(self):
        for _ in range(3):
            self.sec.add_violation("ip", now=0)
        self.assertTrue(self.sec.try_connect("ip", now=60)[0])
        self.assertEqual(self.sec.violations("ip"), 0)
        self.assertEqual(self.sec.active_bans(now=60), [])


if __name__ == "__main__":
    unittest.main()
