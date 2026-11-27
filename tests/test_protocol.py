import unittest

from client import format_bye, format_hello, format_report, sanitize_token
from server import Bye, Hello, ProtocolError, Report, format_message, parse_message


class ParseValidMessages(unittest.TestCase):
    def test_hello(self):
        self.assertEqual(parse_message("HELLO agent1 PC-LAB"), Hello("agent1", "PC-LAB"))

    def test_report_from_the_specification_example(self):
        msg = parse_message("REPORT agent1 1700000000 25.5 2048")
        self.assertEqual(msg, Report("agent1", 1700000000, 25.5, 2048.0))

    def test_bye(self):
        self.assertEqual(parse_message("BYE agent1"), Bye("agent1"))

    def test_command_is_case_insensitive_and_whitespace_tolerant(self):
        self.assertEqual(parse_message("  hello   a1  host \r\n"), Hello("a1", "host"))

    def test_cpu_bounds_are_inclusive(self):
        self.assertEqual(parse_message("REPORT a 1 0 0").cpu_pct, 0.0)
        self.assertEqual(parse_message("REPORT a 1 100 0").cpu_pct, 100.0)

    def test_round_trip(self):
        for message in (Hello("a", "h"), Report("a", 42, 12.5, 1024.25), Bye("a")):
            self.assertEqual(parse_message(format_message(message)), message)

    def test_client_and_server_speak_the_same_protocol(self):
        self.assertEqual(parse_message(format_hello("a1", "h")), Hello("a1", "h"))
        self.assertEqual(parse_message(format_report("a1", 7, 1.5, 2.25)), Report("a1", 7, 1.5, 2.25))
        self.assertEqual(parse_message(format_bye("a1")), Bye("a1"))


class ParseInvalidMessages(unittest.TestCase):
    INVALID = {
        "": "empty",
        "   ": "empty",
        "PING": "unknown command",
        "HELLO": "invalid format",
        "HELLO agent1": "invalid format",
        "HELLO a b c": "invalid format",
        "REPORT a 1 2": "invalid format",
        "BYE": "invalid format",
        "REPORT a abc 10 10": "timestamp",
        "REPORT a 1.5 10 10": "timestamp",
        "REPORT a 1 x 10": "cpu_pct",
        "REPORT a 1 -0.1 10": "between 0 and 100",
        "REPORT a 1 100.01 10": "between 0 and 100",
        "REPORT a 1 nan 10": "finite",
        "REPORT a 1 10 -5": ">= 0",
        "REPORT a 1 10 inf": "finite",
        "HELLO " + "x" * 65 + " h": "invalid agent_id",
    }

    def test_invalid_messages_are_rejected_with_an_explicit_reason(self):
        for line, reason in self.INVALID.items():
            with self.subTest(line=line):
                with self.assertRaises(ProtocolError) as ctx:
                    parse_message(line)
                self.assertIn(reason, str(ctx.exception))


class SanitizeToken(unittest.TestCase):
    def test_spaces_are_replaced(self):
        self.assertEqual(sanitize_token("My Laptop  Pro"), "My-Laptop-Pro")

    def test_empty_uses_the_fallback(self):
        self.assertEqual(sanitize_token("   ", "host"), "host")

    def test_truncated_to_64_characters(self):
        self.assertEqual(len(sanitize_token("a" * 100)), 64)


if __name__ == "__main__":
    unittest.main()
