"""Finite non-privileged transparent preflight contracts."""

import unittest

from network_bridge.model import OperationError, Range
from network_bridge.transparent import classify_scope, overlaps

RULES = [
    {"priority": p, "src": "all", "table": t}
    for p, t in ((0, "local"), (32766, "main"), (32767, "default"))
]


class TransparentTests(unittest.TestCase):
    def test_scope_conflicts(self):
        scope = Range("192.168.1.0/24", 100, 200)
        self.assertTrue(overlaps(scope, Range("192.168.1.7/32", 200, 300)))
        self.assertFalse(overlaps(scope, Range("192.168.1.7/32", 201, 300)))
        self.assertEqual(
            classify_scope(scope, ("192.168.1.9",), (), RULES, []).state, "Conflict"
        )
        self.assertEqual(
            classify_scope(scope, (), (Range("192.168.1.7/32"),), RULES, []).state,
            "Conflict",
        )
        with self.assertRaises(OperationError):
            classify_scope(Range("0.0.0.0/0"), (), (), RULES, [])

    def test_partition_routes(self):
        scope = Range("192.168.1.0/24")
        routes = [
            {"dst": "192.168.1.0/25", "dev": "eth0"},
            {"dst": "192.168.1.128/25", "dev": "eth1"},
        ]
        result = classify_scope(scope, (), (), RULES, routes)
        self.assertEqual(result.state, "Unknown")  # No privileged or target proof.
        self.assertEqual(len(result.routes), 2)
        self.assertIn(
            "no initial route", classify_scope(scope, (), (), RULES, routes[:1]).reason
        )
        self.assertIn(
            "Ambiguous",
            classify_scope(scope, (), (), RULES, routes + [routes[0]]).reason,
        )
        bad = routes + [{"dst": "192.168.1.100/32", "type": "blackhole"}]
        self.assertIn("Unsupported", classify_scope(scope, (), (), RULES, bad).reason)

    def test_policy_scope(self):
        scope = Range("192.168.1.0/24")
        routes = [{"dst": "default", "dev": "eth0", "gateway": "192.0.2.1"}]
        unrelated = {
            "priority": 100,
            "src": "all",
            "dst": "198.18.0.0",
            "dstlen": 30,
            "table": "2022",
        }
        self.assertTrue(
            classify_scope(scope, (), (), RULES + [unrelated], routes).routes
        )
        self.assertFalse(
            classify_scope(
                scope, (), (), RULES + [{**unrelated, "not": None}], routes
            ).routes
        )
        self.assertFalse(
            classify_scope(
                scope,
                (),
                (),
                RULES + [{"priority": 100, "fwmark": 1, "table": 2022}],
                routes,
            ).routes
        )
