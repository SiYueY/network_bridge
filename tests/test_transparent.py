import unittest
from unittest.mock import AsyncMock, patch

from network_bridge.model import OperationError, Range
from network_bridge.network import InterfaceAddress
from network_bridge.transparent import inspect_scope, overlaps, scope_bounds


class TransparentTests(unittest.IsolatedAsyncioTestCase):
    def test_scope_validation_and_overlap(self):
        net, first, last = scope_bounds(Range("192.0.2.0/24", 80, 90))
        self.assertEqual(str(net), "192.0.2.0/24")
        self.assertEqual((first, last), (80, 90))
        self.assertTrue(
            overlaps(
                Range("192.0.2.0/24", 80, 90),
                Range("192.0.2.10/32", 85, 85),
            )
        )
        self.assertFalse(
            overlaps(
                Range("192.0.2.0/24", 80, 90),
                Range("198.51.100.0/24", 80, 90),
            )
        )
        for bad in (
            Range("0.0.0.0/0"),
            Range("127.0.0.0/8"),
            Range("224.0.0.0/4"),
            Range("192.0.2.0/24", 100, 90),
        ):
            with self.subTest(bad=bad), self.assertRaises(OperationError):
                scope_bounds(bad)

    async def test_only_finite_conflicts_are_decided(self):
        local = (InterfaceAddress("eth0", "192.0.2.10", 24, True),)
        with patch(
            "network_bridge.transparent.addresses",
            AsyncMock(return_value=local),
        ):
            conflict = await inspect_scope(
                Range("192.0.2.10/32"),
                (),
            )
            self.assertEqual(conflict.state, "Conflict")

            unknown = await inspect_scope(
                Range("198.51.100.10/32"),
                ("192.0.2.1",),
            )
            self.assertEqual(unknown.state, "Unknown")
            self.assertIn("not qualified", unknown.reason)

            occupied = await inspect_scope(
                Range("198.51.100.0/24", 80, 90),
                (),
                (Range("198.51.100.8/32", 85, 85),),
            )
            self.assertEqual(occupied.state, "Conflict")


if __name__ == "__main__":
    unittest.main()
