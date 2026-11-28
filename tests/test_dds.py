import json
import unittest
from pathlib import Path

from network_bridge.dds.configuration import generate_configs
from network_bridge.dds.discovery import Directory, parse_line
from network_bridge.dds.environment import render_environment
from network_bridge.model import DdsIntent, OperationError, TopicRule

EVENT = b"New endpoint discovered: Endpoint{01.0f.23.d4.07.00.c0.0e.00.00.00.00|0.0.1.3;writer;Topic{rt/nb_lab/low_state;h10_w::msg::dds_::LowState_;TopicQoS{durability(Fuzzy{Level(SET) VOLATILE});depth(Fuzzy{Level(DEFAULT) 5000})}(payload::rtps::v0)};SpecificEndpointQoS{Partitions{};OwnershipStrength{0}};Active;lan}.\n"


class DdsTests(unittest.TestCase):
    def test_configs(self):
        policy = DdsIntent(
            90,
            "192.0.2.1",
            bridge_wan_ip="198.51.100.1",
            local_wan_ip="198.51.100.2",
            filtering="allowlist",
            allowlist=(TopicRule("rt/state", "Type"),),
            history_depth=10,
        )
        direct = generate_configs("direct", policy)
        self.assertEqual(
            [p["kind"] for p in json.loads(direct.local)["participants"]],
            ["local", "local", "echo"],
        )
        pair = generate_configs("bridged", policy)
        left, right = json.loads(pair.local), json.loads(pair.bridge)
        self.assertEqual(left["allowlist"], right["allowlist"])
        self.assertEqual(left["specs"]["qos"]["history-depth"], 10)
        preview = json.loads(generate_configs("bridged", policy, preview=True).bridge)
        self.assertEqual(
            [p["kind"] for p in preview["participants"]], ["local", "echo"]
        )
        self.assertNotIn("allowlist", preview)
        with self.assertRaises(OperationError):
            generate_configs(
                "direct", DdsIntent(90, "192.0.2.1", filtering="allowlist")
            )

    def test_directory(self):
        event = parse_line(EVENT)
        self.assertEqual(event.qos[0], ("durability", "VOLATILE", "SET"))
        directory = Directory("g", frozenset({"lan"}))
        directory.feed(EVENT[:75])
        directory.feed(EVENT[75:])
        self.assertEqual(directory.source_topics(), ((event.name, event.type),))
        removed = EVENT.replace(
            b"New endpoint discovered:", b"Endpoint removed:"
        ).replace(b";Active;", b";Inactive;")
        directory.feed(removed)
        self.assertFalse(directory.source_topics())
        self.assertFalse(directory.incomplete)
        directory.feed(removed)
        self.assertTrue(directory.incomplete)
        self.assertIsNone(parse_line(b"DDS Router running."))

    def test_environment(self):
        for profile in ("humble", "jazzy"):
            e = render_environment(Path("/tmp/test with spaces"), 42, profile)
            self.assertIn("ROS_DOMAIN_ID=42", e.shell)
            self.assertIn("<useBuiltinTransports>false", e.xml)
            self.assertIn("127.0.0.1", e.xml)
