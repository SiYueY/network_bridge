import json
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from network_bridge.dds.access import DirectAccess, start_direct
from network_bridge.dds.bridge import check_reclaim_scope
from network_bridge.dds.configuration import RouterConfigs, generate_configs
from network_bridge.dds.discovery import MAX_LINE, Directory, parse_line, volatile_scope
from network_bridge.dds.environment import render_environment
from network_bridge.model import Builtin, DdsIntent, OperationError, TopicRule

EVENT = b"New endpoint discovered: Endpoint{01.0f.23.d4.07.00.c0.0e.00.00.00.00|0.0.1.3;writer;Topic{rt/nb_lab/low_state;h10_w::msg::dds_::LowState_;TopicQoS{durability(Fuzzy{Level(SET) VOLATILE});depth(Fuzzy{Level(DEFAULT) 5000})}(payload::rtps::v0)};SpecificEndpointQoS{Partitions{};OwnershipStrength{0}};Active;lan}.\n"


class DdsTests(unittest.IsolatedAsyncioTestCase):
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
        self.assertEqual(
            left["participants"][0]["whitelist-interfaces"],
            ["127.0.0.1", "198.51.100.2"],
        )

        physical_direct = replace(policy, local_interface="192.0.2.9")
        physical = json.loads(generate_configs("direct", physical_direct).local)
        self.assertEqual(
            physical["participants"][1]["whitelist-interfaces"],
            ["127.0.0.1", "192.0.2.9"],
        )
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
        loopback = render_environment(Path("/tmp/test with spaces"), 42, True)
        self.assertIn("ROS_DOMAIN_ID=42", loopback.shell)
        self.assertIn("FASTRTPS_DEFAULT_PROFILES_FILE=", loopback.shell)
        self.assertIsNotNone(loopback.xml)
        self.assertIn("<useBuiltinTransports>false", loopback.xml)
        self.assertIn("127.0.0.1", loopback.xml)

        physical = render_environment(Path("/tmp/test with spaces"), 42, False)
        self.assertIn("ROS_DOMAIN_ID=42", physical.shell)
        self.assertIn("unset FASTRTPS_DEFAULT_PROFILES_FILE", physical.shell)
        self.assertIn("unset ROS_LOCALHOST_ONLY", physical.shell)
        self.assertIn("unset ROS_AUTOMATIC_DISCOVERY_RANGE", physical.shell)
        self.assertIsNone(physical.xml)
        self.assertNotIn("humble", physical.shell.lower())
        self.assertNotIn("jazzy", physical.shell.lower())

    def test_echo_boundaries(self):
        directory = Directory("restart", frozenset({"lan", "wan"}))
        # Distinct participant/GUID keys do not collapse same-name/type sources.
        alternate = EVENT.replace(b"0.0.1.3;", b"0.0.2.3;")
        different_type = EVENT.replace(b"0.0.1.3;", b"0.0.3.3;").replace(
            b"LowState_", b"AnotherType_"
        )
        wan = EVENT.replace(b";lan}.", b";wan}.")
        directory.feed(EVENT + alternate + different_type + wan)
        self.assertEqual(len(directory.endpoints), 4)
        self.assertEqual(len(directory.source_topics()), 2)
        self.assertFalse(directory.incomplete)
        self.assertEqual(
            parse_line(EVENT.replace(b"Level(SET)", b"Level(UNKNOWN)")).qos[0][2],
            "UNKNOWN",
        )
        for invalid in (
            b"New endpoint discovered: invalid\n",
            EVENT.replace(b"LowState_", b"\xff"),
            b"New endpoint discovered: " + b"x" * MAX_LINE + b"\n",
        ):
            fresh = Directory("g", frozenset({"lan"}))
            fresh.feed(invalid)
            fresh.feed(EVENT)
            self.assertTrue(fresh.incomplete)
            self.assertEqual(len(fresh.source_topics()), 1)
        directory.feed(b"")
        self.assertTrue(directory.incomplete)

    def test_allowlist_with_blocklist_and_builtin_scope(self):
        base = DdsIntent(
            90,
            "192.0.2.1",
            filtering="allowlist",
            allowlist=(TopicRule("rt/*"),),
            blocklist=(TopicRule("rt/private*"),),
        )
        rendered = json.loads(generate_configs("direct", base).local)
        self.assertEqual(rendered["allowlist"], [{"name": "rt/*"}])
        self.assertEqual(rendered["blocklist"], [{"name": "rt/private*"}])

        allowed = replace(
            base,
            builtin_topics=(Builtin("rt/state", "Type", "reliable", "volatile", 1),),
        )
        generate_configs("direct", allowed)

        blocked = replace(
            base,
            builtin_topics=(
                Builtin("rt/private_state", "Type", "reliable", "volatile", 1),
            ),
        )
        with self.assertRaises(OperationError):
            generate_configs("direct", blocked)

        outside = replace(
            base,
            allowlist=(TopicRule("sensor/*"),),
            blocklist=(),
            builtin_topics=(Builtin("rt/state", "Type", "reliable", "volatile", 1),),
        )
        with self.assertRaises(OperationError):
            generate_configs("direct", outside)

    async def test_direct_access_wires_observed_reclaim_scope(self):
        event = parse_line(EVENT)
        policy = DdsIntent(
            90,
            "192.0.2.1",
            filtering="allowlist",
            allowlist=(TopicRule(event.name, event.type),),
            reclaim=True,
        )
        directory = Directory(
            "g",
            frozenset({"lan", "local"}),
            reclaim_allowed=frozenset({(event.name, event.type)}),
            reclaim_participants=frozenset({"lan", "local"}),
        )
        directory.feed(EVENT)
        handle = DirectAccess(
            SimpleNamespace(is_alive=lambda: True),
            directory,
            Path("/tmp/direct-reclaim"),
            False,
        )
        with (
            patch(
                "network_bridge.dds.access.generate_configs",
                return_value=RouterConfigs("{}", None),
            ),
            patch(
                "network_bridge.dds.access.start_local_config",
                AsyncMock(return_value=handle),
            ) as start_local,
        ):
            result = await start_direct(
                policy,
                Path("/router"),
                Path("/tmp/runtime"),
                preview=False,
                source_isolated=True,
                budget_confirmed=True,
                stable_volatile=True,
            )
        self.assertIs(result, handle)
        self.assertEqual(start_local.await_args.kwargs["reclaim_policy"], policy)

    def test_reclaim_config_requires_runtime_volatile_preflight(self):
        policy = DdsIntent(
            90,
            "192.0.2.1",
            filtering="allowlist",
            allowlist=(TopicRule("rt/state", "Type"),),
            reclaim=True,
        )
        with self.assertRaises(OperationError):
            generate_configs("direct", policy)
        generated = json.loads(
            generate_configs("direct", policy, stable_volatile=True).local
        )
        self.assertTrue(generated["specs"]["remove-unused-entities"])

    def test_reclaim_observed_scope(self):
        directory = Directory("g", frozenset({"lan", "wan"}))
        directory.feed(EVENT)
        event = parse_line(EVENT)
        allowed = frozenset({(event.name, event.type)})
        self.assertTrue(volatile_scope(directory, allowed, frozenset({"lan"})))
        directory.feed(EVENT.replace(b"VOLATILE", b"TRANSIENT_LOCAL"))
        self.assertFalse(volatile_scope(directory, allowed, frozenset({"lan"})))
        self.assertTrue(volatile_scope(directory, allowed, frozenset({"wan"})))

    def test_reclaim_requires_complete_observed_allowlist_and_runtime_guard(self):
        event = parse_line(EVENT)
        allowed = frozenset({(event.name, event.type), ("rt/other", "OtherType")})
        incomplete = Directory("g", frozenset({"lan"}))
        incomplete.feed(EVENT)
        self.assertFalse(
            volatile_scope(incomplete, allowed, frozenset({"lan"}), require_all=True)
        )

        exact = frozenset({(event.name, event.type)})
        guarded = Directory(
            "g",
            frozenset({"lan"}),
            reclaim_allowed=exact,
            reclaim_participants=frozenset({"lan"}),
        )
        guarded.feed(EVENT)
        policy = DdsIntent(
            90,
            "192.0.2.1",
            filtering="allowlist",
            allowlist=(TopicRule(event.name, event.type),),
            reclaim=True,
        )
        handle = DirectAccess(None, guarded, Path("/tmp/preview"), True)
        check_reclaim_scope(handle, policy)

        guarded.feed(EVENT.replace(b"VOLATILE", b"TRANSIENT_LOCAL"))
        self.assertTrue(guarded.reclaim_violation)
        with self.assertRaises(OperationError):
            check_reclaim_scope(handle, policy)

        previously_unconfigured = Directory("history", frozenset({"lan"}))
        previously_unconfigured.feed(EVENT.replace(b"VOLATILE", b"TRANSIENT_LOCAL"))
        previously_unconfigured.feed(EVENT)
        previously_unconfigured.set_reclaim_guard(exact, frozenset({"lan"}))
        history_handle = DirectAccess(
            None, previously_unconfigured, Path("/tmp/preview-history"), True
        )
        with self.assertRaises(OperationError):
            check_reclaim_scope(history_handle, policy)

        eof_only = Directory("eof", frozenset({"lan"}))
        eof_only.feed(EVENT)
        eof_handle = DirectAccess(None, eof_only, Path("/tmp/preview-eof"), True)
        check_reclaim_scope(eof_handle, policy)
        eof_only.feed(b"")
        check_reclaim_scope(eof_handle, policy, allow_eof=True)

        malformed = Directory("malformed", frozenset({"lan"}))
        malformed.feed(b"New endpoint discovered: invalid\n")
        malformed.feed(b"")
        malformed_handle = DirectAccess(
            None, malformed, Path("/tmp/preview-malformed"), True
        )
        with self.assertRaises(OperationError):
            check_reclaim_scope(malformed_handle, policy, allow_eof=True)

    def test_native_configuration_variants(self):
        rule = TopicRule("rt/state", "Type")
        base = DdsIntent(
            90, "192.0.2.1", bridge_wan_ip="198.51.100.1", local_wan_ip="198.51.100.2"
        )
        all_any = json.loads(
            generate_configs("direct", replace(base, trigger="any")).local
        )
        self.assertEqual(all_any["specs"]["discovery-trigger"], "any")
        self.assertNotIn("allowlist", all_any)
        self.assertNotIn("blocklist", all_any)
        block = json.loads(
            generate_configs(
                "direct",
                replace(base, filtering="blocklist", blocklist=(TopicRule("rt/*"),)),
            ).local
        )
        self.assertEqual(block["blocklist"], [{"name": "rt/*"}])
        builtin = Builtin(
            rule.name,
            rule.type,
            "reliable",
            "transient_local",
            2,
            keyed=True,
            partitions=False,
            ownership=False,
        )
        policy = replace(
            base,
            filtering="allowlist",
            allowlist=(rule,),
            builtin_topics=(builtin,),
            history_depth=16,
            threads=2,
        )
        configs = generate_configs("bridged", policy)
        local, bridge = json.loads(configs.local), json.loads(configs.bridge)
        for key in ("allowlist", "builtin-topics", "topics", "specs"):
            self.assertEqual(local[key], bridge[key])
        self.assertEqual(
            local["builtin-topics"], [{"name": "rt/state", "type": "Type"}]
        )
        self.assertEqual(
            local["topics"][0]["qos"],
            {
                "reliability": True,
                "durability": True,
                "history-depth": 2,
                "keyed": True,
                "partitions": False,
                "ownership": False,
            },
        )
        self.assertEqual(local["specs"]["qos"], {"history-depth": 16})
        self.assertEqual(local["specs"]["threads"], 2)
        with self.assertRaises(OperationError):
            generate_configs(
                "direct",
                replace(base, filtering="allowlist", allowlist=(rule,), reclaim=True),
            )
