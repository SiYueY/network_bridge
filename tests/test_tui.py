"""Real Textual layout and command routing, without fake native owners."""

import tempfile
import unittest
from pathlib import Path

from textual.widgets import Button, Input

from network_bridge.config import save
from network_bridge.model import Config, DdsIntent, Host, Profile, Remote, TopicRule
from network_bridge.recovery import RiskJournal
from network_bridge.tui.app import BridgeApp
from network_bridge.tui.commands import parse
from network_bridge.tui.screens import dds_candidate, dds_fields


class TuiTests(unittest.IsolatedAsyncioTestCase):
    async def test_layout_and_actual_selection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile = Profile(
                "direct", (("robot", Remote("192.0.2.4", Host("192.0.2.4", "dev"))),)
            )
            config = root / "profiles.json"
            save(config, Config(1, (("lab", profile),), "lab"))
            for size in ((80, 24), (120, 40)):
                app = BridgeApp(config, root, RiskJournal(root / "state"), root, "lab")
                async with app.run_test(size=size) as pilot:
                    self.assertEqual(app.session.snapshot().profile, profile)
                    self.assertFalse(app.session.snapshot().units)
                    self.assertLessEqual(app.query_one("#bar").region.bottom, size[1])
                    self.assertIn(
                        "Transparent unavailable",
                        str(app.query_one("#feature-mapping").label),
                    )
                    await pilot.click("#settings")
                    await pilot.pause()
                    self.assertEqual(type(app.screen).__name__, "Details")
                    await pilot.press("escape")
                    await pilot.pause()
                    self.assertFalse(app.busy)
                    field = app.query_one("#command", Input)
                    field.focus()
                    field.value = "/tcp start"
                    await pilot.press("enter")
                    await pilot.pause()
                    self.assertEqual(type(app.screen).__name__, "Details")
                    self.assertFalse(app.session.snapshot().units)
                    await pilot.press("escape")
                    await pilot.pause()

    async def test_original_form_layout_and_submit_behavior(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile = Profile(
                "direct",
                (("robot", Remote("192.0.2.4", Host("192.0.2.4", "dev"))),),
                dds=DdsIntent(90, "127.0.0.1"),
            )
            config = root / "profiles.json"
            save(config, Config(1, (("lab", profile),), "lab"))
            app = BridgeApp(config, root, RiskJournal(root / "state"), root, "lab")
            async with app.run_test(size=(80, 24)) as pilot:
                command = app.query_one("#command", Input)
                command.focus()
                command.value = "/dds preview"
                await pilot.press("enter")
                await pilot.pause()
                self.assertEqual(
                    tuple(key for key, _, _ in app.screen.fields),
                    (
                        "domain",
                        "lan",
                        "loopback",
                        "bwan",
                        "lwan",
                        "arch",
                        "filter",
                        "rules",
                        "trigger",
                        "reclaim",
                        "isolated",
                    ),
                )
                self.assertFalse(app.screen.query("#form-error"))
                # The original form dismisses on submit; invalid input is
                # then rejected before preparation or any native activity.
                app.screen.query_one("#accept", Button).press()
                await pilot.pause()
                self.assertEqual(type(app.screen).__name__, "Screen")
                self.assertFalse(app.busy)
                self.assertFalse(app.session.snapshot().units)
                self.assertFalse(app.journal.records)

    def test_original_single_rules_field_preserves_scope(self):
        for mode in ("allowlist", "blocklist"):
            rule = (TopicRule("rt/lowstate"),)
            policy = DdsIntent(
                90,
                "127.0.0.1",
                filtering=mode,
                allowlist=rule if mode == "allowlist" else (),
                blocklist=rule if mode == "blocklist" else (),
            )
            fields = {key: value for key, _, value in dds_fields(policy, False)}
            self.assertNotIn("blocked", fields)
            fields["isolated"] = "yes"
            self.assertEqual(
                dds_candidate(policy, fields, preview=False, bridged=False), policy
            )

    def test_command_boundary(self):
        self.assertEqual(parse("/connect lab"), ("/connect", "lab"))
        with self.assertRaises(ValueError):
            parse("ssh example.test")
