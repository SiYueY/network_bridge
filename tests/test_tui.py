"""Real Textual layout and command routing, without fake native owners."""

import tempfile
import unittest
from pathlib import Path

from textual.widgets import Input

from network_bridge.config import save
from network_bridge.model import Config, Host, Profile, Remote
from network_bridge.recovery import RiskJournal
from network_bridge.tui.app import BridgeApp
from network_bridge.tui.commands import parse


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

    def test_command_boundary(self):
        self.assertEqual(parse("/connect lab"), ("/connect", "lab"))
        with self.assertRaises(ValueError):
            parse("ssh example.test")
