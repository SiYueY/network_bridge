import tempfile
import unittest
from pathlib import Path

from network_bridge.model import Config, Host, NetworkConfig, Remote
from network_bridge.tui.app import BridgeApp
from network_bridge.tui.commands import parse, suggestions


class TuiTests(unittest.IsolatedAsyncioTestCase):
    def make_app(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        config = Config(
            1,
            NetworkConfig(
                "direct",
                (("robot", Remote("192.0.2.2", Host("robot.test", "dev"))),),
            ),
        )
        return BridgeApp(
            root / "config.yaml",
            config,
            None,
            root / "runtime",
            root / "tools",
            root / "known_hosts",
        )

    async def asyncTearDown(self):
        if hasattr(self, "temp"):
            self.temp.cleanup()

    async def test_main_screen_uses_current_config(self):
        app = self.make_app()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            self.assertEqual(app.session.config.network.topology, "direct")
            self.assertFalse(app.query_one("#middle").display)
            self.assertIn("/shell robot", suggestions("/shell", ("robot",)))
            self.assertEqual(parse("/config reload"), ("/config", "reload"))

    def test_geometry_has_only_closed_baseline(self):
        css = (
            Path(__file__).resolve().parents[1] / "network_bridge" / "tui" / "app.tcss"
        ).read_text()
        self.assertIn("width: 76", css)
        self.assertIn("height: 22", css)
        self.assertIn("width: 72", css)
        self.assertIn("height: 18", css)
        self.assertNotIn("width: 80", css)
        self.assertNotIn("height: 16", css)

    def test_removed_commands_stay_removed(self):
        for command in ("/profile", "/upload", "/download"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                parse(command)


if __name__ == "__main__":
    unittest.main()
