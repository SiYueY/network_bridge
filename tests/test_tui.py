import tempfile
import unittest
from pathlib import Path

from network_bridge.model import (
    Builtin,
    Config,
    DdsIntent,
    Host,
    NetworkConfig,
    Remote,
    TopicRule,
)
from network_bridge.tui.app import BridgeApp
from network_bridge.tui.commands import parse, suggestions
from network_bridge.tui.dialogs import SettingsDialog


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

    async def test_settings_dialog_saves_current_config(self):
        app = self.make_app()
        path = app.config_path
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.click("#settings")
            await pilot.pause()
            self.assertIsInstance(app.screen, SettingsDialog)
            await pilot.click("#settings-save")
            await pilot.pause()
            self.assertTrue(path.is_file())
            self.assertEqual(app.config_path, path)
            self.assertIsNotNone(app.config_stamp)

    async def test_settings_preserve_unexpanded_dds_builtin(self):
        app = self.make_app()
        builtin = Builtin(
            "rt/state",
            "pkg::State",
            "reliable",
            "volatile",
            2,
            keyed=True,
        )
        config = Config(
            1,
            app.session.config.network,
            dds=DdsIntent(
                90,
                "192.0.2.1",
                filtering="allowlist",
                allowlist=(TopicRule("rt/state", "pkg::State"),),
                builtin_topics=(builtin,),
                history_depth=8,
            ),
        )
        await app.session.apply_config(config)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.click("#settings")
            await pilot.pause()
            await pilot.click("#settings-save")
            await pilot.pause()
        self.assertEqual(app.session.config.dds.builtin_topics, (builtin,))
        self.assertEqual(app.session.config.dds.history_depth, 8)

    async def test_expanded_canvas_uses_84_columns(self):
        app = self.make_app()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            self.assertEqual(app.query_one("#workspace").size.width, 84)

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

    def test_production_command_contract(self):
        self.assertEqual(
            parse("/dds start confirm trust"),
            ("/dds", "start", "confirm", "trust"),
        )
        self.assertEqual(parse("/tcp start 1"), ("/tcp", "start", "1"))
        self.assertEqual(
            parse("/internet start confirm"),
            ("/internet", "start", "confirm"),
        )
        self.assertEqual(
            parse("/shell robot trust"),
            ("/shell", "robot", "trust"),
        )
        with self.assertRaises(ValueError):
            parse("/dds start")
        with self.assertRaises(ValueError):
            parse("/internet start")
        self.assertIn("/dds preview confirm", suggestions("/dds p", ()))

    def test_removed_commands_stay_removed(self):
        for command in ("/profile", "/upload", "/download"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                parse(command)


if __name__ == "__main__":
    unittest.main()
