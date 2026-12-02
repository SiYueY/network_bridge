import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from textual.widgets import Input, Select, TabbedContent, TextArea

from network_bridge.config import save
from network_bridge.model import (
    Builtin,
    Config,
    DdsIntent,
    ErrorCode,
    Host,
    Mapping,
    NetworkConfig,
    OperationError,
    Remote,
    TopicRule,
)
from network_bridge.tui.app import BridgeApp
from network_bridge.tui.commands import parse, suggestions
from network_bridge.tui.dialogs import (
    ChoiceDialog,
    ConfirmDialog,
    HostDialog,
    RemoteDialog,
    SettingsDialog,
    TemporaryMappingDialog,
    TopicSelectionDialog,
)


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

    async def test_f1_and_connect_open_their_actual_workflows(self):
        app = self.make_app()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("f1")
            await pilot.pause()
            self.assertIsInstance(app.screen, SettingsDialog)
            self.assertEqual(app.screen.query_one(TabbedContent).active, "general")
            await pilot.click("#settings-cancel")
            await pilot.pause()

            command = app.query_one("#command", Input)
            command.value = "/connect"
            command.focus()
            await pilot.press("enter")
            await pilot.pause()
            self.assertIsInstance(app.screen, ChoiceDialog)
            self.assertTrue(app.screen.query_one("#cancel"))

    async def test_topic_selection_returns_exact_rules_and_blocks_incomplete(self):
        app = self.make_app()
        topics = (("rt/state", "pkg::State"), ("rt/cmd", "pkg::Command"))
        results = []
        async with app.run_test(size=(80, 24)) as pilot:
            dialog = TopicSelectionDialog(
                topics, selected=(TopicRule("rt/state", "pkg::State"),)
            )
            app.push_screen(dialog, callback=results.append)
            await pilot.pause()
            self.assertTrue(dialog.query_one("#topic-0").value)
            self.assertFalse(dialog.query_one("#topic-1").value)
            await pilot.click("#topic-1")
            await pilot.click("#use")
            await pilot.pause()
            self.assertEqual(
                results,
                [
                    (
                        TopicRule("rt/state", "pkg::State"),
                        TopicRule("rt/cmd", "pkg::Command"),
                    )
                ],
            )

            incomplete = TopicSelectionDialog(topics, incomplete=True)
            app.push_screen(incomplete)
            await pilot.pause()
            self.assertTrue(incomplete.query_one("#use").disabled)
            await pilot.click("#cancel")

    async def test_network_shortcuts_reuse_host_detail_pages(self):
        app = self.make_app()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("f2")
            await pilot.pause()
            self.assertIsInstance(app.screen, SettingsDialog)
            self.assertEqual(
                app.screen.query_one(TabbedContent).active, "network-settings"
            )
            await pilot.click("#settings-cancel")
            await pilot.pause()

            await pilot.click("#local")
            await pilot.pause()
            self.assertIsInstance(app.screen, HostDialog)
            self.assertEqual(len(app.screen.query("#host-name")), 0)
            await pilot.click("#cancel")
            await pilot.pause()

            await pilot.click("#remote")
            await pilot.pause()
            self.assertIsInstance(app.screen, RemoteDialog)
            self.assertEqual(len(app.screen.query("#remote-ssh-host")), 1)
            await pilot.click("#cancel")
            await pilot.pause()

    async def test_remote_dialog_edits_structured_target_fields(self):
        app = self.make_app()
        results = []
        async with app.run_test(size=(80, 24)) as pilot:
            dialog = RemoteDialog(app.session.config.network)
            app.push_screen(dialog, callback=results.append)
            await pilot.pause()
            dialog.query_one("#remote-select", Select).value = RemoteDialog.NEW
            await pilot.pause()
            dialog.query_one("#remote-name").value = "sensor"
            dialog.query_one("#remote-address").value = "192.0.2.5"
            dialog.query_one("#remote-ssh-host").value = "sensor.test"
            dialog.query_one("#remote-ssh-user").value = "operator"
            dialog.query_one("#remote-ssh-port").value = "2222"
            await pilot.click("#save-remote")
            await pilot.pause()
        self.assertEqual(
            results,
            [
                (
                    ("robot", Remote("192.0.2.2", Host("robot.test", "dev"))),
                    (
                        "sensor",
                        Remote("192.0.2.5", Host("sensor.test", "operator", 2222)),
                    ),
                )
            ],
        )

    async def test_temporary_mapping_dialog_returns_non_persisted_mapping(self):
        app = self.make_app()
        results = []
        async with app.run_test(size=(80, 24)) as pilot:
            dialog = TemporaryMappingDialog(("robot",))
            app.push_screen(dialog, callback=results.append)
            await pilot.pause()
            dialog.query_one("#temporary-direction", Select).value = "reverse"
            dialog.query_one("#temporary-target", Select).value = "robot"
            dialog.query_one("#temporary-destination").value = "127.0.0.1"
            dialog.query_one("#temporary-destination-port").value = "8080"
            dialog.query_one("#temporary-listen-port").value = "18080"
            dialog.query_one("#temporary-reverse").value = True
            await pilot.click("#start")
            await pilot.pause()
        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0].mapping,
            Mapping("reverse", "robot", "127.0.0.1", 8080, 18080),
        )
        self.assertTrue(results[0].confirm_reverse)
        self.assertIsNone(app.session.config.tcp)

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

    async def test_network_settings_is_navigation_not_host_text_form(self):
        app = self.make_app()
        async with app.run_test(size=(80, 24)) as pilot:
            dialog = SettingsDialog(
                app.config_path,
                app.session.config,
                initial_tab="network-settings",
                local_ips=("192.0.2.10",),
            )
            await app.push_screen(dialog)
            await pilot.pause()
            self.assertEqual(str(dialog.query_one("#topology").value), "direct")
            self.assertEqual(len(dialog.query("#bridge-host")), 0)
            self.assertEqual(len(dialog.query("#remotes")), 0)
            self.assertFalse(dialog.query_one("#network-bridge").display)
            self.assertFalse(dialog.query_one("#dds-bridged-fields").display)
            self.assertTrue(dialog.query_one("#network-local"))
            self.assertTrue(dialog.query_one("#network-remotes"))

    async def test_slash_save_uncertainty_never_reports_success(self):
        app = self.make_app()
        stamp = save(app.config_path, app.session.config)
        app.config_stamp = stamp
        messages = []
        async with app.run_test(size=(80, 24)):
            with (
                patch.object(
                    app,
                    "notify",
                    side_effect=lambda message, *args, **kwargs: messages.append(
                        (str(message), kwargs.get("severity"))
                    ),
                ),
                patch(
                    "network_bridge.tui.app.save",
                    side_effect=OperationError(
                        ErrorCode.PERSISTENCE_UNCERTAIN,
                        "Directory fsync failed",
                        "config",
                    ),
                ),
                patch(
                    "network_bridge.tui.app.load",
                    return_value=(app.session.config, stamp),
                ),
            ):
                await app.execute("/config save")
        self.assertTrue(
            any("durability was not confirmed" in text for text, _ in messages)
        )
        self.assertFalse(any("Configuration saved:" in text for text, _ in messages))

    async def test_filter_mode_change_requires_explicit_rule_clear(self):
        app = self.make_app()
        config = Config(
            1,
            app.session.config.network,
            dds=DdsIntent(
                90,
                "192.0.2.1",
                filtering="allowlist",
                allowlist=(TopicRule("rt/state", "pkg::State"),),
            ),
        )
        await app.session.apply_config(config)
        async with app.run_test(size=(80, 24)) as pilot:
            dialog = SettingsDialog(app.config_path, app.session.config)
            await app.push_screen(dialog)
            await pilot.pause()
            selector = dialog.query_one("#dds-filtering", Select)
            selector.value = "all"
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmDialog)
            await pilot.click("#cancel")
            await pilot.pause()
            self.assertEqual(selector.value, "allowlist")
            self.assertIn("rt/state", dialog.query_one("#dds-allowlist", TextArea).text)

            selector.value = "all"
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmDialog)
            await pilot.click("#confirm")
            await pilot.pause()
            self.assertEqual(selector.value, "all")
            self.assertEqual(dialog.query_one("#dds-allowlist", TextArea).text, "")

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
        self.assertEqual(parse("/internet uri"), ("/internet", "uri"))
        self.assertEqual(parse("/internet apt"), ("/internet", "apt"))
        self.assertEqual(parse("/internet shell"), ("/internet", "shell"))
        self.assertEqual(parse("/shell robot command"), ("/shell", "robot", "command"))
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
