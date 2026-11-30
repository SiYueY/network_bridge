"""Real Textual layout and command routing, without fake native owners."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from rich.cells import cell_len
from textual.widgets import Button, Input, Select, SelectionList, Static

from network_bridge.config import load, save
from network_bridge.model import (
    Builtin,
    Cleanup,
    Config,
    DdsIntent,
    Host,
    OperationError,
    Profile,
    Remote,
    TopicRule,
)
from network_bridge.recovery import RiskJournal
from network_bridge.session import UnitSnapshot
from network_bridge.tui.app import BridgeApp
from network_bridge.tui.commands import parse, suggestions
from network_bridge.tui.screens import (
    Form,
    Topics,
    dds_candidate,
    dds_fields,
    profile_candidate,
    profile_fields,
)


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
                    rows = [
                        app.query_one(f"#feature-{name}", Button)
                        for name in ("dds", "mapping", "internet", "shell", "files")
                    ]
                    self.assertEqual(len({row.region.x for row in rows}), 1)
                    self.assertEqual(len({row.region.width for row in rows}), 1)
                    self.assertEqual(
                        len(
                            {cell_len(row.label.plain.split("Idle")[0]) for row in rows}
                        ),
                        1,
                    )
                    self.assertEqual(app.query_one("#workspace").region.size, (80, 18))
                    self.assertEqual(app.query_one("#command").styles.border.top[0], "")
                    panel = app.query_one("#bridge").region
                    command = app.query_one("#command").region
                    self.assertEqual(command.size, (67, 1))
                    self.assertEqual(command.y, panel.bottom)
                    self.assertEqual(
                        app.query_one("#global-status", Static).render(), ""
                    )
                    self.assertEqual(app.query_one("#bar").region.size, (76, 1))
                    for row in rows:
                        self.assertEqual(row.region.x - panel.x, 4)
                        self.assertEqual(panel.right - row.region.right, 4)
                        self.assertLessEqual(
                            cell_len(row.label.plain), row.region.width
                        )
                    rows[0].focus()
                    await pilot.press("down")
                    self.assertEqual(app.focused.id, "feature-mapping")
                    await pilot.press("up")
                    self.assertEqual(app.focused.id, "feature-dds")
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

    async def test_topology_visibility_before_and_after_profile_selection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            remotes = (("robot", Remote("192.0.2.4", Host("192.0.2.4", "dev"))),)
            config = root / "profiles.json"
            save(
                config,
                Config(
                    1,
                    (
                        ("direct", Profile("direct", remotes)),
                        (
                            "bridged",
                            Profile(
                                "bridged", remotes, bridge=Host("192.0.2.3", "dev")
                            ),
                        ),
                    ),
                ),
            )
            for size in ((80, 24), (120, 40)):
                app = BridgeApp(config, root, RiskJournal(root / "state"), root)
                async with app.run_test(size=size) as pilot:
                    self.assertIsNone(app.session.snapshot().profile)
                    self.assertTrue(app.query_one("#middle").display)
                    self.assertTrue(app.query_one("#wifi").display)
                    self.assertIn(
                        "Not selected", str(app.query_one("#middle", Button).label)
                    )
                    for name, visible in (("direct", False), ("bridged", True)):
                        await app.select_profile(name)
                        app.refresh_snapshot()
                        await pilot.pause()
                        self.assertEqual(app.query_one("#middle").display, visible)
                        self.assertEqual(app.query_one("#wifi").display, visible)
                        self.assertFalse(app.session.snapshot().units)

    async def test_keyboard_navigation_and_fixed_dialogs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            app = BridgeApp(
                root / "profiles.json", root, RiskJournal(root / "state"), root
            )
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.press("down")
                self.assertEqual(app.focused.id, "feature-dds")
                await pilot.press("down")
                self.assertEqual(app.focused.id, "feature-mapping")
                await pilot.press("ctrl+l")
                self.assertEqual(app.focused.id, "command")
                await pilot.press("f2")
                await pilot.pause()
                self.assertEqual(type(app.screen).__name__, "Form")
                self.assertEqual(app.focused.id, "field-0")
                self.assertIsInstance(app.screen.query_one("#field-0"), Select)
                self.assertEqual(app.screen.query_one(".dialog").region.size, (78, 16))
                self.assertEqual(
                    app.screen.query_one(".dialog-body").region.size, (74, 13)
                )
                self.assertEqual(app.screen.query_one(".actions").region.size, (73, 1))
                await pilot.press("enter")
                await pilot.pause()
                self.assertTrue(app.screen.query_one("#field-0", Select).expanded)
                await pilot.press("escape")
                await pilot.pause()
                self.assertIsInstance(app.screen, Form)
                self.assertFalse(app.screen.query_one("#field-0", Select).expanded)
                await pilot.click("#accept")
                await pilot.pause()
                self.assertEqual(app.screen.heading, "Network configuration")
                self.assertEqual(app.focused.id, "field-0")
                self.assertTrue(app.screen.query_one("#field-2").disabled)
                await pilot.press("enter")
                self.assertEqual(app.focused.id, "field-1")
                await pilot.press("tab")
                self.assertEqual(app.focused.id, "field-5")
                await pilot.press("escape")
                await pilot.pause()
                await pilot.press("f1")
                await pilot.pause()
                self.assertEqual(type(app.screen).__name__, "Details")
                await pilot.press("pagedown", "escape")
                await pilot.pause()
                await pilot.press("ctrl+q")
                await pilot.pause()
                self.assertEqual(type(app.screen).__name__, "Confirm")
                self.assertEqual(app.focused.id, "cancel")
                await pilot.press("enter")
                await pilot.pause()
                self.assertEqual(len(app.screen_stack), 1)
                screen = Topics(
                    UnitSnapshot(
                        "fixture",
                        "dds",
                        "Ready",
                        Cleanup.CONFIRMED,
                        topics=(("rt/a", "A"), ("rt/b", "B")),
                    )
                )
                await app.push_screen(screen)
                await pilot.pause()
                self.assertEqual(app.focused.id, "topic-search")
                await pilot.press("enter")
                self.assertEqual(app.focused.id, "topics-list")
                await pilot.press("space")
                self.assertTrue(app.screen.query_one(SelectionList).selected)
                await pilot.press("escape")
                await pilot.pause()
                self.assertEqual(len(app.screen_stack), 1)

    async def test_dds_form_layout_and_validation(self):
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
                    ("domain", "lan", "loopback", "isolated"),
                )
                self.assertFalse(app.screen.query_one("#form-error").display)
                app.screen.query_one("#accept", Button).press()
                await pilot.pause()
                self.assertIsInstance(app.screen, Form)
                self.assertTrue(app.screen.query_one("#form-error").display)
                self.assertFalse(app.session.snapshot().units)
                self.assertFalse(app.journal.records)
                body = app.screen.query_one(".dialog-body")
                actions = app.screen.query_one(".actions")
                fixed = actions.region
                for pos in range(int(body.max_scroll_y) + 1):
                    body.scroll_to(y=pos, animate=False, immediate=True)
                    await pilot.pause()
                    self.assertEqual(actions.region, fixed)
                    self.assertEqual(body.region.bottom, actions.region.y)
                    self.assertTrue(
                        all(
                            group.region.right == actions.region.right
                            for group in app.screen.query(".dialog-group")
                        )
                    )
                await pilot.press("escape")
                await pilot.pause()
                self.assertFalse(app.busy)

    def test_single_rules_field_preserves_scope(self):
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

    def test_advanced_configuration_roundtrip(self):
        dds = DdsIntent(
            90,
            "192.0.2.1",
            bridge_wan_port=12666,
            local_wan_port=12777,
            filtering="allowlist",
            allowlist=(TopicRule("rt/lowstate", "T"),),
            blocklist=(TopicRule("rt/unsafe"),),
            builtin_topics=(Builtin("rt/static", "S", "reliable", "volatile", 2),),
            history_depth=5,
            threads=2,
        )
        profile = Profile(
            "direct",
            (
                (
                    "robot",
                    Remote(
                        "192.0.2.4",
                        Host("robot.example.test", "dev", 2222, "/tmp/a key"),
                    ),
                ),
                ("camera", Remote("192.0.2.5")),
            ),
            dds=dds,
        )
        config = Config(1, (("lab", profile),), "lab")
        fields = {key: value for key, _, value in profile_fields("lab", profile)}
        self.assertNotIn("remote_name", fields)
        self.assertEqual(profile_candidate(config, profile, fields), config)
        dds_values = {
            key: value for key, _, value in dds_fields(dds, False, configure=True)
        }
        dds_values["loopback"] = "43"
        self.assertEqual(
            dds_candidate(
                dds, dds_values, preview=False, bridged=False, configure=True
            ),
            replace(dds, loopback_domain=43),
        )
        single = replace(profile, remotes=(profile.remotes[0],))
        single_config = Config(1, (("lab", single),), "lab")
        fields = {key: value for key, _, value in profile_fields("lab", single)}
        self.assertEqual(
            profile_candidate(single_config, single, fields), single_config
        )
        fields["remote_user"] = "changed"
        with self.assertRaises(ValueError):
            profile_candidate(single_config, single, fields)

    async def test_external_config_conflict_and_explicit_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "profiles.json"
            original = Profile("direct", ())
            save(path, Config(1, (("lab", original),), "lab"))
            app = BridgeApp(path, root, RiskJournal(root / "state"), root, "lab")
            async with app.run_test(size=(80, 24)):
                changed = replace(original, remotes=(("robot", Remote("192.0.2.4")),))
                save(path, Config(1, (("lab", changed),), "lab"))
                with self.assertRaises(ValueError):
                    app.persist_config(app.config)
                self.assertEqual(dict(load(path).profiles)["lab"], changed)
                self.assertEqual(app.session.snapshot().profile, original)
                app.reload_config()
                self.assertEqual(app.session.snapshot().profile, original)
                await app.select_profile("lab")
                self.assertEqual(app.session.snapshot().profile, changed)
                path.write_text("invalid")
                with self.assertRaises(OperationError):
                    app.reload_config()
                self.assertEqual(app.session.snapshot().profile, changed)

    async def test_suggestions_and_resize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = BridgeApp(
                root / "profiles.json", root, RiskJournal(root / "state"), root
            )
            async with app.run_test(size=(120, 40)) as pilot:
                field = app.query_one("#command", Input)
                field.value = "/he"
                await pilot.pause()
                self.assertTrue(app.query_one("#suggestions").display)
                self.assertEqual(
                    app.query_one("#suggestions").region.right, field.region.right
                )
                await pilot.press("enter")
                await pilot.pause()
                self.assertEqual(field.value, "/help")
                self.assertFalse(app.busy)
                await pilot.press("enter")
                await pilot.pause()
                self.assertEqual(type(app.screen).__name__, "Details")
                await pilot.resize_terminal(65, 20)
                await pilot.pause()
                self.assertFalse(app.screen.query_one(".dialog").display)
                self.assertTrue(app.screen.query_one(".dialog-resize").display)
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                self.assertTrue(app.screen.query_one(".dialog").display)
                await pilot.press("escape")
                await pilot.pause()
                await pilot.resize_terminal(60, 18)
                await pilot.pause()
                self.assertFalse(app.query_one("#workspace").display)
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                self.assertTrue(app.query_one("#workspace").display)

    def test_command_boundary(self):
        self.assertEqual(parse("/connect lab"), ("/connect", "lab"))
        with self.assertRaises(ValueError):
            parse("ssh example.test")
        self.assertEqual(parse("/dds config"), ("/dds", "config"))
        self.assertIn(
            "/connect 'lab site'", suggestions("/connect ", ("lab site",), ())
        )
