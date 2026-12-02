import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from network_bridge.dds.access import DirectAccess
from network_bridge.dds.discovery import Directory
from network_bridge.model import (
    Cleanup,
    Config,
    DdsIntent,
    ErrorCode,
    Host,
    InternetIntent,
    Mapping,
    NetworkConfig,
    OperationError,
    OpResult,
    Remote,
    StartupCleanupError,
    TcpIntent,
    TopicRule,
)
from network_bridge.session import Session
from network_bridge.ssh import ManagementCleanupError


class FakeOwner:
    def __init__(self, cleanup=Cleanup.CONFIRMED):
        self.cleanup = cleanup
        self.stopped = False

    def is_alive(self):
        return not self.stopped

    async def stop(self):
        self.stopped = self.cleanup is Cleanup.CONFIRMED
        from network_bridge.model import OpResult

        return OpResult(
            "Stopped" if self.cleanup is Cleanup.CONFIRMED else "Unknown",
            error_code=None
            if self.cleanup is Cleanup.CONFIRMED
            else ErrorCode.CLEANUP_PENDING,
            cleanup=self.cleanup,
        )


class SessionTests(unittest.IsolatedAsyncioTestCase):
    def make_session(self, config=None):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        config = config or Config(
            1,
            NetworkConfig(
                "direct",
                (("robot", Remote("192.0.2.2", Host("robot.test", "dev"))),),
            ),
            dds=DdsIntent(90, "192.0.2.1"),
        )
        return Session(config, root / "run", root / "tools", root / "known_hosts")

    async def asyncTearDown(self):
        if hasattr(self, "temp"):
            self.temp.cleanup()

    async def test_apply_config_blocks_active_scope_change(self):
        session = self.make_session()
        owner = FakeOwner()
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch("network_bridge.session.start_direct", AsyncMock(return_value=owner)),
        ):
            await session.start_dds(source_isolated=True, budget_confirmed=True)
        changed = Config(
            1,
            NetworkConfig("direct", ()),
            dds=DdsIntent(91, "192.0.2.3"),
        )
        with self.assertRaises(OperationError) as caught:
            await session.apply_config(changed)
        self.assertEqual(caught.exception.code, ErrorCode.BUSY)
        self.assertEqual((await session.stop_dds()).cleanup, Cleanup.CONFIRMED)
        await session.apply_config(changed)
        self.assertEqual(session.config, changed)

    async def test_config_persistence_callback_is_inside_session_commit(self):
        session = self.make_session()
        original = session.config
        candidate = Config(
            1,
            NetworkConfig(
                "direct",
                (("robot", Remote("192.0.2.3", Host("robot-new.test", "dev"))),),
            ),
            dds=original.dds,
        )
        observed = []

        result = await session.update_config(
            candidate,
            lambda value: (observed.append((value, session.config)), "persisted")[1],
        )
        self.assertEqual(result, "persisted")
        self.assertEqual(observed, [(candidate, original)])
        self.assertEqual(session.config, candidate)

        with self.assertRaises(OperationError):
            await session.update_config(
                original,
                lambda _value: (_ for _ in ()).throw(
                    OperationError(ErrorCode.PERSISTENCE_UNCERTAIN, "uncertain")
                ),
            )
        self.assertEqual(session.config, candidate)

    async def test_reclaim_runtime_violation_triggers_owner_withdrawal(self):
        session = self.make_session(
            Config(
                1,
                NetworkConfig(
                    "direct",
                    (("robot", Remote("192.0.2.2", Host("robot.test", "dev"))),),
                ),
                dds=DdsIntent(
                    90,
                    "192.0.2.1",
                    filtering="allowlist",
                    allowlist=(TopicRule("rt/state", "Type"),),
                    reclaim=True,
                ),
            )
        )
        directory = Directory(
            "g",
            frozenset({"lan", "local"}),
            reclaim_allowed=frozenset({("rt/state", "Type")}),
            reclaim_participants=frozenset({"lan", "local"}),
        )
        child = SimpleNamespace(is_alive=lambda: True)
        owner = DirectAccess(child, directory, Path(self.temp.name) / "dds", False)
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch("network_bridge.session.start_direct", AsyncMock(return_value=owner)),
        ):
            await session.start_dds(
                source_isolated=True,
                budget_confirmed=True,
                stable_volatile=True,
            )
        withdraw = AsyncMock(return_value=OpResult("Stopped"))
        with patch.object(session, "_stop", withdraw):
            directory.reclaim_violation = True
            await asyncio.sleep(0.2)
            withdraw.assert_awaited_once_with("dds", expected="dds")
            self.assertEqual(
                session.snapshot().last_failure.error_code, ErrorCode.ECHO_INCOMPLETE
            )
            await session.close()

    async def test_failed_start_never_becomes_ready(self):
        session = self.make_session()
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch(
                "network_bridge.session.start_direct",
                AsyncMock(side_effect=OperationError(ErrorCode.START_FAILED, "boom")),
            ),
        ):
            with self.assertRaises(OperationError):
                await session.start_dds(source_isolated=True, budget_confirmed=True)
        self.assertFalse(session.snapshot().units)
        self.assertEqual(
            session.snapshot().last_failure.error_code, ErrorCode.START_FAILED
        )

    async def test_failed_start_retains_concrete_cleanup_owner(self):
        session = self.make_session()
        owner = FakeOwner(Cleanup.PENDING)
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch(
                "network_bridge.session.start_direct",
                AsyncMock(side_effect=StartupCleanupError(owner)),
            ),
        ):
            with self.assertRaises(StartupCleanupError):
                await session.start_dds(
                    source_isolated=True,
                    budget_confirmed=True,
                )

        snapshot = session.snapshot()
        self.assertEqual(len(snapshot.units), 1)
        self.assertEqual(snapshot.units[0].state, "Failed")
        self.assertEqual(snapshot.units[0].cleanup, Cleanup.PENDING)
        self.assertTrue(snapshot.pending)

        owner.cleanup = Cleanup.CONFIRMED
        result = await session.close()
        self.assertEqual(result.cleanup, Cleanup.CONFIRMED)
        self.assertFalse(session.snapshot().units)
        self.assertFalse(session.snapshot().pending)

    async def test_management_cleanup_owner_is_retried_by_close(self):
        session = self.make_session()
        handle = SimpleNamespace(work=Path(self.temp.name) / "management")
        with (
            patch(
                "network_bridge.session.target_paths",
                AsyncMock(return_value=(object(), object())),
            ),
            patch(
                "network_bridge.session.acquire_management",
                AsyncMock(side_effect=ManagementCleanupError(handle)),
            ),
        ):
            with self.assertRaises(ManagementCleanupError):
                await session._target("robot", interactive=False)

        self.assertTrue(session.snapshot().pending)
        with patch(
            "network_bridge.session.release_management",
            AsyncMock(return_value=OpResult("Stopped")),
        ):
            result = await session.close()
        self.assertEqual(result.cleanup, Cleanup.CONFIRMED)
        self.assertFalse(session.snapshot().pending)

    async def test_canceled_start_reclaims_late_owner(self):
        session = self.make_session()
        owner = FakeOwner()

        async def late_owner(*_args, **_kwargs):
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                return owner

        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch("network_bridge.session.start_direct", side_effect=late_owner),
        ):
            task = asyncio.create_task(
                session.start_dds(source_isolated=True, budget_confirmed=True)
            )
            await asyncio.sleep(0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        self.assertTrue(owner.stopped)
        self.assertFalse(session.snapshot().units)

    async def test_canceled_start_retains_cleanup_error_owner(self):
        session = self.make_session()
        owner = FakeOwner(Cleanup.PENDING)

        async def canceled_cleanup(*_args, **_kwargs):
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                raise StartupCleanupError(owner) from None

        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch("network_bridge.session.start_direct", side_effect=canceled_cleanup),
        ):
            task = asyncio.create_task(
                session.start_dds(source_isolated=True, budget_confirmed=True)
            )
            await asyncio.sleep(0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        snapshot = session.snapshot()
        self.assertEqual(len(snapshot.units), 1)
        self.assertEqual(snapshot.units[0].cleanup, Cleanup.PENDING)
        owner.cleanup = Cleanup.CONFIRMED
        self.assertEqual((await session.close()).cleanup, Cleanup.CONFIRMED)

    async def test_terminal_preparation_is_registered_before_close(self):
        session = self.make_session()
        entered = asyncio.Event()
        release = asyncio.Event()
        terminal_started = asyncio.Event()

        async def target(*_args, **_kwargs):
            entered.set()
            await release.wait()
            return object(), None

        async def terminal(*_args, **_kwargs):
            terminal_started.set()
            await asyncio.sleep(30)
            return 0

        with (
            patch.object(session, "_target", side_effect=target),
            patch("network_bridge.session.open_remote", side_effect=terminal),
        ):
            task = asyncio.create_task(session.open_shell("robot"))
            await entered.wait()
            close = asyncio.create_task(session.close())
            await asyncio.sleep(0)
            release.set()
            result = await close
            self.assertEqual(result.cleanup, Cleanup.CONFIRMED)
            self.assertFalse(terminal_started.is_set())
            self.assertEqual(session.snapshot().state, "Idle")
            with self.assertRaises(asyncio.CancelledError):
                await task

    async def test_concurrent_stop_joins_one_withdrawal(self):
        session = self.make_session()
        owner = FakeOwner()
        entered = asyncio.Event()
        release = asyncio.Event()
        calls = 0

        async def slow_stop():
            nonlocal calls
            calls += 1
            entered.set()
            await release.wait()
            owner.stopped = True
            return OpResult("Stopped")

        owner.stop = slow_stop
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch("network_bridge.session.start_direct", AsyncMock(return_value=owner)),
        ):
            await session.start_dds(source_isolated=True, budget_confirmed=True)

        first = asyncio.create_task(session.stop_dds())
        await entered.wait()
        second = asyncio.create_task(session.stop_dds())
        await asyncio.sleep(0)
        self.assertEqual(calls, 1)
        release.set()
        a, b = await asyncio.gather(first, second)
        self.assertEqual(a.cleanup, Cleanup.CONFIRMED)
        self.assertEqual(b.cleanup, Cleanup.CONFIRMED)
        self.assertEqual(calls, 1)

    async def test_mapping_and_internet_propagate_first_use_trust(self):
        session = self.make_session(
            Config(
                1,
                NetworkConfig(
                    "direct",
                    (("robot", Remote("192.0.2.2", Host("robot.test", "dev"))),),
                ),
                tcp=TcpIntent(
                    mappings=(Mapping("local", "robot", "127.0.0.1", 8000, 18000),)
                ),
                internet=InternetIntent("robot", "direct", 18080),
            )
        )
        path = object()
        mapping_owner = FakeOwner()
        internet_owner = FakeOwner()
        with (
            patch.object(
                session, "_target", AsyncMock(return_value=(path, None))
            ) as target,
            patch(
                "network_bridge.session.start_forward",
                AsyncMock(return_value=mapping_owner),
            ) as forward,
        ):
            mapping_id = await session.add_mapping(
                session.config.tcp.mappings[0],
                interactive_auth=True,
                trust=True,
            )
        target.assert_awaited_once_with("robot", interactive=True, trust=True)
        self.assertTrue(forward.await_args.kwargs["trust"])
        await session.remove_mapping(mapping_id)

        with (
            patch.object(
                session, "_target", AsyncMock(return_value=(path, None))
            ) as target,
            patch(
                "network_bridge.session.start_internet",
                AsyncMock(return_value=internet_owner),
            ) as internet,
        ):
            await session.start_internet(
                reverse_policy_confirmed=True,
                scope_confirmed=True,
                interactive_auth=True,
                trust=True,
            )
        target.assert_awaited_once_with("robot", interactive=True, trust=True)
        self.assertTrue(internet.await_args.kwargs["trust"])

    async def test_mapping_owner_and_idempotent_stop(self):
        session = self.make_session()
        owner = FakeOwner()
        path = object()
        with (
            patch.object(session, "_target", AsyncMock(return_value=(path, None))),
            patch(
                "network_bridge.session.start_forward", AsyncMock(return_value=owner)
            ),
        ):
            uid = await session.add_mapping(
                Mapping("local", "robot", "127.0.0.1", 8000, 18000)
            )
        self.assertTrue(uid.startswith("mapping-"))
        self.assertEqual(session.snapshot().units[0].kind, "mapping")
        self.assertEqual((await session.remove_mapping(uid)).cleanup, Cleanup.CONFIRMED)
        self.assertEqual((await session.remove_mapping(uid)).state, "Stopped")

    async def test_close_keeps_unconfirmed_owner_visible(self):
        session = self.make_session()
        owner = FakeOwner(Cleanup.PENDING)
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch("network_bridge.session.start_direct", AsyncMock(return_value=owner)),
        ):
            await session.start_dds(source_isolated=True, budget_confirmed=True)
        result = await session.close()
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        self.assertTrue(session.snapshot().units)
        self.assertTrue(session.snapshot().pending)

    async def test_shell_first_use_trust_is_explicit(self):
        session = self.make_session()
        path = object()
        with (
            patch.object(
                session, "_target", AsyncMock(return_value=(path, None))
            ) as target,
            patch(
                "network_bridge.session.open_remote", AsyncMock(return_value=0)
            ) as remote,
        ):
            self.assertEqual(await session.open_shell("robot", trust=True), 0)
        target.assert_awaited_once_with("robot", interactive=True, trust=True)
        remote.assert_awaited_once()
        self.assertTrue(remote.await_args.kwargs["trust"])

    async def test_dds_access_environment_and_preview_boundary(self):
        session = self.make_session()
        root = Path(self.temp.name) / "dds"
        root.mkdir(mode=0o700)
        directory = SimpleNamespace(
            source_topics=lambda: (("rt/state", "Type"),), incomplete=False
        )
        child = SimpleNamespace(is_alive=lambda: True)

        access = DirectAccess(child, directory, root, False)
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch(
                "network_bridge.session.start_direct", AsyncMock(return_value=access)
            ),
        ):
            await session.start_dds(source_isolated=True, budget_confirmed=True)

        unit = session.snapshot().units[0]
        self.assertEqual(unit.mode, "Access")
        self.assertEqual(unit.topics, (("rt/state", "Type"),))
        env = session.dds_environment()
        self.assertEqual(env, root / "env.sh")
        self.assertIn("ROS_DOMAIN_ID=42", env.read_text())
        self.assertTrue((root / "udp.xml").is_file())

        preview_session = Session(
            session.config,
            Path(self.temp.name) / "preview-run",
            Path(self.temp.name) / "tools",
            Path(self.temp.name) / "preview-known-hosts",
        )
        preview_root = Path(self.temp.name) / "preview"
        preview_root.mkdir(mode=0o700)
        preview = DirectAccess(child, directory, preview_root, True)
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch(
                "network_bridge.session.start_direct", AsyncMock(return_value=preview)
            ),
        ):
            await preview_session.start_dds(
                preview=True, source_isolated=True, budget_confirmed=True
            )
        self.assertEqual(preview_session.snapshot().units[0].mode, "Preview")
        with self.assertRaises(OperationError):
            preview_session.dds_environment()

    async def test_external_shell_command_is_independent_and_strict(self):
        session = self.make_session()
        command = await session.external_shell_command("robot")
        self.assertIn("ssh", command)
        self.assertIn("robot.test", command)
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertIn("ForwardAgent=no", command)
        self.assertIn("ControlPath=none", command)
        self.assertTrue(session._known_hosts.is_file())

    async def test_transparent_is_explicitly_unavailable(self):
        session = self.make_session()
        with self.assertRaises(OperationError) as caught:
            await session.start_transparent()
        self.assertEqual(caught.exception.code, ErrorCode.POLICY_UNVERIFIED)


if __name__ == "__main__":
    unittest.main()
