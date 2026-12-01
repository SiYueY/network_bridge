import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from network_bridge.model import (
    Config,
    DdsIntent,
    ErrorCode,
    FileIntent,
    Host,
    InternetIntent,
    Mapping,
    NetworkConfig,
    OperationError,
    OpResult,
    Remote,
    TcpIntent,
)
from network_bridge.session import Session


class Owner:
    def __init__(self) -> None:
        self.stopped = False

    def is_alive(self) -> bool:
        return not self.stopped

    async def stop(self) -> OpResult:
        self.stopped = True
        return OpResult("Stopped")


class CurrentIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        mapping = Mapping("local", "robot", "127.0.0.1", 8000, 18000)
        self.config = Config(
            1,
            NetworkConfig(
                "direct",
                (("robot", Remote("192.0.2.2", Host("robot.test", "dev"))),),
            ),
            dds=DdsIntent(90, "192.0.2.1"),
            tcp=TcpIntent(mappings=(mapping,)),
            internet=InternetIntent("robot", "direct", 18080),
            files=FileIntent(512, "robot"),
        )
        self.session = Session(
            self.config,
            root / "runtime",
            root / "tools",
            root / "known_hosts",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    async def _start_dds(self) -> Owner:
        owner = Owner()
        with (
            patch("network_bridge.session.artifact_path", return_value=Path("/router")),
            patch("network_bridge.session.start_direct", AsyncMock(return_value=owner)),
        ):
            await self.session.start_dds(source_isolated=True, budget_confirmed=True)
        return owner

    async def _start_mapping(self) -> Owner:
        owner = Owner()
        with (
            patch.object(
                self.session, "_target", AsyncMock(return_value=(object(), None))
            ),
            patch(
                "network_bridge.session.start_forward", AsyncMock(return_value=owner)
            ),
        ):
            await self.session.add_mapping(self.config.tcp.mappings[0])
        return owner

    async def test_dds_and_shell_are_independent(self) -> None:
        await self._start_dds()
        with (
            patch.object(
                self.session, "_target", AsyncMock(return_value=(object(), None))
            ),
            patch("network_bridge.session.open_remote", AsyncMock(return_value=0)),
        ):
            self.assertEqual(await self.session.open_shell("robot"), 0)
        units = self.session.snapshot().units
        self.assertEqual(tuple(item.kind for item in units), ("dds",))

    async def test_dds_and_mapping_coexist(self) -> None:
        await self._start_dds()
        await self._start_mapping()
        self.assertEqual(
            {item.kind for item in self.session.snapshot().units},
            {"dds", "mapping"},
        )

    async def test_internet_and_shell_coexist(self) -> None:
        internet = Owner()
        with (
            patch.object(
                self.session, "_target", AsyncMock(return_value=(object(), None))
            ),
            patch(
                "network_bridge.session.start_internet",
                AsyncMock(return_value=internet),
            ),
        ):
            await self.session.start_internet(
                reverse_policy_confirmed=True,
                scope_confirmed=True,
            )
            with patch("network_bridge.session.open_remote", AsyncMock(return_value=0)):
                self.assertEqual(await self.session.open_shell("robot"), 0)
        self.assertEqual(
            [item.kind for item in self.session.snapshot().units],
            ["internet"],
        )

    async def test_files_leave_healthy_mapping_running(self) -> None:
        await self._start_mapping()
        with (
            patch.object(
                self.session, "_target", AsyncMock(return_value=(object(), None))
            ),
            patch("network_bridge.session.open_native", AsyncMock(return_value=0)),
        ):
            self.assertEqual(await self.session.open_files("robot"), 0)
        self.assertEqual(
            [item.kind for item in self.session.snapshot().units],
            ["mapping"],
        )

    async def test_one_failed_start_does_not_remove_healthy_owner(self) -> None:
        await self._start_dds()
        with (
            patch.object(
                self.session, "_target", AsyncMock(return_value=(object(), None))
            ),
            patch(
                "network_bridge.session.start_internet",
                AsyncMock(
                    side_effect=OperationError(ErrorCode.START_FAILED, "expected")
                ),
            ),
        ):
            with self.assertRaises(OperationError):
                await self.session.start_internet(
                    reverse_policy_confirmed=True,
                    scope_confirmed=True,
                )
        self.assertEqual(
            [item.kind for item in self.session.snapshot().units],
            ["dds"],
        )
