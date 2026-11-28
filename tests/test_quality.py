"""Regression tests for ownership, target identity and diagnostic contracts."""

import asyncio
import logging
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from network_bridge.config import validate
from network_bridge.diagnostics import configure_logging
from network_bridge.model import (
    Cleanup,
    Config,
    ErrorCode,
    Host,
    OperationError,
    OpResult,
    Profile,
    Range,
    Remote,
    TcpIntent,
)
from network_bridge.process import spawn, terminate
from network_bridge.session import (
    Confirmation,
    MappingSpec,
    PreparedOperation,
    Session,
)
from network_bridge.ssh import build_argv, write_config
from network_bridge.tcp import ForwardSpec
from network_bridge.tui.commands import parse
from network_bridge.tui.screens import profile_candidate, profile_fields


class QualityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.host = Host("127.0.0.1", "dev")
        self.session = Session()
        await self.session.select(
            Profile("direct", (("robot", Remote("127.0.0.1", self.host)),))
        )
        self.known = self.root / "known_hosts"
        self.known.write_text("")
        self.known.chmod(0o600)
        self.path = write_config(
            self.root / "ssh.conf", "nb-test", self.host, "127.0.0.1", self.known
        )
        self.spec = MappingSpec(
            self.path, ForwardSpec("local", 19001, "127.0.0.1", 9000), "robot"
        )

    async def test_selected_target_and_config_content(self):
        wrong = write_config(
            self.root / "wrong.conf", "nb-wrong", self.host, "192.0.2.99", self.known
        )
        result = await self.session.prepare(replace(self.spec, path=wrong))
        self.assertEqual(result.error_code, ErrorCode.IDENTITY_MISMATCH)
        self.path.config.write_text(
            self.path.config.read_text().replace(
                "HostName 127.0.0.1", "HostName 192.0.2.99"
            )
        )
        with self.assertRaises(OperationError) as ctx:
            build_argv(self.path)
        self.assertEqual(ctx.exception.code, ErrorCode.IDENTITY_MISMATCH)
        result = await self.session.prepare(self.spec)
        self.assertEqual(result.error_code, ErrorCode.IDENTITY_MISMATCH)

    async def test_rollback_failure_keeps_owner_and_allows_retry(self):
        owner = SimpleNamespace(
            child=SimpleNamespace(
                process=SimpleNamespace(returncode=None), output_failed=False
            ),
            stop=AsyncMock(side_effect=[RuntimeError("fixture"), OpResult("Stopped")]),
        )
        prepared = await self.session.prepare(self.spec)
        self.assertIsInstance(prepared, PreparedOperation)

        async def late(*args):
            await self.session.cancel(prepared.request_id)
            return owner

        with (
            patch("network_bridge.session.start_forward", side_effect=late),
            self.assertLogs("network_bridge.session", level="ERROR"),
        ):
            result = await self.session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        self.assertEqual(self.session.snapshot().units[0].state, "Unknown")
        self.assertEqual(len(self.session.snapshot().pending), 1)
        self.assertEqual(
            (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
        )
        self.assertEqual(
            (await self.session.stop(result.unit_id)).cleanup, Cleanup.CONFIRMED
        )
        self.assertFalse(self.session.snapshot().pending)

    async def test_unexpected_start_failure_is_not_success(self):
        prepared = await self.session.prepare(self.spec)
        with (
            patch(
                "network_bridge.session.start_forward",
                side_effect=RuntimeError("fixture"),
            ),
            self.assertLogs("network_bridge.session", level="ERROR"),
        ):
            result = await self.session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
        self.assertEqual(result.error_code, ErrorCode.INTERNAL_ERROR)
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        self.assertEqual(
            (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
        )

    async def test_preparation_cancel_invalidates_late_scope(self):
        entered, release = asyncio.Event(), asyncio.Event()

        async def facts(*args):
            entered.set()
            await release.wait()
            return ("fixture",)

        with patch.object(self.session, "_facts", side_effect=facts):
            operation = asyncio.create_task(self.session.prepare(self.spec))
            await asyncio.wait_for(entered.wait(), 2)
            request_id = self.session.preparing_request_id
            self.assertIsNotNone(request_id)
            await self.session.cancel(request_id)
            release.set()
            result = await asyncio.wait_for(operation, 2)
        self.assertEqual(result.error_code, ErrorCode.CANCELED)
        self.assertIsNone(self.session.preparing_request_id)
        self.assertIsInstance(await self.session.prepare(self.spec), PreparedOperation)
        self.assertEqual((await self.session.disconnect()).cleanup, Cleanup.CONFIRMED)

    async def test_drain_consumer_failure_does_not_break_cleanup(self):
        def fail(_chunk):
            raise RuntimeError("fixture payload must not appear in log")

        with self.assertLogs("network_bridge.process", level="ERROR") as log:
            child = await spawn(("/bin/echo", "fixture"), stdout_consumer=fail)
            await child.process.wait()
            result = await terminate(child, asyncio.get_running_loop().time() + 2)
        self.assertTrue(child.output_failed)
        self.assertEqual(result.cleanup, Cleanup.CONFIRMED)
        self.assertNotIn("fixture payload", "\n".join(log.output))

    async def test_disconnect_continues_other_owners(self):
        first = SimpleNamespace(
            child=SimpleNamespace(
                process=SimpleNamespace(returncode=None), output_failed=False
            ),
            stop=AsyncMock(side_effect=[RuntimeError("fixture"), OpResult("Stopped")]),
        )
        second = SimpleNamespace(
            child=SimpleNamespace(
                process=SimpleNamespace(returncode=None), output_failed=False
            ),
            stop=AsyncMock(return_value=OpResult("Stopped")),
        )
        with patch("network_bridge.session.start_forward", side_effect=[first, second]):
            for port in (19001, 19002):
                spec = replace(
                    self.spec, forward=replace(self.spec.forward, listen_port=port)
                )
                prepared = await self.session.prepare(spec)
                result = await self.session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                self.assertEqual(result.state, "Ready")
        with self.assertLogs("network_bridge.session", level="ERROR"):
            result = await self.session.disconnect()
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        second.stop.assert_awaited_once()
        self.assertEqual(len(self.session.snapshot().units), 1)
        self.assertEqual((await self.session.disconnect()).cleanup, Cleanup.CONFIRMED)


class BoundaryTests(unittest.TestCase):
    def test_static_scope_and_command_contract(self):
        profile = Profile("direct", (), tcp=TcpIntent(ranges=(Range("127.0.0.0/8"),)))
        with self.assertRaises(OperationError):
            validate(Config(1, (("lab", profile),)))
        for command in (
            "/exit extra",
            "/dds nonsense extra",
            "/tcp invalid",
            "/internet start extra",
        ):
            with self.subTest(command=command), self.assertRaises(ValueError):
                parse(command)
        self.assertEqual(parse("/tcp remove unit-id"), ("/tcp", "remove", "unit-id"))

    def test_profile_edit_preserves_ssh_identity(self):
        profile = Profile(
            "bridged",
            (
                (
                    "robot",
                    Remote(
                        "192.0.2.9",
                        Host("robot.example.test", "dev", 2222, "/tmp/a key"),
                    ),
                ),
            ),
            bridge=Host("bridge.example.test", "dev"),
        )
        config = Config(1, (("lab", profile),), "lab")
        fields = {key: value for key, _, value in profile_fields("lab", profile)}
        self.assertEqual(profile_candidate(config, profile, fields), config)
        fields["port"] = "invalid"
        with self.assertRaises(ValueError):
            profile_candidate(config, profile, fields)

    def test_private_bounded_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            logger = logging.getLogger("network_bridge")
            old_level, old_propagate = logger.level, logger.propagate
            with patch("network_bridge.diagnostics.LOG_BYTES", 256):
                handler = configure_logging(root)
            try:
                for _ in range(30):
                    logger.info(
                        "Fixed diagnostic event code=%s", ErrorCode.INTERNAL_ERROR.value
                    )
                logs = list((root / "logs").iterdir())
                self.assertEqual(len(logs), 3)
                self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in logs))
                self.assertTrue(all(p.stat().st_size <= 256 for p in logs))
                self.assertFalse(handler.failed)
            finally:
                logger.removeHandler(handler)
                handler.close()
                logger.setLevel(old_level)
                logger.propagate = old_propagate
            current = root / "logs/network-bridge.log"
            current.unlink()
            other = root / "outside"
            other.write_text("untouched")
            current.symlink_to(other)
            with self.assertRaises(OperationError):
                configure_logging(root)
            self.assertEqual(other.read_text(), "untouched")
