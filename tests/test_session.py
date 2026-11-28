"""Focused request and cancellation contracts, using real readonly facts."""

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from network_bridge.model import Cleanup, ErrorCode, Host, OpResult, Profile, Remote
from network_bridge.session import Confirmation, MappingSpec, PreparedOperation, Session
from network_bridge.ssh import write_config
from network_bridge.tcp import ForwardSpec


class SessionTests(unittest.IsolatedAsyncioTestCase):
    async def test_confirmation_and_cancel(self):
        session = Session()
        host = Host("127.0.0.1", "developer")
        await session.select(Profile("direct", (("robot", Remote("127.0.0.1", host)),)))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = write_config(
                root / "ssh.conf",
                "nb-test",
                Host("127.0.0.1", "developer"),
                "127.0.0.1",
                root / "known_hosts",
            )
            (root / "known_hosts").write_text("fixture")
            (root / "known_hosts").chmod(0o600)
            spec = MappingSpec(
                path, ForwardSpec("local", 19001, "127.0.0.1", 9000), "robot"
            )
            prepared = await session.prepare(spec)
            self.assertIsInstance(prepared, PreparedOperation)
            self.assertEqual(session.snapshot().state, "Idle")
            self.assertEqual((await session.prepare(spec)).error_code, ErrorCode.BUSY)
            confirmation = Confirmation(
                prepared.request_id, prepared.session_id, prepared.scope
            )
            await session.cancel(prepared.request_id)
            self.assertEqual(
                (await session.start(prepared.request_id, confirmation)).error_code,
                ErrorCode.CONFIRMATION_REQUIRED,
            )
            prepared = await session.prepare(spec)
            confirmation = Confirmation(
                prepared.request_id, prepared.session_id, prepared.scope
            )
            # A finite delayed native-owner fixture only checks the coordinator's commit step.
            started = asyncio.Event()
            release = asyncio.Event()

            class Owner:
                stopped = False

                async def stop(self):
                    self.stopped = True
                    return OpResult("Stopped")

            owner = Owner()

            async def delayed(*_args):
                started.set()
                await release.wait()
                return owner

            with patch("network_bridge.session.start_forward", delayed):
                task = asyncio.create_task(
                    session.start(prepared.request_id, confirmation)
                )
                await started.wait()
                await session.cancel(prepared.request_id)
                release.set()
                result = await task
            self.assertEqual(result.error_code, ErrorCode.CANCELED)
            self.assertTrue(owner.stopped)
            self.assertFalse(session.snapshot().units)
            self.assertEqual((await session.disconnect()).cleanup, Cleanup.CONFIRMED)
